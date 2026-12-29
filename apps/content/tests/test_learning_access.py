"""Who can open, change and complete learning content, checked through the API."""

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test.utils import CaptureQueriesContext
from django.db import connection
from rest_framework.test import APIClient

from apps.content.models import (
    ContentItem, ContentModule, ContentProgress, ModuleAssignment, ModuleQuestion,
)
from apps.nests.models import NestMembership
from apps.notifications.models import Notification
from apps.points.models import PointTransaction

pytestmark = pytest.mark.django_db
API = "/api/v1/content"
LINK = "https://example.com/article"


@pytest.fixture(autouse=True)
def _open_gates(monkeypatch):
    """KYC and program checks have their own tests."""
    from apps.nests.permissions import HasActiveProgram
    monkeypatch.setattr(HasActiveProgram, "has_permission", lambda *a: True)


def client_for(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def person(role, name):
    from django.contrib.auth import get_user_model
    return get_user_model().objects.create_user(
        email=f"{name}@learn.test", password="x", role=role, first_name=name, last_name="L",
    )


@pytest.fixture
def mentor(eagle_user):
    return client_for(eagle_user)


@pytest.fixture
def mentee(eaglet_user, nest_membership):
    return client_for(eaglet_user)


@pytest.fixture
def outsider(db):
    return client_for(person("eaglet", "outsider"))


@pytest.fixture
def course(nest, eagle_user, content_module_factory, content_item_factory):
    module = content_module_factory(nest=nest, created_by=eagle_user)
    for title in ("One", "Two"):
        item = content_item_factory(module=module, title=title)
        item.file_url = LINK
        item.save()
    return module


def add_quiz(module, points=0):
    quiz = ModuleAssignment.objects.create(
        module=module, title="Quiz", pass_score=50, max_attempts=2, points_value=points,
    )
    question = ModuleQuestion.objects.create(
        assignment=quiz, question_text="2+2", question_type="mcq", options=["3", "4"], correct_option=1,
    )
    return quiz, question


def paths(module):
    item = module.items.first()
    return [
        f"{API}/modules/{module.id}/", f"{API}/modules/{module.id}/items/",
        f"{API}/modules/{module.id}/items/{item.id}/", f"{API}/modules/{module.id}/items/{item.id}/file/",
        f"{API}/modules/{module.id}/quiz/", f"{API}/modules/{module.id}/quiz/attempts/",
    ]


class TestReading:
    def test_member_reads_every_part_and_others_none(self, course, mentee, outsider):
        add_quiz(course)
        assert [mentee.get(p).status_code for p in paths(course)] == [200] * 6
        assert [outsider.get(p).status_code for p in paths(course)] == [404] * 6

    def test_drafts_are_hidden_from_members_everywhere(self, course, mentee, mentor):
        add_quiz(course)
        ContentModule.objects.filter(pk=course.pk).update(is_published=False)
        assert [mentee.get(p).status_code for p in paths(course)] == [404] * 6
        assert mentee.post(f"{API}/modules/{course.id}/quiz/attempt/", {"answers": {}}, format="json").status_code == 404
        assert mentor.get(paths(course)[0]).status_code == 200

    @pytest.mark.parametrize("shared", ["global", "all_mentees"])
    def test_shared_courses_open_for_everyone_who_sees_them_listed(self, course, outsider, shared):
        change = {"nest": None} if shared == "global" else {"visibility": "all_mentees"}
        ContentModule.objects.filter(pk=course.pk).update(**change)
        assert outsider.get(paths(course)[0]).status_code == 200
        item = course.items.first()
        saved = outsider.patch(f"{API}/progress/{item.id}/", {"progress_percentage": 40}, format="json")
        assert saved.status_code == 200

    def test_detail_carries_own_progress_and_nest_name(self, course, mentee, eaglet_user, nest):
        item = course.items.first()
        ContentProgress.objects.create(
            user=eaglet_user, content_item=item, progress_percentage=40, watch_duration_seconds=33, status="in_progress",
        )
        data = mentee.get(f"{API}/modules/{course.id}/").json()["data"]
        assert data["nest_name"] == nest.name
        assert data["can_edit"] is False
        by_id = {i["id"]: i["progress"] for i in data["items"]}
        assert by_id[str(item.id)] == {"status": "in_progress", "percentage": 40, "seconds": 33}
        assert sorted(p["status"] for p in by_id.values()) == ["in_progress", "not_started"]

    def test_file_link_of_an_outside_address_is_returned_unchanged(self, course, mentee):
        item = course.items.first()
        link = mentee.get(f"{API}/modules/{course.id}/items/{item.id}/file/").json()["data"]
        assert link == {"url": LINK}

    def test_admins_list_every_course_whoever_made_it(self, course, mentor, admin_user, content_module_factory):
        content_module_factory(nest=course.nest, created_by=course.created_by, title="Draft", is_published=False)
        listed = client_for(admin_user).get(f"{API}/modules/").json()["data"]
        assert [c["title"] for c in listed] == ["Draft", course.title]
        assert listed[0]["created_by_name"] == course.created_by.full_name

    def test_list_cost_does_not_grow_with_courses(
        self, course, mentee, nest, eagle_user, content_module_factory, content_item_factory,
    ):
        def queries():
            with CaptureQueriesContext(connection, ) as seen:
                response = mentee.get(f"{API}/modules/?nest={nest.id}")
            assert response.status_code == 200
            return len(seen)

        first = queries()
        for n in range(6):
            module = content_module_factory(nest=nest, created_by=eagle_user, title=str(n))
            content_item_factory(module=module)
            add_quiz(module)
        assert queries() <= first


class TestAuthoring:
    def test_a_course_needs_a_lesson_before_publishing(self, mentor, nest):
        made = mentor.post(f"{API}/modules/", {"title": "New", "nest": str(nest.id), "is_published": True}, format="json")
        assert made.status_code == 201, made.content
        module = ContentModule.objects.get(title="New")
        assert module.is_published is False
        url = f"{API}/modules/{module.id}/"
        assert mentor.patch(url, {"is_published": True}, format="json").status_code == 400
        assert mentor.post(url + "publish/").status_code == 400
        lesson = {"title": "Read", "content_type": "reading"}
        assert mentor.post(url + "items/", lesson, format="json").status_code == 400  # no link
        assert mentor.post(url + "items/", {**lesson, "file_url": LINK}, format="json").status_code == 201
        assert mentor.patch(url, {"is_published": True}, format="json").status_code == 200

    def test_members_are_told_once(self, course, mentor, mentee, eaglet_user, eagle_user, nest):
        gone = person("eaglet", "gone")
        NestMembership.objects.create(nest=nest, user=gone, status="inactive")
        url = f"{API}/modules/{course.id}/"
        ContentModule.objects.filter(pk=course.pk).update(is_published=False)
        for state in (True, False, True):
            assert mentor.patch(url, {"is_published": state}, format="json").status_code == 200
        note = Notification.objects.get(action_url=f"/eaglet/assignments/{course.id}")
        assert note.recipient == eaglet_user

    def test_lessons_go_last_and_can_be_reordered(self, course, mentor, mentee):
        url = f"{API}/modules/{course.id}/"
        for title in ("Three", "Four"):
            mentor.post(url + "items/", {"title": title, "content_type": "reading", "file_url": LINK}, format="json")
        items = mentor.get(url).json()["data"]["items"]
        assert [i["title"] for i in items] == ["One", "Two", "Three", "Four"]
        new = [i["id"] for i in reversed(items)]
        assert mentee.post(url + "reorder/", {"items": new}, format="json").status_code == 403
        assert mentor.post(url + "reorder/", {"items": new[:2]}, format="json").status_code == 400
        assert mentor.post(url + "reorder/", {"items": new}, format="json").status_code == 200
        assert [i["id"] for i in mentor.get(url).json()["data"]["items"]] == new

    def test_only_the_owner_changes_lessons(self, course, mentee, outsider):
        other = client_for(person("eagle", "other"))
        item = course.items.first()
        url = f"{API}/modules/{course.id}/items/{item.id}/"
        for client in (mentee, outsider, other):
            assert client.patch(url, {"title": "Hacked"}, format="json").status_code == 403
            assert client.delete(url).status_code == 403
            assert client.delete(f"{API}/modules/{course.id}/").status_code == 403
        assert ContentItem.objects.filter(module=course).count() == 2

    def test_removing_the_last_lesson_unpublishes(self, course, mentor):
        for item in course.items.all():
            assert mentor.delete(f"{API}/modules/{course.id}/items/{item.id}/").status_code == 204
        course.refresh_from_db()
        assert course.is_published is False

    def test_deleting_a_course_keeps_the_records(self, course, mentor, mentee, eaglet_user):
        ContentProgress.objects.create(user=eaglet_user, content_item=course.items.first(), status="completed")
        assert mentor.delete(f"{API}/modules/{course.id}/").status_code == 204
        assert mentee.get(f"{API}/modules/{course.id}/").status_code == 404
        assert ContentProgress.objects.filter(user=eaglet_user).count() == 1

    def test_a_disguised_file_is_refused(self, course, mentor):
        fake = SimpleUploadedFile("notes.pdf", b"MZ this is a program", content_type="application/pdf")
        response = mentor.post(
            f"{API}/modules/{course.id}/items/",
            {"title": "Fake", "content_type": "document", "file": fake}, format="multipart",
        )
        assert response.status_code == 400
        assert course.items.count() == 2


    def test_quiz_answers_and_removal_are_for_the_owner(self, course, mentor, mentee):
        add_quiz(course)
        url = f"{API}/modules/{course.id}/quiz/"
        ContentModule.objects.filter(pk=course.pk).update(nest=None)  # a global course
        stranger = client_for(person("eagle", "stranger"))
        for client in (mentee, stranger):
            assert "correct_option" not in client.get(url).content.decode()
            assert client.delete(url).status_code == 403
        ContentModule.objects.filter(pk=course.pk).update(nest=course.nest)
        assert "correct_option" in mentor.get(url).content.decode()
        assert mentor.delete(url).status_code == 204
        assert mentor.get(url).status_code == 404

    def test_a_mentee_sees_the_courses_of_every_nest(
        self, course, mentee, eaglet_user, content_module_factory, content_item_factory,
    ):
        from apps.nests.models import Nest
        teacher = person("eagle", "second")
        second = Nest.objects.create(name="Second", eagle=teacher)
        NestMembership.objects.create(nest=second, user=eaglet_user, status="active")
        content_module_factory(nest=second, created_by=teacher, title="Other nest")
        rows = mentee.get(f"{API}/modules/?visibility=nest_only").json()
        assert {r["title"] for r in rows.get("results", rows.get("data"))} == {course.title, "Other nest"}


class TestCompletion:
    def finish(self, client, module):
        for item in module.items.all():
            assert client.patch(f"{API}/progress/{item.id}/", {"progress_percentage": 100}, format="json").status_code == 200

    def points(self, user, kind):
        return list(PointTransaction.objects.filter(user=user, activity_type=kind).values_list("points", flat=True))

    def test_without_a_quiz_the_lessons_are_enough(self, course, mentee, eaglet_user):
        self.finish(mentee, course)
        assert self.points(eaglet_user, "module_complete") == [100]

    def test_with_a_quiz_it_must_be_passed_too(self, course, mentee, eaglet_user):
        _, question = add_quiz(course, points=15)
        self.finish(mentee, course)
        assert self.points(eaglet_user, "module_complete") == []
        url = f"{API}/modules/{course.id}/quiz/attempt/"
        assert mentee.post(url, {"answers": {str(question.id): 0}}, format="json").status_code in (200, 201)
        assert self.points(eaglet_user, "quiz_passed") == []
        assert mentee.post(url, {"answers": {str(question.id): 1}}, format="json").status_code in (200, 201)
        assert self.points(eaglet_user, "module_complete") == [100]
        assert self.points(eaglet_user, "quiz_passed") == [15]

    def test_passing_the_quiz_halfway_does_not_finish_the_course(self, course, mentee, eaglet_user):
        _, question = add_quiz(course)
        for item in course.items.all():
            mentee.patch(f"{API}/progress/{item.id}/", {"progress_percentage": 50}, format="json")
        mentee.post(f"{API}/modules/{course.id}/quiz/attempt/", {"answers": {str(question.id): 1}}, format="json")
        assert self.points(eaglet_user, "module_complete") == []
        self.finish(mentee, course)
        assert self.points(eaglet_user, "module_complete") == [100]
