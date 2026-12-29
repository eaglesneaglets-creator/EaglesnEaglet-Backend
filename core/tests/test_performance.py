"""Pages whose cost grew with the amount of data (found by the stress test).

Each list test asks for the same page with a little and with more data: the
number of queries must not change.
"""
import io
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests
from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from apps.chat.models import Conversation, Message, MessageRead
from apps.content.models import (
    Assignment, AssignmentSubmission, ContentItem, ContentModule, ContentProgress,
)
from apps.donations.hubtel import HubtelClient
from apps.donations.models import Campaign, Donation
from apps.nests.models import Nest, NestPost, NestPostComment
from apps.nests.models_program import Program, ProgramEnrollment
from apps.points.models import PointTransaction
from apps.points.services import PointService
from apps.store.payments import PaystackService
from apps.users.models import MenteeKYC, MentorKYC, User
from core import storage
from core.db import release_shared_connection

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _clean_cache():
    cache.clear()
    yield
    cache.clear()


def make_user(name, role="eaglet", **extra):
    return User.objects.create_user(
        email=f"{name}@perf.test", password="x", first_name=name, last_name="P",
        role=role, is_email_verified=True, status="active", **extra,
    )


@pytest.fixture
def mentor():
    user = make_user("mentor", "eagle")
    MentorKYC.objects.create(user=user, status="approved")
    return user


@pytest.fixture
def nest(mentor):
    return Nest.objects.create(name="Perf", eagle=mentor)


@pytest.fixture
def admin():
    return make_user("admin", "admin", is_staff=True, is_superuser=True)


def join(nest, name):
    user = make_user(name)
    # No profile photo: showing one then falls back to the KYC record.
    MenteeKYC.objects.create(user=user, status="approved")
    program, _ = Program.objects.get_or_create(nest=nest, status="active", defaults={"name": "P"})
    ProgramEnrollment.objects.create(program=program, mentee=user, status="active")  # also joins the nest
    return user


def fetch(user, url):
    """Return (data, number of queries) for a GET, starting with an empty cache."""
    client = APIClient()
    if user:
        client.force_authenticate(user)
    cache.clear()
    with CaptureQueriesContext(connection) as queries:
        response = client.get(f"/api/v1{url}")
    assert response.status_code == 200, response.content
    return response.json(), len(queries)


class TestAdminUsers:
    def test_metrics_are_not_multiplied_by_each_other(self, admin, nest, mentor):
        mentee = join(nest, "kojo")
        for _ in range(3):
            PointTransaction.objects.create(user=mentee, points=10, activity_type="check_in", nest=nest)
        module = ContentModule.objects.create(nest=nest, title="M", created_by=mentor)
        ContentModule.objects.create(nest=nest, title="M2", created_by=mentor)
        items = [ContentItem.objects.create(module=module, title=str(i), content_type="document") for i in range(2)]
        ContentProgress.objects.bulk_create(
            [ContentProgress(user=mentee, content_item=item, status="completed") for item in items]
        )
        for title in ("A", "B"):
            task = Assignment.objects.create(nest=nest, title=title, description="d", created_by=mentor)
            AssignmentSubmission.objects.bulk_create([
                AssignmentSubmission(assignment=task, user=mentee, file_url="https://x.test/a.pdf", status="submitted")
            ])

        real_points = PointService.get_user_total_points(mentee)
        data, _ = fetch(admin, "/auth/admin/users/?search=perf.test")
        rows = {row["email"]: row for row in data["data"]["users"]}

        kojo = rows["kojo@perf.test"]
        assert kojo["total_points"] == real_points >= 30
        assert (kojo["content_completed"], kojo["assignments_completed"]) == (2, 2)
        mary = rows["mentor@perf.test"]
        assert mary["nests_count"] == mentor.owned_nests.count()
        assert (mary["eaglets_count"], mary["content_created"]) == (1, 2)
        assert mary["total_points"] == 0


class TestAdminApprovals:
    def make(self, count):
        now = timezone.now()
        for i in range(count):
            mentee, mentor = make_user(f"e{i}"), make_user(f"m{i}", "eagle")
            MenteeKYC.objects.create(user=mentee, status="submitted", submitted_at=now - timedelta(hours=2 * i))
            MentorKYC.objects.create(user=mentor, status="submitted", submitted_at=now - timedelta(hours=2 * i + 1))
        MenteeKYC.objects.create(user=make_user("draft"), status="draft")

    def test_only_the_requested_page_is_loaded(self, admin, monkeypatch):
        from apps.users.views import admin as admin_views

        self.make(6)
        serialized = []
        original = admin_views.MenteeKYCListSerializer.to_representation
        monkeypatch.setattr(
            admin_views.MenteeKYCListSerializer, "to_representation",
            lambda self, obj: serialized.append(obj.pk) or original(self, obj),
        )
        data, _ = fetch(admin, "/auth/admin/kyc/?per_page=4")
        assert len(data["data"]["applications"]) == 4
        assert len(serialized) == 2

    def test_mentors_and_mentees_stay_in_one_order_over_pages(self, admin):
        self.make(3)
        names = []
        for page in (1, 2):
            data, _ = fetch(admin, f"/auth/admin/kyc/?per_page=4&page={page}")
            assert data["data"]["pagination"]["total"] == 7
            names += [(a["user_email"].split("@")[0], a["role"]) for a in data["data"]["applications"]]
        newest_first = [("e0", "mentee"), ("m0", "mentor"), ("e1", "mentee"), ("m1", "mentor"),
                        ("e2", "mentee"), ("m2", "mentor"), ("draft", "mentee")]
        assert names == newest_first

        data, _ = fetch(admin, "/auth/admin/kyc/?ordering=submitted_at&per_page=2")
        assert [a["user_email"] for a in data["data"]["applications"]] == ["draft@perf.test", "m2@perf.test"]


class TestBadges:
    def test_badges_page_needs_few_queries(self, nest):
        from django.core.management import call_command
        call_command("seed_badges", verbosity=0)
        mentee = join(nest, "kojo")
        PointService.award_one_time_badge(mentee, "early_bird")

        data, queries = fetch(mentee, "/points/badges/")
        assert queries <= 20
        badges = {badge["slug"]: badge for badge in data["data"]}
        assert len(badges) == 46
        assert badges["early_bird"]["earned"] and badges["early_bird"]["earned_at"]
        joined = next(b for b in badges.values() if b["criteria_type"] == "nests_joined")
        assert joined["progress"] == 1


class TestLists:
    """The same page with more rows takes the same number of queries."""

    def test_nest_feed(self, nest, mentor):
        def add(names):
            for name in names:
                author = join(nest, name)
                post = NestPost.objects.create(nest=nest, author=author, content=name)
                comment = NestPostComment.objects.create(post=post, author=author, content="first")
                NestPostComment.objects.create(post=post, author=mentor, content="reply", parent=comment)

        add(["a", "b"])
        _, few = fetch(mentor, f"/nests/{nest.id}/posts/")
        add(["c", "d", "e", "f"])
        data, more = fetch(mentor, f"/nests/{nest.id}/posts/")
        assert more == few
        post = data["results"][0] if "results" in data else data["data"][0]
        assert [c["content"] for c in post["comments"]] == ["first"]
        assert [r["content"] for r in post["comments"][0]["replies"]] == ["reply"]

    def test_nest_members(self, nest, mentor):
        module = ContentModule.objects.create(nest=nest, title="Goals", created_by=mentor)
        item = ContentItem.objects.create(module=module, title="i", content_type="document")

        def add(names):
            for name in names:
                member = join(nest, name)
                PointTransaction.objects.create(user=member, points=10, activity_type="check_in")
                PointTransaction.objects.create(user=member, points=5, activity_type="check_in")
                ContentProgress.objects.create(user=member, content_item=item, status="in_progress")

        add(["a", "b"])
        _, few = fetch(mentor, f"/nests/{nest.id}/members/")
        add(["c", "d", "e", "f"])
        join(nest, "newcomer")
        data, more = fetch(mentor, f"/nests/{nest.id}/members/")
        assert more == few
        rows = {r["user_details"]["first_name"]: r for r in (data["results"] if "results" in data else data["data"])}
        assert (rows["a"]["total_points"], rows["a"]["current_module"]) == (15, "Goals")
        assert (rows["newcomer"]["total_points"], rows["newcomer"]["current_module"]) == (0, None)

    @pytest.mark.parametrize("query", ["my_assignments=true", "nest={nest}"])
    def test_assignments(self, nest, mentor, query):
        mentee = join(nest, "kojo")

        def add(count):
            for i in range(count):
                task = Assignment.objects.create(nest=nest, title=f"T{i}", description="d", created_by=mentor)
                AssignmentSubmission.objects.create(assignment=task, user=mentee, file_url="https://x.test/a", status="returned")
                AssignmentSubmission.objects.create(assignment=task, user=mentee, file_url="https://x.test/b", status="graded")

        url = "/content/assignments/?" + query.format(nest=nest.id)
        add(2)
        _, few = fetch(mentee, url)
        add(4)
        Assignment.objects.create(nest=nest, title="Untouched", description="d", created_by=mentor)
        data, more = fetch(mentee, url)
        assert more == few
        status = {row["title"]: row["my_submission_status"] for row in data["data"]}
        assert status["T0"] == "graded" and status["Untouched"] is None
        assert {row["nest_name"] for row in data["data"]} == {"Perf"}

    def test_campaigns(self, admin):
        def add(names):
            for name in names:
                campaign = Campaign.objects.create(title=name, goal_amount=100, created_by=admin)
                for i, state in enumerate(["success", "success", "failed"]):
                    Donation.objects.create(
                        campaign=campaign, amount=5, phone_number="233240000000", donor_name="x",
                        hubtel_reference=f"{name}{i}", status=state,
                    )

        add(["a", "b"])
        _, few = fetch(None, "/donations/campaigns/")
        add(["c", "d", "e"])
        data, more = fetch(None, "/donations/campaigns/")
        assert more == few
        assert {row["donation_count"] for row in data["data"]} == {2}


class TestPeopleWithoutProfilePhoto:
    """Showing someone's photo falls back to their KYC record: fetch it with the list."""

    def check(self, nest, reader, url, add=None):
        def more(names):
            for name in names:
                member = join(nest, name)
                if add:
                    add(member)

        more(["a", "b"])
        _, few = fetch(reader, url)
        more(["c", "d", "e", "f"])
        data, many = fetch(reader, url)
        assert many == few
        return data

    @pytest.mark.parametrize("url", ["/nests/{nest}/eaglets/", "/program-enrollments/?nest={nest}"])
    def test_mentor_lists(self, nest, mentor, url):
        self.check(nest, mentor, url.format(nest=nest.id))

    @pytest.mark.parametrize("url", ["/admin/nests/{nest}/", "/chat/contacts/"])
    def test_admin_lists(self, nest, admin, url):
        self.check(nest, admin, url.format(nest=nest.id))

    def test_chat_contacts_of_a_mentor(self, nest, mentor):
        data = self.check(nest, mentor, "/chat/contacts/")
        assert len(data["data"]) == 6

    def test_submissions(self, nest, mentor):
        assignment = Assignment.objects.create(nest=nest, title="t", description="d", created_by=mentor)
        self.check(nest, mentor, "/content/assignments/submissions/", lambda member: (
            AssignmentSubmission.objects.create(
                assignment=assignment, user=member, file_url="https://files.test/a.pdf",
            )
        ))

    def test_messages(self, nest, mentor):
        chat, _ = Conversation.objects.get_or_create(nest=nest, conversation_type="nest")
        chat.participants.add(mentor)
        self.check(nest, mentor, f"/chat/conversations/{chat.id}/messages/", lambda member: (
            Message.objects.create(conversation=chat, sender=member, content="hi")
        ))

    def test_conversations(self, nest, mentor):
        def add(member):
            chat = Conversation.objects.create(conversation_type="dm")
            chat.participants.add(mentor, member)
            read = Message.objects.create(conversation=chat, sender=member, content="read")
            MessageRead.objects.create(message=read, user=mentor)
            Message.objects.create(conversation=chat, sender=member, content="unread")
            Message.objects.create(conversation=chat, sender=None, content="from a deleted account")
            Message.objects.create(conversation=chat, sender=mentor, content="mine")
            Message.objects.create(
                conversation=chat, sender=member, content="removed", deleted_at=timezone.now(),
            )

        data = self.check(nest, mentor, "/chat/conversations/", add)
        chats = [c for c in data["data"] if c["conversation_type"] == "dm"]
        assert len(chats) == 6
        for chat in chats:
            assert chat["last_message"]["content"] == "mine"
            assert chat["unread_count"] == 2
            assert len(chat["participants"]) == 2


class TestPointTotals:
    def test_leaderboard_is_added_up_by_id_only(self, admin):
        for i in range(3):
            user = make_user(f"u{i}", profile_picture_url=f"https://x.test/{i}.png")
            PointTransaction.objects.create(user=user, points=10 * (i + 1), activity_type="check_in")
        with CaptureQueriesContext(connection) as queries:
            rows = PointService.get_leaderboard()
        ledger = next(q["sql"] for q in queries if "point_transactions" in q["sql"])
        assert "first_name" not in ledger
        assert [(r["user__first_name"], r["total_points"]) for r in rows] == [("u2", 30), ("u1", 20), ("u0", 10)]
        assert rows[0]["user__profile_picture_url"] == "https://x.test/2.png"

    def test_everyone_shares_one_ranking(self):
        users = [make_user(f"u{i}") for i in range(4)]
        for user, points in zip(users, (10, 30, 30, 50)):
            PointTransaction.objects.create(user=user, points=points, activity_type="check_in")
        cache.clear()
        assert [PointService.get_user_rank(u) for u in users] == [4, 2, 2, 1]
        with CaptureQueriesContext(connection) as queries:
            PointService.get_user_rank(users[0], total=10)
        assert len(queries) == 0


def test_web_server_shares_database_connections():
    """start.sh turns the pool on; workers and commands stay without one."""
    import os
    import subprocess
    import sys

    from cryptography.fernet import Fernet
    from django.conf import settings

    def options(**extra):
        env = {
            **os.environ, "SECRET_KEY": "test-only-" + "x" * 50, "ENCRYPTION_KEY": Fernet.generate_key().decode(),
            "DATABASE_URL": "postgresql://u:p@db.test:5432/x", "ALLOWED_HOSTS": "api.test",
            "DB_CONN_MAX_AGE": "60", **extra,
        }
        code = (
            "import eaglesneagletsbackend.settings.production as s;"
            "d = s.DATABASES['default']; print('RESULT', d['OPTIONS'].get('pool', {}).get('max_size'), d['CONN_MAX_AGE'])"
        )
        out = subprocess.run([sys.executable, "-c", code], env=env, cwd=settings.BASE_DIR, capture_output=True, text=True)
        assert "RESULT" in out.stdout, out.stderr[-800:]
        return out.stdout.split("RESULT ")[1].strip()

    assert options(DB_POOL_MAX="7") == "7 0"
    assert options(DB_POOL_MAX="0") == "None 60"
    assert "DB_POOL_MAX" in (settings.BASE_DIR / "start.sh").read_text()


def test_checkout_locks_the_cart_before_reading_it(monkeypatch):
    """Two checkouts at once (a double click) must not both see the full cart.

    SQLite has no row locks, so this checks the order of the steps; the stress
    test checks the effect on Postgres.
    """
    from django.db.models import QuerySet

    from apps.store.models import CartItem, Category, Product
    from apps.store.services import StoreService

    buyer = make_user("buyer")
    product = Product.objects.create(
        name="Cap", slug="cap", price=20, stock_quantity=5, status="published",
        category=Category.objects.create(name="C", slug="c"),
    )
    CartItem.objects.create(cart=StoreService.get_or_create_cart(buyer), product=product)

    steps = []
    original = QuerySet.select_for_update
    monkeypatch.setattr(
        QuerySet, "select_for_update",
        lambda self, *args, **kwargs: steps.append(f"lock {self.model.__name__}") or original(self, *args, **kwargs),
    )

    def watch(execute, sql, params, many, context):
        if sql.startswith("SELECT") and 'FROM "store_cartitem"' in sql:
            steps.append("read cart items")
        return execute(sql, params, many, context)

    with connection.execute_wrapper(watch):
        StoreService.create_order_from_cart(buyer)
    assert steps[:3] == ["lock Cart", "read cart items", "lock Product"]


class TestSlowOutsideCalls:
    """Uploads and payment providers take seconds: don't sit on a shared connection."""

    @pytest.fixture
    def fake_connection(self, monkeypatch):
        fake = SimpleNamespace(
            settings_dict={"OPTIONS": {"pool": {"max_size": 20}}}, in_atomic_block=False, close=Mock(),
        )
        monkeypatch.setattr("core.db.connection", fake)
        return fake

    @pytest.mark.parametrize("options, in_transaction, closed", [
        ({"pool": {"max_size": 20}}, False, True),
        ({"pool": {"max_size": 20}}, True, False),
        ({}, False, False),
    ])
    def test_released_only_with_a_pool_and_outside_transactions(
        self, fake_connection, options, in_transaction, closed,
    ):
        fake_connection.settings_dict = {"OPTIONS": options}
        fake_connection.in_atomic_block = in_transaction
        release_shared_connection()
        assert fake_connection.close.called is closed

    def test_upload_releases_it_first(self, fake_connection, monkeypatch):
        monkeypatch.setattr(storage.object_storage, "is_enabled", lambda: True)
        monkeypatch.setattr(
            storage.object_storage, "upload",
            lambda *a, **k: {"released": fake_connection.close.called},
        )
        assert storage.upload_to_cloudinary(SimpleNamespace(name="a.pdf"), "misc") == {"released": True}

    def test_payment_calls_release_it_first(self, fake_connection, monkeypatch, settings):
        settings.HUBTEL_POS_SALES_ID = settings.HUBTEL_CLIENT_ID = settings.HUBTEL_CLIENT_SECRET = "x"
        released = []

        def provider(*args, **kwargs):
            released.append(fake_connection.close.called)
            fake_connection.close.reset_mock()
            raise requests.ConnectionError("offline")

        monkeypatch.setattr("requests.get", provider)
        monkeypatch.setattr("requests.post", provider)
        monkeypatch.setattr("paystack.api.transaction_.Transaction.initialize", provider)
        monkeypatch.setattr("paystack.api.transaction_.Transaction.verify", provider)
        order = SimpleNamespace(id="1", total_amount=Decimal("5"), paystack_reference="r")
        for call in (
            lambda: HubtelClient.check_transaction_status("r"),
            lambda: PaystackService.initialize_payment(order, SimpleNamespace(email="a@perf.test")),
            lambda: PaystackService.verify_payment("r"),
        ):
            with pytest.raises(Exception):
                call()
        assert released == [True, True, True]

    def test_only_a_few_photos_are_resized_at_once(self, monkeypatch):
        busy, most, lock = [0], [0], threading.Lock()

        def slow_resize(data, max_px, fmt=None):
            with lock:
                busy[0] += 1
                most[0] = max(most[0], busy[0])
            time.sleep(0.02)
            with lock:
                busy[0] -= 1
            return data, "image/jpeg"

        monkeypatch.setattr(storage.object_storage, "_downscale", slow_resize)
        monkeypatch.setattr(storage.object_storage, "put_bytes", lambda *a: None)
        monkeypatch.setattr(storage.object_storage, "bucket", lambda: "b")
        with ThreadPoolExecutor(10) as pool:
            done = list(pool.map(
                lambda i: storage.object_storage.upload(io.BytesIO(b"x"), "avatars", is_image=True), range(10),
            ))
        assert len(done) == 10
        assert most[0] == 3
