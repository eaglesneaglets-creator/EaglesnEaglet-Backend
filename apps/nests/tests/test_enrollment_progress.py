"""Regression tests: progress and exit requests as the mentor and mentee see them."""

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from apps.content.models import ContentItem, ContentModule, ContentProgress
from apps.nests.evaluators import get_evaluator
from apps.nests.models import Nest
from apps.nests.models_program import (
    Program,
    ProgramEnrollment,
    ProgramExitRequest,
    ProgramObjective,
    ProgramObjectiveRule,
)
from apps.nests.services import EnrollmentService
from apps.points.models import PointTransaction
from core.testing import approve_member

User = get_user_model()
pytestmark = pytest.mark.django_db


def _user(role, n):
    return approve_member(User.objects.create_user(
        email=f"{role}{n}@progress.test", password="pass", role=role, first_name=f"{role}{n}",
    ))


def _client(user):
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _enrollment(eagle, mentee, name="Nest"):
    nest = Nest.objects.create(name=name, eagle=eagle)
    program = Program.objects.create(nest=nest, name=name, status=Program.Status.ACTIVE)
    objective = ProgramObjective.objects.create(program=program, title="Earn points")
    ProgramObjectiveRule.objects.create(objective=objective, rule_type="points_earned", target=10)
    enrollment = EnrollmentService.apply(mentee=mentee, nest=nest)
    return EnrollmentService.approve(enrollment_id=enrollment.id, reviewer=eagle)


@pytest.fixture
def eagle():
    return _user("eagle", 1)


@pytest.fixture
def mentee():
    return _user("eaglet", 1)


@pytest.fixture
def enrollment(eagle, mentee):
    return _enrollment(eagle, mentee)


def _row(eagle, enrollment):
    resp = _client(eagle).get(
        f"/api/v1/program-enrollments/?status=active&nest={enrollment.program.nest_id}"
    )
    [row] = resp.data["data"] if "data" in resp.data else resp.data["results"]
    return row


def test_mentor_sees_progress_and_can_complete_once_objectives_are_met(eagle, mentee, enrollment):
    row = _row(eagle, enrollment)
    assert (row["objectives_completed"], row["objectives_count"]) == (0, 1)
    assert row["can_complete"] is False

    PointTransaction.objects.create(user=mentee, points=10, activity_type="manual")

    row = _row(eagle, enrollment)
    assert row["objectives_completed"] == 1
    assert row["can_complete"] is True
    resp = _client(eagle).post(f"/api/v1/program-enrollments/{enrollment.id}/complete/")
    assert resp.data["data"]["status"] == "completed"


def test_mentee_sees_real_progress(mentee, enrollment):
    PointTransaction.objects.create(user=mentee, points=10, activity_type="manual")

    active = EnrollmentService.access_status_for(mentee)["active_program"]

    assert active["objectives_completed"] == 1
    assert active["exit_requested"] is False


def test_mentee_sees_that_their_exit_request_is_waiting(mentee, enrollment):
    EnrollmentService.request_opt_out(enrollment_id=enrollment.id, mentee=mentee, reason="Moving")

    assert EnrollmentService.access_status_for(mentee)["active_program"]["exit_requested"] is True


def test_exit_requests_can_be_filtered_by_nest(eagle, mentee, enrollment):
    other_mentee = _user("eaglet", 2)
    other = _enrollment(eagle, other_mentee, name="Second nest")
    EnrollmentService.request_opt_out(enrollment_id=enrollment.id, mentee=mentee, reason="a")
    EnrollmentService.request_opt_out(enrollment_id=other.id, mentee=other_mentee, reason="b")

    resp = _client(eagle).get(f"/api/v1/program-exit-requests/?nest={other.program.nest_id}")

    assert [r["reason"] for r in resp.data["data"]] == ["b"]


def test_late_exit_approval_keeps_a_completed_enrollment_completed(eagle, mentee, enrollment):
    request = EnrollmentService.request_opt_out(
        enrollment_id=enrollment.id, mentee=mentee, reason="a",
    )
    EnrollmentService.complete(enrollment_id=enrollment.id, actor=eagle, force=True)

    EnrollmentService.decide_opt_out(exit_request_id=request.id, decider=eagle, approve=True)

    enrollment.refresh_from_db()
    assert enrollment.status == ProgramEnrollment.Status.COMPLETED
    request.refresh_from_db()
    assert request.status == ProgramExitRequest.Status.APPROVED


def test_daily_check_ins_count_towards_a_streak(mentee, enrollment):
    PointTransaction.objects.create(user=mentee, points=5, activity_type="check_in")

    progress = get_evaluator("streak_days").progress(enrollment, {"target": 1})

    assert progress["is_met"] is True


def test_module_progress_does_not_query_every_module(
    django_assert_num_queries, eagle, mentee, enrollment
):
    for n in range(5):
        module = ContentModule.objects.create(title=str(n), nest=enrollment.program.nest, created_by=eagle)
        item = ContentItem.objects.create(module=module, title="i")
        ContentItem.objects.create(module=module, title="unfinished") if n else None
        ContentProgress.objects.create(
            user=mentee, content_item=item, status=ContentProgress.Status.COMPLETED,
        )

    with django_assert_num_queries(3):
        progress = get_evaluator("modules_completed").progress(enrollment, {"target": 1})

    assert progress["current"] == 1
