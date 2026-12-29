"""Regression tests: people hear about enrollments and assignment reviews."""

import pytest
from django.contrib.auth import get_user_model

from apps.analytics.services import AnalyticsService
from apps.content.models import Assignment, ContentItem, ContentModule
from apps.content.services import ProgressService
from apps.nests.models import Nest, NestMembership
from apps.nests.models_program import Program
from apps.nests.services import EnrollmentService
from apps.notifications.models import Notification
from apps.points.models import PointTransaction
from core.testing import approve_member

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def eagle():
    return approve_member(User.objects.create_user(
        email="eagle@notify.test", password="pass", role="eagle", first_name="Mary",
    ))


@pytest.fixture
def mentee():
    return approve_member(User.objects.create_user(
        email="mentee@notify.test", password="pass", role="eaglet", first_name="Eli",
    ))


@pytest.fixture
def nest(eagle):
    nest = Nest.objects.create(name="Wings", eagle=eagle)
    Program.objects.create(nest=nest, name="Flight School", status="active")
    return nest


def _titles(user):
    return set(
        Notification.objects.filter(recipient=user)
        .exclude(notification_type__in=["points_awarded", "badge_earned"])
        .values_list("title", flat=True)
    )


def _join(mentee, nest, eagle):
    enrollment = EnrollmentService.apply(mentee=mentee, nest=nest)
    return EnrollmentService.approve(enrollment_id=enrollment.id, reviewer=eagle)


def test_application_and_approval_notify_both_sides(eagle, mentee, nest):
    enrollment = EnrollmentService.apply(mentee=mentee, nest=nest)
    assert _titles(eagle) == {"New request to join"}
    assert AnalyticsService.get_eagle_dashboard_stats(eagle)["pending_requests"] == 1

    EnrollmentService.approve(enrollment_id=enrollment.id, reviewer=eagle)
    assert _titles(mentee) == {"Request approved!"}


def test_rejection_tells_the_mentee_why(eagle, mentee, nest):
    enrollment = EnrollmentService.apply(mentee=mentee, nest=nest)
    EnrollmentService.reject(enrollment_id=enrollment.id, reviewer=eagle, reason="Nest is full")

    assert "Nest is full" in Notification.objects.get(recipient=mentee).message


def test_leaving_sends_one_notification_each_way(eagle, mentee, nest):
    enrollment = _join(mentee, nest, eagle)
    Notification.objects.all().delete()

    request = EnrollmentService.request_opt_out(
        enrollment_id=enrollment.id, mentee=mentee, reason="Moving",
    )
    EnrollmentService.decide_opt_out(exit_request_id=request.id, decider=eagle, approve=True)

    assert _titles(eagle) == {"Request to leave"}
    assert _titles(mentee) == {"Request to leave approved"}


def test_submission_and_review_notify_and_award_points_once(eagle, mentee, nest):
    _join(mentee, nest, eagle)
    assignment = Assignment.objects.create(
        title="Journal", description="Write", nest=nest, created_by=eagle, points_value=50,
        assignment_type="standalone",
    )
    Notification.objects.all().delete()

    for grade in ("Needs Revision", "A"):
        submission = ProgressService.submit_assignment(
            mentee, str(assignment.id), {"file_url": "https://files.test/a.pdf"},
        )
        ProgressService.grade_submission(eagle, str(submission.id), grade, "ok")

    assert _titles(eagle) == {"Assignment submitted"}
    assert _titles(mentee) == {"Changes requested", "Assignment graded"}
    assert PointTransaction.objects.filter(
        user=mentee, activity_type="assignment_submit"
    ).count() == 1


def test_mentor_sees_member_progress(eagle, mentee, nest):
    _join(mentee, nest, eagle)
    module = ContentModule.objects.create(
        title="M", nest=nest, created_by=eagle, is_published=True,
    )
    items = [ContentItem.objects.create(module=module, title=str(n)) for n in range(2)]

    ProgressService.update_progress(mentee, str(items[0].id), 100.0)
    [row] = AnalyticsService.get_eagle_dashboard_stats(eagle)["eaglets"]
    assert row["progress"] == 50.0

    items[1].delete()
    assert NestMembership.objects.get(user=mentee).progress_percentage == 100.0
    module.delete()
    assert NestMembership.objects.get(user=mentee).progress_percentage == 0.0
