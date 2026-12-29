"""Regression tests: a mentee can see their submission, grade and feedback."""

import pytest
from rest_framework.test import APIClient

from apps.content.models import Assignment, AssignmentSubmission
from apps.content.services import ProgressService
from apps.points.models import PointTransaction
from core.testing import approve_member

pytestmark = pytest.mark.django_db


@pytest.fixture
def assignment(nest, eagle_user):
    return Assignment.objects.create(
        title="Journal", description="Write", nest=nest, created_by=eagle_user,
        assignment_type="standalone", max_submissions=1,
    )


@pytest.fixture
def submission(assignment, eaglet_user, nest_membership):
    return ProgressService.submit_assignment(
        eaglet_user, str(assignment.id), {"file_url": "https://files.test/a.pdf", "notes": "hi"},
    )


def _detail(user, assignment):
    from apps.nests.models_program import Program, ProgramEnrollment

    if user.role == "eaglet":
        approve_member(user)
        program = Program.objects.create(nest=assignment.nest, name="P", status="active")
        ProgramEnrollment.objects.create(program=program, mentee=user, status="active")
    client = APIClient()
    client.force_authenticate(user=user)
    return client.get(f"/api/v1/content/assignments/{assignment.id}/").data["data"]


def test_mentee_sees_grade_and_feedback(assignment, submission, eagle_user, eaglet_user):
    ProgressService.grade_submission(eagle_user, str(submission.id), "A", "Well done")

    data = _detail(eaglet_user, assignment)

    assert data["latest_submission"]["grade"] == "A"
    assert data["latest_submission"]["feedback"] == "Well done"
    assert data["submissions_left"] == 0


def test_detail_never_shows_someone_elses_submission(assignment, submission, eagle_user):
    assert _detail(eagle_user, assignment)["latest_submission"] is None


def test_needs_revision_returns_the_work_without_points(
    assignment, submission, eagle_user, eaglet_user
):
    PointTransaction.objects.all().delete()

    graded = ProgressService.grade_submission(
        eagle_user, str(submission.id), "Needs Revision", "Add more detail",
    )

    assert graded.status == AssignmentSubmission.Status.RETURNED
    assert not PointTransaction.objects.filter(user=eaglet_user).exists()
    second = ProgressService.submit_assignment(
        eaglet_user, str(assignment.id), {"file_url": "https://files.test/b.pdf"},
    )
    assert second.status == AssignmentSubmission.Status.SUBMITTED
