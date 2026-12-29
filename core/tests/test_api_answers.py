"""Calls the actions no other test calls, so their documented answers get checked too.

``answers_match_the_docs`` in ``conftest.py`` does the comparing.
"""
import itertools
from unittest.mock import patch

import cloudinary
import pytest
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from apps.content.models import Assignment, AssignmentSubmission, ContentItem, ContentModule, ContentProgress
from apps.donations.models import Campaign, Donation
from apps.nests.models import MentorshipRequest, Nest, NestMembership, NestPost
from apps.nests.models_program import (
    Program,
    ProgramEnrollment,
    ProgramExitRequest,
    ProgramObjective,
    ProgramObjectiveRule,
)
from apps.notifications.models import Notification
from apps.points.models import Badge, PointConfiguration, PointTransaction, UserBadge
from apps.store.models import Order, OrderItem, Product
from apps.users.models import EmailChangeRequest, MentorKYC
from apps.users.models_admin import AdminInvite, AdminRoleAudit, AdminRoleRequest
from apps.users.models_mentor_app import MentorApplication
from core.testing import approve_member

pytestmark = pytest.mark.django_db
PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
    b"\x00\x00\x00\rIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfe\xa7\x9a\xa0\xa0\x00\x00\x00\x00IEND\xaeB`\x82"
)


def call(user, method, path, body=None, form=False):
    api = APIClient()
    if user:
        api.force_authenticate(user=user)
    answer = getattr(api, method.lower())(
        f"/api/v1{path}", body, format="multipart" if form else "json",
    )
    assert answer.status_code < 300, f"{method} {path}: {answer.status_code} {getattr(answer, 'data', '')}"
    return answer


def pdf(name="file.pdf"):
    return SimpleUploadedFile(name, b"%PDF-1.4\n%%EOF", content_type="application/pdf")


def png():
    return SimpleUploadedFile("photo.png", PNG, content_type="image/png")


@pytest.fixture(autouse=True)
def no_outside_services(monkeypatch):
    cache.clear()
    for name in ("cloud_name", "api_key", "api_secret"):
        monkeypatch.setattr(cloudinary.config(), name, "test", raising=False)
    numbers = itertools.count()

    def upload(*args, **kwargs):
        name = f"file-{next(numbers)}"
        return {"secure_url": f"https://files.example.test/{name}", "public_id": name, "bytes": 10}

    with patch("cloudinary.uploader.upload", side_effect=upload):
        yield
    cache.clear()


@pytest.fixture
def boss(user_factory):
    return user_factory(email="boss@test.com", role="admin", is_superuser=True, is_staff=True, is_platform_staff=True)


@pytest.fixture
def mentor(eagle_user):
    return approve_member(eagle_user)


@pytest.fixture
def mentee(eaglet_user):
    return approve_member(eaglet_user)


@pytest.fixture
def nest(mentor, mentee):
    nest = Nest.objects.filter(eagle=mentor).first() or Nest.objects.create(name="Wings", eagle=mentor)
    NestMembership.objects.get_or_create(nest=nest, user=mentee, defaults={"status": "active"})
    return nest


@pytest.fixture
def program(nest, mentor):
    program = Program.objects.create(nest=nest, name="P", created_by=mentor, status="active")
    objective = ProgramObjective.objects.create(program=program, title="Learn")
    ProgramObjectiveRule.objects.create(objective=objective, rule_type="points_earned", target=5)
    return program


@pytest.fixture
def assignment(nest, mentor):
    module = ContentModule.objects.create(title="M", nest=nest, created_by=mentor, is_published=True)
    ContentItem.objects.create(module=module, title="Read", content_type="document", file_url="https://x.test/a.pdf")
    return Assignment.objects.create(
        nest=nest, created_by=mentor, title="A", description="D", max_submissions=3,
    )


def test_email_and_password(eaglet_user, unverified_user):
    call(None, "POST", "/auth/email/resend/", {"email": unverified_user.email})
    call(None, "POST", "/auth/email/verify/", {"token": unverified_user.generate_email_verification_token()})
    call(None, "POST", "/auth/password/reset/", {"email": eaglet_user.email})
    call(None, "POST", "/auth/password/reset/confirm/", {
        "token": eaglet_user.generate_password_reset_token(),
        "new_password": "Another-Pass-9!", "new_password_confirm": "Another-Pass-9!",
    })
    eaglet_user.refresh_from_db()
    with (
        patch("apps.users.tasks.send_email_change_confirm.delay"),
        patch("apps.users.tasks.send_email_change_notice.delay"),
    ):
        call(eaglet_user, "POST", "/auth/email/change/request/", {
            "new_email": "new@test.com", "current_password": "Another-Pass-9!",
        })
    EmailChangeRequest.objects.update(token_hash=EmailChangeRequest.hash_token("known"))
    call(None, "GET", "/auth/email/change/confirm/known/")


def test_availability(eagle_user, eaglet_user):
    path = "/auth/me/availability/"
    call(eagle_user, "POST", path, {"day_of_week": 1, "start_time": "09:00", "end_time": "10:00"})
    slot = call(eagle_user, "GET", path).data["data"][0]
    call(eaglet_user, "GET", f"/auth/{eagle_user.id}/availability/")
    call(eagle_user, "DELETE", f"{path}{slot['id']}/")


def test_mentee_onboarding(eaglet_user):
    call(eaglet_user, "GET", "/auth/eaglet/profile/")
    call(eaglet_user, "PATCH", "/auth/eaglet/profile/", {"bio": "Hello"})
    call(eaglet_user, "POST", "/auth/eaglet/onboarding/", {
        "age_group": "18_24", "educational_level": "graduate",
        "interests": ["leadership"], "goals": ["networking"],
    })
    call(eaglet_user, "POST", "/auth/eaglet/onboarding/skip/")


def test_mentor_profile_steps(eagle_user):
    call(eagle_user, "GET", "/auth/kyc/")
    call(eagle_user, "PATCH", "/auth/kyc/", {"church_name": "C"})
    call(eagle_user, "POST", "/auth/kyc/upload/government-id/", {"government_id": pdf()}, form=True)
    call(eagle_user, "POST", "/auth/kyc/upload/recommendation/", {"recommendation_letter": pdf()}, form=True)
    call(eagle_user, "POST", "/auth/upload/picture/", {"file": png()}, form=True)
    call(eagle_user, "POST", "/auth/upload/cv/", {"file": pdf()}, form=True)
    steps = [
        {"first_name": "A", "last_name": "B", "date_of_birth": "1980-01-01", "government_id_type": "passport"},
        {"church_name": "C", "church_role": "R", "years_of_service": 3, "spiritual_testimony": "word " * 60},
        {"area_of_expertise": "education", "current_occupation": "T", "mentorship_interests": ["leadership"]},
        {
            "background_check_consent": True, "code_of_conduct_agreed": True,
            "statement_of_faith_agreed": True, "digital_signature": "A B",
        },
    ]
    for number, step in enumerate(steps, 1):
        call(eagle_user, "PATCH", f"/auth/kyc/step/{number}/", step)
    with patch.object(MentorKYC, "is_complete", return_value=True):
        call(eagle_user, "POST", "/auth/kyc/submit/")


def test_admin_reviews_people(boss, submitted_mentor_kyc, eaglet_user):
    call(boss, "POST", f"/auth/admin/kyc/{submitted_mentor_kyc.id}/start-review/", {"role": "mentor"})
    call(boss, "POST", f"/auth/admin/kyc/{submitted_mentor_kyc.id}/notes/", {"note": "N", "role": "mentor"})
    call(boss, "POST", f"/auth/admin/users/{eaglet_user.id}/suspend/", {"reason": "Reason enough"})
    call(boss, "POST", f"/auth/admin/users/{eaglet_user.id}/reactivate/")


@pytest.mark.parametrize("action", ["approve", "reject"])
def test_mentor_application(boss, mentee, action):
    call(mentee, "GET", "/auth/mentor-application/")
    kyc = MentorKYC.objects.create(user=mentee, status="submitted")
    application = MentorApplication.objects.create(user=mentee, mentor_kyc=kyc, status="submitted")
    call(mentee, "GET", "/auth/mentor-application/")
    call(boss, "POST", f"/auth/admin/mentor-applications/{application.id}/{action}/", {
        "note": "Fine", "reason": "Not yet, sorry",
    })


def test_admin_roles(boss, mentor, mentee, user_factory):
    call(mentor, "GET", "/admin-role/requests/me/")
    first = AdminRoleRequest.objects.create(user=mentor, reason="r" * 60)
    call(mentor, "GET", "/admin-role/requests/me/")
    call(boss, "GET", "/admin-role/requests/")
    call(boss, "POST", f"/admin-role/requests/{first.id}/approve/", {"note": "Welcome"})
    second = AdminRoleRequest.objects.create(user=mentee, reason="r" * 60)
    call(boss, "POST", f"/admin-role/requests/{second.id}/reject/", {"note": "Not at this time"})
    AdminRoleRequest.objects.create(user=mentee, reason="r" * 60)
    call(mentee, "DELETE", "/admin-role/requests/me/")

    call(boss, "POST", "/admin-role/invites/", {"email": "new-admin@test.com"})
    call(boss, "GET", "/admin-role/invites/")
    call(boss, "POST", f"/admin-role/invites/{AdminInvite.objects.get().id}/revoke/")

    assert AdminRoleAudit.objects.exists()
    call(boss, "GET", "/admin-role/audit/")
    call(boss, "POST", f"/admin-role/team/{mentor.id}/revoke/", {"reason": "No longer needed"})
    helper = user_factory(email="helper@test.com", role="eagle", is_platform_staff=True)
    call(helper, "POST", "/admin-role/me/revoke/", {"reason": "Stepping down"})
    heir = user_factory(email="heir@test.com", role="admin", is_staff=True, is_platform_staff=True)
    call(boss, "POST", "/admin-role/me/transfer-superadmin/", {"successor_id": str(heir.id), "reason": "Moving on"})


def test_nests(program, nest, mentor, mentee):
    ProgramEnrollment.objects.create(program=program, mentee=mentee, status="active")
    MentorshipRequest.objects.create(nest=nest, eaglet=mentee, message="Hi")
    call(mentor, "PATCH", f"/nests/{nest.id}/", {"description": "New"})
    for user in (mentor, mentee):
        for path in ("joined", "owned", "my", "my-requests"):
            call(user, "GET", f"/nests/{path}/")
    call(mentor, "POST", f"/nests/{nest.id}/posts/", {"content": "Hello"})
    post = NestPost.objects.get(content="Hello")
    call(mentee, "POST", f"/nests/{nest.id}/posts/{post.id}/comments/", {"content": "Hi"})
    call(mentor, "POST", f"/nests/{nest.id}/resources/", {
        "title": "R", "file_url": "https://x.test/a.pdf", "file_type": "pdf",
    })
    call(mentee, "GET", f"/nests/{nest.id}/resources/")
    member = NestMembership.objects.get(nest=nest, user=mentee)
    call(mentor, "DELETE", f"/nests/{nest.id}/members/{member.id}/")
    call(mentor, "DELETE", f"/nests/{nest.id}/")


def test_programs(program, mentor):
    objectives = f"/nests/programs/{program.id}/objectives/"
    objective = program.objectives.get()
    rules = f"{objectives}{objective.id}/rules/"
    rule = f"{rules}{objective.rules.get().id}/"
    one = f"{objectives}{objective.id}/"
    call(mentor, "GET", f"/nests/programs/{program.id}/")
    call(mentor, "PUT", f"/nests/programs/{program.id}/", {
        "nest": str(program.nest_id), "name": "P2", "status": "active",
    })
    for path, body, change in (
        (rule, {"rule_type": "posts_count", "target": 2}, {"target": 3}),
        (one, {"title": "T"}, {"title": "T2"}),
    ):
        call(mentor, "GET", path)
        call(mentor, "PUT", path, body)
        call(mentor, "PATCH", path, change)
    call(mentor, "GET", objectives)
    call(mentor, "GET", rules)
    call(mentor, "DELETE", rule)
    call(mentor, "DELETE", one)
    call(mentor, "DELETE", f"/nests/programs/{program.id}/")


def test_enrollments(program, mentor, mentee):
    def enroll(status):
        ProgramEnrollment.objects.all().delete()
        return ProgramEnrollment.objects.create(program=program, mentee=mentee, status=status)

    call(mentor, "POST", f"/program-enrollments/{enroll('pending').id}/reject/", {"reason": "Full"})
    enrollment = enroll("pending")
    call(mentor, "POST", f"/program-enrollments/{enrollment.id}/approve/")
    call(mentee, "GET", f"/program-enrollments/{enrollment.id}/")
    call(mentee, "GET", "/program-enrollments/my-requests/")
    call(mentee, "POST", f"/program-enrollments/{enrollment.id}/opt-out-request/", {"reason": "Busy"})
    call(mentee, "GET", "/program-enrollments/my-requests/")
    leaving = ProgramExitRequest.objects.get()
    call(mentor, "POST", f"/program-exit-requests/{leaving.id}/decide/", {"approve": True, "note": "Bye"})
    call(mentor, "POST", f"/program-enrollments/{enroll('active').id}/release/", {"reason": "Done"})


def test_courses_and_assignments(assignment, program, nest, mentor, mentee):
    ProgramEnrollment.objects.create(program=program, mentee=mentee, status="active")
    item = ContentItem.objects.get()
    ContentProgress.objects.create(user=mentee, content_item=item, status="in_progress", progress_percentage=40)
    module = f"/content/modules/{item.module_id}/"
    call(mentor, "PATCH", f"{module}items/{item.id}/", {"title": "Read this"})
    for path in ("/content/progress/", "/content/progress/summary/", "/content/my-progress/"):
        call(mentee, "GET", path)
    call(mentor, "POST", "/content/assignments/", {
        "title": "Essay", "description": "Write", "nest_id": str(nest.id),
    }, form=True)
    call(mentee, "POST", f"/content/assignments/{assignment.id}/submit/", {"file": pdf(), "notes": "N"}, form=True)
    submission = AssignmentSubmission.objects.get()
    call(mentor, "PATCH", f"/content/assignments/{assignment.id}/grade/{submission.id}/", {"grade": "A"})
    ContentModule.objects.update(is_published=False)
    call(mentor, "POST", f"{module}publish/")


def test_notifications(mentee):
    note = Notification.objects.create(recipient=mentee, notification_type="general", title="T", message="M")
    call(mentee, "GET", "/notifications/")
    call(mentee, "GET", "/notifications/unread/")
    call(mentee, "PATCH", f"/notifications/{note.id}/read/")
    call(mentee, "POST", "/notifications/read-all/")
    call(mentee, "GET", "/notifications/preferences/")
    call(mentee, "PATCH", "/notifications/preferences/", {
        "preferences": [{"event_type": "badge_earned", "email_enabled": False, "inapp_enabled": True}],
    })


def test_points(boss, nest, mentee):
    badge = Badge.objects.create(name="B", description="D", criteria_type="points_threshold", criteria_value=1)
    UserBadge.objects.create(user=mentee, badge=badge)
    PointTransaction.objects.create(user=mentee, points=5, activity_type="check_in", description="d")
    rule, _ = PointConfiguration.objects.get_or_create(activity_type="check_in", defaults={"points_value": 1})
    for path in ("my", "transactions", "leaderboard", f"badges/{badge.id}", "badges/my", "my-badges"):
        call(mentee, "GET", f"/points/{path}/")
    call(boss, "PATCH", f"/points/config/{rule.id}/", {"points_value": 2})


def test_dashboards(assignment, program, nest, mentor, mentee):
    ProgramEnrollment.objects.create(program=program, mentee=mentee, status="active")
    call(mentee, "POST", "/analytics/check-in/")
    call(mentor, "GET", "/analytics/eagle-dashboard/")
    call(mentee, "GET", "/analytics/eaglet-dashboard/")
    call(mentor, "GET", f"/analytics/nest/{nest.id}/")


def test_donation_check(boss):
    campaign = Campaign.objects.create(title="C", description="D", goal_amount=100, created_by=boss)
    donation = Donation.objects.create(campaign=campaign, amount=5, status="success")
    call(None, "POST", f"/donations/status/check/{donation.id}/")


def test_store(boss, mentee):
    product = Product.objects.create(name="Mug", price="20.00", stock_quantity=5, status="published")
    call(None, "GET", f"/store/products/by-slug/{product.slug}/")
    call(boss, "POST", f"/store/products/{product.id}/images/", {"images": [png()]}, form=True)
    call(mentee, "POST", "/store/cart/items/", {"product_id": str(product.id), "quantity": 1})
    item = f"/store/cart/items/{mentee.cart.items.get().id}/"
    call(mentee, "PATCH", item, {"quantity": 2})
    call(mentee, "DELETE", item)
    order = Order.objects.create(user=mentee, total_amount="20.00", status="paid")
    OrderItem.objects.create(order=order, product=product, quantity=1, unit_price="20.00")
    order.status_history.create(from_status="pending", to_status="paid", changed_by=boss)
    call(mentee, "GET", "/store/orders/")
    call(mentee, "GET", f"/store/orders/{order.id}/")
    call(boss, "GET", f"/store/admin/orders/{order.id}/")
    unused = Product.objects.create(name="Cap", price="9.00", stock_quantity=1, status="draft")
    call(boss, "DELETE", f"/store/products/{unused.id}/")
