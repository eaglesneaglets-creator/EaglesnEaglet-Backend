"""Regression tests for the December 2026 audit: accounts, access, chat, backups.

Donation and store regressions live next to their apps.
"""
import gzip
import urllib.parse
from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
from django.test import override_settings
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from apps.nests.models import Nest, NestMembership
from core.testing import approve_member

pytestmark = pytest.mark.django_db
User = get_user_model()

PASSWORD = "TestPassword123!"  # conftest's user_factory default
MEETING_LINK = "https://meet.example/secret-room"


def client(user):
    c = APIClient()
    c.force_authenticate(user=user)
    return c


# ── Google sign-in ─────────────────────────────────────────────────────────

def google_sign_in(settings, email, role="", **google_fields):
    settings.GOOGLE_OAUTH2_CLIENT_ID = "x"
    settings.GOOGLE_OAUTH2_CLIENT_SECRET = "y"
    settings.GOOGLE_OAUTH2_REDIRECT_URI = "http://x"
    c = APIClient()
    url = c.get(f"/api/v1/auth/google/login/?role={role}").data["data"]["auth_url"]
    state = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["state"][0]
    profile = {"email": email, "id": "g1", "given_name": "V", "family_name": "W", **google_fields}
    with patch("apps.users.views.oauth.requests.post",
               return_value=MagicMock(status_code=200, json=lambda: {"access_token": "a"})), \
         patch("apps.users.views.oauth.requests.get",
               return_value=MagicMock(status_code=200, json=lambda: profile)):
        return c.post("/api/v1/auth/google/callback/", {"code": "c", "state": state}, format="json")


def test_google_sign_in_disables_password_set_by_whoever_preregistered(settings, user_factory):
    """An attacker registers the victim's email; the victim later uses Google."""
    user = user_factory(email="victim@test.com", password="Attacker123!x", is_email_verified=False)
    attacker_session = str(RefreshToken.for_user(user))

    assert google_sign_in(settings, "victim@test.com").status_code == 200

    r = APIClient().post(
        "/api/v1/auth/login/", {"email": "victim@test.com", "password": "Attacker123!x"}, format="json",
    )
    assert r.status_code != 200
    with pytest.raises(TokenError):
        RefreshToken(attacker_session)


def test_google_sign_in_keeps_password_of_verified_account(settings, user_factory):
    user_factory(email="real@test.com", password="Owner123!x")
    assert google_sign_in(settings, "real@test.com").status_code == 200
    assert User.objects.get(email="real@test.com").check_password("Owner123!x")


def test_google_sign_in_rejects_unverified_google_email(settings, user_factory):
    user_factory(email="real@test.com")
    assert google_sign_in(settings, "real@test.com", verified_email=False).status_code >= 400


def test_google_login_with_unknown_account_does_not_create_one(settings):
    assert google_sign_in(settings, "nobody@test.com").status_code == 404
    assert not User.objects.filter(email="nobody@test.com").exists()


@pytest.mark.parametrize("role", ["eagle", "eaglet"])
def test_google_registration_with_a_role_still_works(settings, role):
    assert google_sign_in(settings, "new@test.com", role=role).status_code in (200, 201)
    user = User.objects.get(email="new@test.com")
    assert user.role == role and not user.is_approved_member


# ── Sessions ───────────────────────────────────────────────────────────────

def test_password_change_ends_other_sessions_but_not_this_one(eaglet_user):
    other_device = str(RefreshToken.for_user(eaglet_user))
    r = client(eaglet_user).post("/api/v1/auth/password/change/", {
        "old_password": PASSWORD, "new_password": "Zx9!kkLmpq22", "new_password_confirm": "Zx9!kkLmpq22",
    }, format="json")
    assert r.status_code == 200
    with pytest.raises(TokenError):
        RefreshToken(other_device)
    fresh = [m.value for m in r.cookies.values() if "refresh" in m.key]
    assert fresh and RefreshToken(fresh[0])["user_id"] == str(eaglet_user.id)


# ── Admin approval is enforced by the API ──────────────────────────────────

NEST = {"name": "New nest", "description": "d", "category": "career", "privacy": "public"}
CAMPAIGN = {"title": "Give", "description": "x", "goal_amount": "1000"}


@pytest.mark.parametrize("url, payload", [
    ("/api/v1/nests/", NEST), ("/api/v1/donations/campaigns/", CAMPAIGN),
])
def test_only_approved_mentors_can_create(user_factory, url, payload):
    mentor = user_factory(email="fresh@test.com", role="eagle")
    assert client(mentor).post(url, payload, format="json").status_code == 403
    approve_member(mentor)
    mentor = User.objects.get(pk=mentor.pk)
    assert client(mentor).post(url, payload, format="json").status_code == 201


def test_unapproved_mentee_cannot_enroll(eagle_user, eaglet_user):
    nest = Nest.objects.create(name="N", eagle=eagle_user)
    assert client(eaglet_user).post(f"/api/v1/nests/{nest.id}/enroll/", {}, format="json").status_code == 403


def test_mentee_promoted_by_admin_counts_as_approved(user_factory):
    from apps.users.models_mentor_app import MentorApplication

    mentor = user_factory(email="promoted@test.com", role="eagle")
    MentorApplication.objects.create(user=mentor, status="submitted")
    assert not mentor.is_approved_member
    MentorApplication.objects.update(status="approved")
    assert mentor.is_approved_member


# ── Nest privacy ───────────────────────────────────────────────────────────

@pytest.fixture
def nest(eagle_user):
    return Nest.objects.create(name="P", eagle=eagle_user, meeting_link=MEETING_LINK)


def test_outsider_sees_nest_without_meeting_link_or_mentor_email(nest, eagle_user, eaglet_user):
    r = client(eaglet_user).get(f"/api/v1/nests/{nest.id}/")
    assert r.status_code == 200
    assert MEETING_LINK not in str(r.data) and eagle_user.email not in str(r.data)


@pytest.mark.parametrize("membership, allowed", [("active", True), ("suspended", False)])
def test_meeting_link_follows_membership(nest, eaglet_user, membership, allowed):
    NestMembership.objects.create(nest=nest, user=eaglet_user, status=membership)
    r = client(eaglet_user).get(f"/api/v1/nests/{nest.id}/")
    assert (MEETING_LINK in str(r.data)) is allowed


def test_mentor_and_admin_see_meeting_link(nest, eagle_user, admin_user):
    for user in (eagle_user, admin_user):
        assert MEETING_LINK in str(client(user).get(f"/api/v1/nests/{nest.id}/").data)


def test_nest_list_does_not_leak_meeting_link(nest, eaglet_user):
    assert MEETING_LINK not in str(client(eaglet_user).get("/api/v1/nests/").data)


# ── Admin powers and content ───────────────────────────────────────────────

def test_scoped_admin_cannot_suspend_superuser(user_factory):
    boss = user_factory(email="boss@test.com", role="eagle", is_superuser=True, is_staff=True)
    scoped = user_factory(email="scoped@test.com", role="eagle", is_platform_staff=True)
    r = client(scoped).post(
        f"/api/v1/auth/admin/users/{boss.id}/suspend/", {"reason": "a long enough reason"}, format="json",
    )
    assert r.status_code in (400, 403)
    boss.refresh_from_db()
    assert boss.status != "suspended" and boss.is_active


QUIZ = {"title": "h", "pass_score": 50, "max_attempts": 1, "questions": [
    {"question_type": "mcq", "question_text": "q", "options": ["a", "b", "c", "d"], "correct_option": 0, "order": 0},
]}


def test_only_the_author_can_replace_a_shared_module_quiz(eagle_user, user_factory):
    from apps.content.models import ContentModule

    module = ContentModule.objects.create(title="Shared", nest=None, created_by=eagle_user)
    stranger = user_factory(email="o@test.com", role="eagle")
    url = f"/api/v1/content/modules/{module.id}/quiz/"
    assert client(stranger).post(url, QUIZ, format="json").status_code in (403, 404)
    assert client(eagle_user).post(url, QUIZ, format="json").status_code == 201


def test_editing_an_assignment_saves(eagle_user, nest):
    from apps.content.models import Assignment

    assignment = Assignment.objects.create(nest=nest, title="old", description="d", created_by=eagle_user)
    r = client(eagle_user).patch(f"/api/v1/content/assignments/{assignment.id}/", {"title": "new"}, format="json")
    assignment.refresh_from_db()
    assert r.status_code == 200 and assignment.title == "new" and assignment.description == "d"


# ── Chat ───────────────────────────────────────────────────────────────────

def test_chat_opens_on_newest_messages_and_pages_back(eagle_user, user_factory):
    from apps.chat.models import Message
    from apps.chat.services import ChatService

    other = user_factory(email="b@test.com", role="eagle")
    conv = ChatService.get_or_create_dm(eagle_user, other)
    start = timezone.now()
    for i in range(60):
        m = ChatService.create_message(conv, eagle_user, f"m{i}")
        Message.objects.filter(pk=m.pk).update(created_at=start + timedelta(seconds=i))

    url = f"/api/v1/chat/conversations/{conv.id}/messages/"
    page = client(other).get(url).data["data"]
    assert [m["content"] for m in page] == [f"m{i}" for i in range(10, 60)]
    older = client(other).get(f"{url}?before={page[0]['id']}").data["data"]
    assert [m["content"] for m in older] == [f"m{i}" for i in range(10)]
    assert client(other).get(f"{url}?before=nonsense").status_code == 400


def test_nest_chat_follows_membership(nest, eaglet_user):
    from apps.chat.services import ChatService

    conv = ChatService.get_or_create_nest_conversation(nest)
    membership = NestMembership.objects.create(nest=nest, user=eaglet_user, status="active")
    assert conv.participants.filter(id=eaglet_user.id).exists()
    membership.status = "suspended"
    membership.save()
    assert not conv.participants.filter(id=eaglet_user.id).exists()
    assert conv.participants.filter(id=nest.eagle_id).exists()


# ── Backups ────────────────────────────────────────────────────────────────

@pytest.fixture
def postgres_settings(settings):
    # A copy: the live connection must stay on the test database.
    settings.DATABASES = {"default": {"HOST": "h", "PORT": 5432, "USER": "u", "PASSWORD": "p", "NAME": "n"}}


def test_backup_goes_to_the_private_bucket_and_rotates(postgres_settings):
    from apps.users.tasks import backup_database

    s3 = MagicMock()
    s3.list_objects_v2.return_value = {
        "Contents": [{"Key": f"private/backups/db_backup_2026010{i}_020000.sql.gz"} for i in range(1, 9)],
    }
    with patch("apps.users.tasks.subprocess.run", return_value=MagicMock(returncode=0, stdout=b"-- dump")), \
         patch("core.object_storage.is_configured", return_value=True), \
         patch("core.object_storage.bucket", return_value="b"), \
         patch("core.object_storage.client", return_value=s3):
        backup_database()

    put = s3.put_object.call_args.kwargs
    assert put["Key"].startswith("private/backups/db_backup_")
    assert gzip.decompress(put["Body"]) == b"-- dump"
    s3.delete_object.assert_called_once_with(
        Bucket="b", Key="private/backups/db_backup_20260101_020000.sql.gz",
    )


def test_failed_backup_is_reported_not_swallowed(postgres_settings):
    from apps.users.tasks import backup_database

    with patch("apps.users.tasks.subprocess.run",
               return_value=MagicMock(returncode=1, stdout=b"", stderr=b"version mismatch")):
        with pytest.raises(RuntimeError, match="version mismatch"):
            backup_database()
    with patch("apps.users.tasks.subprocess.run", side_effect=FileNotFoundError("pg_dump")):
        with pytest.raises(FileNotFoundError):
            backup_database()


def test_scheduled_tasks_exist():
    from django.conf import settings

    from eaglesneagletsbackend.celery import app

    # Celery's loader sets Django up again, which would switch off the loggers
    # that later tests listen to.
    with override_settings(LOGGING_CONFIG=None):
        app.loader.import_default_modules()
    assert app.conf.beat_schedule == settings.CELERY_BEAT_SCHEDULE != {}
    missing = [e["task"] for e in app.conf.beat_schedule.values() if e["task"] not in app.tasks]
    assert not missing


def test_applicant_can_read_what_the_admin_asked_to_change(eagle_user, admin_user):
    from apps.users.models import MentorKYC

    kyc = MentorKYC.objects.create(user=eagle_user, status="submitted")
    kyc.request_changes(admin_user, "Please upload a clearer photo")
    data = client(eagle_user).get("/api/v1/auth/mentor-profile/").data["data"]
    assert data["rejection_reason"] == "Please upload a clearer photo" and "review_notes" not in data


def test_refresh_limit_is_per_user_not_per_shared_connection(eagle_user, eaglet_user):
    from rest_framework.request import Request
    from rest_framework.test import APIRequestFactory

    from core.throttling import RefreshRateThrottle

    def key(token):
        http = APIRequestFactory().post("/")
        http.COOKIES["refresh_token"] = token
        return RefreshRateThrottle().get_cache_key(Request(http), None)

    first = key(str(RefreshToken.for_user(eagle_user)))
    assert first == key(str(RefreshToken.for_user(eagle_user)))  # rotation doesn't reset it
    assert first != key(str(RefreshToken.for_user(eaglet_user)))
    assert "127.0.0.1" in key("forged")


@pytest.mark.django_db
@pytest.mark.parametrize("role, role_after", [("admin", "eaglet"), ("eagle", "eagle")])
def test_stepping_down_removes_every_admin_privilege(user_factory, role, role_after):
    from apps.users.services.admin_role import transfer_superadmin

    old = user_factory(
        email="old@test.com", role=role, is_superuser=True, is_staff=True, is_platform_staff=True,
    )
    successor = user_factory(email="new@test.com", role="eagle", is_platform_staff=True)
    transfer_superadmin(actor=old, successor_id=successor.id)

    old.refresh_from_db()
    successor.refresh_from_db()
    assert (old.is_admin, old.is_staff, old.is_superuser, old.role) == (False, False, False, role_after)
    assert successor.is_superuser
