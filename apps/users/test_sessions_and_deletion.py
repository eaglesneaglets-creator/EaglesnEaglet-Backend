"""Session renewal races, and what deleting an account leaves behind."""
import pytest
from rest_framework.test import APIClient
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from apps.nests.models import Nest, NestMembership
from apps.nests.models_program import Program, ProgramEnrollment
from apps.users.models import MenteeKYC
from apps.users.services.sessions import revoke_all_refresh_tokens, rotate_refresh_token

pytestmark = pytest.mark.django_db
Status = ProgramEnrollment.Status


def test_two_tabs_renewing_together_both_stay_signed_in(eaglet_user):
    old = str(RefreshToken.for_user(eaglet_user))
    _, first = rotate_refresh_token(old)
    _, second = rotate_refresh_token(old)
    assert first == second != old
    rotate_refresh_token(second)


def test_grace_ends_with_the_session(eaglet_user):
    old = str(RefreshToken.for_user(eaglet_user))
    rotate_refresh_token(old)
    revoke_all_refresh_tokens(eaglet_user)
    with pytest.raises(TokenError):
        rotate_refresh_token(old)


def test_old_and_forged_tokens_are_refused(eaglet_user, monkeypatch):
    monkeypatch.setattr("apps.users.services.sessions.ROTATION_GRACE_SECONDS", 0)
    old = str(RefreshToken.for_user(eaglet_user))
    rotate_refresh_token(old)
    for bad in (old, old[:-4] + "AAAA", "x"):
        with pytest.raises(TokenError):
            rotate_refresh_token(bad)


@pytest.fixture
def nest(eagle_user):
    return Nest.objects.create(name="N", eagle=eagle_user)


@pytest.fixture
def enrollment(nest, eagle_user, eaglet_user):
    program = Program.objects.create(nest=nest, name="P", created_by=eagle_user, status="active")
    return ProgramEnrollment.objects.create(program=program, mentee=eaglet_user, status=Status.ACTIVE)


def delete(user):
    user.set_password("Right!Pass2026x")
    user.save()
    client = APIClient()
    client.force_authenticate(user=user)
    return client.post("/api/v1/auth/account/delete/", {"current_password": "Right!Pass2026x"}, format="json")


def test_deleting_an_account_anonymises_it_and_leaves_the_nest(enrollment, eaglet_user):
    MenteeKYC.objects.update_or_create(user=eaglet_user, defaults={"display_picture": "https://x.test/me.png"})
    assert delete(eaglet_user).status_code == 200
    eaglet_user = type(eaglet_user).objects.get(pk=eaglet_user.pk)
    enrollment.refresh_from_db()
    assert eaglet_user.full_name == "Deleted member"
    assert (eaglet_user.phone_number, eaglet_user.avatar_url) == ("", None)
    assert enrollment.status == Status.RELEASED
    assert not NestMembership.objects.filter(user=eaglet_user, status="active").exists()


def test_closing_a_nest_frees_its_mentees(enrollment, eagle_user):
    assert delete(eagle_user).status_code == 200
    enrollment.refresh_from_db()
    assert enrollment.status == Status.RELEASED
    assert not Nest.objects.filter(eagle=eagle_user).exists()


def test_a_superadmin_must_hand_over_first(user_factory):
    boss = user_factory(email="boss@test.com", role="admin", is_superuser=True, is_staff=True)
    assert delete(boss).status_code == 400
    boss.refresh_from_db()
    assert boss.is_active
