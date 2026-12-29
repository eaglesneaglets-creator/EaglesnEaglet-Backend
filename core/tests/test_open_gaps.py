"""Events, refunds, categories, restored nests, private drafts, donation code limits."""
import importlib
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.apps import apps as django_apps
from django.core.cache import cache
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

from apps.content.models import ContentModule
from apps.donations.services import OtpService
from apps.nests.models import Nest, NestEvent, NestMembership, NestPost
from apps.nests.models_program import Program, ProgramEnrollment
from apps.notifications.models import Notification
from apps.store.models import Category, Order, OrderItem, Product
from apps.store.payments import PaystackService
from apps.users.models import MentorKYC, User

pytestmark = pytest.mark.django_db


def client(user):
    api = APIClient()
    api.force_authenticate(user=user)
    return api


@pytest.fixture(autouse=True)
def clean_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def boss(user_factory):
    return user_factory(email="boss@test.com", role="admin", is_superuser=True, is_staff=True)


@pytest.fixture
def nest(eagle_user, eaglet_user):
    MentorKYC.objects.update_or_create(user=eagle_user, defaults={"status": "approved"})
    nest = Nest.objects.create(name="Wings", eagle=eagle_user)
    program = Program.objects.create(nest=nest, name="P", created_by=eagle_user, status="active")
    ProgramEnrollment.objects.create(program=program, mentee=eaglet_user, status="active")
    NestMembership.objects.get_or_create(nest=nest, user=eaglet_user, defaults={"status": "active"})
    Notification.objects.all().delete()
    return nest


# --- events -----------------------------------------------------------------

def in_hours(hours):
    return (timezone.now() + timedelta(hours=hours)).isoformat()


def test_mentor_plans_moves_and_cancels_an_event(nest, eagle_user, eaglet_user):
    url = f"/api/v1/nests/{nest.id}/events/"
    created = client(eagle_user).post(url, {"title": "Kickoff", "event_date": in_hours(48)}, format="json")
    assert created.status_code == 201, created.data
    event_url = f"{url}{created.data['data']['id']}/"
    assert [e["title"] for e in client(eaglet_user).get(url).data["data"]] == ["Kickoff"]

    assert client(eagle_user).patch(event_url, {"title": "Start"}, format="json").status_code == 200
    assert client(eagle_user).patch(event_url, {"event_date": in_hours(72)}, format="json").status_code == 200
    assert client(eagle_user).delete(event_url).status_code == 200
    headlines = Notification.objects.filter(recipient=eaglet_user).order_by("created_at").values_list("title", flat=True)
    assert list(headlines) == ["New event: Kickoff", "Event rescheduled: Start", "Event cancelled: Start"]


def test_only_the_owner_changes_events_and_not_into_the_past(nest, eagle_user, eaglet_user):
    event = NestEvent.objects.create(
        nest=nest, title="E", created_by=eagle_user, event_date=timezone.now() + timedelta(days=1)
    )
    url = f"/api/v1/nests/{nest.id}/events/{event.id}/"
    assert client(eaglet_user).patch(url, {"title": "x"}, format="json").status_code == 403
    assert client(eaglet_user).delete(url).status_code == 403
    assert client(eagle_user).patch(url, {"event_date": in_hours(-1)}, format="json").status_code == 400


def test_attendance_opens_when_the_event_starts(nest, eagle_user, eaglet_user):
    event = NestEvent.objects.create(
        nest=nest, title="E", created_by=eagle_user, event_date=timezone.now() + timedelta(hours=2)
    )
    url = f"/api/v1/nests/{nest.id}/events/{event.id}/attend/"
    assert client(eaglet_user).post(url).status_code == 400
    NestEvent.objects.update(event_date=timezone.now() - timedelta(minutes=5))
    assert client(eaglet_user).post(url).status_code == 201
    listed = client(eaglet_user).get(f"/api/v1/nests/{nest.id}/events/").data["data"]
    assert listed[0]["attended_by_me"] is True


def test_former_members_do_not_see_meeting_links(nest, eagle_user, eaglet_user):
    NestEvent.objects.create(
        nest=nest, title="E", created_by=eagle_user, meeting_link="https://meet.test/x",
        event_date=timezone.now() + timedelta(hours=2),
    )
    NestMembership.objects.filter(user=eaglet_user).update(status="inactive")
    assert client(eaglet_user).get(f"/api/v1/nests/{nest.id}/events/").data["data"] == []


def test_nest_posts_can_be_searched(nest, eagle_user):
    NestPost.objects.create(nest=nest, author=eagle_user, content="Read chapter four")
    NestPost.objects.create(nest=nest, author=eagle_user, content="Welcome")
    found = client(eagle_user).get(f"/api/v1/nests/{nest.id}/posts/?search=CHAPTER").data["data"]
    assert [p["content"] for p in found] == ["Read chapter four"]


# --- archived nests ---------------------------------------------------------

def test_archived_nest_can_be_restored(nest, boss, eaglet_user):
    base = f"/api/v1/admin/nests/{nest.id}"
    assert client(boss).patch(f"{base}/restore/").status_code == 400
    assert client(boss).patch(f"{base}/archive/").status_code == 200
    assert client(boss).patch(f"{base}/restore/").data["data"]["status"] == "forming"
    assert Nest.objects.filter(pk=nest.pk, is_active=True).exists()
    # Mentees may have moved on, so they are not put back.
    assert not NestMembership.objects.filter(user=eaglet_user, status="active").exists()


def test_nest_of_an_inactive_mentor_stays_archived(nest, boss, eagle_user):
    base = f"/api/v1/admin/nests/{nest.id}"
    client(boss).patch(f"{base}/archive/")
    User.objects.filter(pk=eagle_user.pk).update(is_active=False)
    assert client(boss).patch(f"{base}/restore/").status_code == 400


# --- store ------------------------------------------------------------------

@pytest.fixture
def paid_order(eaglet_user):
    product = Product.objects.create(name="Cap", slug="cap", price="25.50", stock_quantity=3, status="published")
    order = Order.objects.create(
        user=eaglet_user, status="paid", total_amount="51.00",
        paystack_reference="ref-1", paystack_transaction_id="777",
    )
    OrderItem.objects.create(order=order, product=product, quantity=2, unit_price="25.50")
    return order


def set_status(boss, order, status):
    return client(boss).patch(
        f"/api/v1/store/admin/orders/{order.id}/update-status/", {"status": status}, format="json"
    )


def stock():
    return Product.objects.get(slug="cap").stock_quantity


class Reply:
    status = True
    message = "ok"


def test_refund_sends_the_money_back_and_restocks(boss, paid_order):
    with patch("paystack.api.refund_.Refund.create", return_value=Reply()) as create:
        assert set_status(boss, paid_order, "refunded").data["data"]["status"] == "refunded"
    assert create.call_args.kwargs["transaction"] == "777" and create.call_args.kwargs["amount"] == 5100
    assert stock() == 5


def test_cancelling_a_paid_order_refunds_it(boss, paid_order):
    Order.objects.update(status="processing")
    with patch("paystack.api.refund_.Refund.create", return_value=Reply()) as create:
        assert set_status(boss, paid_order, "cancelled").data["data"]["status"] == "refunded"
    create.assert_called_once()


def test_refused_refund_changes_nothing(boss, paid_order):
    with patch("paystack.api.refund_.Refund.create", side_effect=RuntimeError("low balance")), \
         patch.object(PaystackService, "verify_payment", return_value={"id": 777, "status": "success"}):
        assert set_status(boss, paid_order, "refunded").status_code == 400
    paid_order.refresh_from_db()
    assert paid_order.status == "paid" and stock() == 3 and not paid_order.status_history.exists()


def test_retry_after_a_lost_reply_completes(boss, paid_order):
    with patch("paystack.api.refund_.Refund.create", side_effect=RuntimeError("already")), \
         patch.object(PaystackService, "verify_payment", return_value={"id": 777, "status": "reversed"}):
        assert set_status(boss, paid_order, "refunded").status_code == 200


def test_delivered_goods_are_not_restocked(boss, paid_order):
    Order.objects.update(status="delivered")
    with patch("paystack.api.refund_.Refund.create", return_value=Reply()):
        set_status(boss, paid_order, "refunded")
    assert stock() == 3


def test_failed_refund_webhook_is_flagged_once(api_client, paid_order):
    body = {"event": "refund.failed", "data": {"transaction_reference": "ref-1"}}
    with patch.object(PaystackService, "validate_webhook_signature", return_value=True):
        for _ in range(2):
            assert api_client.post("/api/v1/store/webhook/paystack/", body, format="json").status_code == 200
    assert paid_order.status_history.filter(note__startswith="REFUND FAILED").count() == 1


def test_admin_manages_categories(boss, eaglet_user, api_client):
    url = "/api/v1/store/categories/"
    made = client(boss).post(url, {"name": "Winter Wear"}, format="json")
    assert made.status_code == 201 and made.data["data"]["slug"] == "winter-wear"
    detail = f"{url}{made.data['data']['id']}/"
    assert client(eaglet_user).patch(detail, {"name": "x"}, format="json").status_code == 403
    assert client(boss).patch(detail, {"is_active": False}, format="json").status_code == 200
    names = lambda response: [c["name"] for c in response.data["data"]]  # noqa: E731
    assert "Winter Wear" not in names(api_client.get(url + "?include_hidden=true"))
    assert "Winter Wear" in names(client(boss).get(url + "?include_hidden=true"))
    assert client(boss).post(url, {"name": "Winter Wear"}, format="json").status_code == 400
    assert Category.objects.filter(name="Winter Wear").count() == 1


def test_draft_products_are_hidden_from_the_public(api_client, boss):
    draft = Product.objects.create(name="Secret", slug="secret", price="1", stock_quantity=1, status="draft")
    url = f"/api/v1/store/products/{draft.id}/"
    assert api_client.get(url).status_code == 404
    assert client(boss).get(url).status_code == 200


# --- drafts, docs, donation codes -------------------------------------------

def test_mentors_cannot_list_each_others_drafts(nest, eagle_user, eaglet_user, user_factory):
    other = user_factory(email="other@test.com", role="eagle")
    for title, published, visibility in (
        ("draft", False, "all_mentees"), ("inside", True, "nest_only"), ("open", True, "all_mentees"),
    ):
        ContentModule.objects.create(
            title=title, nest=nest, created_by=eagle_user, is_published=published, visibility=visibility
        )

    def titles(user, query):
        return {m["title"] for m in client(user).get(f"/api/v1/content/modules/?{query}").data["data"]}

    for query in (f"created_by={eagle_user.id}", f"nest={nest.id}"):
        assert titles(other, query) == {"open"}
        assert titles(eaglet_user, query) == {"inside", "open"}
        assert titles(eagle_user, query) == {"draft", "inside", "open"}


def test_api_docs_are_for_admins(api_client, eaglet_user, boss):
    for path in ("/api/schema/", "/api/docs/"):
        assert api_client.get(path).status_code in (401, 403)
        assert client(eaglet_user).get(path).status_code == 403
    assert client(boss).get("/api/docs/").status_code == 200


PHONE = "233241234567"


@patch("apps.donations.services.HubtelSMSClient.send_sms")
def test_donation_code_stops_working_after_five_wrong_tries(_sms):
    OtpService.send_otp(PHONE)
    code = cache.get(f"otp:{PHONE}")
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        with pytest.raises(ValidationError, match="Invalid"):
            OtpService.verify_otp(PHONE, wrong)
    with pytest.raises(ValidationError, match="Too many wrong"):
        OtpService.verify_otp(PHONE, code)
    OtpService.send_otp(PHONE)
    assert OtpService.verify_otp(PHONE, cache.get(f"otp:{PHONE}"))


@patch("apps.donations.services.HubtelSMSClient.send_sms")
def test_donation_codes_are_limited_per_hour(sms):
    for _ in range(12):
        cache.delete(f"otp_rate:{PHONE}")
        try:
            OtpService.send_otp(PHONE)
        except ValidationError:
            pass
    assert sms.call_count == 10


# --- accounts deleted before the fix ----------------------------------------

def test_old_deleted_accounts_are_anonymised(nest, eaglet_user, eagle_user):
    User.objects.filter(pk=eaglet_user.pk).update(deleted_at=timezone.now(), is_active=False)
    migration = importlib.import_module("apps.users.migrations.0025_anonymise_deleted_accounts")
    migration.anonymise(django_apps, None)
    gone = User.objects.get(pk=eaglet_user.pk)
    assert gone.full_name == "Deleted member" and not gone.has_usable_password()
    assert ProgramEnrollment.objects.get(mentee=gone).status == "released"
    eagle_user.refresh_from_db()
    assert eagle_user.first_name == "Eagle"
