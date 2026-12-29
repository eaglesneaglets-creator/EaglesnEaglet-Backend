"""Regression tests for the December 2026 audit: donations are never lost or doubled."""
import uuid
from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
import requests
from django.db import connection
from django.utils import timezone
from rest_framework.test import APIClient

from apps.donations.models import Campaign, Donation
from apps.donations.services import DonationService

POST = "apps.donations.hubtel.requests.post"
CHECK = "apps.donations.services.HubtelClient.check_transaction_status"
EMAIL = "apps.donations.tasks.send_donation_confirmation_email.delay"
URL = "/api/v1/donations/initiate/"
pytestmark = pytest.mark.django_db


@pytest.fixture
def campaign(eagle_user):
    return Campaign.objects.create(title="C", goal_amount=100, created_by=eagle_user)


@pytest.fixture
def donation(campaign, eaglet_user):
    return Donation.objects.create(
        campaign=campaign, donor=eaglet_user, amount="10.00", phone_number="233244000000",
        donor_name="D", hubtel_reference="DON-1",
    )


def donate(user, campaign, **extra):
    c = APIClient()
    c.force_authenticate(user=user)
    return c.post(URL, {
        "campaign_id": str(campaign.id), "amount": "10.00", "phone_number": "0244000000",
        "donor_name": "D", "frequency": "once", **extra,
    }, format="json")


def http_error(code):
    response = MagicMock(status_code=code, text="x")
    response.raise_for_status.side_effect = requests.HTTPError(response=response)
    return response


@pytest.mark.django_db(transaction=True)
def test_donation_is_committed_before_hubtel_is_called(campaign, eaglet_user):
    def hubtel(*args, **kwargs):
        assert not connection.in_atomic_block and Donation.objects.count() == 1
        raise requests.ReadTimeout("t")

    with patch(POST, side_effect=hubtel) as call:
        r = donate(eaglet_user, campaign)
    assert call.called
    donation = Donation.objects.get()
    assert donation.status == "pending"
    assert r.status_code < 300 and r.data["data"]["donation_id"] == str(donation.id)


@pytest.mark.parametrize("outcome, status", [
    ({"return_value": http_error(502)}, "pending"),  # Hubtel may have started it
    ({"return_value": http_error(400)}, "failed"),
    ({"side_effect": requests.ConnectTimeout("t")}, "failed"),
])
def test_only_definite_rejections_fail_the_donation(campaign, eaglet_user, outcome, status):
    with patch(POST, **outcome):
        r = donate(eaglet_user, campaign)
    assert Donation.objects.get().status == status
    assert (r.status_code == 400) == (status == "failed")


def test_repeated_request_prompts_the_donor_once(campaign, eaglet_user):
    key = str(uuid.uuid4())
    ok = MagicMock(json=lambda: {"ResponseCode": "0001", "TransactionId": "T"})
    with patch(POST, return_value=ok) as call:
        first, second = (donate(eaglet_user, campaign, idempotency_key=key) for _ in range(2))
    assert call.call_count == 1 and Donation.objects.count() == 1
    assert first.data["data"]["donation_id"] == second.data["data"]["donation_id"]


def test_callback_that_beats_our_own_response_is_kept(campaign, eaglet_user):
    def hubtel(*args, **kwargs):
        Donation.objects.update(status="success")
        return MagicMock(json=lambda: {"ResponseCode": "0001", "TransactionId": "T"})

    with patch(POST, side_effect=hubtel):
        donate(eaglet_user, campaign)
    assert Donation.objects.get().status == "success"


@pytest.mark.parametrize("age_minutes, status", [(1, "pending"), (45, "failed")])
def test_unpaid_is_not_failure_while_the_prompt_is_open(donation, age_minutes, status):
    Donation.objects.update(created_at=timezone.now() - timedelta(minutes=age_minutes))
    with patch(CHECK, return_value={"data": {"status": "Unpaid"}}):
        assert DonationService.check_and_update_status(str(donation.id))["status"] == status


def test_paid_donation_counts_points_and_email_once(
    donation, eaglet_user, campaign, django_capture_on_commit_callbacks,
):
    from apps.points.models import PointTransaction

    with patch(CHECK, return_value={"data": {"status": "Paid"}}), patch(EMAIL) as email, \
         django_capture_on_commit_callbacks(execute=True):
        for _ in range(2):
            DonationService.check_and_update_status(str(donation.id))
            DonationService.process_callback({"ClientReference": "DON-1", "Status": "Success"})
    campaign.refresh_from_db()
    assert campaign.current_amount == 10
    email.assert_called_once_with(str(donation.id))
    assert PointTransaction.objects.get(user=eaglet_user, activity_type="donation").points == 10


def test_donation_without_a_callback_is_settled_later(donation):
    with patch(CHECK, return_value={"data": {"status": "Paid"}}), patch(EMAIL):
        assert DonationService.settle_open_donations() == 0  # give the callback time
        Donation.objects.update(created_at=timezone.now() - timedelta(minutes=10))
        assert DonationService.settle_open_donations() == 1
    donation.refresh_from_db()
    assert donation.status == "success"
