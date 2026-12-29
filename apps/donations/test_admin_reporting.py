"""The donations dashboard reports real figures over all donations."""
from datetime import timedelta

import pytest
from django.utils import timezone

from apps.donations.models import Campaign, Donation

pytestmark = pytest.mark.django_db
LIST = "/api/v1/donations/admin/donations/"


@pytest.fixture
def give(eagle_user):
    campaign = Campaign.objects.create(title="C", goal_amount=100, created_by=eagle_user)

    def make(amount, donor=None, phone="233244000000", status="success", days_ago=0):
        donation = Donation.objects.create(
            campaign=campaign, donor=donor, amount=amount, phone_number=phone, donor_name="D",
            status=status, hubtel_reference=f"D-{Donation.objects.count()}",
        )
        Donation.objects.filter(pk=donation.pk).update(
            created_at=timezone.now() - timedelta(days=days_ago)
        )
        return donation

    return make


@pytest.fixture
def superadmin(api_client, user_factory):
    api_client.force_authenticate(user=user_factory(
        email="s@test.com", role="admin", is_superuser=True, is_staff=True,
    ))
    return api_client


def test_stats_count_people_and_every_donation(superadmin, give, eaglet_user):
    for _ in range(11):
        give(10, donor=eaglet_user)
    give(5, phone="233200000001")
    give(5, phone="233200000001")
    give(99, phone="233200000002", status="failed")

    data = superadmin.get("/api/v1/donations/admin/stats/").data["data"]

    assert data["donor_count"] == 2
    monthly, yearly = data["trend"]["monthly"], data["trend"]["yearly"]
    assert [len(monthly), len(yearly)] == [6, 5]
    now = timezone.localtime()
    assert monthly[-1] == {"period": f"{now:%Y-%m}", "amount": 120}
    assert yearly[-1] == {"period": f"{now:%Y}", "amount": 120}
    assert monthly[0]["amount"] == 0


def test_list_filters(superadmin, give):
    old = give(50, days_ago=40)
    big = give(50)
    give(5)
    failed = give(80, status="failed")

    def ids(**params):
        return {d["id"] for d in superadmin.get(LIST, params).data["data"]}

    assert len(ids()) == 4
    assert ids(days=30, min_amount=50) == {str(big.id), str(failed.id)}
    assert ids(status="success", min_amount=20) == {str(big.id), str(old.id)}
    assert superadmin.get(LIST, {"days": "x"}).status_code == 400


def test_list_is_superadmin_only(api_client, user_factory):
    assert api_client.get(LIST).status_code in (401, 403)
    api_client.force_authenticate(user=user_factory(
        email="scoped@test.com", role="eagle", is_platform_staff=True,
    ))
    assert api_client.get(LIST).status_code == 403
