"""The admin sign-up chart: weekly means one point per week, monthly one per month."""
from datetime import datetime, timezone as tz
from unittest.mock import patch

import pytest
from rest_framework.test import APIClient

from apps.users.models import User

pytestmark = pytest.mark.django_db


def sign_up(name, when, **extra):
    user = User.objects.create_user(email=f"{name}@chart.test", password="x", first_name=name, last_name="C", **extra)
    User.objects.filter(pk=user.pk).update(created_at=when)
    return user


def test_weekly_counts_weeks_and_monthly_counts_months():
    now = datetime(2027, 1, 6, 12, tzinfo=tz.utc)  # a Wednesday, just after New Year
    admin = sign_up("admin", datetime(2020, 1, 1, tzinfo=tz.utc), role="admin", is_staff=True, is_superuser=True)
    for name, when in {
        "today": now,
        "monday": datetime(2027, 1, 4, 0, 5, tzinfo=tz.utc),
        "sunday": datetime(2027, 1, 3, 23, 55, tzinfo=tz.utc),
        "october": datetime(2026, 10, 15, tzinfo=tz.utc),
    }.items():
        sign_up(name, when)
    client = APIClient()
    client.force_authenticate(admin)

    def chart(period):
        with patch("django.utils.timezone.now", return_value=now):
            data = client.get(f"/api/v1/auth/admin/stats/?period={period}").json()["data"]
        return [(row["date"], row["count"]) for row in data["recent_registrations"]]

    weekly, monthly = chart("weekly"), chart("monthly")
    assert len(weekly) == 8
    assert weekly[0] == ("2026-11-16", 0)
    assert weekly[-2:] == [("2026-12-28", 1), ("2027-01-04", 2)]
    assert monthly == [
        ("2026-08-01", 0), ("2026-09-01", 0), ("2026-10-01", 1),
        ("2026-11-01", 0), ("2026-12-01", 0), ("2027-01-01", 3),
    ]
