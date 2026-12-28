"""Helpers shared by the test suites."""


def approve_member(user):
    """Give a mentor or mentee the admin-approved profile (KYC) real members have."""
    from apps.users.models import MenteeKYC, MentorKYC

    model = MentorKYC if user.role == 'eagle' else MenteeKYC
    model.objects.update_or_create(user=user, defaults={'status': 'approved'})
    user.refresh_from_db()
    return user
