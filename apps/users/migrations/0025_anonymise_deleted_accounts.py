"""Accounts deleted before deletion removed names, photos and nest places."""
from django.contrib.auth.hashers import make_password
from django.db import migrations
from django.utils import timezone


def anonymise(apps, schema_editor):
    User = apps.get_model("users", "User")
    Nest = apps.get_model("nests", "Nest")
    Membership = apps.get_model("nests", "NestMembership")
    Enrollment = apps.get_model("nests", "ProgramEnrollment")
    now = timezone.now()

    def close(enrollments, reason):
        for old, new in (("active", "released"), ("pending", "rejected")):
            enrollments.filter(status=old).update(status=new, ended_at=now, exit_reason=reason)

    deleted = User.objects.filter(deleted_at__isnull=False).exclude(
        first_name="Deleted", last_name="member"
    )
    for user in deleted:
        for nest in Nest.objects.filter(eagle=user, deleted_at__isnull=True):
            nest.deleted_at = now
            nest.save(update_fields=["deleted_at"])
        nests = Nest.objects.filter(eagle=user)
        close(Enrollment.objects.filter(program__nest__in=nests), "This nest was closed.")
        Membership.objects.filter(nest__in=nests, status="active").exclude(user=user).update(status="inactive")
        close(Enrollment.objects.filter(mentee=user), "Account deleted.")
        Membership.objects.filter(user=user, status="active").update(status="inactive")

        for model in ("MentorKYC", "MenteeKYC"):
            apps.get_model("users", model).objects.filter(user=user).update(display_picture="")
        User.objects.filter(pk=user.pk).update(
            email=f"deleted_{user.pk}@deleted.invalid",
            first_name="Deleted", last_name="member", phone_number="", bio="",
            date_of_birth=None, avatar=None, profile_picture_url="", google_id="",
            last_login_ip=None, is_active=False, is_staff=False, is_platform_staff=False,
            password=make_password(None),
        )


class Migration(migrations.Migration):

    dependencies = [
        ("users", "0024_user_completed_tours"),
        ("nests", "0014_nest_restored_activity"),
    ]

    # The removed names can't be brought back.
    operations = [migrations.RunPython(anonymise, migrations.RunPython.noop)]
