"""Account deletion: the person disappears, the platform's history stays."""
import logging

from django.db import transaction
from rest_framework.exceptions import ValidationError

from .sessions import revoke_all_refresh_tokens

logger = logging.getLogger(__name__)


@transaction.atomic
def delete_account(user) -> None:
    """Anonymise ``user``, end their sessions and free their places in nests.

    Donations, orders, points and posts stay for the records, shown as
    "Deleted member". The identity check record (KYC) also stays, without its
    photo; only admins can see it.
    """
    from apps.nests.models import Nest, NestMembership
    from apps.nests.models_program import ProgramEnrollment

    if user.is_superuser:
        raise ValidationError(
            {"account": "Transfer the superadmin role to another admin before deleting this account."}
        )

    for nest in Nest.objects.filter(eagle=user):
        nest.soft_delete()
    ProgramEnrollment.close_open(ProgramEnrollment.objects.filter(mentee=user), "Account deleted.")
    for membership in user.nest_memberships.filter(status=NestMembership.Status.ACTIVE):
        membership.status = NestMembership.Status.INACTIVE
        membership.save(update_fields=["status"])

    revoke_all_refresh_tokens(user)
    user.soft_delete()
    logger.info("User %s deleted their account", user.id)
