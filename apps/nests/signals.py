"""
Signals for the nests app (plan 14-02).

Mirror ProgramEnrollment status onto NestMembership so existing community
features (posts, events, comments) keep working without knowing about programs:

  - PENDING / REJECTED              → no membership
  - ACTIVE                          → ACTIVE membership (create or flip)
  - COMPLETED / RELEASED / OPTED_OUT → INACTIVE (read-only access; chat send +
                                       post create endpoints check this in 14-03)
"""

import logging

from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver

from .member_progress import sync_nest_progress
from .models import NestMembership
from .models_program import ProgramEnrollment

logger = logging.getLogger(__name__)


@receiver(post_save, sender=ProgramEnrollment)
def sync_nest_membership(sender, instance: ProgramEnrollment, **kwargs):
    """Mirror enrollment status onto NestMembership."""
    nest = instance.program.nest
    user = instance.mentee

    if instance.status == ProgramEnrollment.Status.ACTIVE:
        membership, created = NestMembership.objects.get_or_create(
            nest=nest, user=user,
            defaults={
                "role": NestMembership.MemberRole.MEMBER,
                "status": NestMembership.Status.ACTIVE,
            },
        )
        if not created and membership.status != NestMembership.Status.ACTIVE:
            membership.status = NestMembership.Status.ACTIVE
            membership.save(update_fields=["status"])
        # Someone coming back may already have finished part of the content.
        sync_nest_progress(nest.id, user.id)
        logger.info("NestMembership ACTIVE for enrollment=%s", instance.id)
        return

    if instance.status in {
        ProgramEnrollment.Status.COMPLETED,
        ProgramEnrollment.Status.RELEASED,
        ProgramEnrollment.Status.OPTED_OUT,
    }:
        membership = NestMembership.objects.filter(nest=nest, user=user).first()
        if membership and membership.status == NestMembership.Status.ACTIVE:
            membership.status = NestMembership.Status.INACTIVE
            membership.save(update_fields=["status"])
            logger.info(
                "NestMembership INACTIVE for enrollment=%s (read-only)",
                instance.id,
            )
        return

    # PENDING and REJECTED — no membership side-effect.


@receiver(post_save, sender="content.ContentProgress")
def sync_progress_on_completion(sender, instance, **kwargs):
    if instance.status == "completed":
        sync_nest_progress(instance.content_item.module.nest_id, instance.user_id)


@receiver(post_save, sender="content.ContentItem")
@receiver(post_delete, sender="content.ContentItem")
def sync_progress_on_item_change(sender, instance, **kwargs):
    from apps.content.models import ContentModule

    # Queried, not read from the instance: on a cascading delete the module is gone.
    nest_id = ContentModule.objects.filter(pk=instance.module_id).values_list("nest_id", flat=True).first()
    sync_nest_progress(nest_id)


@receiver(post_save, sender="content.ContentModule")
@receiver(post_delete, sender="content.ContentModule")
def sync_progress_on_module_change(sender, instance, created=False, **kwargs):
    if not created:  # a new module has no items yet
        sync_nest_progress(instance.nest_id)
