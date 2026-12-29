"""Keep nest group chats in step with nest membership."""

from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver

from apps.nests.models import NestMembership

from .models import Conversation
from .services import ChatService


@receiver([post_save, post_delete], sender=NestMembership)
def sync_group_chat_on_membership_change(sender, instance, **kwargs):
    """Add or remove the member in the nest's group chat, if one exists."""
    conversation = (
        Conversation.objects.select_related("nest").filter(nest_id=instance.nest_id).first()
    )
    if conversation:
        ChatService.sync_nest_participants(conversation)
