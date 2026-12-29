"""
Chat Service

All business logic for conversations and messages.
Views and consumers delegate to this service — thin views, fat services.
"""

import logging
import uuid

from django.db import transaction
from django.db.models import Count, Exists, OuterRef, Prefetch, Q, Subquery
from django.db.models.functions import Coalesce
from rest_framework.exceptions import PermissionDenied, ValidationError

from apps.users.constants import with_photo
from apps.users.models import User

from .models import Conversation, Message, MessageRead

logger = logging.getLogger(__name__)


class ChatService:

    @staticmethod
    @transaction.atomic
    def get_or_create_dm(user_a, user_b) -> Conversation:
        """Return existing DM conversation or create one. Order-independent."""
        if user_a.id == user_b.id:
            raise ValidationError("Cannot start a conversation with yourself.")

        # Find existing DM between exactly these two users
        existing = (
            Conversation.objects
            .filter(conversation_type="direct")
            .filter(participants=user_a)
            .filter(participants=user_b)
        )
        for conv in existing:
            if conv.participants.count() == 2:
                return conv

        conv = Conversation.objects.create(conversation_type="direct")
        conv.participants.add(user_a, user_b)
        logger.info("DM created: %s <-> %s", user_a.email, user_b.email)
        return conv

    @staticmethod
    @transaction.atomic
    def get_or_create_nest_conversation(nest) -> Conversation:
        """Return the Nest group conversation, creating it if needed.

        Participants are re-synced on every call, so people who join or leave
        after the chat was created gain or lose access.
        """
        conv, created = Conversation.objects.get_or_create(
            nest=nest,
            defaults={"conversation_type": "nest_group"},
        )
        ChatService.sync_nest_participants(conv)
        if created:
            logger.info("Nest group conversation created for Nest: %s", nest.name)
        return conv

    @staticmethod
    def sync_nest_participants(conversation: Conversation) -> None:
        """Match participants to the nest's mentor plus its active members."""
        from apps.nests.models import NestMembership

        members = set(
            NestMembership.objects
            .filter(nest_id=conversation.nest_id, status="active")
            .values_list("user_id", flat=True)
        )
        members.add(conversation.nest.eagle_id)
        conversation.participants.set(members)

    @staticmethod
    def get_user_conversations(user):
        """Return the user's conversations, newest first.

        Each one carries ``newest_message`` and ``unread_total`` for the
        serializer, so a long list takes the same few queries as a short one.
        """
        messages = Message.objects.filter(conversation=OuterRef("pk"))
        unread = messages.exclude(sender=user).exclude(
            Exists(MessageRead.objects.filter(user=user, message=OuterRef("pk")))
        )
        conversations = list(
            Conversation.objects
            .filter(participants=user, is_active=True)
            .prefetch_related(
                Prefetch("participants", queryset=User.objects.select_related(*with_photo()))
            )
            .select_related("nest")
            .annotate(
                newest_message_id=Subquery(messages.order_by("-created_at").values("pk")[:1]),
                unread_total=Coalesce(Subquery(
                    unread.order_by().values("conversation").annotate(n=Count("pk")).values("n")
                ), 0),
            )
            .order_by("-updated_at")
        )
        newest = Message.objects.in_bulk(
            [c.newest_message_id for c in conversations if c.newest_message_id]
        )
        for conversation in conversations:
            conversation.newest_message = newest.get(conversation.newest_message_id)
        return conversations

    @staticmethod
    @transaction.atomic
    def create_message(conversation: Conversation, sender, content: str) -> Message:
        """Create a message. Validates sender is a participant and content is non-empty."""
        content = content.strip()
        if not content:
            raise ValidationError("Message content cannot be empty.")
        if len(content) > 4000:
            raise ValidationError("Message cannot exceed 4000 characters.")

        if not conversation.participants.filter(id=sender.id).exists():
            raise PermissionDenied("You are not a participant in this conversation.")

        msg = Message.objects.create(
            conversation=conversation,
            sender=sender,
            content=content,
        )
        # Touch the conversation so it sorts to top.
        # updated_at uses auto_now=True, so we call save() to trigger it.
        conversation.save(update_fields=["updated_at"])
        return msg

    @staticmethod
    def get_messages(
        conversation: Conversation,
        user,
        before_id: uuid.UUID = None,
        limit: int = 50,
    ):
        """
        Return the newest ``limit`` messages, ordered oldest first for display.
        before_id: cursor for pagination — return the newest messages before this one.
        """
        if not conversation.participants.filter(id=user.id).exists():
            raise PermissionDenied("You are not a participant in this conversation.")

        qs = Message.objects.filter(conversation=conversation)

        if before_id:
            try:
                anchor = Message.objects.get(id=before_id, conversation=conversation)
                qs = qs.filter(
                    Q(created_at__lt=anchor.created_at)
                    | Q(created_at=anchor.created_at, id__lt=anchor.id)
                )
            except Message.DoesNotExist:
                pass

        newest_first = qs.select_related(*with_photo("sender")).order_by("-created_at", "-id")[:limit]
        return list(reversed(newest_first))

    @staticmethod
    @transaction.atomic
    def mark_conversation_read(conversation: Conversation, user) -> int:
        """
        Bulk-create MessageRead records for all unread messages in the conversation.
        Returns count of newly marked messages.
        """
        if not conversation.participants.filter(id=user.id).exists():
            raise PermissionDenied("You are not a participant in this conversation.")

        already_read = MessageRead.objects.filter(
            user=user,
            message__conversation=conversation,
        ).values_list("message_id", flat=True)

        # Fetch only IDs — no need to load full Message objects into memory (H10).
        unread_ids = list(
            Message.objects.filter(
                conversation=conversation,
            ).exclude(id__in=already_read).values_list("id", flat=True)
        )

        reads = [MessageRead(message_id=msg_id, user=user) for msg_id in unread_ids]
        MessageRead.objects.bulk_create(reads, ignore_conflicts=True)
        return len(reads)

    @staticmethod
    def get_unread_count(conversation: Conversation, user) -> int:
        """Count other people's messages the user has not read yet."""
        read_ids = MessageRead.objects.filter(
            user=user,
            message__conversation=conversation,
        ).values_list("message_id", flat=True)
        return Message.objects.filter(
            conversation=conversation,
        ).exclude(id__in=read_ids).exclude(sender=user).count()

    @staticmethod
    def get_chattable_contacts(user):
        """
        Return users the logged-in user is allowed to message.
        - Admin  → all other active users
        - Eagle  → eaglets who are active members of this eagle's nests
        - Eaglet → nest eagles (mentors), admins, and peers in shared nests
        """
        from apps.nests.models import Nest, NestMembership

        people = User.objects.filter(is_active=True).select_related(*with_photo())
        if user.role == "admin":
            return people.exclude(id=user.id)

        if user.role == "eagle":
            nest_ids = Nest.objects.filter(
                eagle=user, is_active=True
            ).values_list("id", flat=True)
            eaglet_ids = (
                NestMembership.objects.filter(nest_id__in=nest_ids, status="active")
                .exclude(user=user)
                .values_list("user_id", flat=True)
            )
            return people.filter(id__in=eaglet_ids)

        # Eaglet
        my_nest_ids = NestMembership.objects.filter(
            user=user, status="active"
        ).values_list("nest_id", flat=True)
        eagle_ids = Nest.objects.filter(
            id__in=my_nest_ids, is_active=True
        ).values_list("eagle_id", flat=True)
        peer_ids = (
            NestMembership.objects.filter(nest_id__in=my_nest_ids, status="active")
            .exclude(user=user)
            .values_list("user_id", flat=True)
        )
        admin_ids = User.objects.filter(
            role="admin", is_active=True
        ).values_list("id", flat=True)
        all_ids = set(eagle_ids) | set(peer_ids) | set(admin_ids)
        return people.filter(id__in=all_ids)
