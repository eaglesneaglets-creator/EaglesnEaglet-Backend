"""Chat serializers — read-only output shapes for the REST API."""

from drf_spectacular.utils import extend_schema_field, extend_schema_serializer
from rest_framework import serializers

from apps.users.models import User
from .models import Conversation, Message

LAST_MESSAGE = {
    "type": "object",
    "nullable": True,
    "properties": {
        "id": {"type": "string", "format": "uuid"},
        "content": {"type": "string"},
        "sender_id": {"type": "string", "format": "uuid", "nullable": True},
        "created_at": {"type": "string", "format": "date-time"},
    },
}


# The nests app has a serializer of the same name with other fields.
@extend_schema_serializer(component_name="ChatUser")
class UserMinimalSerializer(serializers.ModelSerializer):
    full_name = serializers.SerializerMethodField()
    # Always use User.avatar_url; never re-derive the fallback chain here.
    avatar_url = serializers.ReadOnlyField()

    def get_full_name(self, obj) -> str:
        return f"{obj.first_name} {obj.last_name}".strip()

    class Meta:
        model = User
        # is_platform_staff + is_superuser let the FE label admins (incl.
        # stacked mentor-admins whose role stays 'eagle') correctly in the
        # chat header. Without these the header can only guess Mentor/Mentee.
        fields = [
            "id", "first_name", "last_name", "full_name", "role",
            "is_platform_staff", "is_superuser", "avatar_url",
        ]


class MessageSerializer(serializers.ModelSerializer):
    sender = UserMinimalSerializer(read_only=True)
    sender_id = serializers.UUIDField(source="sender.id", read_only=True)
    # is_deleted is a @property on SoftDeleteMixin, not a DB field.
    # Use SerializerMethodField so DRF reliably serializes it.
    is_deleted = serializers.SerializerMethodField()

    def get_is_deleted(self, obj) -> bool:
        return obj.is_deleted  # reads SoftDeleteMixin @property

    class Meta:
        model = Message
        fields = [
            "id", "conversation", "sender", "sender_id",
            "content", "is_deleted", "created_at",
        ]
        read_only_fields = ["id", "conversation", "sender", "sender_id", "content", "created_at"]


class ConversationSerializer(serializers.ModelSerializer):
    participants = UserMinimalSerializer(many=True, read_only=True)
    last_message = serializers.SerializerMethodField()
    unread_count = serializers.SerializerMethodField()
    nest_name = serializers.CharField(source="nest.name", read_only=True, default=None)
    nest_id = serializers.UUIDField(source="nest.id", read_only=True, default=None)

    class Meta:
        model = Conversation
        fields = [
            "id", "conversation_type", "participants",
            "nest_id", "nest_name", "last_message",
            "unread_count", "created_at", "updated_at",
        ]

    @extend_schema_field(LAST_MESSAGE)
    def get_last_message(self, obj):
        # The list view has already fetched these (ChatService.get_user_conversations).
        if hasattr(obj, "newest_message"):
            msg = obj.newest_message
        else:
            msg = obj.messages.order_by("-created_at").first()
        if not msg:
            return None
        return {
            "id": str(msg.id),
            "content": msg.content if not msg.is_deleted else "[deleted]",
            "sender_id": str(msg.sender_id) if msg.sender_id else None,
            "created_at": msg.created_at.isoformat(),
        }

    def get_unread_count(self, obj) -> int:
        if hasattr(obj, "unread_total"):
            return obj.unread_total
        request = self.context.get("request")
        if not request:
            return 0
        from .services import ChatService
        return ChatService.get_unread_count(obj, request.user)
