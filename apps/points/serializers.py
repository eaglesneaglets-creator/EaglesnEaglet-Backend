"""
Points Serializers

Read and write serializers for point transactions, leaderboard,
badges, and configuration.
"""

from datetime import datetime

from rest_framework import serializers


from .models import PointConfiguration, PointsPolicy, PointTransaction, Badge, UserBadge


class PointConfigurationSerializer(serializers.ModelSerializer):
    """Point configuration read/write serializer."""

    display_name = serializers.CharField(
        source="get_activity_type_display", read_only=True
    )

    class Meta:
        model = PointConfiguration
        fields = [
            "id", "activity_type", "display_name", "points_value",
            "is_active", "description",
        ]
        read_only_fields = ["id", "activity_type"]


class PointTransactionSerializer(serializers.ModelSerializer):
    """Read-only point transaction."""

    awarded_by_name = serializers.CharField(
        source="awarded_by.full_name", read_only=True, default=""
    )

    class Meta:
        model = PointTransaction
        fields = [
            "id", "points", "activity_type", "source", "source_id",
            "description", "awarded_by_name", "nest", "created_at",
        ]
        read_only_fields = fields


class ManualPointAwardSerializer(serializers.Serializer):
    """Write serializer for manual point awards.

    NOTE: `max_value` here is only a loose sanity bound against absurd input. The
    REAL ceiling is `PointsPolicy.max_manual_award`, enforced in
    `PointService.award_manual_points()` — the chokepoint every caller passes
    through. Do not re-add a hardcoded business limit here: serializer validation
    is bypassable by any non-API caller (management commands, signals, internal
    services), which is exactly the hole this replaced.
    """

    eaglet_id = serializers.UUIDField()
    points = serializers.IntegerField(min_value=1, max_value=100000)
    description = serializers.CharField(max_length=250, min_length=5)
    nest_id = serializers.UUIDField(required=False)


class PointsPolicySerializer(serializers.ModelSerializer):
    """Superadmin read/write of the manual-award governance policy."""

    class Meta:
        model = PointsPolicy
        fields = [
            "id", "max_manual_award", "daily_points_per_mentor",
            "is_enforced", "updated_at",
        ]
        read_only_fields = ["id", "updated_at"]


class AwardBudgetSerializer(serializers.Serializer):
    """Remaining manual-award allowance for the requesting user."""

    max_per_award = serializers.IntegerField(allow_null=True)
    daily_limit = serializers.IntegerField(allow_null=True)
    used_today = serializers.IntegerField()
    remaining = serializers.IntegerField(allow_null=True)
    is_enforced = serializers.BooleanField()


class LeaderboardEntrySerializer(serializers.Serializer):
    """Single leaderboard entry."""

    rank = serializers.IntegerField()
    user = serializers.SerializerMethodField()
    first_name = serializers.CharField(source="user__first_name")
    last_name = serializers.CharField(source="user__last_name")
    role = serializers.CharField(source="user__role")
    avatar_url = serializers.SerializerMethodField()
    total_points = serializers.IntegerField()

    def get_user(self, obj) -> dict[str, str]:
        return {"id": obj.get("user__id")}

    def get_avatar_url(self, obj) -> str | None:
        """Resolve the avatar from the aggregate's columns.

        The leaderboard is a `.values()` aggregate of dicts, not model instances, so
        `User.avatar_url` isn't callable here. Mirrors that property's precedence
        using the columns selected in PointService (avatar → profile_picture_url).
        The KYC rung is intentionally omitted — joining KYC for 50 rows isn't worth
        it, and the leaderboard degrades to initials, which is acceptable.
        """
        avatar = obj.get("user__avatar")
        if avatar:
            # An absolute URL is stored as-is; anything else is a storage path we
            # deliberately do not try to resolve without a model instance.
            return avatar if str(avatar).startswith("http") else None
        return obj.get("user__profile_picture_url") or None


class BadgeSerializer(serializers.ModelSerializer):
    """Badge read serializer — includes per-user progress and earned status."""

    progress = serializers.SerializerMethodField()
    earned = serializers.SerializerMethodField()
    earned_at = serializers.SerializerMethodField()

    class Meta:
        model = Badge
        fields = [
            "id", "slug", "name", "description", "icon",
            "criteria_type", "criteria_value",
            "earned", "earned_at", "progress",
        ]
        read_only_fields = fields

    def _for_current_user(self, key, load):
        """Load something about the current user once, however many badges there are."""
        request = self.context.get("request")
        if not request or not request.user.is_authenticated:
            return {}
        if key not in self.context:
            self.context[key] = load(request.user)
        return self.context[key]

    def _get_user_badge(self, obj):
        from apps.points.models import UserBadge
        earned = self._for_current_user(
            "_earned_badges",
            lambda user: {ub.badge_id: ub for ub in UserBadge.objects.filter(user=user)},
        )
        return earned.get(obj.id)

    def get_earned(self, obj) -> bool:
        return self._get_user_badge(obj) is not None

    def get_earned_at(self, obj) -> datetime | None:
        ub = self._get_user_badge(obj)
        return ub.earned_at if ub else None

    def get_progress(self, obj) -> int:
        from apps.points.services import PointService
        stats = self._for_current_user("_badge_stats", PointService._build_badge_stats)
        return stats.get(obj.criteria_type, 0)


class UserBadgeSerializer(serializers.ModelSerializer):
    """User badge with nested badge info."""

    badge = BadgeSerializer(read_only=True)

    class Meta:
        model = UserBadge
        fields = ["id", "badge", "earned_at"]
        read_only_fields = fields
