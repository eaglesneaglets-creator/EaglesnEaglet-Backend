"""Keeps NestMembership.progress_percentage in step with completed content."""

from django.db.models import Count
from django.utils import timezone

from .models import NestMembership


def sync_nest_progress(nest_id, user_id=None) -> None:
    """Recalculate how much of the nest's published content members finished."""
    from apps.analytics.services import AnalyticsService
    from apps.content.models import ContentItem, ContentProgress
    from apps.nests.models import Nest

    if nest_id is None:  # shared modules belong to no nest
        return

    total = ContentItem.objects.filter(
        module__nest_id=nest_id, module__is_published=True
    ).count()
    members = NestMembership.objects.filter(nest_id=nest_id, status="active")
    completed = ContentProgress.objects.filter(
        content_item__module__nest_id=nest_id,
        content_item__module__is_published=True,
        status="completed",
    )
    if user_id:
        members = members.filter(user_id=user_id)
        completed = completed.filter(user_id=user_id)
    done = dict(
        completed.order_by().values_list("user_id").annotate(n=Count("id"))
    )

    for pk, member_id, current in members.values_list("pk", "user_id", "progress_percentage"):
        percentage = round(done.get(member_id, 0) / total * 100, 1) if total else 0.0
        if percentage != current:
            # update() on purpose: saving would fire the membership signals.
            NestMembership.objects.filter(pk=pk).update(
                progress_percentage=percentage, updated_at=timezone.now()
            )

    mentor_id = Nest.objects.filter(pk=nest_id).values_list("eagle_id", flat=True).first()
    if mentor_id:
        AnalyticsService.clear_dashboard_cache(mentor_id, "eagle")
