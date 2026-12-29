"""
Content Services

Business logic for learning content management, progress tracking,
and assignment submission/grading.
"""

import logging

from django.db import transaction
from django.db.models import Count, Max, Q, QuerySet, Sum
from django.utils import timezone
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError

from apps.nests.models import Nest, NestMembership
from apps.users.constants import with_photo

from .models import (
    ContentModule,
    ContentItem,
    Assignment,
    ContentProgress,
    AssignmentSubmission,
    ModuleAssignment,
    ModuleQuestion,
    ModuleAssignmentAttempt,
)

logger = logging.getLogger(__name__)


class ContentService:
    """Handles learning content CRUD and uploads."""

    # ------------------------------------------------------------------
    # Module CRUD
    # ------------------------------------------------------------------

    @staticmethod
    @transaction.atomic
    def create_module(user, nest_id: str, data: dict) -> ContentModule:
        """Create a content module in a Nest (Eagle) or globally (Admin)."""
        nest = None
        if nest_id:
            try:
                nest = Nest.objects.get(pk=nest_id)
            except Nest.DoesNotExist:
                raise NotFound("Nest not found.")
            
            if user.role != 'admin' and nest.eagle_id != user.id:
                raise PermissionDenied("Only the Nest owner or an Admin can create content modules in this nest.")
        else:
            if user.role != 'admin':
                raise PermissionDenied("Only admins can create global content modules.")

        # A new module has no lessons yet, so it always starts as a draft.
        data.pop('is_published', None)
        thumbnail = data.pop('thumbnail', None)
        if thumbnail:
            from core.storage import upload_to_cloudinary
            upload_result = upload_to_cloudinary(thumbnail, file_type='content_images')
            data['thumbnail_url'] = upload_result.get('secure_url')

        module = ContentModule.objects.create(
            nest=nest, created_by=user, **data
        )
        logger.info("Module created: %s in %s", module.title, nest.name if nest else "Global")
        return module

    @staticmethod
    def _editable_module(user, module_id: str) -> ContentModule:
        """The module, if this user may change it (nest owner or admin)."""
        try:
            module = ContentModule.objects.select_related("nest").get(pk=module_id)
        except ContentModule.DoesNotExist:
            raise NotFound("Module not found.")
        if not ContentService.can_edit(user, module):
            raise PermissionDenied("Only the Nest owner or an Admin can change this module.")
        return module

    @staticmethod
    def can_edit(user, module) -> bool:
        """Admins, the mentor of the module's nest, or the author when it has no nest."""
        owner_id = module.nest.eagle_id if module.nest else module.created_by_id
        return user.role == "admin" or (user.role == "eagle" and owner_id == user.id)

    @staticmethod
    @transaction.atomic
    def update_module(user, module_id: str, data: dict) -> ContentModule:
        """Update a content module (owner or admin only)."""
        module = ContentService._editable_module(user, module_id)
        goes_live = data.get("is_published") and not module.is_published
        if goes_live and not module.items.exists():
            raise ValidationError({"is_published": "Add at least one lesson before publishing."})

        thumbnail = data.pop('thumbnail', None)
        if thumbnail:
            from core.storage import upload_to_cloudinary
            upload_result = upload_to_cloudinary(thumbnail, file_type='content_images')
            data['thumbnail_url'] = upload_result.get('secure_url')

        for field, value in data.items():
            setattr(module, field, value)
        module.save()
        if goes_live:
            ContentService._notify_nest_of_module(module)
        logger.info("Module updated: %s", module.title)
        return module

    @staticmethod
    def delete_module(user, module_id: str) -> None:
        """Take a module away. Kept in the database: mentees earned points and grades in it."""
        module = ContentService._editable_module(user, module_id)
        module.soft_delete()
        logger.info("Module deleted: %s", module.title)

    @staticmethod
    def publish_module(user, module_id: str) -> ContentModule:
        """Publish a module, making it visible to Eaglets."""
        return ContentService.update_module(user, module_id, {"is_published": True})

    @staticmethod
    def _notify_nest_of_module(module) -> None:
        """Tell the nest about a new module once, not each time it is republished."""
        from apps.analytics.services import AnalyticsService
        from apps.notifications.models import Notification
        from apps.notifications.services import NotificationService

        url = f"/eaglet/assignments/{module.id}"
        kind = Notification.NotificationType.CONTENT_PUBLISHED
        if not module.nest_id or Notification.objects.filter(notification_type=kind, action_url=url).exists():
            return
        members = NestMembership.objects.filter(
            nest_id=module.nest_id, status="active",
        ).exclude(user_id=module.nest.eagle_id).select_related("user")
        for membership in members:
            NotificationService.create_notification(
                recipient=membership.user, notification_type=kind, title="New course",
                message=f"\"{module.title}\" is ready for you in {module.nest.name}.", action_url=url,
            )
            AnalyticsService.clear_dashboard_cache(str(membership.user_id), membership.user.role)

    @staticmethod
    def readable_modules(user, qs=None):
        """Modules this user may open. Every content endpoint uses this one rule.

        Others' drafts stay private, and nest-only modules stay in the nest.
        """
        qs = ContentModule.objects.all() if qs is None else qs
        if user.is_admin:
            return qs
        own_nests = NestMembership.objects.filter(
            user=user, status__in=("active", "inactive"),
        ).values("nest_id")
        shared = Q(nest__isnull=True) | Q(visibility="all_mentees") | Q(nest_id__in=own_nests)
        readable = Q(is_published=True) & shared
        if user.role == "eagle":
            readable |= Q(created_by=user) | Q(nest__eagle=user)
        return qs.filter(readable)

    @staticmethod
    def get_readable_module(user, module_id: str) -> ContentModule:
        """One module, or 'not found': don't reveal that a private one exists."""
        module = (
            ContentService.readable_modules(user)
            .select_related("nest", "quiz", *with_photo("created_by"))
            .prefetch_related("items")
            .filter(pk=module_id).first()
        )
        if module is None:
            raise NotFound("Module not found.")
        return module

    @staticmethod
    def get_nest_modules(nest_id: str, user=None, created_by_id: str = None, visibility: str = None):
        """Return modules for a Nest (plus globals) or by creator.

        Args:
            visibility: If provided ('all_mentees' or 'nest_only'), filter by that value.
                        Resource Center passes 'all_mentees'; Learning Center passes 'nest_only'.
                        Eagles/admins fetching by created_by get all visibility values.
        """
        if created_by_id:
            qs = ContentModule.objects.filter(created_by_id=created_by_id)
        elif nest_id:
            qs = ContentModule.objects.filter(
                Q(nest_id=nest_id) | Q(nest__isnull=True)
            ).select_related("created_by", "nest").prefetch_related("items")
        elif visibility == 'all_mentees':
            # Platform-wide fetch: all modules with all_mentees visibility across every nest.
            # Used by the Resource Center to show a global content library.
            qs = ContentModule.objects.all().select_related("created_by", "nest").prefetch_related("items")
        elif user is not None and user.role == "eaglet":
            # Every nest the mentee belongs to, plus the global modules.
            own_nests = NestMembership.objects.filter(user=user, status="active").values("nest_id")
            qs = ContentModule.objects.filter(Q(nest__isnull=True) | Q(nest_id__in=own_nests))
        elif user is not None and user.is_admin:
            # Admins look after every course, whoever made it.
            qs = ContentModule.objects.order_by("-created_at", "id")
        else:
            qs = ContentModule.objects.filter(nest__isnull=True)

        if user is not None:
            qs = ContentService.readable_modules(user, qs)

        if visibility:
            qs = qs.filter(visibility=visibility)

        return qs.select_related("created_by", "nest", "quiz").prefetch_related("items")

    # ------------------------------------------------------------------
    # Content Item CRUD
    # ------------------------------------------------------------------

    @staticmethod
    def _store_item_files(data: dict, content_type: str) -> None:
        """Upload files sent through the API and put their links in ``data``.

        The website uploads straight to storage and only sends links.
        """
        from core.storage import get_pdf_thumbnail, get_video_thumbnail, upload_to_cloudinary, upload_validated

        file = data.pop("file", None)
        thumbnail = data.pop("thumbnail", None)
        if file:
            result = upload_validated(
                file, context="content_item" if content_type == "video" else "content_document",
            )
            data["file_url"] = result.get("secure_url")
            data["file_size"] = result.get("bytes") or 0
            public_id = result.get("public_id")
            if public_id and not thumbnail:
                auto = None
                if content_type == "video":
                    auto = get_video_thumbnail(public_id)
                elif str(file).lower().endswith(".pdf"):
                    auto = get_pdf_thumbnail(public_id)
                data["thumbnail_url"] = auto or data.get("thumbnail_url") or ""
        if thumbnail:
            data["thumbnail_url"] = upload_to_cloudinary(
                thumbnail, file_type="content_images",
            ).get("secure_url")

    @staticmethod
    def _share_thumbnail(item) -> None:
        """A module without a cover takes the picture of its first lesson that has one."""
        module = item.module
        if not module.thumbnail_url and item.thumbnail_url:
            module.thumbnail_url = item.thumbnail_url
            module.save(update_fields=["thumbnail_url"])

    @staticmethod
    def add_content_item(user, module_id: str, data: dict) -> ContentItem:
        """Add a content item to a module (Eagle/Admin)."""
        module = ContentService._editable_module(user, module_id)
        ContentService._store_item_files(data, data["content_type"])
        if not data.get("file_url"):
            raise ValidationError({"file_url": "Add a file or a link for this lesson."})
        if "order" not in data:  # goes last
            last = module.items.aggregate(last=Max("order"))["last"]
            data["order"] = 0 if last is None else last + 1

        item = ContentItem.objects.create(module=module, **data)
        ContentService._share_thumbnail(item)
        logger.info("Content item added: %s to %s", item.title, module.title)
        return item

    @staticmethod
    def _editable_item(user, module_id: str, item_id: str) -> ContentItem:
        module = ContentService._editable_module(user, module_id)
        item = ContentItem.objects.filter(pk=item_id, module=module).first()
        if item is None:
            raise NotFound("Content item not found.")
        item.module = module
        return item

    @staticmethod
    def update_content_item(user, module_id: str, item_id: str, data: dict) -> ContentItem:
        """Update a content item (module owner or admin only)."""
        item = ContentService._editable_item(user, module_id, item_id)
        ContentService._store_item_files(data, data.get("content_type", item.content_type))
        for field, value in data.items():
            setattr(item, field, value)
        if not item.file_url and item.content_type != ContentItem.ContentType.QUIZ:
            raise ValidationError({"file_url": "Add a file or a link for this lesson."})
        item.save()
        ContentService._share_thumbnail(item)
        logger.info("Content item updated: %s", item.title)
        return item

    @staticmethod
    @transaction.atomic
    def delete_content_item(user, module_id: str, item_id: str) -> None:
        """Delete a content item (module owner or admin only)."""
        item = ContentService._editable_item(user, module_id, item_id)
        module, title = item.module, item.title
        item.delete()
        if module.is_published and not module.items.exists():
            module.is_published = False  # nothing left to show
            module.save(update_fields=["is_published"])
        logger.info("Content item deleted: %s from %s", title, module.title)

    @staticmethod
    @transaction.atomic
    def reorder_items(user, module_id: str, item_ids: list) -> None:
        """Put the lessons in the given order. The list must name every lesson once."""
        module = ContentService._editable_module(user, module_id)
        items = {str(item.id): item for item in module.items.select_for_update()}
        if sorted(items) != sorted(str(i) for i in item_ids):
            raise ValidationError({"items": "The lessons have changed. Reload the page and try again."})
        for order, item_id in enumerate(item_ids):
            items[str(item_id)].order = order
        ContentItem.objects.bulk_update(items.values(), ["order"])

    @staticmethod
    def get_module_items(module_id: str):
        """Return content items in a module."""
        return ContentItem.objects.filter(module_id=module_id).order_by("order", "created_at")

    @staticmethod
    def get_item_file(item, download: bool = False) -> dict:
        """A direct link to a lesson's file.

        Files in our own storage get a short-lived signed link: the PDF reader
        cannot follow the redirect of the permanent media link to another site.
        """
        from core import object_storage

        key = object_storage.key_from_media_url(item.file_url)
        if not key or not object_storage.is_configured():
            return {"url": item.file_url}
        ending = key.rsplit(".", 1)[-1] if "." in key.rsplit("/", 1)[-1] else ""
        name = f"{item.title}.{ending}" if ending else item.title
        return {"url": object_storage.presigned_get(key, download_name=name, attachment=download)}

    # ------------------------------------------------------------------
    # Assignment CRUD
    # ------------------------------------------------------------------

    @staticmethod
    def create_assignment(eagle, module_id: str, data: dict) -> Assignment:
        """Create an assignment in a module (Eagle only). Kept for backward compat."""
        try:
            module = ContentModule.objects.select_related("nest__eagle").get(pk=module_id)
        except ContentModule.DoesNotExist:
            raise NotFound("Module not found.")

        if module.nest.eagle_id != eagle.id:
            raise PermissionDenied("Only the Nest owner can create assignments.")

        assignment = Assignment.objects.create(module=module, **data)
        logger.info("Assignment created: %s in %s", assignment.title, module.title)

        # Notify all active nest members
        ContentService._notify_nest_of_assignment(assignment, module.nest, eagle)
        return assignment

    @staticmethod
    @transaction.atomic
    def create_standalone_assignment(eagle, nest_id: str, data: dict, file=None) -> Assignment:
        """Create a nest-wide standalone assignment (Eagle only)."""
        try:
            from apps.nests.models import Nest
            nest = Nest.objects.get(pk=nest_id)
        except Exception:
            raise NotFound("Nest not found.")

        if eagle.role != "admin" and nest.eagle_id != eagle.id:
            raise PermissionDenied("Only the Nest owner can create assignments.")

        file_url = data.pop("file_url", None)
        if file:
            from core.storage import upload_to_cloudinary
            result = upload_to_cloudinary(file, file_type="misc")
            file_url = result.get("secure_url")

        assignment = Assignment.objects.create(
            assignment_type="standalone",
            nest=nest,
            created_by=eagle,
            file_url=file_url or "",
            **data,
        )
        logger.info("Standalone assignment created: %s in nest %s", assignment.title, nest.name)

        # Notify all active nest members
        ContentService._notify_nest_of_assignment(assignment, nest, eagle)
        return assignment

    @staticmethod
    def _notify_nest_of_assignment(assignment: Assignment, nest, eagle) -> None:
        """Bulk-notify all active nest members of a new assignment and bust their dashboard caches."""
        from apps.notifications.models import Notification
        from apps.analytics.services import AnalyticsService

        members = list(
            NestMembership.objects.filter(
                nest=nest, status="active"
            ).select_related("user")
        )

        notifications = [
            Notification(
                recipient=membership.user,
                notification_type=Notification.NotificationType.CONTENT_PUBLISHED,
                title="New Assignment",
                message=f"{eagle.full_name} has posted a new assignment: '{assignment.title}'.",
                action_url="/eaglet/assignments/",
            )
            for membership in members
        ]
        if notifications:
            Notification.objects.bulk_create(notifications)
            # Bust each eaglet's dashboard cache so recent content appears immediately
            for membership in members:
                AnalyticsService.clear_dashboard_cache(
                    str(membership.user.id), membership.user.role
                )
            logger.info(
                "Notified %d members of assignment '%s' in nest '%s'",
                len(notifications), assignment.title, nest.name,
            )


class ProgressService:
    """Handles content progress tracking and assignment submissions."""

    # ------------------------------------------------------------------
    # Content Progress
    # ------------------------------------------------------------------

    @staticmethod
    @transaction.atomic
    def update_progress(
        user, content_item_id: str, progress_percentage: float,
        watch_duration_seconds: int = 0,
    ) -> ContentProgress:
        """Update a user's progress on a content item."""
        try:
            item = ContentItem.objects.select_related("module__nest").get(
                pk=content_item_id
            )
        except ContentItem.DoesNotExist:
            raise NotFound("Content item not found.")

        # Whoever may open the module may record progress on it.
        if not ContentService.readable_modules(user).filter(pk=item.module_id).exists():
            raise PermissionDenied("You don't have access to this content.")

        progress, created = ContentProgress.objects.get_or_create(
            user=user, content_item=item,
            defaults={"started_at": timezone.now()},
        )

        # Serialize access by locking the row for this transaction
        progress = ContentProgress.objects.select_for_update().get(id=progress.id)

        # Progress can only increase — keep this guard; it's not fraud
        # prevention, just sane state-machine hygiene.
        if progress.status == "completed":
            return progress

        progress.progress_percentage = max(
            progress.progress_percentage, min(progress_percentage, 100.0)
        )
        progress.watch_duration_seconds = max(
            progress.watch_duration_seconds, watch_duration_seconds
        )

        # NOTE: the 50%-of-duration video watch-time fraud check was removed
        # at user request. Trust the client signal; auto-award still requires
        # the explicit Mark-as-Complete click or `ended` event.

        if progress.progress_percentage >= 100.0 and progress.status != "completed":
            progress.status = ContentProgress.Status.COMPLETED
            progress.completed_at = timezone.now()
            # Points awarded via post_save signal in apps.points.signals
        elif progress.progress_percentage > 0 and progress.status != "completed":
            progress.status = ContentProgress.Status.IN_PROGRESS
            if not progress.started_at:
                progress.started_at = timezone.now()

        progress.save()
        return progress

    @staticmethod
    def get_user_progress(user, nest_id: str = None):
        """Get a user's content progress, optionally filtered by nest."""
        qs = ContentProgress.objects.filter(
            user=user, content_item__module__deleted_at__isnull=True,
        ).select_related("content_item__module__nest")
        if nest_id:
            qs = qs.filter(content_item__module__nest_id=nest_id)
        return qs

    @staticmethod
    def get_user_progress_summary(user):
        """Dashboard summary: total, in-progress, completed counts scoped to user's Nests."""
        from .models import ContentItem, Assignment, ContentModule, AssignmentSubmission
        
        # Get nests the user is a member of
        nest_ids = NestMembership.objects.filter(
            user=user, status="active"
        ).values_list("nest_id", flat=True)
        
        # Base querysets scoped to user's nests + global
        visible_modules = ContentModule.objects.filter(
            Q(nest_id__in=nest_ids) | Q(nest__isnull=True),
            is_published=True
        )
        visible_items = ContentItem.objects.filter(module__in=visible_modules)
        visible_assignments = Assignment.objects.filter(module__in=visible_modules)
        
        qs = ContentProgress.objects.filter(user=user, content_item__in=visible_items)
        
        # Breakdown calculations
        total_videos = visible_items.filter(content_type="video").count()
        completed_videos = qs.filter(status="completed", content_item__content_type="video").count()
        
        total_assignments = visible_assignments.count()
        
        # FIX: Only distinct assignments with at least one submission
        completed_assignment_ids = set(AssignmentSubmission.objects.filter(
            user=user, assignment__in=visible_assignments
        ).values_list("assignment_id", flat=True).distinct())
        
        completed_assignments = len(completed_assignment_ids)

        total_modules = visible_modules.count()

        # ── Modules-completed in a single pass (audit perf hotspot fix) ──
        # Previous version called ProgressService.get_module_completion_percentage
        # once per module + queried module.assignments per iteration, producing
        # an N+1 of ~4 queries per module. New version pre-aggregates everything
        # with three queries total, regardless of module count.
        from django.db.models import Count

        module_ids = list(visible_modules.values_list("id", flat=True))

        # Required-item counts per module
        required_per_module = dict(
            ContentItem.objects
            .filter(module_id__in=module_ids, is_required=True)
            .values_list("module_id")
            .annotate(c=Count("id"))
            .values_list("module_id", "c")
        )

        # User's completed-required counts per module
        completed_per_module = dict(
            ContentProgress.objects
            .filter(
                user=user,
                content_item__module_id__in=module_ids,
                content_item__is_required=True,
                status="completed",
            )
            .values_list("content_item__module_id")
            .annotate(c=Count("id"))
            .values_list("content_item__module_id", "c")
        )

        # Assignments grouped by module — we only need the set per module
        # to test against `completed_assignment_ids`.
        assignments_by_module = {}
        for asg_id, mod_id in (
            Assignment.objects
            .filter(module_id__in=module_ids)
            .values_list("id", "module_id")
        ):
            assignments_by_module.setdefault(mod_id, set()).add(asg_id)

        modules_completed = 0
        for mod_id in module_ids:
            required = required_per_module.get(mod_id, 0)
            completed = completed_per_module.get(mod_id, 0)
            # 100% item completion (or no required items at all)
            item_done = required == 0 or completed >= required
            if not item_done:
                continue
            module_asg_ids = assignments_by_module.get(mod_id, set())
            if module_asg_ids:
                if module_asg_ids & completed_assignment_ids:
                    modules_completed += 1
            else:
                modules_completed += 1

        # Averaged over every visible item: a plain Avg() would skip the items
        # nobody started and show 100% after the first finished one.
        total_items = visible_items.count()
        progress_sum = qs.aggregate(total=Sum("progress_percentage"))["total"] or 0
        avg_prog = progress_sum / total_items if total_items else 0

        return {
            "total_items": total_items,
            "completed": qs.filter(status="completed").count(),
            "in_progress": qs.filter(status="in_progress").count(),
            "average_progress": avg_prog,
            "overall_progress": avg_prog,
            "modules_completed": modules_completed,
            "total_modules": total_modules,
            "breakdown": {
                "videos": {"completed": completed_videos, "total": total_videos},
                "assignments": {"completed": completed_assignments, "total": total_assignments},
            }
        }


    @staticmethod
    def get_module_completion_percentage(user, module_id: str) -> float:
        """Calculate user's overall completion percentage for a module."""
        required_items = ContentItem.objects.filter(
            module_id=module_id, is_required=True
        ).count()

        if required_items == 0:
            return 100.0

        completed = ContentProgress.objects.filter(
            user=user,
            content_item__module_id=module_id,
            content_item__is_required=True,
            status="completed",
        ).count()

        return round((completed / required_items) * 100, 1)

    @staticmethod
    def check_resource_gate(user, module) -> bool:
        """
        Returns True if the user has ≥50% progress on ALL required items in
        the module. Used to gate quiz access.
        """
        required_items = module.items.filter(is_required=True)
        if not required_items.exists():
            return True
        completed_count = ContentProgress.objects.filter(
            user=user,
            content_item__in=required_items,
            progress_percentage__gte=50,
        ).count()
        return completed_count >= required_items.count()

    @staticmethod
    def check_module_completion(user, module) -> bool:
        """
        Awards module_complete points if ALL required items are completed
        AND the module quiz (if any) has been passed. Idempotent via source_id.
        """
        if (
            not ProgressService.check_resource_gate(user, module)
            or ProgressService.get_module_completion_percentage(user, module.id) < 100.0
        ):
            return False

        # If a quiz exists, it must have been passed
        if hasattr(module, "quiz"):
            passed = module.quiz.attempts.filter(user=user, passed=True).exists()
            if not passed:
                return False

        from apps.points.services import PointService
        PointService.award_points(
            user=user,
            activity_type="module_complete",
            source_id=str(module.id),
            nest=module.nest,
            description=f"Module completed: {module.title}",
            override_points=module.points_value or None,
        )
        return True

    @staticmethod
    def get_bulk_module_progress(user, module_ids: list) -> dict:
        """
        Calculate progress for multiple modules in one batch.
        Returns a mapping of module_id -> {progress_percentage, status}
        """
        if not module_ids:
            return {}

        # Normalise to strings so dict/set lookups match DRF-serialised UUIDs.
        # Django ORM .values()/.values_list() returns uuid.UUID objects which are
        # NOT equal to str UUIDs, causing silent cache misses on every lookup.
        module_ids = [str(mid) for mid in module_ids]

        # 1. Get required item counts per module
        required_counts = ContentItem.objects.filter(
            module_id__in=module_ids, is_required=True
        ).values("module_id").annotate(total=Count("id"))

        required_map = {str(item["module_id"]): item["total"] for item in required_counts}

        # 2. Get completed item counts per module for this user
        completed_counts = ContentProgress.objects.filter(
            user=user,
            content_item__module_id__in=module_ids,
            content_item__is_required=True,
            status="completed"
        ).values("content_item__module_id").annotate(total=Count("id"))

        completed_map = {str(item["content_item__module_id"]): item["total"] for item in completed_counts}

        # 3. Get assignment completion info (for modules with assignments)
        any_submission_ids = {
            str(mid) for mid in AssignmentSubmission.objects.filter(
                user=user, assignment__module_id__in=module_ids
            ).values_list("assignment__module_id", flat=True).distinct()
        }

        # 4. Check for any progress records (to distinguish not_started vs in_progress)
        any_progress_ids = {
            str(mid) for mid in ContentProgress.objects.filter(
                user=user, content_item__module_id__in=module_ids
            ).values_list("content_item__module_id", flat=True).distinct()
        }

        # 5. Pre-batch assignment existence check to avoid N+1 queries
        modules_with_assignments = {
            str(mid) for mid in Assignment.objects.filter(module_id__in=module_ids)
            .values_list("module_id", flat=True).distinct()
        }

        # 6. Pre-batch quiz existence and passing-attempt checks
        modules_with_quiz = {
            str(mid) for mid in ModuleAssignment.objects.filter(module_id__in=module_ids)
            .values_list("module_id", flat=True).distinct()
        }
        modules_with_passing_quiz = {
            str(mid) for mid in ModuleAssignmentAttempt.objects.filter(
                assignment__module_id__in=module_ids,
                user=user,
                passed=True,
            ).values_list("assignment__module_id", flat=True).distinct()
        }

        # 7. Lessons finished, and required lessons at least halfway (opens the quiz)
        counts = {
            str(row["content_item__module_id"]): row
            for row in ContentProgress.objects.filter(
                user=user, content_item__module_id__in=module_ids,
            ).values("content_item__module_id").annotate(
                done=Count("id", filter=Q(status="completed")),
                halfway=Count("id", filter=Q(content_item__is_required=True, progress_percentage__gte=50)),
            )
        }

        results = {}
        for mid in module_ids:
            total_req = required_map.get(mid, 0)
            has_assignment = mid in modules_with_assignments
            is_submitted = mid in any_submission_ids
            has_quiz = mid in modules_with_quiz
            quiz_passed = mid in modules_with_passing_quiz

            # Calculate item-based percentage
            if total_req == 0:
                # No required content items — completion depends on quiz or assignment.
                if has_quiz:
                    percentage = 100.0 if quiz_passed else 0.0
                elif has_assignment:
                    percentage = 100.0 if is_submitted else 0.0
                else:
                    percentage = 0.0
            else:
                done = completed_map.get(mid, 0)
                percentage = round((done / total_req) * 100, 1)

            # Determine status — module is only "completed" when content is done
            # AND any required quiz has been passed AND any required assignment submitted.
            status = "not_started"

            if percentage >= 100.0:
                if has_quiz and not quiz_passed:
                    status = "in_progress"
                    percentage = 99.0
                elif has_assignment and not is_submitted:
                    status = "in_progress"
                    percentage = 99.0
                else:
                    status = "completed"
            elif percentage > 0 or is_submitted or quiz_passed or mid in any_progress_ids:
                status = "in_progress"
                
            results[mid] = {
                "progress_percentage": percentage,
                "status": status,
                "lessons_done": counts.get(mid, {}).get("done", 0),
                "quiz_open": counts.get(mid, {}).get("halfway", 0) >= total_req,
            }
            
        return results


    # ------------------------------------------------------------------
    # Assignment Submission
    # ------------------------------------------------------------------

    @staticmethod
    def submissions_left(user, assignment) -> int:
        """Work sent back for revision does not use up an attempt."""
        used = (
            AssignmentSubmission.objects
            .filter(assignment=assignment, user=user)
            .exclude(status=AssignmentSubmission.Status.RETURNED)
            .count()
        )
        return max(assignment.max_submissions - used, 0)

    @staticmethod
    @transaction.atomic
    def submit_assignment(user, assignment_id: str, data: dict) -> AssignmentSubmission:
        """Submit work for an assignment."""
        try:
            assignment = Assignment.objects.select_related(
                "nest", "module__nest"
            ).get(pk=assignment_id)
        except Assignment.DoesNotExist:
            raise NotFound("Assignment not found.")

        # Standalone assignments use assignment.nest; legacy module-based use module.nest
        assignment_nest = assignment.nest or (
            assignment.module.nest if assignment.module else None
        )
        if not assignment_nest:
            raise ValidationError({"assignment": "This assignment is not associated with a nest."})

        # Verify membership
        if not NestMembership.objects.filter(
            nest=assignment_nest, user=user, status="active"
        ).exists():
            raise PermissionDenied("You must be a Nest member to submit assignments.")

        # Check submission limit
        if ProgressService.submissions_left(user, assignment) <= 0:
            raise ValidationError(
                {"assignment": f"Maximum of {assignment.max_submissions} submissions allowed."}
            )

        # Check due date
        if assignment.due_date and timezone.now() > assignment.due_date:
            raise ValidationError({"assignment": "This assignment is past due."})

        submission = AssignmentSubmission.objects.create(
            assignment=assignment, user=user, **data
        )
        logger.info("Assignment submitted: %s by %s", assignment.title, user.email)
        return submission

    @staticmethod
    def grade_submission(
        eagle, submission_id: str, grade: str, feedback: str, assignment_id: str = None
    ) -> AssignmentSubmission:
        """Grade an assignment submission (Eagle only)."""
        try:
            submission = AssignmentSubmission.objects.select_related(
                "assignment__nest", "assignment__module__nest"
            ).get(pk=submission_id)
        except AssignmentSubmission.DoesNotExist:
            raise NotFound("Submission not found.")

        # Verify the submission belongs to the assignment in the URL path (H8).
        if assignment_id and str(submission.assignment_id) != str(assignment_id):
            raise NotFound("Submission not found.")

        # Standalone assignments have a direct nest FK; module-linked ones use module.nest
        nest = submission.assignment.nest or (
            submission.assignment.module.nest if submission.assignment.module else None
        )
        if not nest or (nest.eagle_id != eagle.id and eagle.role != "admin"):
            raise PermissionDenied("Only the Nest owner can grade submissions.")

        submission.grade = grade
        submission.feedback = feedback
        returned = grade.strip().lower() == AssignmentSubmission.NEEDS_REVISION.lower()
        submission.status = (
            AssignmentSubmission.Status.RETURNED if returned
            else AssignmentSubmission.Status.GRADED
        )
        submission.graded_by = eagle
        submission.save(update_fields=["grade", "feedback", "status", "graded_by"])

        logger.info("Submission graded: %s", submission_id)

        # Award gamification points to the eaglet whose work was graded
        if submission.user.role == "eaglet" and not returned:
            from apps.points.services import PointService
            award_nest = submission.assignment.nest or (
                submission.assignment.module.nest if submission.assignment.module else None
            )
            PointService.award_points(
                submission.user,
                "assignment_graded",
                source_id=str(submission.id),
                nest=award_nest,
            )

        return submission
    @staticmethod
    def get_mentor_submissions(
        mentor, nest_id: str = None, submission_status: str = None
    ) -> QuerySet:
        """Fetch all submissions for assignments in a mentor's nests.

        Covers both standalone assignments (assignment.nest) and
        module-linked assignments (assignment.module.nest).
        """
        from django.db.models import Q

        qs = AssignmentSubmission.objects.filter(
            Q(assignment__nest__eagle=mentor) |
            Q(assignment__module__nest__eagle=mentor)
        ).select_related(
            "assignment__nest",
            "assignment__module__nest",
            *with_photo("user", "graded_by"),
        ).distinct()

        if nest_id:
            qs = qs.filter(
                Q(assignment__nest_id=nest_id) |
                Q(assignment__module__nest_id=nest_id)
            )

        if submission_status:
            qs = qs.filter(status=submission_status)

        return qs


class ModuleQuizService:
    """Handles MCQ + descriptive quiz creation and attempt grading."""

    @staticmethod
    @transaction.atomic
    def create_quiz(module, validated_data: dict, questions_data: list) -> ModuleAssignment:
        """Eagle creates (or replaces) the quiz for a module."""
        quiz, _ = ModuleAssignment.objects.update_or_create(
            module=module,
            defaults={
                "title": validated_data["title"],
                "pass_score": validated_data.get("pass_score", 60),
                "max_attempts": validated_data.get("max_attempts", 3),
                "points_value": validated_data.get("points_value", 50),
            },
        )
        quiz.questions.all().delete()
        for i, q in enumerate(questions_data):
            ModuleQuestion.objects.create(assignment=quiz, order=i, **q)
        logger.info("Quiz created/updated: %s for module %s", quiz.title, module.title)
        return quiz

    @staticmethod
    def get_quiz_for_eagle(module_id: str) -> ModuleAssignment:
        """Returns the quiz with correct answers (Eagle view)."""
        try:
            return ModuleAssignment.objects.prefetch_related("questions").get(
                module_id=module_id
            )
        except ModuleAssignment.DoesNotExist:
            raise NotFound("This module has no quiz yet.")

    @staticmethod
    def get_quiz_for_eaglet(module_id: str, user) -> tuple:
        """Returns (quiz, attempts_used). Strips correct_option from questions."""
        try:
            quiz = ModuleAssignment.objects.prefetch_related("questions").get(
                module_id=module_id
            )
        except ModuleAssignment.DoesNotExist:
            raise NotFound("This module has no quiz.")
        attempts_used = quiz.attempts.filter(user=user).count()
        return quiz, attempts_used

    @staticmethod
    @transaction.atomic
    def submit_attempt(quiz_id: int, user, answers: dict) -> dict:
        """
        Auto-grades MCQ questions, records descriptive answers.
        Returns {score, passed, attempt_number, correct_count, total_mcq}.
        Raises ValidationError if max_attempts exceeded or resource gate not cleared.
        """
        try:
            quiz = (
                ModuleAssignment.objects
                .prefetch_related("questions")
                .select_related("module")
                .select_for_update()
                .get(id=quiz_id)
            )
        except ModuleAssignment.DoesNotExist:
            raise NotFound("Quiz not found.")

        if not ProgressService.check_resource_gate(user, quiz.module):
            raise ValidationError(
                "Complete at least 50% of all required resources before taking the quiz."
            )

        attempt_count = quiz.attempts.filter(user=user).count()
        if attempt_count >= quiz.max_attempts:
            raise ValidationError(
                f"Maximum {quiz.max_attempts} attempts reached."
            )

        all_questions = list(quiz.questions.all())
        mcq_questions = [q for q in all_questions if q.question_type == "mcq"]
        correct = sum(
            1
            for q in mcq_questions
            if str(q.id) in answers and answers[str(q.id)] == q.correct_option
        )
        score = int((correct / len(mcq_questions)) * 100) if mcq_questions else 100
        passed = score >= quiz.pass_score

        attempt = ModuleAssignmentAttempt.objects.create(
            assignment=quiz,
            user=user,
            answers=answers,
            score=score,
            passed=passed,
            attempt_number=attempt_count + 1,
            completed_at=timezone.now(),
        )

        if passed:
            from apps.points.services import PointService
            if quiz.points_value and user.role == "eaglet":
                PointService.award_points(
                    user=user, activity_type="quiz_passed", source_id=str(quiz.module_id),
                    nest=quiz.module.nest, description=f"Quiz passed: {quiz.title}",
                    override_points=quiz.points_value,
                )
            ProgressService.check_module_completion(user, quiz.module)

        logger.info(
            "Quiz attempt: user=%s quiz=%s attempt=#%d score=%d passed=%s",
            user.email, quiz_id, attempt.attempt_number, score, passed,
        )

        return {
            "score": score,
            "passed": passed,
            "attempt_number": attempt.attempt_number,
            "correct_count": correct,
            "total_mcq": len(mcq_questions),
            "attempts_remaining": quiz.max_attempts - attempt.attempt_number,
        }
