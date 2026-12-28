"""Evaluator: count distinct ContentModules whose every item is completed."""

from .base import BaseEvaluator


class ModulesCompletedEvaluator(BaseEvaluator):
    rule_type = "modules_completed"

    def progress(self, enrollment, snapshot_rule):
        from apps.content.models import ContentItem, ContentProgress

        target = snapshot_rule.get("target", 0)
        config = snapshot_rule.get("config") or {}
        scoped_module_ids = config.get("module_ids")

        completed_progress = ContentProgress.objects.filter(
            user=enrollment.mentee,
            status=ContentProgress.Status.COMPLETED,
        )
        if scoped_module_ids:
            completed_progress = completed_progress.filter(
                content_item__module_id__in=scoped_module_ids,
            )

        completed_item_ids = set(
            completed_progress.values_list("content_item_id", flat=True)
        )

        completed_items: dict = {}
        for module_id, item_id in ContentItem.objects.filter(
            id__in=completed_item_ids,
        ).values_list("module_id", "id"):
            completed_items.setdefault(module_id, set()).add(item_id)

        # Only modules with a finished item can be complete, so two queries
        # cover them all however many modules exist.
        all_items: dict = {}
        for module_id, item_id in ContentItem.objects.filter(
            module_id__in=completed_items,
        ).values_list("module_id", "id"):
            all_items.setdefault(module_id, set()).add(item_id)

        completed_modules = sum(
            items <= completed_items[module_id] for module_id, items in all_items.items()
        )

        return self._result(completed_modules, target)
