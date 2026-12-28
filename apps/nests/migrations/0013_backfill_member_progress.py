"""progress_percentage was never written; fill it in for existing members."""

from django.db import migrations
from django.db.models import Count


def backfill(apps, schema_editor):
    Membership = apps.get_model("nests", "NestMembership")
    Item = apps.get_model("content", "ContentItem")
    Progress = apps.get_model("content", "ContentProgress")

    totals = dict(
        Item.objects.filter(module__is_published=True, module__nest__isnull=False)
        .order_by().values_list("module__nest_id").annotate(n=Count("id"))
    )
    done = {
        (nest_id, user_id): n
        for nest_id, user_id, n in Progress.objects.filter(
            status="completed",
            content_item__module__is_published=True,
            content_item__module__nest__isnull=False,
        ).order_by().values_list("content_item__module__nest_id", "user_id").annotate(n=Count("id"))
    }
    for pk, nest_id, user_id in Membership.objects.filter(status="active").values_list(
        "pk", "nest_id", "user_id"
    ):
        finished = done.get((nest_id, user_id))
        if finished:
            Membership.objects.filter(pk=pk).update(
                progress_percentage=round(finished / totals[nest_id] * 100, 1)
            )


class Migration(migrations.Migration):

    dependencies = [
        ("nests", "0012_nest_category_nestactivity"),
        ("content", "0012_rename_assignment_nest_type_idx_assignments_nest_id_4cb69e_idx_and_more"),
    ]

    operations = [migrations.RunPython(backfill, migrations.RunPython.noop)]
