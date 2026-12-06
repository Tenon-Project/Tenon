"""清理历史上重复累积的集群任务周期行，只保留每个任务最新一行。"""
from __future__ import annotations

from django.db import migrations
from django.db.models import Max


def dedupe_task_cycles(apps, schema_editor) -> None:
    """每个任务只保留 id 最大的周期配置。"""
    cycle_model = apps.get_model("group_task", "GroupTask_Cycle")
    keep_ids = list(
        cycle_model.objects.values("group_task_id").annotate(max_id=Max("id")).values_list(
            "max_id", flat=True
        )
    )
    if keep_ids:
        cycle_model.objects.exclude(id__in=keep_ids).delete()
    else:
        cycle_model.objects.all().delete()


class Migration(migrations.Migration):
    """周期配置去重。"""

    dependencies = [
        ("group_task", "0011_grouptask_schedule_version_suspend_reason"),
    ]

    operations = [
        migrations.RunPython(dedupe_task_cycles, migrations.RunPython.noop),
    ]
