from django.db import migrations, models


def backfill_reservation_plans(apps, schema_editor):
    """把历史 pending 且保留释放待处理的系统操作的参与方列表回填为保留计划。"""
    Operation = apps.get_model("node_manager", "NodeSystemOperation")
    for operation in Operation.objects.filter(
        status="pending",
        reservation_release_pending=True,
    ).iterator():
        participants = operation.reservation_participants
        if operation.reservation_plan or not isinstance(participants, list) or not participants:
            continue
        operation.reservation_plan = participants
        operation.save(update_fields=["reservation_plan"])


class Migration(migrations.Migration):
    """为 NodeSystemOperation 增加插件工作负载保留计划字段并回填历史数据。"""

    dependencies = [("node_manager", "0046_nodesystemoperation_reservation_participants")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_plan",
            field=models.JSONField(default=list, verbose_name="插件工作负载保留计划"),
        ),
        migrations.RunPython(backfill_reservation_plans, migrations.RunPython.noop),
    ]
