"""持久化审计 outbox 与唯一物化回执。"""

from django.core.serializers.json import DjangoJSONEncoder
from django.db import migrations, models
from django.utils import timezone


class Migration(migrations.Migration):
    """创建持久化审计 outbox（AuditDelivery）与审计唯一物化回执约束。"""

    dependencies = [("audit", "0012_alter_access_log_user_alter_filechange_log_user")]
    operations = [
        migrations.AddField(
            model_name="audit",
            name="delivery_id",
            field=models.UUIDField(blank=True, editable=False, null=True),
        ),
        migrations.AlterField(
            model_name="audit",
            name="time",
            field=models.DateTimeField("发生时间", default=timezone.now, editable=False, blank=True),
        ),
        migrations.AddConstraint(
            model_name="audit",
            constraint=models.UniqueConstraint(fields=["delivery_id"], condition=models.Q(delivery_id__isnull=False), name="audit_delivery_id_uq"),
        ),
        migrations.CreateModel(
            name="AuditDelivery",
            fields=[
                ("event_id", models.UUIDField(primary_key=True, editable=False, serialize=False)),
                ("occurred_at", models.DateTimeField()),
                ("record", models.JSONField(encoder=DjangoJSONEncoder)),
                ("next_attempt_at", models.DateTimeField(default=timezone.now, db_index=True)),
                ("attempts", models.PositiveIntegerField(default=0)),
            ],
            options={"db_table": "audit_delivery", "indexes": [
                models.Index(fields=["next_attempt_at", "occurred_at"], name="audit_delivery_due_idx"),
            ]},
        ),
    ]
