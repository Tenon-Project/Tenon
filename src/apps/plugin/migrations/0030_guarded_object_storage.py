"""创建受保护对象存储模型：所有者配额、预约与审计。"""
from django.db import migrations, models
import django.db.models.deletion
import django.utils.timezone


class Migration(migrations.Migration):
    """创建 GuardedStorageOwnerQuota / GuardedStorageReservation / GuardedStorageAudit 表。"""

    dependencies = [
        ("plugin", "0029_pluginpermissiondefinition_default_resource_roles_and_more")
    ]
    operations = [
        migrations.CreateModel(
            name="GuardedStorageOwnerQuota",
            fields=[
                (
                    "owner",
                    models.CharField(max_length=100, primary_key=True, serialize=False),
                ),
                ("used_bytes", models.BigIntegerField(default=0)),
                ("key_count", models.BigIntegerField(default=0)),
            ],
            options={"db_table": "plugin_guarded_storage_owner_quota"},
        ),
        migrations.CreateModel(
            name="GuardedStorageReservation",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("key", models.CharField(max_length=620)),
                ("digest", models.CharField(max_length=64)),
                ("size", models.BigIntegerField()),
                ("state", models.CharField(default="reserved", max_length=20)),
                ("charged", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated_at", models.DateTimeField(default=django.utils.timezone.now)),
                (
                    "owner",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        to="plugin.guardedstorageownerquota",
                    ),
                ),
            ],
            options={
                "db_table": "plugin_guarded_storage_reservation",
                "constraints": [
                    models.UniqueConstraint(
                        fields=("owner", "key"), name="guarded_storage_owner_key_unique"
                    )
                ],
            },
        ),
        migrations.CreateModel(
            name="GuardedStorageAudit",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("operation", models.CharField(max_length=20)),
                ("status", models.CharField(max_length=30)),
                (
                    "observed_at",
                    models.DateTimeField(default=django.utils.timezone.now),
                ),
                (
                    "owner",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        to="plugin.guardedstorageownerquota",
                    ),
                ),
                (
                    "reservation",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        to="plugin.guardedstoragereservation",
                    ),
                ),
            ],
            options={"db_table": "plugin_guarded_storage_audit"},
        ),
        # Reversing these durable ownership/fence reservations would reopen
        # historical accounting. Roll back application binaries with schema
        # and guarded bucket retained instead; never reverse-drop the ledger.
        migrations.RunPython(migrations.RunPython.noop, reverse_code=None),
    ]
