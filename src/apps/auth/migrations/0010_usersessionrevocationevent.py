"""创建用户会话撤销事件表 UserSessionRevocationEvent。"""
import uuid

from django.db import migrations, models
import django.utils.timezone


class Migration(migrations.Migration):
    """创建 user_session_revocation_events 表（幂等记录会话撤销）。"""

    dependencies = [
        ("app_auth", "0009_restore_password_reset_recovery"),
    ]

    operations = [
        migrations.CreateModel(
            name="UserSessionRevocationEvent",
            fields=[
                (
                    "event_id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                        verbose_name="事件ID",
                    ),
                ),
                ("user_id", models.PositiveBigIntegerField(db_index=True, verbose_name="用户ID")),
                (
                    "reason",
                    models.CharField(
                        choices=[("logout", "用户退出登录"), ("disable", "用户被禁用")],
                        max_length=16,
                        verbose_name="撤销原因",
                    ),
                ),
                ("idempotency_key", models.CharField(max_length=160, unique=True, verbose_name="幂等键")),
                ("occurred_at", models.DateTimeField(default=django.utils.timezone.now, verbose_name="发生时间")),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("pending", "等待投递"),
                            ("delivering", "正在投递"),
                            ("delivered", "投递完成"),
                        ],
                        db_index=True,
                        default="pending",
                        max_length=16,
                        verbose_name="投递状态",
                    ),
                ),
                ("attempt_count", models.PositiveIntegerField(default=0, verbose_name="投递次数")),
                (
                    "next_attempt_at",
                    models.DateTimeField(
                        db_index=True,
                        default=django.utils.timezone.now,
                        verbose_name="下次投递时间",
                    ),
                ),
                ("lease_expires_at", models.DateTimeField(blank=True, null=True, verbose_name="投递租约到期时间")),
                ("delivered_at", models.DateTimeField(blank=True, null=True, verbose_name="投递完成时间")),
                ("last_error_code", models.CharField(blank=True, default="", max_length=64, verbose_name="最后错误码")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("updated_at", models.DateTimeField(auto_now=True, verbose_name="更新时间")),
            ],
            options={
                "db_table": "auth_user_session_revocation_event",
                "db_table_comment": "用户会话撤销持久事件",
                "indexes": [
                    models.Index(
                        fields=["status", "next_attempt_at"],
                        name="usr_revoke_due_idx",
                    ),
                ],
            },
        ),
    ]
