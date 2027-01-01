"""通用业务日志多后端存储主库模型（对应 dictionary.md / ddl.md 宿主 9 张表）。

所有模型显式指定 ``db_table``、约束与索引，兼容 SQLite、PostgreSQL 与 OceanBase MySQL 模式。
使用 UUID 主键配合逻辑复合唯一约束，避免依赖跨方言不一致的复合主键行为。
"""
from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Q


class LogBackendProfile(models.Model):
    """日志存储后端配置档案（凭证仅存受管引用，不存明文密钥）。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    driver = models.CharField(max_length=20)
    endpoint = models.CharField(max_length=512, null=True, blank=True)
    database_name = models.CharField(max_length=128, null=True, blank=True)
    tenant_ref = models.CharField(max_length=128, null=True, blank=True)
    credential_ref = models.CharField(max_length=256, null=True, blank=True)
    tls_profile = models.CharField(max_length=128, null=True, blank=True)
    revision = models.BigIntegerField(default=0)
    enabled = models.IntegerField(default=1)

    class Meta:
        db_table = "log_backend_profile"
        constraints = [
            models.CheckConstraint(
                condition=Q(driver__in=("django", "clickhouse", "victorialogs")),
                name="ck_log_profile_driver",
            ),
            models.CheckConstraint(
                condition=Q(enabled__in=(0, 1)),
                name="ck_log_profile_enabled",
            ),
        ]


class LogMigration(models.Model):
    """手动历史迁移任务（源端只读，仅 completed / cancelled 释放切换锁）。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    source_ref = models.CharField(max_length=128)
    target_epoch = models.BigIntegerField()
    filter_snapshot = models.JSONField(default=dict)
    state = models.CharField(max_length=24)
    version = models.BigIntegerField(default=1)
    requested_by = models.CharField(max_length=96)
    idempotency_key = models.CharField(max_length=128)
    request_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField()
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "log_migration"
        constraints = [
            models.UniqueConstraint(
                fields=["requested_by", "idempotency_key"],
                name="uq_log_migration_req_idem",
            ),
            models.CheckConstraint(
                condition=Q(
                    state__in=(
                        "queued",
                        "running",
                        "verifying",
                        "pausing",
                        "paused",
                        "failed",
                        "cancelling",
                        "completed",
                        "cancelled",
                    )
                ),
                name="ck_log_migration_state",
            ),
        ]
        indexes = [
            models.Index(fields=["state", "created_at"], name="ix_log_migration_0"),
        ]


class LogRouting(models.Model):
    """全局单行日志路由配置（id 固定为 1）。"""

    id = models.IntegerField(primary_key=True, default=1)
    profile = models.ForeignKey(
        LogBackendProfile,
        on_delete=models.PROTECT,
        db_column="profile_id",
        related_name="routings",
    )
    epoch = models.BigIntegerField(default=1)
    state = models.CharField(max_length=24, default="normal")
    active_migration = models.ForeignKey(
        LogMigration,
        on_delete=models.PROTECT,
        db_column="active_migration_id",
        null=True,
        blank=True,
        related_name="active_routings",
    )
    updated_by = models.CharField(max_length=96, default="system")
    updated_at = models.DateTimeField()

    class Meta:
        db_table = "log_routing"
        constraints = [
            models.CheckConstraint(condition=Q(id=1), name="ck_log_routing_singleton"),
            models.CheckConstraint(condition=Q(epoch__gt=0), name="ck_log_routing_epoch_pos"),
            models.CheckConstraint(
                condition=Q(state__in=("normal", "degraded", "recovering")),
                name="ck_log_routing_state",
            ),
        ]


class LogDelivery(models.Model):
    """故障降级暂存及异步补写队列元数据。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.CharField(max_length=96)
    scope_id = models.CharField(max_length=128)
    kind = models.CharField(max_length=96)
    event_id = models.UUIDField()
    occurred_at = models.DateTimeField()
    accepted_at = models.DateTimeField(null=True)
    actor_ref = models.CharField(max_length=96, null=True, blank=True)
    resource_type = models.CharField(max_length=64)
    resource_id = models.CharField(max_length=128)
    execution_id = models.CharField(max_length=128, null=True, blank=True)
    stream = models.CharField(max_length=16, null=True, blank=True)
    seq = models.BigIntegerField(null=True, blank=True)
    digest = models.CharField(max_length=64)
    target_epoch = models.BigIntegerField()
    reason = models.CharField(max_length=32)
    state = models.CharField(max_length=24, default="pending")
    attempts = models.IntegerField(default=0)
    next_retry_at = models.DateTimeField()
    lease_id = models.UUIDField(null=True, blank=True)
    lease_until = models.DateTimeField(null=True, blank=True)
    last_error_code = models.CharField(max_length=64, null=True, blank=True)

    class Meta:
        db_table = "log_delivery"
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "scope_id", "event_id"],
                name="uq_log_delivery_identity",
            ),
            models.CheckConstraint(condition=Q(attempts__gte=0), name="ck_log_delivery_attempts"),
            models.CheckConstraint(
                condition=Q(state__in=("pending", "leased", "quarantined")),
                name="ck_log_delivery_state",
            ),
        ]
        indexes = [
            models.Index(fields=["state", "next_retry_at", "id"], name="ix_log_delivery_0"),
            models.Index(
                fields=["owner", "scope_id", "kind", "occurred_at", "event_id"],
                name="ix_log_delivery_1",
            ),
            models.Index(fields=["state", "lease_until"], name="ix_log_delivery_2"),
            models.Index(
                fields=["owner", "scope_id", "execution_id", "seq", "event_id"],
                name="ix_log_delivery_exec_seq",
            ),
        ]


class LogPendingPayload(models.Model):
    """暂存事件完整载荷（与 LogDelivery 同事务写入，补写确认后一并清理）。"""

    delivery = models.OneToOneField(
        LogDelivery,
        primary_key=True,
        on_delete=models.CASCADE,
        db_column="delivery_id",
        related_name="pending_payload",
    )
    payload = models.BinaryField()
    byte_len = models.BigIntegerField()

    class Meta:
        db_table = "log_pending_payload"
        constraints = [
            models.CheckConstraint(condition=Q(byte_len__gte=0), name="ck_log_pending_byte_len"),
        ]


class DjangoLogBlock(models.Model):
    """Django DB 适配器正式正文压缩块。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    codec = models.CharField(max_length=16, default="raw")
    original_len = models.BigIntegerField()
    payload = models.BinaryField()
    checksum = models.CharField(max_length=64)

    class Meta:
        db_table = "django_log_block"
        constraints = [
            models.CheckConstraint(condition=Q(original_len__gte=0), name="ck_django_log_block_len"),
            models.CheckConstraint(condition=Q(codec__in=("raw", "zstd")), name="ck_django_log_block_codec"),
        ]


class DjangoLogRecord(models.Model):
    """Django DB 适配器正式检索索引记录（正文与检索字段分离）。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.CharField(max_length=96)
    scope_id = models.CharField(max_length=128)
    kind = models.CharField(max_length=96)
    event_id = models.UUIDField()
    occurred_at = models.DateTimeField()
    resource_type = models.CharField(max_length=64)
    resource_id = models.CharField(max_length=128)
    execution_id = models.CharField(max_length=128, null=True, blank=True)
    stream = models.CharField(max_length=16, null=True, blank=True)
    seq = models.BigIntegerField(null=True, blank=True)
    digest = models.CharField(max_length=64)
    schema_version = models.IntegerField(default=1)
    accepted_at = models.DateTimeField()
    actor_ref = models.CharField(max_length=96, null=True, blank=True)
    record_type = models.CharField(max_length=16, default="event")
    attrs = models.JSONField(default=dict)
    block = models.ForeignKey(
        DjangoLogBlock,
        on_delete=models.PROTECT,
        db_column="block_id",
        null=True,
        blank=True,
        related_name="records",
    )
    block_start = models.BigIntegerField(default=0)
    byte_len = models.BigIntegerField(default=0)
    source_offset = models.BigIntegerField(null=True, blank=True)
    stored_offset = models.BigIntegerField(null=True, blank=True)

    class Meta:
        db_table = "django_log_record"
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "scope_id", "event_id"],
                name="uq_django_log_record_identity",
            ),
            models.CheckConstraint(condition=Q(block_start__gte=0), name="ck_django_log_rec_start"),
            models.CheckConstraint(condition=Q(byte_len__gte=0), name="ck_django_log_rec_len"),
            models.CheckConstraint(
                condition=Q(block__isnull=False) | Q(byte_len=0),
                name="ck_django_log_rec_block_or_empty",
            ),
            models.CheckConstraint(
                condition=Q(record_type__in=("event", "fragment", "gap", "end")),
                name="ck_django_log_rec_type",
            ),
        ]
        indexes = [
            models.Index(
                fields=["owner", "scope_id", "kind", "occurred_at", "event_id"],
                name="ix_django_log_record_0",
            ),
            models.Index(
                fields=["owner", "scope_id", "execution_id", "seq"],
                name="ix_django_log_record_1",
            ),
            models.Index(
                fields=["owner", "scope_id", "occurred_at", "event_id"],
                name="ix_django_log_record_scope_ts",
            ),
        ]


class LogDeletionRule(models.Model):
    """跨后端全局逻辑删除规则（严格防止迁移/重放/切回旧后端恢复已删日志）。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.CharField(max_length=96)
    scope_id = models.CharField(max_length=128)
    kind = models.CharField(max_length=96)
    selector_type = models.CharField(max_length=16)
    resource_ref = models.CharField(max_length=256, null=True, blank=True)
    event_id = models.UUIDField(null=True, blank=True)
    cutoff_at = models.DateTimeField(null=True, blank=True)
    effective_at = models.DateTimeField()
    revision = models.BigIntegerField()
    created_by = models.CharField(max_length=96)

    class Meta:
        db_table = "log_deletion_rule"
        constraints = [
            models.CheckConstraint(
                condition=(
                    Q(selector_type="time", cutoff_at__isnull=False, event_id__isnull=True, resource_ref__isnull=True)
                    | Q(selector_type="resource", resource_ref__isnull=False, event_id__isnull=True, cutoff_at__isnull=True)
                    | Q(selector_type="resource_time", resource_ref__isnull=False, cutoff_at__isnull=False, event_id__isnull=True)
                    | Q(selector_type="event", event_id__isnull=False, cutoff_at__isnull=True, resource_ref__isnull=True)
                ),
                name="ck_log_deletion_selector_combo",
            ),
        ]
        indexes = [
            models.Index(fields=["owner", "scope_id", "kind", "revision"], name="ix_log_deletion_rule_0"),
        ]


class LogMigrationPart(models.Model):
    """迁移分片检查点与摘要核验进度。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    job = models.ForeignKey(
        LogMigration,
        on_delete=models.CASCADE,
        db_column="job_id",
        related_name="parts",
    )
    part_no = models.IntegerField()
    cursor_json = models.JSONField(null=True, blank=True)
    high_watermark = models.JSONField(default=dict)
    copied = models.BigIntegerField(default=0)
    duplicates = models.BigIntegerField(default=0)
    excluded = models.BigIntegerField(default=0)
    failed = models.BigIntegerField(default=0)
    source_digest = models.CharField(max_length=64, null=True, blank=True)
    target_digest = models.CharField(max_length=64, null=True, blank=True)
    lease_id = models.UUIDField(null=True, blank=True)
    lease_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "log_migration_part"
        constraints = [
            models.UniqueConstraint(fields=["job", "part_no"], name="uq_log_migration_part_job_no"),
            models.CheckConstraint(condition=Q(part_no__gte=0), name="ck_log_migration_part_no"),
        ]
        indexes = [
            models.Index(fields=["lease_until"], name="ix_log_migration_part_0"),
        ]
