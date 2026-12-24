"""Guard 数据模型。

表名与方案保持一致：``guard_*``。所有主键使用 UUID，结构化字段统一使用
``JSONField``；状态迁移只通过 service 层事务完成。
"""
from __future__ import annotations

import uuid
from typing import ClassVar

from django.db import models
from django.utils import timezone


def _uuid() -> uuid.UUID:
    """生成 UUID 主键。"""
    return uuid.uuid4()


class GuardDecisionLog(models.Model):
    """每次预检与提交的决策审计行。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    kind_id = models.CharField(max_length=160, db_index=True)
    actor_kind = models.CharField(max_length=32, default="user")
    actor_user_id = models.IntegerField(null=True, blank=True, db_index=True)
    actor_session_ref = models.CharField(max_length=191, blank=True, default="")
    automation_ref = models.CharField(max_length=191, blank=True, default="")
    scope_kind = models.CharField(max_length=96, blank=True, default="")
    scope_id = models.CharField(max_length=191, blank=True, default="")
    risk = models.IntegerField(default=0)
    outcome = models.CharField(max_length=16, default="pass")
    degraded_from = models.CharField(max_length=16, blank=True, default="")
    grant_id = models.UUIDField(null=True, blank=True)
    payload_hash = models.CharField(max_length=64, db_index=True)
    reason = models.TextField(blank=True, default="")
    summary = models.CharField(max_length=255, blank=True, default="")
    receipt_consumed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        db_table = "guard_decision_log"
        indexes: ClassVar[list[models.Index]] = [
            models.Index(fields=["kind_id", "created_at"], name="guard_dec_kind_created"),
            models.Index(fields=["actor_user_id", "created_at"], name="guard_dec_actor_created"),
        ]


class GuardGrant(models.Model):
    """预授权。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    kind_id = models.CharField(max_length=160, db_index=True)
    scope_kind = models.CharField(max_length=96, blank=True, default="")
    scope_id = models.CharField(max_length=191, blank=True, default="")
    match_fingerprint = models.CharField(max_length=64, blank=True, default="")
    grantee_user_id = models.IntegerField(null=True, blank=True)
    grantee_automation_ref = models.CharField(max_length=191, blank=True, default="")
    lifetime = models.CharField(max_length=16, default="once")
    session_ref = models.CharField(max_length=191, blank=True, default="")
    expires_at = models.DateTimeField(null=True, blank=True)
    max_risk = models.IntegerField(default=0)
    issued_by = models.IntegerField(null=True, blank=True)
    issued_via = models.CharField(max_length=32, default="decision")
    source_guard_id = models.UUIDField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.IntegerField(null=True, blank=True)
    hit_count = models.IntegerField(default=0)
    last_hit_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "guard_grant"
        indexes: ClassVar[list[models.Index]] = [
            models.Index(
                fields=["kind_id", "grantee_user_id", "revoked_at"],
                name="guard_grant_kind_grantee",
            ),
        ]


class GuardGrantHit(models.Model):
    """预授权命中记录。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    grant = models.ForeignKey(
        GuardGrant,
        on_delete=models.CASCADE,
        related_name="hits",
        db_column="grant_id",
    )
    decision_log = models.ForeignKey(
        GuardDecisionLog,
        on_delete=models.CASCADE,
        related_name="grant_hits",
        db_column="decision_log_id",
    )
    payload_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "guard_grant_hit"


class GuardOutbox(models.Model):
    """待派发执行任务。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    guard_id = models.UUIDField(db_index=True)
    kind_id = models.CharField(max_length=160)
    action = models.CharField(max_length=16, default="execute")
    payload_hash = models.CharField(max_length=64)
    revision = models.IntegerField(default=1)
    attempt = models.IntegerField(default=0)
    next_attempt_at = models.DateTimeField(default=timezone.now, db_index=True)
    status = models.CharField(max_length=16, default="pending", db_index=True)
    last_error = models.TextField(blank=True, default="")
    lock_owner = models.CharField(max_length=96, blank=True, default="")
    locked_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "guard_outbox"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["guard_id", "action", "revision"],
                name="uniq_guard_outbox_action_revision",
            ),
        ]


class GuardPolicyOverride(models.Model):
    """按类型、风险与范围覆盖策略。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    kind_id = models.CharField(max_length=160)
    risk = models.IntegerField()
    scope_kind = models.CharField(max_length=96, blank=True, default="")
    scope_id = models.CharField(max_length=191, blank=True, default="")
    policy = models.JSONField(default=dict)
    version = models.IntegerField(default=1)
    updated_by = models.IntegerField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "guard_policy_override"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["kind_id", "risk", "scope_kind", "scope_id"],
                name="uniq_guard_policy_override_scope",
            ),
        ]


class GuardConfirmation(models.Model):
    """操作确认记录。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    kind_id = models.CharField(max_length=160, db_index=True)
    actor_kind = models.CharField(max_length=32, default="user")
    actor_user_id = models.IntegerField(null=True, blank=True, db_index=True)
    actor_session_ref = models.CharField(max_length=191, blank=True, default="")
    automation_ref = models.CharField(max_length=191, blank=True, default="")
    owner_user_id = models.IntegerField(null=True, blank=True, db_index=True)
    scope_kind = models.CharField(max_length=96, blank=True, default="")
    scope_id = models.CharField(max_length=191, blank=True, default="")
    risk = models.IntegerField(default=0)
    strength = models.CharField(max_length=16, default="click")
    step_up_required = models.BooleanField(default=False)
    # NULL marks an already-issued legacy challenge; determine conservatively.
    mfa_required = models.BooleanField(null=True, default=None)
    personal_approval_password_fallback = models.BooleanField(default=False, db_default=False)
    cooldown_seconds = models.IntegerField(default=0)
    payload = models.JSONField(default=dict)
    payload_hash = models.CharField(max_length=64, db_index=True)
    preview = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=16, default="challenged", db_index=True)
    mode = models.CharField(max_length=16, default="interactive")
    summary = models.CharField(max_length=255, blank=True, default="")
    challenge_expires_at = models.DateTimeField(null=True, blank=True)
    confirmed_at = models.DateTimeField(null=True, blank=True)
    confirmed_via = models.CharField(max_length=64, blank=True, default="")
    step_up_method = models.CharField(max_length=64, blank=True, default="")
    cooldown_until = models.DateTimeField(null=True, blank=True)
    receipt_consumed_at = models.DateTimeField(null=True, blank=True)
    dispatch_status = models.CharField(max_length=32, blank=True, default="")
    result = models.JSONField(default=dict, blank=True)
    undo_status = models.CharField(max_length=32, blank=True, default="")
    degraded_from_request_id = models.UUIDField(null=True, blank=True)
    idempotency_key = models.CharField(max_length=191, blank=True, default="")
    revision = models.IntegerField(default=1)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "guard_confirmation"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["kind_id", "actor_user_id", "idempotency_key"],
                condition=~models.Q(idempotency_key=""),
                name="uniq_guard_confirmation_idempotency",
            ),
            models.UniqueConstraint(
                fields=["kind_id", "automation_ref", "idempotency_key"],
                condition=models.Q(actor_user_id__isnull=True)
                & ~models.Q(idempotency_key=""),
                name="uniq_guard_confirmation_automation_idempotency",
            ),
        ]


class GuardRequest(models.Model):
    """团队审批请求。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    kind_id = models.CharField(max_length=160, db_index=True)
    requester_kind = models.CharField(max_length=32, default="user")
    requester_user_id = models.IntegerField(null=True, blank=True, db_index=True)
    requester_session_ref = models.CharField(max_length=191, blank=True, default="")
    requester_automation_ref = models.CharField(max_length=191, blank=True, default="")
    scope_kind = models.CharField(max_length=96, blank=True, default="")
    scope_id = models.CharField(max_length=191, blank=True, default="")
    risk = models.IntegerField(default=0)
    revision = models.IntegerField(default=1)
    payload = models.JSONField(default=dict)
    payload_hash = models.CharField(max_length=64)
    policy_snapshot = models.JSONField(default=dict)
    backend_id = models.CharField(max_length=96, default="builtin")
    external_ref = models.CharField(max_length=191, blank=True, default="")
    status = models.CharField(max_length=32, default="pending", db_index=True)
    current_stage = models.IntegerField(default=0)
    invalidation_reason = models.CharField(max_length=255, blank=True, default="")
    break_glass_by = models.IntegerField(null=True, blank=True)
    idempotency_key = models.CharField(max_length=191, blank=True, default="")
    dispatch_status = models.CharField(max_length=32, blank=True, default="")
    result = models.JSONField(default=dict, blank=True)
    summary = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)
    decided_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "guard_request"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["kind_id", "requester_user_id", "idempotency_key"],
                condition=~models.Q(idempotency_key=""),
                name="uniq_guard_request_idempotency",
            ),
            models.UniqueConstraint(
                fields=["kind_id", "requester_automation_ref", "idempotency_key"],
                condition=models.Q(requester_user_id__isnull=True)
                & ~models.Q(idempotency_key=""),
                name="uniq_guard_request_automation_idempotency",
            ),
        ]


class GuardRequestRevision(models.Model):
    """审批请求修订历史。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    request = models.ForeignKey(
        GuardRequest,
        on_delete=models.CASCADE,
        related_name="revisions",
        db_column="request_id",
    )
    revision = models.IntegerField()
    payload = models.JSONField(default=dict)
    payload_hash = models.CharField(max_length=64)
    submitted_at = models.DateTimeField(default=timezone.now)
    note = models.TextField(blank=True, default="")

    class Meta:
        db_table = "guard_request_revision"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["request", "revision"],
                name="uniq_guard_request_revision",
            ),
        ]


class GuardStage(models.Model):
    """审批阶段。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    request = models.ForeignKey(
        GuardRequest,
        on_delete=models.CASCADE,
        related_name="stages",
        db_column="request_id",
    )
    revision = models.IntegerField(default=1)
    index = models.IntegerField(default=0)
    quorum = models.CharField(max_length=8, default="n")
    required = models.IntegerField(default=1)
    sources = models.JSONField(default=list)
    status = models.CharField(max_length=16, default="waiting")
    activated_at = models.DateTimeField(null=True, blank=True)
    passed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "guard_stage"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["request", "revision", "index"],
                name="uniq_guard_stage_revision_index",
            ),
        ]


class GuardAssignment(models.Model):
    """显式审批人分配（转交、加签）。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    stage = models.ForeignKey(
        GuardStage,
        on_delete=models.CASCADE,
        related_name="assignments",
        db_column="stage_id",
    )
    user_id = models.IntegerField(db_index=True)
    kind = models.CharField(max_length=16, default="dynamic")
    via_user_id = models.IntegerField(null=True, blank=True)
    hop = models.IntegerField(default=0)
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "guard_assignment"


class GuardVote(models.Model):
    """审批投票。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    stage = models.ForeignKey(
        GuardStage,
        on_delete=models.CASCADE,
        related_name="votes",
        db_column="stage_id",
    )
    user_id = models.IntegerField(db_index=True)
    decision = models.CharField(max_length=16)
    note = models.TextField(blank=True, default="")
    step_up_method = models.CharField(max_length=64, blank=True, default="")
    basis = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "guard_vote"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(fields=["stage", "user_id"], name="uniq_guard_vote_stage_user"),
        ]


class GuardComment(models.Model):
    """审批评论。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    request = models.ForeignKey(
        GuardRequest,
        on_delete=models.CASCADE,
        related_name="comments",
        db_column="request_id",
    )
    author_id = models.IntegerField(db_index=True)
    body = models.TextField()
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "guard_comment"


class GuardInboxIndex(models.Model):
    """待办索引，列表与角标只读取该表。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    user_id = models.IntegerField(db_index=True)
    request = models.ForeignKey(
        GuardRequest,
        on_delete=models.CASCADE,
        related_name="inbox_entries",
        db_column="request_id",
    )
    stage = models.ForeignKey(
        GuardStage,
        on_delete=models.CASCADE,
        related_name="inbox_entries",
        db_column="stage_id",
    )
    reason = models.CharField(max_length=96, default="source")
    computed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "guard_inbox_index"
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(fields=["user_id", "stage"], name="uniq_guard_inbox_user_stage"),
        ]


class GuardArchiveLegacy(models.Model):
    """旧审批系统的只读归档。"""

    id = models.UUIDField(primary_key=True, default=_uuid, editable=False)
    source_table = models.CharField(max_length=96)
    source_id = models.CharField(max_length=191)
    payload = models.JSONField(default=dict)
    note = models.CharField(max_length=255, blank=True, default="")
    archived_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = "guard_archive_legacy"
        indexes: ClassVar[list[models.Index]] = [
            models.Index(fields=["source_table", "source_id"], name="guard_archive_source"),
        ]
