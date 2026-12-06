"""审批工作流 Django ORM 模型。

将原 plugins/approval-core/backend/models.py 的 raw SQL DAO 转换为 Django ORM 模型。
表名前缀 core_approval_，使用标准 Django 迁移管理。
"""
from __future__ import annotations

import uuid as _uuid
from typing import ClassVar

from django.db import models
from django.db.models import Q
from django.utils import timezone


class ApprovalStatus:
    """审批请求状态。

    审批请求挂起后无限等待人工决策（产品裁决 2026-11-16：不再自动过期），
    因此没有 ``expired`` 终态；终态只有批准/拒绝/取消。
    """

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"

    ALL: ClassVar[set[str]] = {PENDING, APPROVED, REJECTED, CANCELLED}
    TERMINAL: ClassVar[set[str]] = {APPROVED, REJECTED, CANCELLED}

    CHOICES = (
        (PENDING, "待审批"),
        (APPROVED, "已批准"),
        (REJECTED, "已拒绝"),
        (CANCELLED, "已取消"),
    )


class DangerLevel:
    """危险等级。"""

    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    NAMES: ClassVar[dict[int, str]] = {
        NONE: "无",
        LOW: "低",
        MEDIUM: "中",
        HIGH: "高",
        CRITICAL: "极高",
    }

    @classmethod
    def name(cls, level: int) -> str:
        """获取危险等级中文名称。"""
        return cls.NAMES.get(level, "未知")


class ApprovalRequest(models.Model):
    """审批请求。

    每条审批请求记录一个待批准的危险操作及其上下文。
    多个审批人对应同一请求，通过 ApprovalReviewer 关联。
    """

    uuid = models.UUIDField(primary_key=True, default=_uuid.uuid4, editable=False)
    subject_type = models.CharField(max_length=64, db_index=True, verbose_name="审批对象类型")
    subject_id = models.CharField(max_length=255, db_index=True, verbose_name="审批对象 ID")
    requester_id = models.IntegerField(db_index=True, verbose_name="请求者用户 ID")
    status = models.CharField(
        max_length=32,
        choices=ApprovalStatus.CHOICES,
        default=ApprovalStatus.PENDING,
        db_index=True,
        verbose_name="状态",
    )
    reason = models.TextField(default="", blank=True, verbose_name="申请原因")
    danger_level = models.IntegerField(default=DangerLevel.NONE, verbose_name="危险等级")
    required_reviewers = models.IntegerField(default=1, verbose_name="所需审批人数")
    self_approval_allowed = models.BooleanField(default=False, verbose_name="允许请求者自确认")
    requires_step_up = models.BooleanField(default=False, verbose_name="需要二次验证")
    ai_risk_score = models.FloatField(null=True, blank=True, verbose_name="AI 风险分数")
    ai_explanation = models.TextField(default="", blank=True, verbose_name="AI 风险说明")
    ai_risk_categories = models.TextField(default="[]", blank=True, verbose_name="AI 风险类别 (JSON)")
    detection_source = models.CharField(max_length=32, default="rule", verbose_name="检测来源")
    created_at = models.DateTimeField(default=timezone.now, db_index=True, verbose_name="创建时间")
    resolved_at = models.DateTimeField(null=True, blank=True, verbose_name="处理时间")
    resolved_by_id = models.IntegerField(null=True, blank=True, verbose_name="处理人用户 ID")
    resolution_note = models.TextField(default="", blank=True, verbose_name="处理备注")
    pending_context = models.TextField(default="{}", blank=True, verbose_name="待执行上下文 (JSON)")
    execution_task_uuid = models.CharField(max_length=64, default="", blank=True, verbose_name="执行任务 UUID")
    resumed_at = models.DateTimeField(null=True, blank=True, verbose_name="恢复执行时间")

    class Meta:
        db_table = "core_approval_request"
        verbose_name = "审批请求"
        verbose_name_plural = "审批请求"
        indexes = [
            models.Index(fields=["subject_type", "subject_id"], name="idx_approval_subject"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["execution_task_uuid"],
                condition=~Q(execution_task_uuid=""),
                name="uniq_approval_execution_task",
            ),
        ]

    def __str__(self) -> str:
        return f"ApprovalRequest({self.uuid}, {self.status})"


class ApprovalReviewer(models.Model):
    """审批人记录。

    每个审批请求对应多个审批人，每人独立做出批准/拒绝决定。
    request_uuid + reviewer_id 唯一约束。
    """

    request = models.ForeignKey(
        ApprovalRequest,
        on_delete=models.CASCADE,
        db_column="request_uuid",
        to_field="uuid",
        related_name="reviewers",
        verbose_name="审批请求",
    )
    reviewer_id = models.IntegerField(db_index=True, verbose_name="审批人用户 ID")
    approved = models.BooleanField(null=True, blank=True, verbose_name="是否批准")
    note = models.TextField(default="", blank=True, verbose_name="审批备注")
    resolved_at = models.DateTimeField(null=True, blank=True, verbose_name="审批时间")

    class Meta:
        db_table = "core_approval_reviewer"
        verbose_name = "审批人"
        verbose_name_plural = "审批人"
        constraints = [
            models.UniqueConstraint(
                fields=["request", "reviewer_id"],
                name="uniq_approval_request_reviewer",
            ),
        ]

    def __str__(self) -> str:
        return f"ApprovalReviewer(req={self.request_id}, reviewer={self.reviewer_id}, approved={self.approved})"
