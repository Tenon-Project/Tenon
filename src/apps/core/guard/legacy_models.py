"""旧审批表的只读影子模型。

``core_approval`` 应用退役后，历史数据迁移与归档命令仍需读取旧表结构。
这些模型声明为 ``managed=False`` 且不参与运行时业务，只用于迁移命令和
迁移状态中的历史映射；旧表由 ``core_guard.0006`` 数据迁移删除。
"""
from __future__ import annotations

from django.db import models


class LegacyApprovalRequest(models.Model):
    """旧 ``core_approval_request`` 表的迁移期影子模型。"""

    uuid = models.UUIDField(primary_key=True)
    subject_type = models.CharField(max_length=64, db_index=True)
    subject_id = models.CharField(max_length=255, db_index=True)
    requester_id = models.IntegerField(db_index=True)
    status = models.CharField(max_length=32, db_index=True)
    reason = models.TextField(default="", blank=True)
    danger_level = models.IntegerField(default=0)
    required_reviewers = models.IntegerField(default=1)
    self_approval_allowed = models.BooleanField(default=False)
    requires_step_up = models.BooleanField(default=False)
    ai_risk_score = models.FloatField(null=True, blank=True)
    ai_explanation = models.TextField(default="", blank=True)
    ai_risk_categories = models.TextField(default="[]", blank=True)
    detection_source = models.CharField(max_length=32, default="rule")
    created_at = models.DateTimeField(db_index=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolved_by_id = models.IntegerField(null=True, blank=True)
    resolution_note = models.TextField(default="", blank=True)
    pending_context = models.TextField(default="{}", blank=True)
    execution_task_uuid = models.CharField(max_length=64, default="", blank=True)
    resumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        """映射旧表，不创建也不管理真实表结构。"""

        managed = False
        db_table = "core_approval_request"
        verbose_name = "旧审批请求"
        verbose_name_plural = "旧审批请求"


class LegacyApprovalReviewer(models.Model):
    """旧 ``core_approval_reviewer`` 表的迁移期影子模型。"""

    request = models.ForeignKey(
        LegacyApprovalRequest,
        on_delete=models.DO_NOTHING,
        db_column="request_uuid",
        to_field="uuid",
        related_name="reviewers",
        db_constraint=False,
    )
    reviewer_id = models.IntegerField(db_index=True)
    approved = models.BooleanField(null=True, blank=True)
    note = models.TextField(default="", blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        """映射旧表，不创建也不管理真实表结构。"""

        managed = False
        db_table = "core_approval_reviewer"
        verbose_name = "旧审批人"
        verbose_name_plural = "旧审批人"


__all__ = ["LegacyApprovalRequest", "LegacyApprovalReviewer"]
