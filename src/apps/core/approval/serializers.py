"""DRF 序列化器 — 审批工作流 API。"""
from __future__ import annotations

from rest_framework import serializers
from collections.abc import Mapping

from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer, ApprovalStatus, DangerLevel


class ApprovalReviewerSerializer(serializers.Serializer):
    """审批人记录序列化器。"""
    reviewer_id = serializers.IntegerField()
    approved = serializers.BooleanField(allow_null=True)
    note = serializers.CharField()
    resolved_at = serializers.DateTimeField(allow_null=True, read_only=True)


class ApprovalRequestSerializer(serializers.Serializer):
    """审批请求序列化器。"""
    uuid = serializers.UUIDField(read_only=True)
    subject_type = serializers.CharField(max_length=64)
    subject_id = serializers.CharField(max_length=255)
    requester_id = serializers.IntegerField(read_only=True)
    status = serializers.ChoiceField(choices=ApprovalStatus.CHOICES, read_only=True)
    reason = serializers.CharField(read_only=True)
    danger_level = serializers.IntegerField(read_only=True)
    danger_level_name = serializers.SerializerMethodField()
    required_reviewers = serializers.IntegerField(read_only=True)
    self_approval_allowed = serializers.BooleanField(read_only=True)
    requires_step_up = serializers.BooleanField(read_only=True)
    operating_mode = serializers.CharField(read_only=True, required=False)
    step_up_allows_unbound = serializers.BooleanField(read_only=True, required=False)
    ai_risk_score = serializers.FloatField(allow_null=True, read_only=True)
    ai_explanation = serializers.CharField(read_only=True)
    ai_risk_categories = serializers.SerializerMethodField()
    detection_source = serializers.CharField(read_only=True)
    created_at = serializers.DateTimeField(read_only=True)
    resolved_at = serializers.DateTimeField(allow_null=True, read_only=True)
    resolved_by_id = serializers.IntegerField(allow_null=True, read_only=True)
    resolution_note = serializers.CharField(read_only=True)
    execution_task_uuid = serializers.CharField(read_only=True)
    resumed_at = serializers.DateTimeField(allow_null=True, read_only=True)
    reviewers = ApprovalReviewerSerializer(many=True, read_only=True)

    def get_danger_level_name(self, obj) -> str:
        level = obj.get('danger_level', 0) if isinstance(obj, Mapping) else obj.danger_level
        return DangerLevel.name(level)

    def get_ai_risk_categories(self, obj) -> list:
        import json
        value = obj.get('ai_risk_categories', '[]') if isinstance(obj, Mapping) else obj.ai_risk_categories
        if isinstance(value, list):
            return value
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, list) else []
            except json.JSONDecodeError:
                return []
        return []


class ApprovalActionSerializer(serializers.Serializer):
    """审批操作请求序列化器。"""
    note = serializers.CharField(required=False, default="", allow_blank=True)
    two_factor_code = serializers.CharField(required=False, default="", allow_blank=True, write_only=True)
    two_factor_method = serializers.CharField(required=False, default="", allow_blank=True, write_only=True)
    #: 免重复验证窗口（秒）。0 表示仅本次；缺省时用服务端默认窗口，上限受
    #: 安全设置 `security.otp_trust_max_hours` 约束。会签场景下每个审批人
    #: 各享自己的窗口（按用户记账）。
    trust_seconds = serializers.IntegerField(
        required=False, min_value=0, max_value=86400, write_only=True,
    )
