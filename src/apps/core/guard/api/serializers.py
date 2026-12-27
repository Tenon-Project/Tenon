"""Guard 审批操作的 API 序列化器。"""
from __future__ import annotations

from collections.abc import Mapping

from rest_framework import serializers


class StrictSerializer(serializers.Serializer):
    """拒绝未知字段的基类。"""

    def to_internal_value(self, data):
        """校验输入并拒绝未知字段。

        Args:
            data: 原始请求数据（Mapping 时检查未知键）。

        Returns:
            父类校验后的内部值。

        Raises:
            serializers.ValidationError: 输入为 Mapping 且包含字段之外的未知键时。
        """
        if isinstance(data, Mapping):
            unknown = set(data) - set(self.fields)
            if unknown:
                raise serializers.ValidationError(
                    {key: "未知字段" for key in sorted(unknown)}
                )
        return super().to_internal_value(data)


class ScopeSerializer(StrictSerializer):
    """资源范围输入。"""

    kind = serializers.CharField(max_length=96)
    id = serializers.CharField(max_length=191)
    parent = serializers.DictField(required=False, allow_null=True)


class PreflightSerializer(StrictSerializer):
    """预检与提交请求。"""

    kind_id = serializers.CharField(max_length=160)
    payload = serializers.DictField()
    scope = ScopeSerializer(required=False, allow_null=True)
    declared_risk = serializers.IntegerField(required=False, min_value=0, max_value=4)
    reason = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000)
    idempotency_key = serializers.CharField(required=False, allow_blank=True, default="", max_length=191)


class ConfirmSerializer(StrictSerializer):
    """确认挑战。"""

    phrase = serializers.CharField(required=False, allow_blank=True, default="", max_length=255)
    step_up_code = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    step_up_method = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    step_up_encrypted_password = serializers.CharField(required=False, allow_blank=True, default="", max_length=8192, write_only=True, trim_whitespace=False)
    trust_seconds = serializers.IntegerField(required=False, min_value=0, max_value=14400, default=0)


class VoteSerializer(StrictSerializer):
    """审批投票。"""

    decision = serializers.ChoiceField(choices=("approve", "reject", "changes"))
    note = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000)
    step_up_code = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    step_up_method = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    trust_seconds = serializers.IntegerField(required=False, min_value=0, max_value=14400, default=0)
    grant_lifetime = serializers.ChoiceField(
        choices=("", "once", "session", "until", "forever"),
        required=False,
        default="",
    )
    grant_max_risk = serializers.IntegerField(required=False, min_value=0, max_value=4)


class BatchVoteSerializer(VoteSerializer):
    """批量投票。"""

    request_ids = serializers.ListField(
        child=serializers.UUIDField(),
        min_length=1,
        max_length=50,
    )


class CommentSerializer(StrictSerializer):
    """评论。"""

    body = serializers.CharField(max_length=4000)


class ReviseSerializer(StrictSerializer):
    """修订。"""

    payload = serializers.DictField()
    note = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000)


class TransferSerializer(StrictSerializer):
    """转交。"""

    to_user_id = serializers.IntegerField(min_value=1)
    note = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000)


class CosignSerializer(StrictSerializer):
    """加签。"""

    user_id = serializers.IntegerField(min_value=1)


class BreakGlassSerializer(StrictSerializer):
    """紧急审批。"""

    reason = serializers.CharField(max_length=2000)
    step_up_code = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    step_up_method = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


class GrantCreateSerializer(StrictSerializer):
    """发放预授权。"""

    kind_id = serializers.CharField(max_length=160)
    scope = ScopeSerializer(required=False, allow_null=True)
    grantee_user_id = serializers.IntegerField(required=False, min_value=1, allow_null=True)
    grantee_automation_ref = serializers.CharField(required=False, allow_blank=True, default="", max_length=191)
    lifetime = serializers.ChoiceField(choices=("once", "session", "until", "forever"))
    max_risk = serializers.IntegerField(min_value=0, max_value=4)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)
    session_ref = serializers.CharField(required=False, allow_blank=True, default="", max_length=191)
    match_fingerprint = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


class GrantDeleteSerializer(StrictSerializer):
    """撤销预授权。"""

    grant_id = serializers.UUIDField()


class PolicyOverrideSerializer(StrictSerializer):
    """策略覆盖。"""

    kind_id = serializers.CharField(max_length=160)
    risk = serializers.IntegerField(min_value=1, max_value=4)
    scope = ScopeSerializer(required=False, allow_null=True)
    policy = serializers.DictField()
    step_up_code = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    step_up_method = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


class PresetApplySerializer(StrictSerializer):
    """切换预设。"""

    step_up_code = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    step_up_method = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


class DryAssessSerializer(StrictSerializer):
    """自动化预评估。"""

    kind_ids = serializers.ListField(
        child=serializers.CharField(max_length=160),
        min_length=1,
        max_length=50,
    )


class RequestListQuerySerializer(StrictSerializer):
    """审批列表查询参数。"""

    box = serializers.ChoiceField(
        choices=("inbox", "mine", "done", "review", "history"),
        default="inbox",
    )
    page = serializers.IntegerField(required=False, min_value=1, default=1)
    pageSize = serializers.IntegerField(required=False, min_value=1, max_value=100, default=20)


class ConfirmationListQuerySerializer(StrictSerializer):
    """确认记录查询参数。"""

    page = serializers.IntegerField(required=False, min_value=1, default=1)
    pageSize = serializers.IntegerField(required=False, min_value=1, max_value=100, default=20)


class PluginCardQuerySerializer(StrictSerializer):
    """插件确认卡片查询参数。"""

    kind_id = serializers.CharField(max_length=160, allow_blank=False, trim_whitespace=True)


class LegacyArchiveQuerySerializer(StrictSerializer):
    """旧审批归档查询参数。"""

    page = serializers.IntegerField(required=False, min_value=1, default=1)
    pageSize = serializers.IntegerField(required=False, min_value=1, max_value=100, default=20)
    source_table = serializers.CharField(
        required=False,
        allow_blank=True,
        default="",
        max_length=96,
    )


class ImCallbackSerializer(StrictSerializer):
    """IM 渠道审批回调载荷。"""

    guard_id = serializers.UUIDField()
    action = serializers.ChoiceField(choices=("approve", "reject", "confirm"))
    actor_user_id = serializers.IntegerField(min_value=1)
    note = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000)
    phrase = serializers.CharField(required=False, allow_blank=True, default="", max_length=255)
    step_up_code = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    step_up_method = serializers.CharField(required=False, allow_blank=True, default="email", max_length=64)


class GuardRuntimeSettingsSerializer(StrictSerializer):
    """Guard 运行期设置更新载荷。"""

    receipt_ttl_seconds = serializers.IntegerField(required=False, min_value=30, max_value=900)
    challenge_ttl_seconds = serializers.IntegerField(required=False, min_value=60, max_value=3600)
    offline_ticket_ttl_seconds = serializers.IntegerField(required=False, min_value=300, max_value=3600)
    cooldown_default_seconds = serializers.IntegerField(required=False, min_value=0, max_value=300)
    personal_approval_force_mfa = serializers.BooleanField(required=False)
    agent_risk_bump = serializers.BooleanField(required=False)
    grant_suggest_threshold = serializers.IntegerField(required=False, min_value=2, max_value=20)
    nudge_interval_minutes = serializers.IntegerField(required=False, min_value=5, max_value=1440)
    daily_digest_time = serializers.RegexField(
        r"^([01]\d|2[0-3]):[0-5]\d$",
        required=False,
    )
    approval_backend = serializers.CharField(required=False, allow_blank=True, max_length=64)
    approval_backend_by_kind = serializers.DictField(required=False)
    shell_danger_command_mode = serializers.ChoiceField(
        choices=("off", "warn", "block", "ai"),
        required=False,
    )
    shell_ai_enabled = serializers.BooleanField(required=False)
    shell_ai_connector = serializers.CharField(required=False, allow_blank=True, max_length=128)
    shell_ai_model = serializers.CharField(required=False, allow_blank=True, max_length=128)
    shell_ai_threshold = serializers.FloatField(required=False, min_value=0.0, max_value=1.0)
    shell_ai_timeout_s = serializers.IntegerField(required=False, min_value=1, max_value=30)
    step_up_code = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    step_up_method = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    trust_seconds = serializers.IntegerField(required=False, min_value=0, max_value=14400, default=0)

    def to_setting_keys(self, data: dict[str, object]) -> dict[str, object]:
        """把 API 字段名映射为 Guard 设置键。"""
        mapping = {
            "receipt_ttl_seconds": "guard.receipt_ttl_seconds",
            "challenge_ttl_seconds": "guard.challenge_ttl_seconds",
            "offline_ticket_ttl_seconds": "guard.offline_ticket_ttl_seconds",
            "cooldown_default_seconds": "guard.cooldown_default_seconds",
            "personal_approval_force_mfa": "guard.personal_approval_force_mfa",
            "agent_risk_bump": "guard.agent_risk_bump",
            "grant_suggest_threshold": "guard.grant_suggest_threshold",
            "nudge_interval_minutes": "guard.nudge_interval_minutes",
            "daily_digest_time": "guard.daily_digest_time",
            "approval_backend": "guard.approval_backend",
            "approval_backend_by_kind": "guard.approval_backend_by_kind",
            "shell_danger_command_mode": "guard.shell.danger_command_mode",
            "shell_ai_enabled": "guard.shell.ai_enabled",
            "shell_ai_connector": "guard.shell.ai_connector",
            "shell_ai_model": "guard.shell.ai_model",
            "shell_ai_threshold": "guard.shell.ai_threshold",
            "shell_ai_timeout_s": "guard.shell.ai_timeout_s",
        }
        return {mapping[key]: value for key, value in data.items() if key in mapping}
