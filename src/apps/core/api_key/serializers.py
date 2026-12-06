"""api_key 请求侧 serializer。

所有请求体 / 查询参数在进入 service 前经过类型化校验；未知字段默认拒绝
（``RejectUnknownFieldsMixin``）。业务规则（2FA、subject 状态、上限收窄）
在 service 层收口，serializer 只做形状与取值域限制。
"""
from __future__ import annotations

import re
from datetime import datetime

from rest_framework import serializers

from src.util.drf_serializers import RejectUnknownFieldsMixin

from src.apps.core.api_key.models import _RiskMax

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")


class ApiKeyCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建凭据请求体。"""

    # 2FA 验证码：强制必填，service 用严格模式验证（不信任窗）。
    code = serializers.CharField(required=True, max_length=10)
    name = serializers.CharField(required=True, min_length=2, max_length=100)
    subject_user_id = serializers.IntegerField(required=True, min_value=1)
    risk_max = serializers.ChoiceField(
        choices=list(_RiskMax.ALL), required=True, allow_blank=False
    )
    rate_limit = serializers.IntegerField(required=False, min_value=1, max_value=600)
    rate_window_seconds = serializers.IntegerField(required=False, min_value=1, max_value=3600)
    max_concurrent = serializers.IntegerField(required=False, min_value=1, max_value=16)
    # 空串/缺省 = 永久；service 限制非空最长 90 天。
    expires_at = serializers.CharField(required=False, allow_blank=True, default="")
    # Step-up 回跳地址：user agent 本地调试可带回环地址，生产须与面板基址一致。
    redirect_uri = serializers.CharField(required=False, allow_blank=True, max_length=512)

    def validate_expires_at(self, value: str) -> str:
        """ISO 8601 形状校验；格式错误在参数层拒绝（400 而非 500）。"""
        text = str(value or "").strip()
        if not text:
            return ""
        if not _DATE_RE.match(text):
            raise serializers.ValidationError("过期时间需 ISO 8601 格式")
        try:
            datetime.fromisoformat(text.replace("Z", "+00:00").replace(" ", "T"))
        except ValueError as exc:
            raise serializers.ValidationError("过期时间无法解析") from exc
        return text


class ApiKeyListQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """凭据列表查询参数。

    分页字段沿用项目统一口径 ``page``/``pageSize``（与
    ``PaginationQuerySerializer`` 一致；``page_size`` 是安全守卫
    test_pagination_limits 明确禁止的表面形态）。
    """

    page = serializers.IntegerField(required=False, min_value=1, default=1)
    pageSize = serializers.IntegerField(required=False, min_value=1, max_value=100, default=20)
    q = serializers.CharField(required=False, allow_blank=True, max_length=100, default="")
    status = serializers.ChoiceField(
        choices=["", "active", "expired", "revoked"],
        required=False,
        default="",
    )


class ApiKeyRotateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """轮换请求体（2FA 强制）。"""

    code = serializers.CharField(required=True, max_length=10)


class ApiKeyCallsQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """调用记录查询参数。"""

    limit = serializers.IntegerField(required=False, min_value=1, max_value=200, default=50)


class OAuthTokenSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """``POST /api/oauth/token`` 请求体。

    两种 grant_type 共一个端点（RFC 6749 §4.4）：
    - ``client_credentials``：client_id + client_secret（+ 可选 scope 上限收窄）
    - ``authorization_code``：client_id + code + redirect_uri + code_verifier

    端点公开且按 RFC 6749 以 ``{error, error_description}`` 错误体返回，
    ``grant_type`` 用 ``CharField`` 接收任意串：未知 grant_type 由视图侧映射为
    ``unsupported_grant_type``（400），未知 ``client_id`` 映射为
    ``invalid_client``（401），避免 ``ChoiceField`` 提前把参数层 400 信封
    套在 RFC 错误体上（破坏标准客户端解析与统一错误形态）。
    """

    grant_type = serializers.CharField(required=True, max_length=64)
    client_id = serializers.CharField(required=True, max_length=24)
    client_secret = serializers.CharField(required=False, allow_blank=True, max_length=512)
    scope = serializers.CharField(required=False, allow_blank=True, max_length=128)
    code = serializers.CharField(required=False, allow_blank=True, max_length=128)
    redirect_uri = serializers.CharField(required=False, allow_blank=True, max_length=512)
    code_verifier = serializers.CharField(required=False, allow_blank=True, max_length=128)


class StepUpTicketSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """``POST /api/oauth/mcp/stepup/ticket`` 请求体（MCP agent 提示真人授权时预取）。

    该端点要求登录用户是凭据 subject（service 内校验），返回
    ``{ticket, consent_url}``；consent_url 交给真人浏览器打开。
    """

    client_id = serializers.CharField(required=True, max_length=24)
    scope = serializers.CharField(required=True, max_length=128)
    code_challenge = serializers.CharField(required=True, max_length=128)
    redirect_uri = serializers.CharField(required=True, max_length=512)


class StepUpCheckQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """``GET /api/oauth/mcp/stepup/check`` 查询参数。"""

    ticket = serializers.CharField(required=True, max_length=128)


class ApiKeyGrantSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """``POST /api/api_keys/grants/`` 请求体：非 MCP 通道 2FA grant 签发。

    自授权（请求者=执行主体）+ TOTP 严格验证 + 工具可用权前置。本端点
    只**签发** grant，独立的工具执行端点不在本迭代范围。
    """

    code = serializers.CharField(required=True, max_length=10)
    tool_name = serializers.CharField(required=True, min_length=1, max_length=100)
    # 规范化参数（任意 JSON 对象）；args_hash 绑定，参数变动 grant 即失效。
    args = serializers.DictField(required=False, default=dict)
    client_id = serializers.CharField(required=False, allow_blank=True, max_length=24, default="")
