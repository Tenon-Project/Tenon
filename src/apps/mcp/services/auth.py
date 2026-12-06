"""MCP 通道请求鉴权与 scope 门禁。

所有 /api/mcp* 请求在这层收口：

1. **解析 Bearer**：只接受 ``type=mcp`` 的 MCP access token（``parse_token``
   已拒绝 Web/节点 JWT、jti 黑名单、吊销凭据）；
2. **401 统一形态**：任何身份缺失/无效 → ``401`` +
   ``WWW-Authenticate: Bearer resource_metadata="<protected-resource>"``
   （MCP 规范 §Error Handling：让客户端能发现 AS 元数据后重授权）；
3. **403 insufficient_scope**：工具执行需的 scope 档高于 token 携带的
   scope → ``403`` + ``WWW-Authenticate: Bearer error="insufficient_scope",
   scope="<现有+所需>", resource_metadata="..."``（MCP 规范 §Step-Up
   Authorization Flow：客户端据此走 consent + PKCE 拿短效 step-up token）。

身份解析结果放入 contextvar：低层 SDK 的 ``on_call_tool`` 回调在
``StreamableHTTPSessionManager`` 的 task group 子任务里执行，contextvar
由调控层（父任务）设置后被继承——回调读不到时按**未认证**失败关闭。

身份事实（client_id / subject / scope）全部来自服务端 token 解析，
绝不信任 JSON-RPC 参数里的任何身份字段。
"""
from __future__ import annotations

import contextvars

from asgiref.sync import sync_to_async
from django.http import HttpRequest

from src.apps.core.api_key.models import _RiskMax
from src.apps.core.api_key.services import mcp_tokens
from src.apps.core.api_key.services.mcp_tokens import McpToken, McpTokenError
from src.util.logger import Log

#: MCP 资源根路径（scope 检查与工具描述引用）。
MCP_RESOURCE_PATH = "/api/mcp"
#: step-up 所需 scope 的 i18n 目标：用于 403 引导。
_SCOPE_BY_RISK: dict[str, str] = {
    "read": "mcp:read",
    "write": "mcp:write",
    "danger": "mcp:danger",
    "system": "mcp:system",
}
_RISK_BY_SCOPE: dict[str, str] = {v: k for k, v in _SCOPE_BY_RISK.items()}


class McpAuthIdentity:
    """一次 MCP 请求的认证事实（请求级，放 contextvar）。"""

    __slots__ = ("token", "client_id", "subject_user_id", "username", "risk_max")

    def __init__(self, token: McpToken, risk_max: str) -> None:
        self.token = token
        self.client_id = token.client_id
        self.subject_user_id = token.subject_user_id
        self.username = token.username
        self.risk_max = risk_max

    @property
    def max_scope(self) -> str:
        """token 当前携带的最高 scope（单调序集内取最大）。"""
        order = mcp_tokens.SCOPES
        best = "mcp:read"
        best_idx = order.index(best)
        for scope in self.token.scopes:
            idx = order.index(scope) if scope in order else -1
            if idx > best_idx:
                best = scope
                best_idx = idx
        return best

    @property
    def risk_level(self) -> int:
        """token 可执行到的最高风险档序号。"""
        return _RiskMax.level(_RISK_BY_SCOPE.get(self.max_scope, "read"))

    def has_scope(self, scope: str) -> bool:
        return self.token.has_scope(scope)


_current_identity: contextvars.ContextVar[McpAuthIdentity | None] = contextvars.ContextVar(
    "mcp_current_identity", default=None
)


def set_current_identity(identity: McpAuthIdentity | None) -> None:
    """把本次请求的身份放入当前调控上下文（父任务）。"""
    _current_identity.set(identity)


def get_current_identity() -> McpAuthIdentity | None:
    """读取当前调控上下文的身份；未认证为 ``None``（失败关闭）。"""
    return _current_identity.get()


class McpGuardPending(Exception):
    """MCP 工具调用转入 Guard 团队审批，需要客户端等待并轮询状态。"""

    def __init__(self, guard_id: str, confirm_url: str, request_id: str = "") -> None:
        self.guard_id = str(guard_id)
        self.confirm_url = str(confirm_url)
        self.request_id = str(request_id)
        super().__init__(f"guard_pending:{self.guard_id}")


class McpAuthError(Exception):
    """MCP 请求处于未认证/被拒状态。

    Attributes
    ----------
    status_code:
        401 = 身份问题，403 = scope 不足。
    required_scope:
        403 时本次工具执行所需的 scope；401 为空。
    description:
        客户端可读说明（``error_description``）。
    """

    def __init__(self, status_code: int, required_scope: str = "", description: str = "") -> None:
        self.status_code = status_code
        self.required_scope = required_scope
        self.description = description
        super().__init__(f"{status_code}:{description or required_scope}")


#: 403 insufficient_scope 的 body ``error_description`` 本地化文本（面向人
#: —— 面板开发者/管理员在浏览器或日志里读；WWW-Authenticate 头保持固定
#: 英文机器字段，不参与这里）。
INSUFFICIENT_SCOPE_DESCRIPTIONS: dict[str, str] = {
    "zh-CN": "当前权限层级不足，需要 {required}。请完成 Step-up 授权（authorization_code + PKCE）后重试。",
    "zh-TW": "目前權限層級不足，需要 {required}。請完成 Step-up 授權（authorization_code + PKCE）後重試。",
    "en": "Insufficient scope: {required} is required. Re-authenticate via step-up (authorization_code + PKCE) and retry.",
    "ja": "権限が不足しています。{required} スコープが必要です。ステップアップ再認証（authorization_code + PKCE）を完了して再試行してください。",
}


def localized_insufficient_scope_description(required_scope: str, locale: str | None = None) -> str:
    """按请求 locale 渲染 403 ``error_description``。

    未知 locale 一律回退英文（对外 Agent 客户端的机器字段是 WWW-Authenticate
    头，这里的 text 只服务人类读者，缺省语言不影响协议语义）。
    调用方负责取 locale（``util.api_i18n.get_request_locale`` 或 ASGI scope
    里的 Accept-Language；取不到就传 None）。
    """
    from src.util.api_i18n import normalize_locale

    text = INSUFFICIENT_SCOPE_DESCRIPTIONS.get(normalize_locale(locale))
    if text is None:
        text = INSUFFICIENT_SCOPE_DESCRIPTIONS["en"]
    return text.format(required=str(required_scope or "").strip())


def _resource_metadata_url(request: HttpRequest):
    """受资源端点（RFC 9728）对外 URL。"""
    return request.build_absolute_uri("/.well-known/oauth-protected-resource")


def auth_failed_response(request: HttpRequest, *, description: str) -> tuple[int, dict[str, str]]:
    """401：WWW-Authenticate 指向 protected-resource 发现端点。"""
    meta = _resource_metadata_url(request)
    header = f'Bearer resource_metadata="{meta}"'
    return 401, {"error": "invalid_token", "error_description": description, "www_authenticate": header}


def build_insufficient_scope_header(
    *,
    existing_scopes: tuple[str, ...] | list[str],
    required_scope: str,
    resource_metadata_url: str,
) -> str:
    """统一构造 ``403 insufficient_scope`` 的 WWW-Authenticate 头。

    边缘 precheck（asgi_router）与回调层（insufficient_scope_response）必须
    共用此函数：参数间逗号完备，严格解析器可逐字段还原
    ``error / error_description / scope / resource_metadata`` 四键（MCP 规范
    2025-11-25 Step-Up 客户端依赖 resource_metadata 做发现）。

    scope 声明 = 调用方当前持有的全部 scope + 本次所需的 scope
    （``scope="<existing> <required>"``，已含则不重复）。
    """
    existing = " ".join(existing_scopes or ())
    needed = existing if required_scope in existing else f"{existing} {required_scope}".strip()
    description = "Re-authenticate with the requested scope (authorization_code + PKCE step-up)"
    return (
        'Bearer error="insufficient_scope",'
        f' error_description="{_qtr(description)}",'
        f' scope="{_qtr(needed)}",'
        f' resource_metadata="{_qtr(resource_metadata_url)}"'
    )


def insufficient_scope_response(request: HttpRequest, identity: McpAuthIdentity, required_scope: str) -> tuple[int, dict[str, object]]:
    """403：缺 scope，WWW-Authenticate 给出重授权所需 scope 与发现端点。

    body 的 ``error_description`` 按请求 locale 本地化（面向人）；头内
    机器字段恒英文（协议解析器按固定键读）。
    """
    meta = _resource_metadata_url(request)
    header = build_insufficient_scope_header(
        existing_scopes=identity.token.scopes,
        required_scope=required_scope,
        resource_metadata_url=meta,
    )
    locale = None
    try:
        from src.util.api_i18n import get_request_locale

        locale = get_request_locale(request)
    except Exception:  # noqa: BLE001 - locale 取不到走英文兜底
        locale = None
    return 403, {
        "error": "insufficient_scope",
        "error_description": localized_insufficient_scope_description(required_scope, locale),
        "required_scope": required_scope,
        "www_authenticate": header,
    }


def _qtr(text: str) -> str:
    """最小引号内转义（防双引号破坏 WWW-Authenticate 头结构）。"""
    return str(text or "").replace('"', "%22").replace(",", "%2C")


async def resolve_identity(request: HttpRequest) -> tuple[McpAuthIdentity | None, int | None, dict[str, object] | None]:
    """从 Bearer 头解析 MCP 身份。

    Returns
    -------
    (identity, error_status, error_body)
        成功时后两者为 (None, None)；失败时 identity 为 None 且携带应返回
        的状态码与响应体（含 ``www_authenticate``）。
    """
    header = (request.META.get("HTTP_AUTHORIZATION") or "").strip()
    if not header.startswith("Bearer "):
        _st, body = auth_failed_response(request, description="Missing bearer token")
        return None, _st, body
    raw = header[len("Bearer "):].strip()
    if not raw:
        _st, body = auth_failed_response(request, description="Missing bearer token")
        return None, _st, body

    try:
        token = await _parse_async(raw)
    except McpTokenError as error:
        reason = error.reason
        if reason in ("missing", "malformed", "expired"):
            desc = {"expired": "Token expired", "missing": "Missing bearer token"}.get(reason, "Invalid token")
        elif reason == "revoked":
            desc = "Token revoked"
        elif reason == "key_inactive":
            desc = "Credential inactive"
        elif reason == "key_rotated":
            desc = "Credential rotated; re-authenticate"
        else:
            desc = "Invalid token"
        _st, body = auth_failed_response(request, description=desc)
        return None, _st, body

    key = await _load_key_async(token.client_id)
    if key is None:
        # token 层已查过凭据状态；这里是给 identity 存风险上限的冗余读。
        _st, body = auth_failed_response(request, description="Credential inactive")
        return None, _st, body
    risk_max = str(key.risk_max or _RiskMax.WRITE)
    # token 档不得超过凭据上限（token 层已校验，此处再取上限是防御性收口）。
    identity = McpAuthIdentity(token, risk_max)
    return identity, None, None


async def _parse_async(raw: str) -> McpToken:
    return await sync_to_async(mcp_tokens.parse_token, thread_sensitive=False)(raw)


async def _load_key_async(client_id: str):
    from src.apps.core.api_key.models import ApiKey

    return await sync_to_async(
        lambda: ApiKey.objects.filter(client_id=client_id).first(),
        thread_sensitive=False,
    )()


def required_scope_for(risk_level_name: str, requires_approval: bool) -> str:
    """工具风险档 → 执行所需 scope。

    与 ``apps/agent/tools/modes.py`` 的人工门禁语义对齐（parity 单测锁住
    交叉）：凡 modes 层"任何档位都需人工确认"的工具（SYSTEM / DANGER /
    声明 ``requires_approval`` 的写操作），scope 一律落到 ``mcp:danger``
    及以上——step-up consent 的 2FA 验证承接口中人工验证，不改变档位
    单调性（read ⊂ write ⊂ danger ⊂ system）。READ 且声明审批的工具
    同升 ``mcp:danger``：只读不代表该操作不需要人工兜底。
    """
    level = str(risk_level_name or "read").strip().lower()
    if level == "system":
        return "mcp:system"
    if level == "danger":
        return "mcp:danger"
    if requires_approval:
        # WRITE（或 READ）+ 声明审批：人工确认档对齐 modes 的
        # ``forced_approval`` 必填审批语义。
        return "mcp:danger"
    if level == "write":
        return "mcp:write"
    return "mcp:read"


def scope_not_met(identity: McpAuthIdentity, required_scope: str) -> bool:
    """token scope 是否不盖得住所需 scope（单调 scope 集合判定）。"""
    return not identity.has_scope(required_scope)
