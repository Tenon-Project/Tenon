"""MCP HTTP 入口路由（ASGI 层，托管 ``/api/mcp*``）。

在 Django/DRF 之前分流（``Tenon/asgi.py`` 挂在 ``NativeSSEHttpRouter``
之前），职责边界：

- **Host 头校验**：与 commonmiddleware 同口径（``ALLOWED_HOSTS``，DEBUG 恒放行），
  host 不匹配 → 403；
- **方法/路径**：``POST /api/mcp`` = 协议入口；``GET /api/mcp/task`` = 异步任务
  状态查询；其余组合 → 405/404 JSON；
- **body 上限** 1MiB → 413（超限拒绝并回帧）；
- **认证**：``type=mcp`` Bearer token（``parse_token`` 拒绝 Web/节点 JWT /
  jti 黑名单 / 吊销/过期凭据）；缺失/无效 → 401 +
  ``WWW-Authenticate: Bearer resource_metadata="<protected-resource>"``
  （MCP spec §Error Handling：客户端据此发现 AS 元数据后重授权）；
- **限流**：凭据固定窗口 + 并发计数 → 429 + ``Retry-After``；
- **scope 预检**（MCP spec §Step-Up Authorization Flow）：body 含
  ``tools/call`` 且所需 scope 高于 token 携带的 → **HTTP 403** +
  ``WWW-Authenticate: Bearer error="insufficient_scope", scope=...,
  resource_metadata=...``；客户端重走 consent + PKCE 拿短效 step-up token
  后重试。协议内 ``is_error`` 是 callbacks 层的第二道闸（瞬态漂移兜底）；
- **协议委托**：通过门禁后交给 ``StreamableHTTPSessionManager``（无状态模式）；
  身份放 contextvar（SDK 在 anyio 任务组里派生子任务执行回调，contextvar
  自父任务继承），回调读不到即按未认证失败关闭；
- **task 端点 IDOR**：仅发起凭据（``task 结果 scope.client_id == token client_id``）
  可查，他人/缺失 → 404（与"不存在"不可区分）。

会话管理器生命周期：``manager.run()`` 是**一次性** lifespan（同一实例只能
进入一次），且 ``handle_request`` 只在它进入期间可用。故**每个请求**新建
一个无状态的 ``StreamableHTTPSessionManager``，让 ``run()`` 上下文包住
该请求的协议处理，请求吐完即退出（无状态模式无跨请求会话状态，逐请求
lifespan 开销可忽略；与仓库既有验收样板
``apps/agent/tests/test_mcp_protocol.py`` 同形）。
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping

# ASGI receive / 可重放 receive 的可调用形态（协议层对 receive 的唯一契约）。
ReplayReceive = Callable[[], Awaitable[dict]]

from asgiref.sync import sync_to_async
from src.util.async_utils import owned_database_sync_to_async
from django.conf import settings

from src.apps.core.api_key.services import keys as key_service
from src.apps.mcp.constants import MAX_ERROR_TEXT_CHARS as _MAX_ERROR_TEXT
from src.apps.core.api_key.services import mcp_tokens
from src.apps.core.api_key.services.mcp_tokens import McpTokenError
from src.apps.mcp.services.auth import (
    McpAuthIdentity,
    build_insufficient_scope_header,
    localized_insufficient_scope_description as _localized_insufficient_scope_description,
    required_scope_for,
    set_current_identity,
)
from src.util.logger import Log

MCP_PATH = "/api/mcp"
MCP_EVENTS_PATH = "/api/mcp/events"
MCP_TASK_PATH = "/api/mcp/task"
_MAX_BODY = 1024 * 1024  # 1MiB
#: 异步任务结果保留（秒）单源在 :data:`apps.mcp.services.tasks.ASYNC_RESULT_TTL`
#: （worker 落 ``TaskQueue.set_result`` / edge seed 共用，避免双源漂移）；
#: 本边缘层只做透传，不提供对外的 ``ASYNC_RESULT_TTL`` 名。


def _header_bytes(value: str) -> bytes:
    """将 HTTP 响应头字符串编码为 ASGI 字节串。

    Args:
        value: 待编码的响应头键值文本。

    Returns:
        采用 ``utf-8`` 与 ``surrogateescape`` 编码后的字节串。
    """
    return value.encode("utf-8", errors="surrogateescape")


async def _send_json(
    send,
    status: int,
    body: dict[str, Any] | bytes,
    *,
    headers: Mapping[str, str] | None = None,
) -> None:
    """向 ASGI ``send`` 通道发送 JSON 或原始字节 HTTP 响应。

    Args:
        send: ASGI 发送回调。
        status: HTTP 状态码。
        body: 响应体字典（序列化为 JSON）或原始字节。
        headers: 附加响应头映射。
    """
    payload = body if isinstance(body, (bytes, bytearray)) else json.dumps(body, ensure_ascii=False).encode("utf-8")
    extra = [(_header_bytes(k), _header_bytes(v)) for k, v in (headers or {}).items()]
    if isinstance(body, (bytes, bytearray)):
        ctype = b"application/octet-stream"
    else:
        ctype = b"application/json; charset=utf-8"
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", ctype),
                (b"content-length", str(len(payload)).encode("ascii")),
                *extra,
            ],
        }
    )
    await send({"type": "http.response.body", "body": bytes(payload), "more_body": False})


def _request_host(scope) -> str:
    """从 ASGI ``scope`` 提取去除端口与用户信息的请求 Host。

    Args:
        scope: ASGI 请求作用域字典。

    Returns:
        归一化后的 Host 字符串；缺失时返回空串。
    """
    for k, v in scope.get("headers", []):
        if k == b"host":
            host = v.decode("latin-1", errors="ignore").strip()
            if "@" in host:
                host = host.rsplit("@", 1)[-1]
            if host.startswith("["):  # IPv6 带端口：[::1]:1234
                inner = host.split("]", 1)[0] + "]"
                return inner
            if host.rsplit(":", 1)[-1].isdigit():
                return host.rsplit(":", 1)[0]
            return host.rsplit(",", 1)[0]
    return ""


def _request_scheme(scope) -> str:
    """解析请求协议（优先读取 ``x-forwarded-proto``）。

    Args:
        scope: ASGI 请求作用域字典。

    Returns:
        ``"http"`` 或 ``"https"``（非法头值回退 ``scope["scheme"]``）。
    """
    for k, v in scope.get("headers", []):
        if k == b"x-forwarded-proto":
            value = v.decode("latin-1", errors="ignore").split(",")[0].strip().lower()
            return value if value in ("http", "https") else scope.get("scheme", "http")
    return str(scope.get("scheme") or "http")


def _resource_metadata_url(scope) -> str:
    """构造 RFC 9728 受保护资源元数据发现端点 URL。

    Args:
        scope: ASGI 请求作用域字典。

    Returns:
        ``/.well-known/oauth-protected-resource`` 完整 URL。
    """
    return f"{'https' if scope.get('scheme') == 'https' else _request_scheme(scope)}://{_request_host(scope)}/.well-known/oauth-protected-resource"


def _host_allowed(host: str) -> bool:
    """按 ``ALLOWED_HOSTS`` 校验请求 Host 是否合法（DEBUG 下恒放行）。

    Args:
        host: 去除端口后的请求 Host。

    Returns:
        允许访问时返回 ``True``，否则返回 ``False``。
    """
    if bool(settings.DEBUG):
        return True
    host = (host or "").lower().strip(".")
    if not host:
        return False
    # 白名单只取 settings.ALLOWED_HOSTS（生产由部署显式给定）。**不得**
    # 兜底追加 "*" 或空列表——否则非法 Host 头（含 SRV 反射 / 点击劫持
    # 前置探测）一律放行，Host 校验形同虚设。
    allowed = [str(h).lower() for h in (getattr(settings, "ALLOWED_HOSTS", []) or [])]
    if "*" in allowed:
        return True
    if not allowed:
        return False
    for pattern in allowed:
        pattern = str(pattern).lower()
        if pattern.startswith("."):
            base = pattern.lstrip(".")
            if host == base or host.endswith("." + base):
                return True
        elif fnmatch.fnmatchcase(host, pattern) or host == pattern:
            return True
    return False


async def _read_body(scope, receive) -> tuple[bytes | None, "ReplayReceive"]:
    """读取并缓冲请求体（1MiB 上限），并生成**可重放**的 receive。

    ASGI ``receive`` 只能消费一次：门禁层要先读 body（413 / JSON-RPC 解析 /
    scope 预检 / 限流档位判定），协议层（SDK 无状态传输层）随后还要
    **再读一次** body 完成握手——因此与 SDK 自带 ``RequestBodyLimitMiddleware``
    同形，这里把 body 缓冲下来、receive 重写为回放闭包（先回放已消费消息、
    再放行后续消息直穿原 receive）。

    Args:
        scope: ASGI 请求作用域字典。
        receive: 原始 ASGI 接收回调。

    Returns:
        二元组 ``(body, replay)``。``body`` 为 ``None`` 表示超过 1MiB 上限，
        调用方直接返回 413 且不进入协议层；超限情形下 ``replay`` 也为 ``None``
        （连接由响应收尾自然收束，无需抽干余量）。
    """
    from collections import deque

    received_body = bytearray()
    over = False
    trailing: dict | None = None
    while True:
        message = await receive()
        if message.get("type") != "http.request":
            # 尾消息（http.disconnect 等）：入队回放，不在此判定超限。
            trailing = message
            break
        chunk = message.get("body", b"")
        if over:
            # 已超限：丢弃全部后续 chunk，抽干到本段 body 结束。
            if not message.get("more_body", False):
                break
            continue
        if len(received_body) + len(chunk) > _MAX_BODY:
            over = True
            received_body.clear()
            continue
        received_body.extend(chunk)
        if not message.get("more_body", False):
            break

    replay_messages: deque[dict] = deque()
    if not over:
        replay_messages.append(
            {"type": "http.request", "body": bytes(received_body), "more_body": False}
        )
    if trailing is not None:
        replay_messages.append(trailing)

    def _make_replay(source_receive=receive, messages=replay_messages) -> "ReplayReceive":
        """构造先回放缓冲消息、再透传源回调的 ASGI receive 闭包。

        Args:
            source_receive: 原始 ASGI 接收回调。
            messages: 已缓冲待回放的消息队列。

        Returns:
            可重放的异步接收函数。
        """

        async def replay() -> dict:
            """返回队首缓冲消息，队列耗尽后透传源 ``receive``。

            Returns:
                ASGI 消息字典。
            """
            if messages:
                return messages.popleft()
            return await source_receive()

        return replay

    if over:
        return None, None
    return bytes(received_body), _make_replay()


def manager_for_request():
    """构造处理**这一个请求**用的全新会话管理器（无状态模式）。

    ``manager.run()`` 是**一次性** lifespan（同一实例只能进入一次），且
    ``handle_request`` 只在它进入期间可用。逐请求创建 + ``run()`` 上下文
    包住该请求的协议处理（与仓库既有验收样板
    ``apps/agent/tests/test_mcp_protocol.py`` 同形）：请求吐完即退出上下文、
    manager 丢弃。无状态模式没有跨请求会话状态，逐请求 lifespan 开销
    （低层 Server 实例 + 空任务组）可忽略；换来启动栅栏/跨循环销毁/
    常驻保活任务的三类竞态全部消解。

    Returns:
        新建的无状态 ``StreamableHTTPSessionManager`` 实例。
    """
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

    from src.apps.mcp.services import callbacks as callback_service

    return StreamableHTTPSessionManager(
        callback_service.build_server(), stateless=True, json_response=True
    )


def shutdown_mcp_runtime() -> None:
    """停机钩子（尽力而为，当前为空操作）。

    逐请求 manager 的生命周期随请求循环自行收束，无跨请求常驻句柄需要
    释放——保留此入口与历史 ASGI 引导的停机接线兼容。
    """
    return None


def _bearer_from_scope(scope) -> str:
    """从 ASGI 请求头提取 Bearer 凭据原文。

    Args:
        scope: ASGI 请求作用域字典。

    Returns:
        Bearer token 字符串；缺失或非 Bearer 方案时返回空串。
    """
    for k, v in scope.get("headers", []):
        if k == b"authorization":
            value = v.decode("latin-1", errors="ignore").strip()
            if value[:7].lower() == "bearer ":
                return value[7:].strip()
            return ""
    return ""


async def _resolve_identity(scope) -> tuple[McpAuthIdentity | None, int | None, dict | None, dict[str, str] | None]:
    """将请求中的 Bearer 凭据解析为 MCP 身份或错误响应元组。

    Args:
        scope: ASGI 请求作用域字典。

    Returns:
        四元组 ``(identity, status, payload, headers)``。成功时后三项为
        ``None``；失败时 ``identity`` 为 ``None`` 并附带 401 状态与响应头。
    """
    raw = _bearer_from_scope(scope)
    if not raw:
        return (
            None,
            401,
            {"error": "invalid_token", "error_description": "Missing bearer token"},
            {"WWW-Authenticate": f'Bearer resource_metadata="{_resource_metadata_url(scope)}"'},
        )
    def resolve():
        token = mcp_tokens.parse_token(raw)
        return token, key_service.get_by_client_id(token.client_id)

    try:
        token, key = await owned_database_sync_to_async(resolve, thread_sensitive=False)()
    except McpTokenError as error:
        desc = {
            "expired": "Token expired",
            "missing": "Missing bearer token",
            "malformed": "Malformed token",
            "type_mismatch": "Invalid token",
            "revoked": "Token revoked",
            "key_inactive": "Credential inactive",
        }.get(error.reason, "Invalid token")
        return (
            None,
            401,
            {"error": "invalid_token", "error_description": desc},
            {"WWW-Authenticate": f'Bearer resource_metadata="{_resource_metadata_url(scope)}"'},
        )
    if key is None:
        return (
            None,
            401,
            {"error": "invalid_token", "error_description": "Credential inactive"},
            {"WWW-Authenticate": f'Bearer resource_metadata="{_resource_metadata_url(scope)}"'},
        )
    from src.apps.core.api_key.models import _RiskMax

    identity = McpAuthIdentity(token, str(key.risk_max or _RiskMax.WRITE))
    return identity, None, None, None


def _jsonrpc_methods(body: bytes) -> list[dict]:
    """从 JSON-RPC 请求体（单条或批处理）中提取包含方法名的对象列表。

    Args:
        body: 原始 HTTP 请求体字节。

    Returns:
        合法 JSON-RPC 请求字典列表；解析失败返回空列表。
    """
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError):
        return []
    items = data if isinstance(data, list) else [data]
    return [item for item in items if isinstance(item, dict) and isinstance(item.get("method"), str)]


_SCOPE_ORDER = {"mcp:read": 0, "mcp:write": 1, "mcp:danger": 2, "mcp:system": 3}


def _required_scope_of_tool(tool_name: str) -> str | None:
    """查询工具执行所需的最低 MCP scope。

    Args:
        tool_name: 工具名称。

    Returns:
        所需 scope 字符串；工具未注册或无实现时返回 ``None``。
    """
    from src.apps.mcp.services.catalog import lookup_tool

    found = lookup_tool(str(tool_name or "").strip())
    if found is None or found.spec.handler is None:
        return None
    spec = found.spec
    return required_scope_for(str(spec.risk_level.value).lower(), bool(spec.requires_approval))


async def _scope_precheck(body: bytes, identity, scope) -> dict | None:
    """预检请求体中的 ``tools/call`` 是否超出当前 token scope。

    Args:
        body: 原始 HTTP 请求体字节。
        identity: 当前请求的 MCP 认证身份。
        scope: ASGI 请求作用域字典。

    Returns:
        存在权限不足调用时返回包含 ``status``/``payload``/``headers`` 的
        403 响应字典，否则返回 ``None``。
    """
    required = ""
    for item in _jsonrpc_methods(body):
        if item.get("method") != "tools/call":
            continue
        params = item.get("params")
        name = str(params.get("name") or "") if isinstance(params, dict) else ""
        req = _required_scope_of_tool(name)
        if not req or identity.has_scope(req):
            continue
        if _SCOPE_ORDER.get(req, -1) > _SCOPE_ORDER.get(required, -1):
            required = req
    if not required:
        return None
    # 头与回调层共用同一构造函数（参数间逗号完备，严格解析器可还原全字段）。
    header = build_insufficient_scope_header(
        existing_scopes=identity.token.scopes,
        required_scope=required,
        resource_metadata_url=_resource_metadata_url(scope),
    )
    return {
        "status": 403,
        "payload": {
            "error": "insufficient_scope",
            # body 文案按请求 locale 本地化（面向人）；WWW-Authenticate 头
            # 内机器字段恒英文，供协议解析器读。
            "error_description": _localized_insufficient_scope_description(
                required, _asgi_request_locale(scope)
            ),
            "required_scope": required,
        },
        "headers": {"WWW-Authenticate": header},
    }


def _asgi_request_locale(scope) -> str:
    """从 ASGI scope 读取请求语言（``?lang`` 优先，回退 ``Accept-Language``）。

    Django 的 ``get_request_locale`` 吃的是 DRF/HttpRequest，这里只有原始
    ASGI scope；协议字段机器化、受众是面板管理员/开发者，所以取不到就
    按 ``normalize_locale`` 的默认（英文）兜底，不抛出异常。

    Args:
        scope: ASGI 请求作用域字典。

    Returns:
        归一化后的语言代码。
    """
    try:
        from urllib.parse import parse_qs

        from src.util.api_i18n import normalize_locale

        query = str(scope.get("query_string") or b"").decode("latin-1")
        lang = parse_qs(query).get("lang", [""])[0]
        if lang:
            return normalize_locale(lang)
        header = ""
        for key, value in (scope.get("headers") or []):
            if str(key).lower() == "accept-language":
                header = str(value).decode("latin-1", "replace")
                break
        if not header:
            return normalize_locale(None)
        first = header.split(",")[0].strip().partition(";")[0].strip()
        return normalize_locale(first or None)
    except Exception:  # noqa: BLE001 - locale 解析失败一律回落默认
        from src.util.api_i18n import normalize_locale

        return normalize_locale(None)


def _qtr(text: str) -> str:
    """对响应头引号值做最小双引号转义。

    Args:
        text: 原始文本。

    Returns:
        双引号已替换为 ``%22`` 的字符串。
    """
    return str(text or "").replace('"', "%22")


def _body_has_async_call(body: bytes) -> bool:
    """判断请求体是否含必须走 worker 的 ``tools/call``（由 executor 单源判定）。

    边缘层据此决定**本人**是否持并发槽：异步调用执行期在 worker，槽由
    worker 持（生命周期 = 执行时长）；边缘层只对同步/目录/初始化请求持槽。

    Args:
        body: 原始 HTTP 请求体字节。

    Returns:
        包含异步工具调用时返回 ``True``，否则返回 ``False``。
    """
    from src.apps.mcp.services.executor import needs_async_execution

    for item in _jsonrpc_methods(body):
        if item.get("method") != "tools/call":
            continue
        params = item.get("params")
        name = str(params.get("name") or "").strip() if isinstance(params, dict) else ""
        if name and needs_async_execution(name):
            return True
    return False


def _credential_snapshot(key):
    """将 API Key 模型实例转换为限流用 ``Credential`` 快照。

    Args:
        key: ``ApiKey`` 模型实例。

    Returns:
        用于速率窗口与并发槽判定的 ``Credential`` 对象。
    """
    return key_service.Credential(
        credential_id=key.pk,
        client_id=key.client_id,
        key_prefix=key.key_prefix,
        subject_user_id=key.subject_user_id,
        subject_username=key.subject_user.userName,
        risk_max=key.risk_max,
        rate_limit=key.rate_limit,
        rate_window=key.rate_window_seconds,
        max_concurrent=key.max_concurrent,
        version=key.version,
    )


@dataclass
class _CredSnapshot:
    """边缘层速率/并发判定的一次性凭据事实（线程内读、循环线程用）。"""

    credential: key_service.Credential | None
    missing: bool


def _read_throttle_snapshot(client_id: str) -> _CredSnapshot:
    """按 ``client_id`` 读取限流凭据快照（外键访问仅发生在工作线程内）。

    Args:
        client_id: API Key 的 ``client_id``。

    Returns:
        包含凭据快照及缺失标志的 ``_CredSnapshot`` 实例。
    """
    key = key_service.get_by_client_id(client_id)
    if key is None:
        return _CredSnapshot(credential=None, missing=True)
    return _CredSnapshot(credential=_credential_snapshot(key), missing=False)


async def _check_throttle(
    identity, body: bytes
) -> tuple[int | None, dict[str, str] | None, bool]:
    """校验速率窗口并在同步请求场景下获取并发槽。

    Args:
        identity: 当前请求的 MCP 认证身份。
        body: 原始 HTTP 请求体字节。

    Returns:
        三元组 ``(status, headers, hold_cc)``。``status`` 非 ``None`` 表示
        被限流拒绝（429）；``hold_cc=True`` 表示边缘层已持并发槽，调用方
        **必须**在协议吐完或异常时调用 ``_release_concurrent``。含异步调用或
        纯目录/初始化的请求不占槽（异步由 worker 持槽）。
    """

    def _rate_probe() -> None:
        """在工作线程内探测凭据固定速率窗口。"""
        snapshot = _read_throttle_snapshot(identity.client_id)
        if snapshot.missing or snapshot.credential is None:
            return
        key_service.check_rate_window(snapshot.credential, identity.client_id)

    try:
        await owned_database_sync_to_async(_rate_probe, thread_sensitive=False)()
    except key_service.RateLimited as error:
        return 429, {"Retry-After": str(error.retry_after)}, False

    if _body_has_async_call(body):
        return None, None, False

    snapshot = await owned_database_sync_to_async(_read_throttle_snapshot, thread_sensitive=False)(identity.client_id)
    if snapshot.missing or snapshot.credential is None:
        return 429, {"Retry-After": "1"}, False

    def acquire() -> bool:
        """在工作线程内尝试占用一个并发槽。

        Returns:
            成功获取槽位返回 ``True``，否则返回 ``False``。
        """
        ok, _cc, _wait = key_service.acquire_concurrent(snapshot.credential, identity.client_id)
        return ok

    if not await sync_to_async(acquire, thread_sensitive=False)():
        return 429, {"Retry-After": "5"}, False
    return None, None, True


def _release_concurrent(client_id: str) -> None:
    """释放指定凭据占用的边缘并发槽（异常时仅告警并依赖 TTL 自愈）。

    Args:
        client_id: API Key 的 ``client_id``。
    """
    try:
        key_service.release_concurrent(client_id)
    except Exception as exc:  # noqa: BLE001 - TTL 自愈兜底
        Log.warning(f"[mcp] 并发计数释放失败（TTL 自愈）client={client_id}: {exc}")


async def _handle_task_query(scope, send) -> None:
    """处理 ``/api/mcp/task?task_id=`` 查询，仅允许发起凭据读取（IDOR 收口）。

    Args:
        scope: ASGI 请求作用域字典。
        send: ASGI 发送回调。
    """
    query: dict[str, list[str]] = {}
    raw_query = scope.get("query_string", b"")
    for pair in raw_query.split(b"&"):
        if not pair:
            continue
        try:
            k, _, v = pair.decode("latin-1", errors="ignore").partition("=")
            query.setdefault(k, []).append(v)
        except Exception:  # noqa: BLE001
            continue
    task_id = (query.get("task_id") or [""])[0].strip()
    identity, status, payload, _headers = await _resolve_identity(scope)
    if identity is None:
        await _send_json(send, status or 401, payload or {})
        return
    if not task_id:
        await _send_json(send, 400, {"error": "invalid_request", "error_description": "task_id required"})
        return
    from src.apps.workers.task_queue import TaskQueue

    result = await sync_to_async(TaskQueue.get_result, thread_sensitive=False)(task_id)
    if not isinstance(result, dict):
        await _send_json(send, 404, {"error": "not_found", "error_description": "task not found"})
        return
    scope_meta = result.get("scope") if isinstance(result.get("scope"), dict) else {}
    if str(scope_meta.get("client_id") or "") != identity.client_id:
        # IDOR：他人/失效凭据查询 → 404（与不存在同形，不泄漏存在性）。
        await _send_json(send, 404, {"error": "not_found", "error_description": "task not found"})
        return
    task_status = str(result.get("status") or "queued")
    data: dict[str, Any] = {"task_id": task_id, "status": task_status}
    if task_status == "ok":
        data["result"] = result.get("result")
    elif task_status == "error":
        data["error"] = str(result.get("error") or "")[:_MAX_ERROR_TEXT]
    elif task_status in ("denied", "timeout", "failed"):
        data["error"] = str(result.get("error") or task_status)[:_MAX_ERROR_TEXT]
        if isinstance(result.get("message"), str):
            from src.apps.agent.security.sanitizer import sanitize_text
            data["message"] = sanitize_text(result["message"])
    elif task_status == "skipped":
        data["reason"] = str(result.get("reason") or "")
    # running / deferred / queued：无附加字段（客户端继续轮询）。
    await _send_json(send, 200, {"data": data})


async def _handle(scope: dict, receive, send, *, task_query: bool = False) -> None:
    """单请求入口：依次执行门禁校验并委托协议处理或任务查询。

    Args:
        scope: ASGI 请求作用域字典。
        receive: ASGI 接收回调。
        send: ASGI 发送回调。
        task_query: 是否按 ``/api/mcp/task`` 查询端点处理。
    """
    path: str = scope.get("path") or ""
    method: str = str(scope.get("method") or "POST").upper()

    if task_query:
        # /api/mcp/task 允许 GET；其它方法 405。
        if method != "GET":
            await _send_json(send, 405, {"error": "method_not_allowed"})
            return
        await _handle_task_query(scope, send)
        return

    if method != "POST":
        await _send_json(send, 405, {"error": "method_not_allowed"})
        return

    # Host 头：不支持的 Host 返回 403（DEBUG 下放行所有 Host，与 CommonMiddleware 一致）。
    host = _request_host(scope)
    if not _host_allowed(host):
        await _send_json(send, 403, {"error": "host_not_allowed"})
        return

    body, replay = await _read_body(scope, receive)
    if body is None or replay is None:
        await _send_json(send, 413, {"error": "payload_too_large"})
        return

    # 认证（type=mcp token；Web/节点/过期/吊销 jti 全 401）。
    identity, status, payload, headers = await _resolve_identity(scope)
    if identity is None:
        await _send_json(send, status or 401, payload or {}, headers=headers or {})
        return

    event = None
    if path == MCP_EVENTS_PATH:
        from src.apps.mcp.services import webhooks

        try:
            event = webhooks.parse_event(scope.get("headers", ()), body)
        except ValueError:
            await _send_json(send, 400, {"error": "invalid_event"})
            return
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": webhooks.TOOL, "arguments": event.model_dump()}}).encode()

    # 节流：速率窗口恒查；含异步调用/纯目录的请求不占并发槽（异步槽由
    # worker 持执行期，同步/目录槽在 finally 释放）。
    status_code, retry_headers, hold_cc = await _check_throttle(identity, body)
    if status_code is not None:
        await _send_json(send, status_code, {"error": "rate_limited"}, headers=retry_headers or {})
        return

    try:
        # scope 预检（step-up 引导）。
        insufficient = await _scope_precheck(body, identity, scope)
        if insufficient is not None:
            await _send_json(send, insufficient["status"], insufficient["payload"], headers=insufficient["headers"])
            return

        if event is not None:
            status, payload = await webhooks.receive_event(identity, event)
            await _send_json(send, status, payload)
            return

        # 协议委托：逐请求 manager（run() 一次性 lifespan——见 manager_for_request
        # 头部说明），run() 上下文包住**这一次**请求的处理。
        manager = manager_for_request()
        # identity contextvar：SDK 回调（tools/list、tools/call）在 run() 任务组里
        # 派生的子任务上读它（anyio 子任务继承父任务上下文）——run() 进入前设置。
        set_current_identity(identity)
        async with manager.run():
            # 协议层拿**重放** receive：body 已被门禁消费过一次，SDK 无状态传输层
            # 需要**再读一遍** body 完成握手（ASGI receive 仅支持单次消费——
            # 不重放则传输层读到 http.disconnect 即挂死）。
            await manager.handle_request(scope, replay, send)
    finally:
        # 边缘层持槽的同步/目录请求：协议吐完（含 tools/call 同步执行）即释放。
        # 异步 enqueue 场景边缘层未持槽（_check_throttle 已判定），槽由 worker 持。
        if hold_cc:
            _release_concurrent(identity.client_id)
        # 每请求一个独立 ASGI 任务，显式复位防御异常路径残留。
        set_current_identity(None)


class McpHttpRouter:
    """ASGI 路由：``/api/mcp`` 协议入口 + ``/api/mcp/task`` 查询入口；
    其余请求原样透传给 fallback_app（天然 404 由 Django 出）。"""

    PREFIX = "/api/mcp"

    def __init__(self, fallback_app):
        """初始化 MCP HTTP 路由器。

        Args:
            fallback_app: 未命中 ``/api/mcp*`` 时透传的目标 ASGI 应用。
        """
        self.fallback_app = fallback_app

    async def __call__(self, scope: dict, receive, send) -> None:
        """分派 MCP HTTP 请求，其余请求透传给回退应用。

        Args:
            scope: ASGI 请求作用域字典。
            receive: ASGI 接收回调。
            send: ASGI 发送回调。
        """
        if scope.get("type") != "http":
            await self.fallback_app(scope, receive, send)
            return
        path: str = scope.get("path") or ""
        if path not in (self.PREFIX, MCP_TASK_PATH, MCP_EVENTS_PATH):
            await self.fallback_app(scope, receive, send)
            return
        try:
            if path == MCP_TASK_PATH:
                await _handle(scope, receive, send, task_query=True)
            else:
                await _handle(scope, receive, send)
        except Exception as exc:  # noqa: BLE001 - 协议入口不得炸断
            import traceback

            Log.error(f"[mcp] 入口异常 path={path}: {type(exc).__name__}: {exc}\n{traceback.format_exc(limit=8)}")
            try:
                await _send_json(send, 500, {"error": "internal_error"})
            except Exception:  # noqa: BLE001
                pass


__all__ = [
    "MCP_PATH",
    "MCP_TASK_PATH",
    "McpHttpRouter",
    "shutdown_mcp_runtime",
]
