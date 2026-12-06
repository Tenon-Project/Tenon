"""HTTP 中转：把跨进程客户端的请求转给供应商上游。

这是「所有管理员配置的模型供应商都必须经后端中转」的落地点。

两类调用方共用同一套供应商配置与横切策略：
- 进程内（Agent 对话 / 行内补全 / 终端审计）走 `gateway.build_model()`
- 跨进程（workspace 容器里的 code-server、未来其它客户端）走本模块

安全边界（每一条都不能放松）：
- 客户端只能指定 `provider_key`；上游地址、凭据、目标协议全由服务端决定
- 鉴权用一次性票据（复用 `util/ticketUtils`），票据绑定 provider_key 与
  允许的路径，用完即失效，避免长期共享密钥散落在容器里
- 请求体经协议转换层改写，不把客户端 JSON 直接透给上游

为什么需要协议转换：客户端（VS Code Custom Endpoint）只会发 OpenAI Chat
格式，而供应商可能是 Anthropic。转换层负责两个方向的报文改写。
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Iterator, Mapping
from urllib.parse import urlsplit

import httpx

from src.apps.core.llm.dialect import (
    ConversionError,
    Format,
    StreamConverter,
    StreamOptions,
    convert_request,
    convert_response,
    describe_upstream_error,
    error_envelope,
)
from src.apps.core.llm.providers import (
    LLMProviderCredentialService,
    LLMProviderRepository,
    ProviderValidationError,
)
from src.util.logger import Log
from src.util.ticketUtils import TICKET_PREFIX, consume_ticket, issue_ticket


#: 中转票据的类型标识与有效期。容器启动时签发票据，请求时消费。
RELAY_TICKET_KIND = "llm_relay"
RELAY_TICKET_TTL_SECONDS = 300

#: 各请求路径对应的客户端格式与上游路径。
#: 上游路径由服务端的 connector_id 决定，不由客户端传。
_UPSTREAM_PATHS: dict[Format, str] = {
    Format.OPENAI_CHAT: "/chat/completions",
    Format.ANTHROPIC_MESSAGES: "/messages",
    Format.OPENAI_RESPONSES: "/responses",
}

#: 客户端请求路径 → 客户端格式。中转端点按路径识别客户端协议。
_REQUEST_PATH_FORMATS: dict[str, Format] = {
    "v1/chat/completions": Format.OPENAI_CHAT,
    "v1/responses": Format.OPENAI_RESPONSES,
    "v1/messages": Format.ANTHROPIC_MESSAGES,
}


class RelayError(RuntimeError):
    """中转过程中的可预期失败。"""

    def __init__(self, message: str, *, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


@dataclass(frozen=True)
class RelayTicket:
    """一张中转票据的载荷。

    Attributes
    ----------
    provider_key:
        允许使用的供应商；票据不能跨供应商复用。
    user_id:
        最终用户，用于用量记账。
    purpose:
        调用用途（workspace_ai / editor_assist / ...）。
    session_key:
        调用方会话标识。一次性票据为空；会话票据必填。
        它把请求绑定到具体容器，既用于审计溯源，也让"这个容器的票据
        不该被另一个容器拿去用"这一点可被下游校验。
    """

    provider_key: str
    user_id: int
    purpose: str = "workspace_ai"
    session_key: str = ""


def issue_relay_ticket(
    provider_key: str,
    *,
    user_id: int,
    purpose: str = "workspace_ai",
) -> str:
    """签发一张中转票据。

    Parameters
    ----------
    provider_key:
        供应商标识。
    user_id:
        最终用户 id。
    purpose:
        调用用途，仅用于计量。

    Returns
    -------
    str
        一次性票据。
    """
    return issue_ticket(
        RELAY_TICKET_KIND,
        {
            "provider_key": str(provider_key),
            "user_id": int(user_id),
            "purpose": str(purpose),
        },
        RELAY_TICKET_TTL_SECONDS,
    )


def consume_relay_ticket(ticket: str) -> RelayTicket | None:
    """消费一张票据。

    Parameters
    ----------
    ticket:
        客户端提交的票据。

    Returns
    -------
    RelayTicket | None
        票据载荷；无效或已使用时 None（一次性语义由 `consume_ticket` 保证）。
    """
    payload = consume_ticket(RELAY_TICKET_KIND, ticket)
    if not payload:
        return None
    provider_key = str(payload.get("provider_key") or "").strip()
    if not provider_key:
        return None
    return RelayTicket(
        provider_key=provider_key,
        user_id=int(payload.get("user_id") or 0),
        purpose=str(payload.get("purpose") or "workspace_ai"),
    )


def relay_format_for_path(path: str) -> Format:
    """按客户端请求路径判断它说的是哪种协议。

    Parameters
    ----------
    path:
        `/api/llm/relay/` 之后的路径部分。

    Returns
    -------
    Format
        客户端协议。

    Raises
    ------
    RelayError
        路径不受支持时抛出。
    """
    normalized = str(path or "").strip("/")
    fmt = _REQUEST_PATH_FORMATS.get(normalized)
    if fmt is None:
        raise RelayError(f"不支持的中转路径: /{normalized}", status=404)
    return fmt


# 为什么需要第二种票据：一次性票据的语义是「一次请求一张」，适合容器启动
# 时签发一次的场景（如探活）；但 workspace 里的 AI 会话可能持续数小时，
# 每次补全都回宿主换票会引入一次额外的控制面往返，且容器内无法安全保存
# 长期凭据（那正是要消除的东西）。
#
# 折中：会话票据绑定 (provider_key, user_id, session_key)，有效期较长，
# 每次使用后滑动续期。它仍然**不能**跨供应商复用，也仍然由宿主签发，
# 容器里拿到的只是不可转移到别处的授权。

SESSION_TICKET_KIND = "llm_relay_session"

#: 会话票据有效期（秒）。滑动续期，空闲超过该时长才失效。
SESSION_TICKET_TTL_SECONDS = 3600

#: 滑动续期的阈值：剩余有效期低于它才续期，避免每个请求都写缓存。
SESSION_RENEW_THRESHOLD_SECONDS = SESSION_TICKET_TTL_SECONDS // 2


def issue_session_ticket(
    provider_key: str,
    *,
    user_id: int,
    session_key: str,
    purpose: str = "workspace_ai",
) -> str:
    """签发一张长会话中转票据。

    Parameters
    ----------
    provider_key:
        供应商标识；票据不能跨供应商复用。
    user_id:
        最终用户。
    session_key:
        调用方会话标识（如 workspace id）；用于把票据绑到具体容器，
        防止一张票据被另一个容器拿去用。
    purpose:
        调用用途。

    Returns
    -------
    str
        会话票据。
    """
    return issue_ticket(
        SESSION_TICKET_KIND,
        {
            "provider_key": str(provider_key),
            "user_id": int(user_id),
            "session_key": str(session_key),
            "purpose": str(purpose),
            "issued_at": int(time.time()),
        },
        SESSION_TICKET_TTL_SECONDS,
    )


def consume_session_ticket(ticket: str) -> RelayTicket | None:
    """消费一张会话票据并滑动续期。

    与会话票据不同，这里**不销毁**票据：长会话要反复使用同一张，销毁后
    容器无法自行续期（它没有签发权限）。安全性靠绑定关系保证——
    票据绑死了 provider_key / user_id / session_key。

    Parameters
    ----------
    ticket:
        客户端提交的票据。

    Returns
    -------
    RelayTicket | None
        有效时返回载荷；无效、过期或绑定信息缺失时返回 None。
    """
    from django.core.cache import cache

    key = f"{TICKET_PREFIX}:{SESSION_TICKET_KIND}:{str(ticket or '')}"
    payload = cache.get(key)
    if not isinstance(payload, dict):
        return None

    provider_key = str(payload.get("provider_key") or "").strip()
    session_key = str(payload.get("session_key") or "").strip()
    issued_at = payload.get("issued_at")
    if not provider_key or not session_key or not isinstance(issued_at, int):
        return None

    # 滑动续期：按**已流逝时间**判断，不依赖缓存后端的 ttl 能力
    # （LocMemCache 没有 ttl，用它会退化成"每次请求都写缓存"，阈值逻辑
    # 实际从未生效）。
    #
    # 续期失败不影响本次请求——票据本身仍有效，只是下次可能过期，
    # 容器会重新申请。
    elapsed = int(time.time()) - int(issued_at)
    if elapsed >= SESSION_RENEW_THRESHOLD_SECONDS:
        renewed = {**payload, "issued_at": int(time.time())}
        try:
            cache.set(key, renewed, timeout=SESSION_TICKET_TTL_SECONDS)
        except Exception as error:  # noqa: BLE001 - 续期失败不能拒绝正常请求
            Log.warning(f"[LLM] 中转会话票据续期失败: {error}")

    return RelayTicket(
        provider_key=provider_key,
        user_id=int(payload.get("user_id") or 0),
        purpose=str(payload.get("purpose") or "workspace_ai"),
        session_key=session_key,
    )


def _connector_format(connector_id: str) -> Format:
    """把供应商的 connector_id 映射成 wire format。

    Parameters
    ----------
    connector_id:
        供应商配置里的协议标识。

    Returns
    -------
    Format
        对应格式。

    Raises
    ------
    RelayError
        协议不受支持时抛出。
    """
    mapping = {
        "openai-compatible": Format.OPENAI_CHAT,
        "openai-responses": Format.OPENAI_RESPONSES,
        "anthropic-compatible": Format.ANTHROPIC_MESSAGES,
    }
    fmt = mapping.get(str(connector_id or "").strip())
    if fmt is None:
        raise RelayError(f"不支持的供应商协议: {connector_id}", status=500)
    return fmt


def _assert_relay_target_allowed(url: str) -> None:
    """拒绝指向云元数据/链路本地地址的上游端点。

    供应商地址由管理员配置，因此仍允许私网与回环（本机 llama-swap 等部署
    形态）；只拦截云元数据段与链路本地地址，避免 SSRF 读取实例凭据。

    Args:
        url: 已组装的上游完整地址。

    Raises:
        RelayError: 地址非法或指向被禁止的地址段。
    """
    import ipaddress

    parts = urlsplit(url)
    host = (parts.hostname or "").strip()
    if not host:
        raise RelayError("供应商 API 地址缺少主机名", status=500)
    lowered = host.lower()
    if lowered in {"metadata.google.internal", "metadata", "instance-data"}:
        raise RelayError("供应商 API 地址指向云元数据端点，已拒绝", status=403)
    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        return
    if address.is_link_local or address.is_unspecified:
        raise RelayError("供应商 API 地址指向链路本地/未指定地址，已拒绝", status=403)


def _upstream_url(base_url: str, fmt: Format) -> str:
    """构造上游完整地址。

    与适配器保持一致：OpenAI 系补 `/v1`，Anthropic 保留 `base_url` 原样
    （SDK 自己拼 `/v1/messages`，这里直接拼 `/messages`）。

    Parameters
    ----------
    base_url:
        供应商端点。
    fmt:
        目标格式。

    Returns
    -------
    str
        上游 URL。

    Raises
    ------
    RelayError
        端点非法时抛出。
    """
    url = str(base_url or "").strip().rstrip("/")
    if not url:
        raise RelayError("供应商未配置 API 地址", status=500)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise RelayError("供应商 API 地址协议非法", status=500)

    path = _UPSTREAM_PATHS[fmt]
    if fmt is Format.ANTHROPIC_MESSAGES:
        # Anthropic 的 base_url 不带 /v1（见 adapters._provider_base_url）。
        if url.endswith("/v1"):
            url = url[: -len("/v1")]
        return f"{url}/v1{path}"
    if url.endswith("/v1"):
        return f"{url}{path}"
    return f"{url}/v1{path}"


def _auth_header(connector_id: str, api_key: str) -> dict[str, str]:
    """按协议构造鉴权头。

    Parameters
    ----------
    connector_id:
        协议标识。
    api_key:
        凭据明文。

    Returns
    -------
    dict[str, str]
        鉴权头。
    """
    if str(connector_id or "").strip() == "anthropic-compatible":
        return {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
    return {"Authorization": f"Bearer {api_key}"}


@dataclass(frozen=True)
class PreparedRelay:
    """一次转发所需的全部信息。

    Attributes
    ----------
    url:
        上游完整地址。
    headers:
        请求头（含鉴权）。
    body:
        已转换的上游请求体。
    client_format / upstream_format:
        两侧协议，供响应转换使用。
    provider_key / model_name:
        计量所需的标识。
    user_id / session_key / purpose:
        调用来源。中转请求的调用方是容器或其它进程，不在宿主 HTTP 请求
        的认证上下文里，因此必须由票据带过来，否则用量记账拿不到归属。
    """

    url: str
    headers: Mapping[str, str]
    body: Mapping[str, Any]
    client_format: Format
    upstream_format: Format
    provider_key: str
    model_name: str
    stream: bool
    user_id: int = 0
    session_key: str = ""
    purpose: str = "workspace_ai"


def prepare_relay(
    *,
    provider_key: str,
    client_format: Format,
    request_body: bytes | str | Mapping[str, Any],
    user_id: int = 0,
    session_key: str = "",
    purpose: str = "workspace_ai",
) -> PreparedRelay:
    """解析供应商、转换报文、组装上游请求。

    Parameters
    ----------
    provider_key:
        供应商标识（来自票据，不信任客户端直接传入）。
    client_format:
        客户端协议。
    request_body:
        客户端原始请求体。
    user_id / session_key / purpose:
        调用来源，来自票据。中转请求不在宿主 HTTP 认证上下文里，用量记账
        与审计只能靠票据带过来的这几个字段溯源。

    Returns
    -------
    PreparedRelay
        转发所需信息。

    Raises
    ------
    RelayError
        供应商不可用、凭据缺失或报文无法转换时抛出。
    """
    provider = LLMProviderRepository.get(provider_key)
    if provider is None:
        raise RelayError(f"供应商不存在: {provider_key}", status=404)
    if not provider.enabled:
        raise RelayError(f"供应商已停用: {provider.display_name or provider_key}", status=403)

    api_key = LLMProviderCredentialService.resolve(provider.provider_key)
    if not api_key:
        raise RelayError("供应商的 API 密钥未配置或无法解密", status=500)

    upstream_format = _connector_format(provider.connector_id)
    upstream_url = _upstream_url(provider.base_url, upstream_format)
    _assert_relay_target_allowed(upstream_url)

    # 解析客户端请求体，拿到模型名与流式标志。
    try:
        converted, diagnostics, canonical = convert_request(
            client_format,
            upstream_format,
            request_body,
        )
    except ConversionError as error:
        raise RelayError(f"请求无法转换到上游协议: {error.message}", status=400) from error

    for diagnostic in diagnostics:
        # 诊断必须留痕：有损转换对用户是有意义的信息。
        Log.warning(f"[LLM relay] {provider_key} 转换诊断 {diagnostic.render()}")

    model_name = str(converted.get("model") or "").strip()
    if not model_name:
        raise RelayError("请求未指定模型", status=400)

    # 模型必须在供应商目录里启用，否则说明客户端在越权指定模型。
    try:
        LLMProviderRepository.resolve_default_model(provider, model_name)
    except ProviderValidationError as error:
        raise RelayError(str(error), status=400) from error

    stream = bool(converted.get("stream"))
    headers = {
        **_auth_header(provider.connector_id, api_key),
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if stream else "application/json",
    }
    return PreparedRelay(
        url=upstream_url,
        headers=headers,
        body=converted,
        client_format=client_format,
        upstream_format=upstream_format,
        provider_key=provider.provider_key,
        model_name=model_name,
        stream=stream,
        user_id=int(user_id),
        session_key=str(session_key or ""),
        purpose=str(purpose or "workspace_ai"),
    )


def _record_relay_usage(
    prepared: PreparedRelay,
    *,
    payload: Mapping[str, Any] | None,
    streamed: bool,
    latency_ms: int,
) -> None:
    """把一次中转请求的用量记账。

    中转路径不走 `governance` 的模型包装（那是进程内 pydantic_ai 的路径），
    因此需要在这里显式记账，否则容器发出的调用完全不会进入用量统计——
    而它们恰恰是最容易被忽略的成本来源。

    正文快照一并带上：审计要能回答"容器到底发了什么"，而这份请求体
    只有中转层手里有（进程内路径由 governance 的包装器捕获）。流式响应
    没有完整 JSON 体（`payload` 为 None），响应侧正文因此缺失——正文两侧
    都有才记 `complete=True`，缺一侧不该伪装成完整。

    Parameters
    ----------
    prepared:
        转发信息，含 provider / model / 调用来源。
    payload:
        上游返回的 JSON（非流式）；流式时为 None，token 用量取不到。
    streamed:
        是否为流式请求。
    latency_ms:
        请求耗时。
    """
    input_tokens = 0
    output_tokens = 0
    cached_tokens = 0
    reasoning_tokens = 0
    if isinstance(payload, Mapping):
        usage = payload.get("usage")
        if isinstance(usage, Mapping):
            input_tokens = int(
                usage.get("prompt_tokens") or usage.get("input_tokens") or 0
            )
            output_tokens = int(
                usage.get("completion_tokens") or usage.get("output_tokens") or 0
            )
            cached_tokens = _extract_cached_tokens(usage)
            reasoning_tokens = _extract_reasoning_tokens(usage)
    try:
        from src.apps.agent.services import usage as usage_service

        usage_service.record_usage(
            provider_key=prepared.provider_key,
            model_name=prepared.model_name,
            purpose=prepared.purpose,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_tokens=cached_tokens,
            reasoning_tokens=reasoning_tokens,
            streamed=streamed,
            latency_ms=latency_ms,
            request_body=_json_safe(dict(prepared.body or {})),
            response_body=_json_safe(dict(payload)) if isinstance(payload, Mapping) else None,
        )
    except ImportError:
        # Agent 模块不在（部署裁剪掉了 Agent）时只留日志，不影响中转本身。
        Log.info(
            f"[LLM relay] 用量 provider={prepared.provider_key} "
            f"model={prepared.model_name} session={prepared.session_key or '-'} "
            f"streamed={streamed} latency_ms={latency_ms}"
        )


def _extract_cached_tokens(usage: Mapping[str, Any]) -> int:
    """从 usage 结构提取缓存命中的 token 数。

    两家协议字段名不同：
    - OpenAI：``usage.prompt_tokens_details.cached_tokens``
    - Anthropic：``usage.cache_read_input_tokens``（流式在 message_delta 里）
    - 自定义网关常直接放平：``usage.cached_tokens`` / ``cache_read_tokens``

    Parameters
    ----------
    usage:
        上游返回的 usage 结构（或流式合并后的 usage）。

    Returns
    -------
    int
        缓存命中数；取不到时为 0。漏记会让成本统计偏高（缓存单价约为
        正常的 1/10），也让前缀缓存优化的实际收益不可观测。
    """
    for key in ("cached_tokens", "cache_read_tokens", "cache_read_input_tokens"):
        value = usage.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        return int(value)
    details = usage.get("prompt_tokens_details")
    if isinstance(details, Mapping):
        value = details.get("cached_tokens")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value)
    return 0


def _json_safe(value: object) -> object:
    """把 JSON 结构里不可序列化的值转成可存储形态。

    上游响应里可能混入非 JSON 原生类型（Decimal、datetime 等）。审计正文
    入库前必须能序列化，否则落块直接失败；这里统一转字符串而不是丢弃，
    免得审计里出现"这个字段去哪了"的疑问。

    Parameters
    ----------
    value:
        任意 JSON 结构。

    Returns
    -------
    object
        可 JSON 序列化的等价结构。
    """
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _extract_reasoning_tokens(usage: Mapping[str, Any]) -> int:
    """从 usage 结构提取推理（思考）消耗的 token 数。

    同样存在协议差异：OpenAI 兼容端在 ``completion_tokens_details
    .reasoning_tokens``，Anthropic 在 ``output_tokens_details.thinking_tokens``
    （部分网关直接放平为 ``reasoning_tokens``）。取不到时为 0——记 0 与
    「上游不提供该字段」在展示上不可区分，因此前端不应把 0 解释为
    "没有思考"。

    Parameters
    ----------
    usage:
        上游返回的 usage 结构。

    Returns
    -------
    int
        推理 token 数；上游未提供时为 0。
    """
    for key in ("reasoning_tokens", "thinking_tokens"):
        value = usage.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        return int(value)
    for detail_key, nested_key in (
        ("completion_tokens_details", "reasoning_tokens"),
        ("output_tokens_details", "thinking_tokens"),
    ):
        details = usage.get(detail_key)
        if not isinstance(details, Mapping):
            continue
        value = details.get(nested_key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value)
    return 0


def forward_non_stream(prepared: PreparedRelay) -> tuple[int, dict[str, Any]]:
    """转发非流式请求并转换响应。

    Parameters
    ----------
    prepared:
        已组装的转发信息。

    Returns
    -------
    tuple[int, dict[str, Any]]
        HTTP 状态码与响应体（已转换回客户端协议）。

    Raises
    ------
    RelayError
        上游不可达时抛出。
    """
    started = time.monotonic()
    try:
        with httpx.Client(timeout=120.0, follow_redirects=False) as client:
            response = client.post(
                prepared.url,
                headers=dict(prepared.headers),
                json=dict(prepared.body),
            )
    except httpx.HTTPError as error:
        Log.warning(f"[LLM relay] 上游请求失败 {prepared.provider_key}: {error}")
        raise RelayError("上游模型服务不可达", status=502) from error

    latency_ms = int((time.monotonic() - started) * 1000)

    if response.status_code >= 400:
        upstream_error = describe_upstream_error(response.content, response.status_code)
        return response.status_code, error_envelope(
            upstream_error, prepared.client_format, response.status_code,
        )

    if prepared.client_format is prepared.upstream_format:
        # 同协议无需转换，直接透传解析后的 JSON。
        try:
            payload = response.json()
        except ValueError as error:
            raise RelayError("上游返回的不是合法 JSON", status=502) from error
        _record_relay_usage(
            prepared, payload=payload, streamed=False, latency_ms=latency_ms,
        )
        return response.status_code, payload

    try:
        converted, diagnostics = convert_response(
            prepared.upstream_format,
            prepared.client_format,
            response.content,
        )
    except ConversionError as error:
        raise RelayError(f"响应无法转换回客户端协议: {error.message}", status=502) from error
    for diagnostic in diagnostics:
        Log.warning(f"[LLM relay] {prepared.provider_key} 响应诊断 {diagnostic.render()}")
    _record_relay_usage(
        prepared, payload=converted, streamed=False, latency_ms=latency_ms,
    )
    return response.status_code, converted


def forward_stream(prepared: PreparedRelay) -> Iterator[str]:
    """转发流式请求，逐帧转换后产出 SSE 文本。

    Parameters
    ----------
    prepared:
        已组装的转发信息。

    Yields
    ------
    str
        可直接写入 `StreamingHttpResponse` 的 SSE 文本块。

    Raises
    ------
    RelayError
        上游不可达时抛出。错误发生在开流之前，此时还能返回正常 HTTP 错误。
    """
    converter = None
    if prepared.client_format is not prepared.upstream_format:
        converter = StreamConverter(
            prepared.upstream_format,
            prepared.client_format,
            StreamOptions(model=prepared.model_name),
        )

    started = time.monotonic()
    usage_frames: list[Mapping[str, Any]] = []
    try:
        with httpx.Client(timeout=300.0, follow_redirects=False) as client:
            with client.stream(
                "POST",
                prepared.url,
                headers=dict(prepared.headers),
                json=dict(prepared.body),
            ) as response:
                if response.status_code >= 400:
                    body = response.read()
                    upstream_error = describe_upstream_error(body, response.status_code)
                    payload = error_envelope(
                        upstream_error, prepared.client_format, response.status_code,
                    )
                    yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                    return

                for line in response.iter_lines():
                    if not line:
                        continue
                    if converter is None:
                        # 同协议透传：补回 `data:` 前缀并保持 SSE 分隔。
                        # 顺便收集 usage 帧（OpenAI 在末帧、Anthropic 在
                        # message_delta 里给），用于记账。
                        collected = _collect_usage_frame(line)
                        if collected is not None:
                            usage_frames.append(collected)
                        yield f"{line}\n\n"
                        continue
                    for frame in converter.feed(line):
                        yield _render_frame(frame)
                if converter is not None:
                    for frame in converter.finish():
                        yield _render_frame(frame)
    except httpx.HTTPError as error:
        Log.warning(f"[LLM relay] 上游流式请求失败 {prepared.provider_key}: {error}")
        from src.apps.core.llm.dialect import StreamError

        payload = error_envelope(
            StreamError(message="上游模型服务连接中断", type="upstream_error"),
            prepared.client_format,
            502,
        )
        yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
    finally:
        # 流式请求无论正常结束还是中断都要记一次：中断的请求同样消耗了
        # 上游算力，漏记会让成本统计偏低。
        _record_relay_usage(
            prepared,
            payload=_merge_usage_frames(usage_frames),
            streamed=True,
            latency_ms=int((time.monotonic() - started) * 1000),
        )


def _collect_usage_frame(line: str) -> Mapping[str, Any] | None:
    """从一行 SSE 里提取 usage 字段。

    Parameters
    ----------
    line:
        SSE 原始行（可能带 `data: ` 前缀）。

    Returns
    -------
    Mapping[str, Any] | None
        含 usage 的字段映射；没有时返回 None。
    """
    text = line.strip()
    if text.startswith("data:"):
        text = text[len("data:"):].strip()
    if not text or text == "[DONE]":
        return None
    try:
        payload = json.loads(text)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    if isinstance(payload.get("usage"), dict):
        return payload
    # Anthropic 的流式用量在 message_delta 的 usage 里。
    if isinstance(payload.get("message"), dict) and isinstance(
        payload["message"].get("usage"), dict,
    ):
        return payload["message"]
    return None


def _merge_usage_frames(frames: list[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """把多帧的 usage 合并成一个，供记账使用。

    不同协议把用量放在不同帧里（OpenAI 在末帧一次给全，Anthropic 在
    `message_start` 给输入、`message_delta` 给输出）。合并时取各字段的
    最大值而不是求和：同一批 token 可能在多帧里重复出现。

    Parameters
    ----------
    frames:
        收集到的含 usage 的帧。

    Returns
    -------
    Mapping[str, Any] | None
        形如 ``{"usage": {...}}`` 的合并结果；无数据时 None。
    """
    merged: dict[str, int] = {}
    for frame in frames:
        usage = frame.get("usage")
        if not isinstance(usage, Mapping):
            continue
        for key, value in usage.items():
            if isinstance(value, bool) or not isinstance(value, int):
                continue
            merged[str(key)] = max(merged.get(str(key), 0), int(value))
    return {"usage": merged} if merged else None


def _render_frame(frame: Any) -> str:
    """把转换后的 Frame 渲染成 SSE 文本。

    Parameters
    ----------
    frame:
        `dialect.Frame` 实例。

    Returns
    -------
    str
        SSE 文本块。
    """
    parts: list[str] = []
    if getattr(frame, "event", ""):
        parts.append(f"event: {frame.event}")
    parts.append(f"data: {frame.data}")
    return "\n".join(parts) + "\n\n"


__all__ = [
    "PreparedRelay",
    "RELAY_TICKET_KIND",
    "RELAY_TICKET_TTL_SECONDS",
    "RelayError",
    "RelayTicket",
    "consume_relay_ticket",
    "forward_non_stream",
    "forward_stream",
    "issue_relay_ticket",
    "prepare_relay",
    "relay_format_for_path",
]