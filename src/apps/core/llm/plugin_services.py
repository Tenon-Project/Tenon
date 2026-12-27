"""LLM 中转票据的声明式系统服务。

把「签发中转会话票据」暴露给受信插件（推理 Broker 类 sidecar）。上游凭据
明文只在宿主进程内解密，插件与容器拿到的都是绑定 (provider, user, session)
的短期票据——这是"所有管理员配置的模型供应商都必须经后端中转"在跨进程
侧的落地点。

请求/响应类型与 ``src.plugin_sdk.system.llm_relay`` 的 dataclass
保持字段级一致：SDK 侧构造请求，宿主侧校验类型（dispatcher 用
``isinstance`` 检查），两侧字段漂移会在调用时立刻暴露。
"""
from __future__ import annotations

from dataclasses import dataclass

from src.apps.core.llm.relay import SESSION_TICKET_TTL_SECONDS
from src.apps.core.llm.providers import LLMProviderRepository
from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationSpec,
    SystemServiceSpec,
)


@dataclass(frozen=True)
class LLMRelayTicketIssueRequest:
    """中转票据签发请求：指定供应商与会话键，用途缺省为 workspace_ai。"""

    provider_key: str
    session_key: str
    purpose: str = "workspace_ai"


@dataclass(frozen=True)
class LLMRelayTicketResponse:
    """票据签发结果：票据、中转基址、供应商标识与有效期秒数。"""

    ticket: str
    relay_base_url: str
    provider_key: str
    expires_in_seconds: int


def _issue_ticket(identity: PluginInvocationIdentity, request: object) -> LLMRelayTicketResponse:
    """签发一张绑定 (provider, 最终用户, session) 的会话票据。

    身份来自宿主 invocation（不可被 SDK 请求覆盖）；session_key 必须与
    调用方工作区绑定，防止一张票据被另一个容器拿去用。
    """
    if not isinstance(request, LLMRelayTicketIssueRequest):
        raise ValueError("中转票据请求类型不符合契约")
    provider = LLMProviderRepository.get(str(request.provider_key))
    if provider is None or not provider.enabled:
        raise ValueError("中转供应商不存在或已停用")

    from django.conf import settings

    from src.apps.core.llm.relay import issue_session_ticket

    base_url = str(getattr(settings, "LLM_RELAY_BASE_URL", "") or "").strip()
    if not base_url:
        raise ValueError("宿主未配置中转对外地址（LLM_RELAY_BASE_URL）")

    ticket = issue_session_ticket(
        provider.provider_key,
        user_id=int(identity.final_user_id or 0),
        session_key=str(request.session_key),
        purpose=str(request.purpose or "workspace_ai"),
    )
    return LLMRelayTicketResponse(
        ticket=ticket,
        relay_base_url=base_url.rstrip("/") + "/api/llm/relay/",
        provider_key=provider.provider_key,
        expires_in_seconds=SESSION_TICKET_TTL_SECONDS,
    )


LLM_RELAY_PLUGIN_SERVICE = SystemServiceSpec(
    name="llm_relay",
    operations=(
        SystemOperationSpec(
            "ticket.issue",
            LLMRelayTicketIssueRequest,
            LLMRelayTicketResponse,
            _issue_ticket,
            "write",
            "write",
            30,
            60,
        ),
    ),
)


__all__ = ["LLM_RELAY_PLUGIN_SERVICE"]