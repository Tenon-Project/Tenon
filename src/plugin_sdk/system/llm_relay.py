"""LLM 中转票据的固定系统服务客户端。

为什么走系统服务而不是让插件直接 import 宿主模块：插件边界检查
（``internal_host_import``）会拦截 ``apps.core.*`` 导入——宿主能力的
暴露面只有声明式系统服务。与 ``node_system_operations`` 同构。
"""
from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


@dataclass(frozen=True)
class LLMRelayTicketIssueRequest:
    """签发中转会话票据的请求。

    provider_key 由宿主校验其存在且启用；session_key 由宿主绑定到
    调用方工作区，插件无权指定用户身份。
    """

    provider_key: str
    session_key: str
    purpose: str = "workspace_ai"


@dataclass(frozen=True)
class LLMRelayTicket:
    """一次签发的中转会话票据。

    relay_base_url 是宿主中转端点的基地址（含 /api/llm/relay/ 前缀）；
    容器请求时在其后拼协议路径（v1/chat/completions 等），
    鉴权头 ``X-LLM-Relay-Ticket: <ticket>``。
    """

    ticket: str
    relay_base_url: str
    provider_key: str
    expires_in_seconds: int


def _ticket(raw: object) -> LLMRelayTicket:
    """把宿主返回的原始结果归一化为 ``LLMRelayTicket``。

    Args:
        raw: 网关返回的票据对象或映射。

    Returns:
        归一化后的中转会话票据。

    Raises:
        TypeError: 返回结果不是票据对象或映射时抛出。
    """
    if isinstance(raw, LLMRelayTicket):
        return raw
    if not isinstance(raw, dict):
        raise TypeError("宿主返回的中转票据不符合契约")
    return LLMRelayTicket(
        ticket=str(raw["ticket"]),
        relay_base_url=str(raw["relay_base_url"]),
        provider_key=str(raw["provider_key"]),
        expires_in_seconds=int(raw.get("expires_in_seconds") or 0),
    )


class LLMRelayTicketClient(FixedSystemClient):
    """签发宿主 LLM 中转会话票据；上游凭据明文不出宿主。"""

    __slots__ = ()

    def issue(self, *, provider_key: str, session_key: str, purpose: str = "workspace_ai") -> LLMRelayTicket:
        """签发一次 LLM 中转会话票据。

        Args:
            provider_key: 宿主侧已启用的 LLM 供应商标识。
            session_key: 会话键，由宿主绑定到调用方工作区。
            purpose: 票据用途标记，默认 ``workspace_ai``。

        Returns:
            含票据、中转基地址与过期时长的票据对象。

        Raises:
            TypeError: 宿主返回的票据不符合契约时抛出。
        """
        return _ticket(self._dispatch(
            "llm_relay",
            "ticket.issue",
            LLMRelayTicketIssueRequest(
                provider_key=str(provider_key),
                session_key=str(session_key),
                purpose=str(purpose),
            ),
        ))


__all__ = [
    "LLMRelayTicket",
    "LLMRelayTicketClient",
    "LLMRelayTicketIssueRequest",
]