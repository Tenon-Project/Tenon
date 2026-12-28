"""插件可复用的出站 Webhook 投递接口 WebhookPort。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Protocol


@dataclass(frozen=True)
class WebhookDeliveryRequest:
    """一次 Webhook 投递请求（目标地址、载荷、请求头与超时）。"""

    plugin_id: str
    url: str
    payload: Mapping
    headers: Mapping[str, str] = field(default_factory=dict)
    timeout_seconds: float = 5.0

    def __post_init__(self):
        """校验请求字段的类型与取值约束。"""
        if not isinstance(self.plugin_id, str) or not self.plugin_id.strip():
            raise ValueError("plugin_id 不能为空")
        if not isinstance(self.url, str) or not self.url.strip():
            raise ValueError("url 不能为空")
        if not isinstance(self.payload, Mapping):
            raise ValueError("payload 必须是 mapping")
        if not isinstance(self.headers, Mapping):
            raise ValueError("headers 必须是 mapping")
        try:
            timeout = float(self.timeout_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("timeout_seconds 必须是数字") from exc
        if timeout <= 0 or timeout > 30:
            raise ValueError("timeout_seconds 必须在 0 到 30 秒之间")


@dataclass(frozen=True)
class WebhookDeliveryResult:
    """一次 Webhook 投递的结果（是否送达、状态码与错误信息）。"""

    delivered: bool
    status_code: int
    response_text: str = ""
    error: str = ""


class WebhookPort(Protocol):
    """插件出站 Webhook 投递协议（URL 校验与投递）。"""

    def validate_url(self, url: str) -> str:
        """校验目标 URL 合法性并返回规范化后的地址。"""
        ...

    def deliver(self, request: WebhookDeliveryRequest) -> WebhookDeliveryResult:
        """按请求配置执行一次 Webhook 投递并返回结果。"""
        ...


__all__ = [
    "WebhookDeliveryRequest",
    "WebhookDeliveryResult",
    "WebhookPort",
]
