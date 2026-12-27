"""通知契约：宿主模块向消息中心发送通知的请求、结果与发布器协议。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Mapping, Protocol

NotificationLevel = Literal["info", "success", "warning", "error"]


@dataclass(frozen=True)
class NotificationRequest:
    """宿主模块向消息中心发送通知的标准冻结契约。

    支持两种模式：
    1. 模板模式：指定 ``template_key`` + ``variables``，由模板引擎按各渠道渲染；
    2. 直发模式：直接指定 ``title`` + ``content``。
    """

    recipient_user_ids: tuple[int, ...]
    title: str = ""
    content: str = ""
    category: str = "system"
    level: NotificationLevel = "info"
    source: str = ""
    link_url: str = ""
    link_label: str = ""
    sender_id: int | None = None
    template_key: str = ""
    variables: Mapping[str, object] = field(default_factory=dict)
    channels: tuple[str, ...] | None = None
    dispatch_external_channels: bool = True
    metadata: dict | None = None
    correlation_key: str = ""


@dataclass(frozen=True)
class NotificationDeliveryResult:
    """一次通知投递的结果统计。"""

    delivered_count: int
    skipped_count: int
    message_id: int | None = None


class HostNotificationPublisher(Protocol):
    """宿主通知发布器协议：接收通知请求并返回投递结果。"""

    def send(self, request: NotificationRequest) -> NotificationDeliveryResult:
        """发送一条通知请求。"""
        ...


__all__ = [
    "HostNotificationPublisher",
    "NotificationDeliveryResult",
    "NotificationLevel",
    "NotificationRequest",
]
