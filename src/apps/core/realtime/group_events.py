"""非节点 WebSocket 分组事件的 Core 适配器：把域事件转换为 Channels 分组消息。"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass

from src.apps.core.contracts.realtime import RealtimeGroupEvent
from src.apps.core.realtime.channels_adapter import ChannelsNodeAdapter, default_channels_node_adapter


class RealtimeGroupBus:
    """非节点 WebSocket 分组事件的 Core 适配器。"""

    def __init__(self, adapter: ChannelsNodeAdapter | None = None):
        """绑定 Channels 节点适配器，缺省使用全局默认适配器。"""
        self._adapter = adapter or default_channels_node_adapter

    async def send_group_event(self, event: RealtimeGroupEvent) -> None:
        """异步向事件所属分组发送实时事件。"""
        await self._adapter.send_to_group(event.group_name, self._to_channels_event(event))

    def send_group_event_sync(self, event: RealtimeGroupEvent) -> None:
        """同步向事件所属分组发送实时事件。"""
        self._adapter.send_to_group_sync(event.group_name, self._to_channels_event(event))

    def _to_channels_event(self, event: RealtimeGroupEvent) -> dict:
        """把域事件转换为 Channels 分组消息字典（dataclass 载荷自动展开）。"""
        payload = event.payload
        if is_dataclass(payload):
            payload = asdict(payload)
        return {
            "type": event.event_type,
            event.payload_key: payload,
        }


default_realtime_group_bus = RealtimeGroupBus()
