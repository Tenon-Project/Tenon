"""非节点浏览器 / Channels 组播事件入口。

节点侧全部下行控制已切换为 Go Gateway 内部 gRPC（见 ``gateway_client.py`` 与
``src/apps/node_manager/rpc/``），本模块严禁再包含发往节点的兼容包装逻辑或任何
业务 app 导入。
"""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any

from src.apps.core.contracts.node_commands import NodeChannelMessage, NodeCommandResult
from src.apps.core.realtime.channels_adapter import ChannelsNodeAdapter, default_channels_node_adapter


class NodeCommandBus:
    """仅服务于非节点（浏览器/插件实时流）的 Channels 组与单通道事件发布。"""

    def __init__(self, adapter: ChannelsNodeAdapter | None = None):
        """初始化事件总线，缺省使用全局 Channels 适配器。"""
        self._adapter = adapter or default_channels_node_adapter

    async def send_control_message(self, message: NodeChannelMessage) -> NodeCommandResult:
        """向节点控制组播组发布异步控制消息。"""
        await self._adapter.send_to_group(f"NodeControl_{message.node_uuid}", self._to_event(message))
        return NodeCommandResult(request_id=message.request_id, status="sent")

    async def send_channel_event(self, channel_name: str, message: NodeChannelMessage) -> NodeCommandResult:
        """向指定 Channels 频道发布异步事件。"""
        await self._adapter.send_to_channel(channel_name, self._to_event(message))
        return NodeCommandResult(request_id=message.request_id, status="sent")

    def send_control_message_sync(self, message: NodeChannelMessage) -> NodeCommandResult:
        """同步向节点控制组播组发布控制消息。"""
        self._adapter.send_to_group_sync(f"NodeControl_{message.node_uuid}", self._to_event(message))
        return NodeCommandResult(request_id=message.request_id, status="sent")

    def send_channel_event_sync(self, channel_name: str, message: NodeChannelMessage) -> NodeCommandResult:
        """同步向指定 Channels 频道发布事件。"""
        self._adapter.send_to_channel_sync(channel_name, self._to_event(message))
        return NodeCommandResult(request_id=message.request_id, status="sent")

    @staticmethod
    def _to_event(message: NodeChannelMessage) -> dict[str, Any]:
        """将 NodeChannelMessage 序列化为可组播的事件字典。"""
        payload = message.payload
        if is_dataclass(payload):
            payload = asdict(payload)
        event: dict[str, Any] = {"type": message.event_type}
        if message.payload_key == "inline":
            if isinstance(payload, dict):
                event.update(payload)
            elif payload not in (None, {}):
                event["payload"] = payload
        else:
            event[message.payload_key] = payload
        if message.action:
            event["action"] = message.action
        event["payload_key"] = message.payload_key
        if message.sender_channel:
            event["sender"] = message.sender_channel
        if message.request_user_id is not None:
            event["request_user_id"] = message.request_user_id
        for key, value in message.extra:
            event[key] = value
        return event


default_node_command_bus = NodeCommandBus()

__all__ = ["NodeCommandBus", "default_node_command_bus"]
