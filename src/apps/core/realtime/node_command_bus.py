from __future__ import annotations

from dataclasses import asdict, is_dataclass

from src.apps.core.contracts.node_commands import NodeChannelMessage, NodeCommandResult
from src.apps.core.realtime.channels_adapter import ChannelsNodeAdapter, default_channels_node_adapter
from src.apps.performance.enforcer import BackpressureEnforcer


class NodeCommandBus:
    def __init__(
        self,
        adapter: ChannelsNodeAdapter | None = None,
        backpressure_enforcer: type[BackpressureEnforcer] = BackpressureEnforcer,
    ):
        self._adapter = adapter or default_channels_node_adapter
        self._backpressure = backpressure_enforcer

    async def send_channel_message(self, message: NodeChannelMessage) -> NodeCommandResult:
        blocked = self._backpressure_result(message.node_uuid, message.request_id)
        if blocked:
            return blocked
        event = self._channel_message_to_event(message)
        await self._adapter.send_to_node(message.node_uuid, event)
        return NodeCommandResult(request_id=message.request_id, status="sent")

    async def send_control_message(self, message: NodeChannelMessage) -> NodeCommandResult:
        event = self._channel_message_to_event(message)
        await self._adapter.send_to_control_group(message.node_uuid, event)
        return NodeCommandResult(request_id=message.request_id, status="sent")

    async def send_channel_event(self, channel_name: str, message: NodeChannelMessage) -> NodeCommandResult:
        event = self._channel_message_to_event(message)
        await self._adapter.send_to_channel(channel_name, event)
        return NodeCommandResult(request_id=message.request_id, status="sent")

    def send_channel_message_sync(self, message: NodeChannelMessage) -> NodeCommandResult:
        blocked = self._backpressure_result(message.node_uuid, message.request_id)
        if blocked:
            return blocked
        event = self._channel_message_to_event(message)
        self._adapter.send_to_node_sync(message.node_uuid, event)
        return NodeCommandResult(request_id=message.request_id, status="sent")

    def send_control_message_sync(self, message: NodeChannelMessage) -> NodeCommandResult:
        event = self._channel_message_to_event(message)
        self._adapter.send_to_control_group_sync(message.node_uuid, event)
        return NodeCommandResult(request_id=message.request_id, status="sent")

    def send_channel_event_sync(self, channel_name: str, message: NodeChannelMessage) -> NodeCommandResult:
        event = self._channel_message_to_event(message)
        self._adapter.send_to_channel_sync(channel_name, event)
        return NodeCommandResult(request_id=message.request_id, status="sent")

    def _backpressure_result(self, node_uuid: str, request_id: str) -> NodeCommandResult | None:
        # try_acquire 在 Redis 侧原子完成占位，避免先查后加导致并发超发
        if self._backpressure.try_acquire(str(node_uuid)):
            return None
        return NodeCommandResult(
            request_id=request_id,
            status="failed",
            message="NODE_BACKPRESSURE_LIMIT_EXCEEDED",
        )

    def _channel_message_to_event(self, message: NodeChannelMessage) -> dict:
        payload = message.payload
        if is_dataclass(payload):
            payload = asdict(payload)
        event = {"type": message.event_type}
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
        if message.response_cache_key:
            event["response_cache_key"] = message.response_cache_key
        if message.request_user_id is not None:
            event["request_user_id"] = message.request_user_id
        for key, value in message.extra:
            event[key] = value
        return event


default_node_command_bus = NodeCommandBus()
