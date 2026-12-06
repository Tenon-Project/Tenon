from __future__ import annotations

from dataclasses import asdict, is_dataclass

from src.apps.core.contracts.realtime import RealtimeGroupEvent
from src.apps.core.realtime.channels_adapter import ChannelsNodeAdapter, default_channels_node_adapter


class RealtimeGroupBus:
    """Core adapter for non-node websocket group events."""

    def __init__(self, adapter: ChannelsNodeAdapter | None = None):
        self._adapter = adapter or default_channels_node_adapter

    async def send_group_event(self, event: RealtimeGroupEvent) -> None:
        await self._adapter.send_to_group(event.group_name, self._to_channels_event(event))

    def send_group_event_sync(self, event: RealtimeGroupEvent) -> None:
        self._adapter.send_to_group_sync(event.group_name, self._to_channels_event(event))

    def _to_channels_event(self, event: RealtimeGroupEvent) -> dict:
        payload = event.payload
        if is_dataclass(payload):
            payload = asdict(payload)
        return {
            "type": event.event_type,
            event.payload_key: payload,
        }


default_realtime_group_bus = RealtimeGroupBus()
