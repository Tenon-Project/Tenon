"""节点传输连接的进程内所有权。"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer

_CHANNEL_CONSUMERS: dict[str, dict[str, AsyncBaseConsumer]] = {}


def register_channel(node_uuid: str, channel: str, consumer: AsyncBaseConsumer) -> None:
    """记录已认证通道的当前连接。"""
    _CHANNEL_CONSUMERS.setdefault(node_uuid, {})[channel] = consumer


def unregister_channel(node_uuid: str, channel: str, consumer: AsyncBaseConsumer) -> bool:
    """只移除调用连接仍持有的槽位。"""
    channels = _CHANNEL_CONSUMERS.get(node_uuid)
    if not channels or channels.get(channel) is not consumer:
        return False
    channels.pop(channel)
    if not channels:
        _CHANNEL_CONSUMERS.pop(node_uuid)
    return True


def get_channel_consumer(node_uuid: str, channel: str) -> AsyncBaseConsumer | None:
    """读取节点的当前通道连接。"""
    return _CHANNEL_CONSUMERS.get(node_uuid, {}).get(channel)


def get_control_consumer(node_uuid: str) -> AsyncBaseConsumer | None:
    """读取节点的当前控制连接。"""
    return get_channel_consumer(node_uuid, 'control')
