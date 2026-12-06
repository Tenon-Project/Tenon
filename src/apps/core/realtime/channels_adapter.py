from __future__ import annotations

import time

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from src.util.cache_keys import CHANNEL_NODE_CLIENT, CHANNEL_NODE_CONTROL
from src.util.logger import Log

# channel layer 缺失时的告警节流窗口（秒）。与 APICallCounterMiddleware 的
# 「降级期间静默、定期补发」口径一致：实时推送是高频旁路，缺配置时不能每条
# 消息刷一行日志。
_LAYER_MISSING_WARN_INTERVAL_SECONDS = 300
_last_layer_warn_at: float = 0.0


class ChannelsNodeAdapter:
    """The only core adapter that should know how node Channels groups are named."""

    @staticmethod
    def _layer():
        """取 channel layer；未配置时返回 None 而非抛错。

        ``get_channel_layer()`` 在只有内存后端或测试环境未装配时会返回 None，
        调用方（业务广播、节点下发）不该因此崩溃：实时推送是旁路能力，
        丢一条广播的代价远小于把主流程带崩。
        """
        global _last_layer_warn_at
        layer = get_channel_layer()
        if layer is None:
            now = time.monotonic()
            if now - _last_layer_warn_at >= _LAYER_MISSING_WARN_INTERVAL_SECONDS:
                _last_layer_warn_at = now
                Log.warning(
                    "[Realtime] channel layer 未配置，实时推送已跳过"
                    f"（同类告警 {_LAYER_MISSING_WARN_INTERVAL_SECONDS}s 内不再重复）"
                )
        return layer

    async def register_node_channel(self, node_uuid: str, channel_name: str) -> None:
        """注册当前节点连接，丢失协调数据后可幂等恢复命令订阅。"""
        layer = self._layer()
        if layer is None:
            return
        await layer.group_add(f"{CHANNEL_NODE_CLIENT}_{node_uuid}", channel_name)

    async def send_to_node(self, node_uuid: str, event: dict) -> None:
        layer = self._layer()
        if layer is None:
            return
        await layer.group_send(f"{CHANNEL_NODE_CLIENT}_{node_uuid}", event)

    async def send_to_control_group(self, node_uuid: str, event: dict) -> None:
        layer = self._layer()
        if layer is None:
            return
        await layer.group_send(f"{CHANNEL_NODE_CONTROL}_{node_uuid}", event)

    async def send_to_channel(self, channel_name: str, event: dict) -> None:
        layer = self._layer()
        if layer is None:
            return
        await layer.send(channel_name, event)

    async def send_to_group(self, group_name: str, event: dict) -> None:
        layer = self._layer()
        if layer is None:
            return
        await layer.group_send(group_name, event)

    def send_to_node_sync(self, node_uuid: str, event: dict) -> None:
        async_to_sync(self.send_to_node)(node_uuid, event)

    def send_to_control_group_sync(self, node_uuid: str, event: dict) -> None:
        async_to_sync(self.send_to_control_group)(node_uuid, event)

    def send_to_channel_sync(self, channel_name: str, event: dict) -> None:
        async_to_sync(self.send_to_channel)(channel_name, event)

    def send_to_group_sync(self, group_name: str, event: dict) -> None:
        async_to_sync(self.send_to_group)(group_name, event)


default_channels_node_adapter = ChannelsNodeAdapter()
