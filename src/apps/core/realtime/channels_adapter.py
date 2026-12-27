"""非节点实时 Channels 适配层（Agent 聊天、Guard 审批角标、插件动态 WS 与集群 SSE/广播）。

节点下行通道已全部迁移至 Go Gateway 内部 gRPC（见 ``gateway_client.py``），
本模块不再持有节点 WebSocket 组名或节点注册逻辑。
"""
from __future__ import annotations

import time

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from src.util.logger import Log

# channel layer 缺失时的告警节流窗口（秒）。实时推送是高频旁路，缺配置时不能每条消息刷一行日志。
_LAYER_MISSING_WARN_INTERVAL_SECONDS = 300
_last_layer_warn_at: float = 0.0


class ChannelsNodeAdapter:
    """面向浏览器/用户/插件 Channels 组与单通道的轻量推送适配器。"""

    @staticmethod
    def _layer():
        """取 channel layer；未配置时返回 None 而非抛错。"""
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

    async def send_to_channel(self, channel_name: str, event: dict) -> None:
        """向指定 Channels 单通道发送事件；channel layer 缺失时静默跳过。"""
        layer = self._layer()
        if layer is None:
            return
        await layer.send(channel_name, event)

    async def send_to_group(self, group_name: str, event: dict) -> None:
        """向指定 Channels 组发送事件；channel layer 缺失时静默跳过。"""
        layer = self._layer()
        if layer is None:
            return
        await layer.group_send(group_name, event)

    def send_to_channel_sync(self, channel_name: str, event: dict) -> None:
        """同步版本：向指定 Channels 单通道发送事件。"""
        async_to_sync(self.send_to_channel)(channel_name, event)

    def send_to_group_sync(self, group_name: str, event: dict) -> None:
        """同步版本：向指定 Channels 组发送事件。"""
        async_to_sync(self.send_to_group)(group_name, event)


default_channels_node_adapter = ChannelsNodeAdapter()
