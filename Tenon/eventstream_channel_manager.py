"""默认失败关闭的 django-eventstream 频道管理器。

所有业务 SSE 端点（screen、dashboard、messages、node_install、plugin streams 等）
均通过各自专属视图完成一次性 ``ws_ticket`` 与权限校验后，显式通过 ``view_kwargs``
传入授权的 ``channels``。通过全局 ``/api/events/?channel=...`` 查询参数直接指定
任意频道的订阅请求一律按失败关闭拒绝，避免跨频道窃听。
"""
from __future__ import annotations

from django_eventstream.channelmanager import DefaultChannelManager
from django_eventstream.eventstream import EventPermissionError


class TenonChannelManager(DefaultChannelManager):
    """仅允许经服务端专属视图在 ``view_kwargs`` 中显式绑定的频道。"""

    def get_channels_for_request(self, request, view_kwargs):
        """从服务端提供的 ``view_kwargs`` 解析已授权的 SSE 频道。

        Args:
            request: 入站 Django HTTP 请求。
            view_kwargs: 专属 SSE 视图传入的关键字参数字典。

        Returns:
            已授权的频道名称集合。

        Raises:
            EventPermissionError: 当未显式绑定任何授权频道时抛出。
        """
        if "format-channels" in view_kwargs:
            out = set()
            for format_channel in view_kwargs["format-channels"]:
                out.add(format_channel.format(**view_kwargs))
            return out
        if "channels" in view_kwargs:
            return set(view_kwargs["channels"])
        if "channel" in view_kwargs:
            return {view_kwargs["channel"]}

        requested = list(request.GET.getlist("channel")) if request is not None else []
        raise EventPermissionError(
            "Direct channel subscription is forbidden; use dedicated SSE endpoints.",
            channels=requested,
        )
