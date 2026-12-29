"""RealtimeStreamPort — 服务端 → 浏览器通用实时流端口。

让插件以受控方式向浏览器推送实时事件（训练日志、GPU 状态、长任务进度等）。

设计要点（AGENTS.md）：

- 仅 ``apps/core/realtime/channels_adapter.ChannelsNodeAdapter`` 可调用
  ``channel_layer.group_send``；本端口实现必须通过它，**不得**直接访问 channel_layer。
- 所有跨层 DTO 是冻结 ``dataclass``。
- 流 ID 必须以 ``plugin/<plugin_id>/`` 开头，由 BasePlugin 自动拼接，
  防止插件伪造他人命名空间。
- 浏览器订阅必须出示路径绑定的一次性 ``ws_ticket``：
  - WS 连接到 ``/api/plugins/<plugin_id>/streams/<path:stream_id>``
  - SSE 连接到 ``/api/plugins/<plugin_id>/streams/<path:stream_id>/sse``
  - ticket 在 ``cache`` 中保存，30 秒 TTL，被消费后立即删除（单次使用）。
- 订阅权限由 ``StreamSpec.owner_actor_context`` + 插件自身 authz 决定：
  适配器只检查 ``requester.user_id`` 是否等于 owner，或 requester 是超级管理员。
  插件如需更细粒度策略，应在 ``host_issue_stream_subscription_ticket`` 之前
  自行检查。
- 不在端口层记录流内容；只记录 ``stream_id`` + ``event_type``。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol

from src.apps.plugin.ports.command import ActorContext


VALID_TRANSPORTS: frozenset[str] = frozenset({"ws", "sse"})


@dataclass(frozen=True)
class StreamSpec:
    """流声明。

    ``stream_id`` 必须以 ``plugin/<plugin_id>/`` 开头；
    ``owner_actor_context`` 用于订阅授权（IDOR）。
    ``shared=True`` 表示共享流：宿主在签发订阅票据时不再执行
    “requester==owner 或超管”的内置门禁，订阅授权完全由插件在
    调用 ``issue_subscription_ticket`` 之前自行完成（与插件读取
    历史数据同一信任模型）；``owner_actor_context`` 仍保留用于
    跨租户归属校验。默认 ``False``，保持 owner-only 语义。
    ``metadata`` 是有序不可变键值对集合，便于审计与前端展示。
    """
    stream_id: str
    owner_actor_context: ActorContext
    transport: Literal["ws", "sse"] = "ws"
    metadata: tuple[tuple[str, str], ...] = ()
    shared: bool = False

    def __post_init__(self):
        """构造后校验流声明各字段的类型与取值合法性。"""
        if not isinstance(self.stream_id, str) or not self.stream_id.strip():
            raise ValueError("StreamSpec.stream_id 必填")
        if not isinstance(self.owner_actor_context, ActorContext):
            raise ValueError("StreamSpec.owner_actor_context 必须是 ActorContext")
        if not isinstance(self.transport, str) or self.transport not in VALID_TRANSPORTS:
            raise ValueError(
                f"StreamSpec.transport 必须是 {sorted(VALID_TRANSPORTS)} 之一"
            )
        if not isinstance(self.shared, bool):
            raise ValueError("StreamSpec.shared 必须是 bool")
        if not isinstance(self.metadata, tuple):
            raise ValueError("StreamSpec.metadata 必须是 tuple of (key, value)")
        for item in self.metadata:
            if (
                not isinstance(item, tuple)
                or len(item) != 2
                or not isinstance(item[0], str)
                or not isinstance(item[1], str)
            ):
                raise ValueError(
                    "StreamSpec.metadata 元素必须是 (str, str) 二元组"
                )


@dataclass(frozen=True)
class StreamHandle:
    """开流后的句柄。"""
    stream_id: str
    opened_at: int

    def __post_init__(self):
        """构造后校验句柄字段的类型与取值合法性。"""
        if not isinstance(self.stream_id, str) or not self.stream_id.strip():
            raise ValueError("StreamHandle.stream_id 必填")
        if not isinstance(self.opened_at, int) or self.opened_at < 0:
            raise ValueError("StreamHandle.opened_at 必须是非负整数 (epoch seconds)")


@dataclass(frozen=True)
class StreamEvent:
    """单条流事件。

    ``data`` 应只包含可 JSON 序列化的基本类型；适配器会浅拷贝以避免后续突变。
    """
    seq: int
    event_type: str
    data: dict
    ts: int

    def __post_init__(self):
        """构造后校验事件字段的类型与取值合法性。"""
        if not isinstance(self.seq, int) or self.seq < 0:
            raise ValueError("StreamEvent.seq 必须是非负整数")
        if not isinstance(self.event_type, str) or not self.event_type.strip():
            raise ValueError("StreamEvent.event_type 必填")
        if not isinstance(self.data, dict):
            raise ValueError("StreamEvent.data 必须是 dict")
        if not isinstance(self.ts, int) or self.ts < 0:
            raise ValueError("StreamEvent.ts 必须是非负整数 (epoch ms)")


@dataclass(frozen=True)
class StreamSubscriptionTicket:
    """订阅票据。

    ``url`` 已附加路径绑定的一次性 ``ws_ticket``；前端打开即可。
    ``expires_at`` 为绝对 epoch seconds。
    """
    url: str
    expires_at: int

    def __post_init__(self):
        """构造后校验票据字段的类型与取值合法性。"""
        if not isinstance(self.url, str) or not self.url.strip():
            raise ValueError("StreamSubscriptionTicket.url 必填")
        if not isinstance(self.expires_at, int) or self.expires_at <= 0:
            raise ValueError(
                "StreamSubscriptionTicket.expires_at 必须是正整数 (epoch seconds)"
            )


class StreamAccessDenied(PermissionError):
    """订阅请求人无权访问目标流。"""


class StreamNotFound(LookupError):
    """流未注册或已关闭。"""


class RealtimeStreamPort(Protocol):
    """服务端 → 浏览器实时流端口。"""

    def open_stream(self, plugin_id: str, spec: StreamSpec) -> StreamHandle:
        """声明一个新流。

        - 校验 ``spec.stream_id`` 以 ``plugin/<plugin_id>/`` 开头。
        - WS transport：在内存 registry 中登记，channels group 名称即 ``stream_id``。
        - SSE transport：登记 ``stream_id``，事件同时发布到原生 ASGI 与 django-eventstream 后端。
        - 重复 open 必须报错（防止覆盖他人流）。
        """
        ...

    def push_event(
        self,
        plugin_id: str,
        stream_id: str,
        event: StreamEvent,
    ) -> None:
        """向已开流推送一条事件。

        - 校验 ``stream_id`` 归属 ``plugin_id``。
        - WS transport：通过 ``channels_adapter.send_to_group`` 发送。
        - SSE transport：通过兼容发布器发送到原生 ASGI 与 django-eventstream 后端。
        - 不得直接访问 ``channel_layer.group_send``。
        """
        ...

    def close_stream(self, plugin_id: str, stream_id: str) -> None:
        """关闭流。

        - 校验归属。
        - 必须先发出终态事件（``event_type='stream.closed'``），再注销。
        - 不存在的流静默忽略。
        """
        ...

    def issue_subscription_ticket(
        self,
        plugin_id: str,
        stream_id: str,
        requester: ActorContext,
        *, workspace_binding: dict[str, object] | None = None,
    ) -> StreamSubscriptionTicket:
        """为浏览器订阅签发一次性、路径绑定票据。

        - 校验 ``stream_id`` 归属 ``plugin_id``。
        - 校验 ``requester`` 是流 owner 或超级管理员，否则抛 ``StreamAccessDenied``。
        - 票据通过 ``util.ticketUtils.issue_ws_ticket`` 签发，
          ``path`` 绑定到目标流 URL，purpose 固定为 ``plugin_stream``。
        - TTL 由 ``WS_TICKET_TTL`` 决定（30~60 秒）。
        """
        ...


__all__ = [
    "RealtimeStreamPort",
    "StreamSpec",
    "StreamHandle",
    "StreamEvent",
    "StreamSubscriptionTicket",
    "StreamAccessDenied",
    "StreamNotFound",
    "VALID_TRANSPORTS",
]
