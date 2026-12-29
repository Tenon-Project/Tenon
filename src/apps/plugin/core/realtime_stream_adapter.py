"""RealtimeStreamPort 适配器。

实现 ``apps/plugin/ports/realtime.RealtimeStreamPort``：

- ``open_stream`` 校验流 ID 命名空间、登记到进程内 registry。
- ``push_event`` 仅通过 ``apps.core.realtime.channels_adapter`` 发送 WS 事件，
  或兼容发布器同时发送到原生 ASGI 与 ``django-eventstream`` SSE 后端。
- ``close_stream`` 发出终态事件、清理 registry。
- ``issue_subscription_ticket`` 复用 ``util.ticketUtils.issue_ws_ticket``
  生成路径绑定、一次性、purpose=``plugin_stream`` 的票据。

进程内 registry 用线程锁保护；测试可通过 ``RealtimeStreamPortAdapter.reset()``
清空。
"""
from __future__ import annotations

from collections.abc import Mapping
import hashlib
import threading
import time
from dataclasses import dataclass
from typing import Optional

from django.core.cache import cache

from src.apps.core.realtime.channels_adapter import (
    ChannelsNodeAdapter,
    default_channels_node_adapter,
)
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.realtime import (
    StreamAccessDenied,
    StreamEvent,
    StreamHandle,
    StreamNotFound,
    StreamSpec,
    StreamSubscriptionTicket,
)
from src.util.logger import Log
from src.util.cache_keys import (
    CACHE_PREFIX_PLUGIN_REALTIME_STREAM,
    CACHE_TTL_PLUGIN_REALTIME_STREAM,
)
from src.util.ticketUtils import WS_TICKET_TTL, issue_ws_ticket


WS_PURPOSE = "plugin_stream"
SSE_PURPOSE = "plugin_stream_sse"
TERMINAL_EVENT_TYPE = "stream.closed"


def _plugin_namespace_prefix(plugin_id: str) -> str:
    """构造插件流命名空间前缀（``plugin/<id>/``）。"""
    return f"plugin/{plugin_id}/"


def stream_id_to_channels_group(stream_id: str) -> str:
    """把流 ID 转成 Channels 合法的 group 名（仅 ``[A-Za-z0-9-_.]+``）。

    分隔符 ``/`` 替换为 ``.``，其它非法字符替换为 ``_``。
    保留映射的稳定性：同一 stream_id 始终映射到同一 group。
    """
    sanitized_chars = []
    for ch in stream_id:
        if ch == "/":
            sanitized_chars.append(".")
        elif ch.isalnum() or ch in "-_.":
            sanitized_chars.append(ch)
        else:
            sanitized_chars.append("_")
    return "".join(sanitized_chars)


def stream_ws_path(plugin_id: str, stream_id: str) -> str:
    """流 WS 订阅路径。"""
    prefix = _plugin_namespace_prefix(plugin_id)
    if not stream_id.startswith(prefix):
        raise ValueError("stream_id 不在插件命名空间内")
    local = stream_id[len(prefix) :]
    return f"/api/plugins/{plugin_id}/streams/{local}"


def stream_sse_path(plugin_id: str, stream_id: str) -> str:
    """流 SSE 订阅路径。"""
    return stream_ws_path(plugin_id, stream_id) + "/sse"


@dataclass(frozen=True)
class _RegistryEntry:
    """进程内流注册项：插件、流规格与打开时间。"""

    plugin_id: str
    spec: StreamSpec
    opened_at: int


class RealtimeStreamPortAdapter:
    """RealtimeStreamPort 实现 — 进程内单例 + 线程锁。"""

    _instance: "RealtimeStreamPortAdapter | None" = None
    _instance_lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        """创建或返回进程内单例（双重检查加锁）。"""
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(
        self,
        channels_adapter: Optional[ChannelsNodeAdapter] = None,
        eventstream_send=None,
        ticket_ttl: int = WS_TICKET_TTL,
        registry_ttl: int = CACHE_TTL_PLUGIN_REALTIME_STREAM,
    ) -> None:
        """初始化依赖与注册表；单例重复构造时保留首次注入的依赖。"""
        if self._initialized:
            # 单例：保留首次注入的依赖；测试需要重置请用 ``reset()``。
            return
        self._channels = channels_adapter or default_channels_node_adapter
        self._eventstream_send = eventstream_send
        self._ttl = max(1, int(ticket_ttl))
        self._registry_ttl = max(60, int(registry_ttl))
        self._lock = threading.RLock()
        self._registry: dict[str, _RegistryEntry] = {}
        self._initialized = True

    @classmethod
    def reset(cls) -> None:
        """清除单例（测试用）。"""
        with cls._instance_lock:
            cls._instance = None

    def _eventstream(self):
        """返回 SSE 发送器：优先使用注入的发送器，否则懒加载 django-eventstream。"""
        if self._eventstream_send is not None:
            return self._eventstream_send
        try:
            import django_eventstream

            return django_eventstream.send_event
        except ImportError:
            return None

    def _require_namespace(self, plugin_id: str, stream_id: str) -> None:
        """断言流 ID 位于指定插件的命名空间内。

        Raises:
            ValueError: 流 ID 前缀与插件命名空间不符。
        """
        prefix = _plugin_namespace_prefix(plugin_id)
        if not stream_id.startswith(prefix):
            raise ValueError(
                f"stream_id 必须以 {prefix!r} 开头：{stream_id!r}"
            )

    @staticmethod
    def _registry_cache_key(stream_id: str) -> str:
        """生成不泄露流路径的共享注册表缓存键。"""
        digest = hashlib.sha256(stream_id.encode("utf-8")).hexdigest()
        return f"{CACHE_PREFIX_PLUGIN_REALTIME_STREAM}{digest}"

    @staticmethod
    def _entry_payload(entry: _RegistryEntry) -> dict[str, object]:
        """把进程内注册项序列化为可跨进程读取的缓存值。"""
        owner = entry.spec.owner_actor_context
        return {
            "plugin_id": entry.plugin_id,
            "stream_id": entry.spec.stream_id,
            "owner": {
                "user_id": owner.user_id,
                "is_superuser": owner.is_superuser,
                "allowed_nodes": list(owner.allowed_nodes),
            },
            "transport": entry.spec.transport,
            "metadata": [list(item) for item in entry.spec.metadata],
            "shared": bool(entry.spec.shared),
            "opened_at": entry.opened_at,
        }

    @staticmethod
    def _entry_from_payload(payload: object) -> _RegistryEntry | None:
        """校验共享缓存值并恢复冻结的流注册项。"""
        if not isinstance(payload, Mapping):
            return None
        owner_raw = payload.get("owner")
        metadata_raw = payload.get("metadata", ())
        if not isinstance(owner_raw, Mapping) or not isinstance(metadata_raw, (list, tuple)):
            return None
        try:
            owner = ActorContext(
                user_id=owner_raw.get("user_id"),
                is_superuser=owner_raw.get("is_superuser", False),
                allowed_nodes=tuple(owner_raw.get("allowed_nodes", ())),
            )
            spec = StreamSpec(
                stream_id=str(payload.get("stream_id") or ""),
                owner_actor_context=owner,
                transport=str(payload.get("transport") or ""),
                metadata=tuple(
                    (str(item[0]), str(item[1]))
                    for item in metadata_raw
                    if isinstance(item, (list, tuple)) and len(item) == 2
                ),
                # 旧缓存条目没有该字段：默认 owner-only，保持既有语义。
                shared=payload.get("shared", False),
            )
            opened_at = int(payload.get("opened_at") or 0)
            plugin_id = str(payload.get("plugin_id") or "").strip()
        except (TypeError, ValueError):
            return None
        if not plugin_id or opened_at <= 0:
            return None
        return _RegistryEntry(plugin_id=plugin_id, spec=spec, opened_at=opened_at)

    def _persist_entry(self, entry: _RegistryEntry, *, add_only: bool) -> bool:
        """写入共享注册表；add_only 用于跨进程防重复打开。"""
        key = self._registry_cache_key(entry.spec.stream_id)
        payload = self._entry_payload(entry)
        if add_only:
            return bool(cache.add(key, payload, timeout=self._registry_ttl))
        cache.set(key, payload, timeout=self._registry_ttl)
        return True

    def _require_owned(self, plugin_id: str, stream_id: str) -> _RegistryEntry:
        """获取并校验流注册项归属；进程内缺失时从共享缓存恢复。

        Raises:
            StreamNotFound: 流不存在（含缓存失效）。
            StreamAccessDenied: 流不属于该插件。
        """
        self._require_namespace(plugin_id, stream_id)
        entry = self._registry.get(stream_id)
        if entry is None:
            cached = cache.get(self._registry_cache_key(stream_id))
            entry = self._entry_from_payload(cached)
            if entry is None:
                raise StreamNotFound(f"流不存在: {stream_id}")
            self._registry[stream_id] = entry
        elif cache.get(self._registry_cache_key(stream_id)) is None:
            self._persist_entry(entry, add_only=False)
        if entry.plugin_id != plugin_id:
            raise StreamAccessDenied(
                f"插件 {plugin_id} 无权访问流 {stream_id}"
            )
        return entry

    def open_stream(self, plugin_id: str, spec: StreamSpec) -> StreamHandle:
        """打开实时流：校验命名空间、跨进程防重复登记并写入注册表。

        Raises:
            ValueError: plugin_id 为空、命名空间不符或流已存在。
        """
        plugin_id = str(plugin_id or "").strip()
        if not plugin_id:
            raise ValueError("plugin_id 必填")
        self._require_namespace(plugin_id, spec.stream_id)

        opened_at = int(time.time())
        entry = _RegistryEntry(
            plugin_id=plugin_id,
            spec=spec,
            opened_at=opened_at,
        )
        with self._lock:
            existing = self._registry.get(spec.stream_id)
            if existing is not None:
                raise ValueError(
                    f"流已存在，禁止覆盖：{spec.stream_id}"
                )
            if not self._persist_entry(entry, add_only=True):
                raise ValueError(f"流已存在，禁止覆盖：{spec.stream_id}")
            self._registry[spec.stream_id] = entry
        Log.info(
            f"[RealtimeStream] open plugin={plugin_id} stream={spec.stream_id} "
            f"transport={spec.transport}"
        )
        return StreamHandle(stream_id=spec.stream_id, opened_at=opened_at)

    def push_event(
        self,
        plugin_id: str,
        stream_id: str,
        event: StreamEvent,
    ) -> None:
        """向流推送事件：按 transport 经 WS group 或 SSE 兼容发布器发送。

        Raises:
            StreamNotFound / StreamAccessDenied: 流不存在或归属校验失败。
            ValueError: transport 未知（DTO 校验兜底）。
        """
        with self._lock:
            entry = self._require_owned(plugin_id, stream_id)
            transport = entry.spec.transport

        # 不在日志记录事件内容（可能包含 secrets）。
        Log.debug(
            f"[RealtimeStream] push plugin={plugin_id} stream={stream_id} "
            f"event_type={event.event_type} seq={event.seq}"
        )

        wire_payload = {
            "stream_id": stream_id,
            "seq": int(event.seq),
            "event_type": event.event_type,
            "ts": int(event.ts),
            "data": dict(event.data),
        }

        if transport == "ws":
            group_name = stream_id_to_channels_group(stream_id)
            # 由 PluginStreamConsumer.plugin_stream_event 处理。
            self._channels.send_to_group_sync(
                group_name,
                {"type": "plugin.stream.event", "payload": wire_payload},
            )
        elif transport == "sse":
            from src.util.sse_stream import publish_compatible_sse_event

            sender = self._eventstream()
            publish_compatible_sse_event(
                stream_id_to_channels_group(stream_id),
                "message",
                wire_payload,
                logger=Log,
                log_prefix="PluginRealtimeSSE",
                django_send_event=sender,
            )
        else:  # pragma: no cover - DTO 已校验
            raise ValueError(f"未知 transport: {transport!r}")

    def close_stream(self, plugin_id: str, stream_id: str) -> None:
        """关闭流：先尽力发出终态事件，再从进程内注册表与共享缓存注销。

        Raises:
            StreamAccessDenied: 流不属于该插件。
        """
        plugin_id = str(plugin_id or "").strip()
        if not plugin_id:
            raise ValueError("plugin_id 必填")
        self._require_namespace(plugin_id, stream_id)

        with self._lock:
            entry = self._registry.get(stream_id)
            if entry is None:
                return
            if entry.plugin_id != plugin_id:
                raise StreamAccessDenied(
                    f"插件 {plugin_id} 无权关闭流 {stream_id}"
                )

        # 先发终态事件再注销，确保订阅方能收到。
        terminal = StreamEvent(
            seq=0,
            event_type=TERMINAL_EVENT_TYPE,
            data={"reason": "closed_by_owner"},
            ts=int(time.time() * 1000),
        )
        try:
            self.push_event(plugin_id, stream_id, terminal)
        except Exception as exc:  # pragma: no cover - best-effort
            Log.warning(
                f"[RealtimeStream] terminal event failed stream={stream_id} err={exc}"
            )

        with self._lock:
            self._registry.pop(stream_id, None)
            cache.delete(self._registry_cache_key(stream_id))
        Log.info(f"[RealtimeStream] close plugin={plugin_id} stream={stream_id}")

    def issue_subscription_ticket(
        self,
        plugin_id: str,
        stream_id: str,
        requester: ActorContext,
        *, workspace_binding=None,
    ) -> StreamSubscriptionTicket:
        """签发流订阅票据：校验归属后按 transport 生成路径绑定的一次性票据。

        Raises:
            ValueError: requester 不是 ActorContext。
            StreamAccessDenied: 归属校验或声明式票据策略拒绝。
        """
        if not isinstance(requester, ActorContext):
            raise ValueError("requester 必须是 ActorContext")
        with self._lock:
            entry = self._require_owned(plugin_id, stream_id)
            owner = entry.spec.owner_actor_context
            transport = entry.spec.transport

        # 内置 owner 策略（默认）：requester.user_id == owner.user_id 或
        # requester.is_superuser。shared 流由插件在调用本方法之前完成订阅
        # 授权（与历史数据读取同一信任模型），宿主只做跨租户归属校验。
        if (
            not entry.spec.shared
            and not requester.is_superuser
            and requester.user_id != owner.user_id
        ):
            raise StreamAccessDenied(
                f"用户 {requester.user_id} 无权订阅流 {stream_id}"
            )

        if transport == "ws":
            path = stream_ws_path(plugin_id, stream_id)
            purpose = WS_PURPOSE
        else:
            path = stream_sse_path(plugin_id, stream_id)
            purpose = SSE_PURPOSE

        from src.apps.plugin.core.sandbox import host_runtime_context, trusted_internal_imports
        with trusted_internal_imports():
            from src.apps.plugin.core.realtime_stream_authorization import declared_stream_ticket_claims
            from src.apps.plugin.core.realtime_stream_policy import StreamPolicyError
        try:
            with host_runtime_context():
                claims = declared_stream_ticket_claims(
                    plugin_id, stream_id[len(_plugin_namespace_prefix(plugin_id)):],
                    transport, requester.user_id, workspace_binding,
                )
        except StreamPolicyError as exc:
            raise StreamAccessDenied("declared stream ticket denied") from exc
        ticket = issue_ws_ticket(
            payload={
                **claims,
                "user_id": int(requester.user_id),
                "username": "",
                "is_node": False,
                "plugin_id": plugin_id,
                "stream_id": stream_id,
                **({"workspace_binding": workspace_binding} if workspace_binding is not None else {}),
            },
            purpose=purpose,
            path=path,
        )
        expires_at = int(time.time()) + self._ttl
        url = f"{path}?ws_ticket={ticket}"
        return StreamSubscriptionTicket(url=url, expires_at=expires_at)

    def _registered(self, stream_id: str) -> bool:
        """仅当共享注册表中存在存活且精确匹配的注册项时才授权订阅。"""
        with self._lock:
            try:
                entry = self._entry_from_payload(cache.get(self._registry_cache_key(stream_id)))
                if (entry is None or entry.spec.stream_id != stream_id
                        or not stream_id.startswith(_plugin_namespace_prefix(entry.plugin_id))):
                    return False
            except Exception:
                # Subscription cannot trust an obsolete local entry on Redis failure.
                return False
            self._registry[stream_id] = entry
            return True


__all__ = [
    "RealtimeStreamPortAdapter",
    "stream_id_to_channels_group",
    "stream_ws_path",
    "stream_sse_path",
    "WS_PURPOSE",
    "SSE_PURPOSE",
    "TERMINAL_EVENT_TYPE",
]
