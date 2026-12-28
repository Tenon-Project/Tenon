"""Tenon 插件 SDK 的现代事件辅助类型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class PluginEvent:
    """面向 SDK 处理函数的规范化事件对象。"""

    name: str
    data: Any = None
    source_plugin: str = ""
    timestamp: float | int | None = None
    raw: Any = field(default=None, repr=False, compare=False)

    @classmethod
    def from_any(cls, event: Any, *, default_name: str = "") -> "PluginEvent":
        """把宿主事件、字典载荷或其他事件样对象规范化为 :class:`PluginEvent`。

        Args:
            event: 待规范化的事件对象或映射。
            default_name: 事件缺少名称时使用的默认事件名。

        Returns:
            规范化后的 :class:`PluginEvent` 实例。

        Raises:
            TypeError: 事件既不是 :class:`PluginEvent` 也不是映射时抛出。
            ValueError: 事件名为空时抛出。
        """
        if isinstance(event, cls):
            return event

        if isinstance(event, dict):
            name = str(event.get("name") or default_name or "").strip()
            data = event.get("data")
            if data is None:
                data = event.get("payload")
            source_plugin = str(event.get("source_plugin") or "").strip()
            timestamp = event.get("timestamp")
            raw = event
        else:
            raise TypeError("event 必须是 PluginEvent 或映射")

        if not name:
            raise ValueError("event.name is required")

        return cls(
            name=name,
            data=data,
            source_plugin=source_plugin,
            timestamp=timestamp,
            raw=raw,
        )

    @property
    def payload(self):
        """事件载荷（``data`` 的别名）。"""
        return self.data

    def __getitem__(self, key: str):
        """按已知字段名或原始字典键读取事件内容。"""
        key = str(key)
        if key == "name":
            return self.name
        if key in {"data", "payload"}:
            return self.data
        if key == "source_plugin":
            return self.source_plugin
        if key == "timestamp":
            return self.timestamp
        raw = self.raw
        if isinstance(raw, dict):
            return raw[key]
        raise KeyError(key)

    def get(self, key: str, default=None):
        """读取事件字段，缺失或异常时返回默认值。"""
        try:
            return self[key]
        except Exception:
            return default

    def to_dict(self) -> dict[str, Any]:
        """转换为可 JSON 序列化的标准字典。"""
        payload: dict[str, Any] = {
            "name": self.name,
            "data": self.data,
        }
        if self.source_plugin:
            payload["source_plugin"] = self.source_plugin
        if self.timestamp is not None:
            payload["timestamp"] = self.timestamp
        return payload

@dataclass
class EventSubscription:
    """SDK 返回的可关闭订阅句柄。"""

    event_name: str
    _close_callback: Callable[[], Any] = field(repr=False)
    handle: Any = field(default=None, repr=False, compare=False)
    active: bool = field(default=True, init=False)

    def __post_init__(self):
        """校验事件名与关闭回调的合法性。"""
        event_name = str(self.event_name or "").strip()
        if not event_name:
            raise ValueError("event_name is required")
        if not callable(self._close_callback):
            raise TypeError("close callback must be callable")
        self.event_name = event_name

    @property
    def closed(self) -> bool:
        """订阅是否已关闭。"""
        return not self.active

    def close(self):
        """关闭订阅；重复调用无副作用。"""
        if not self.active:
            return None
        self.active = False
        return self._close_callback()

    unsubscribe = close

    def __enter__(self):
        """进入同步上下文管理器，返回订阅句柄本身。"""
        return self

    def __exit__(self, exc_type, exc, tb):
        """退出同步上下文时关闭订阅。"""
        self.close()
        return False

    async def __aenter__(self):
        """进入异步上下文管理器，返回订阅句柄本身。"""
        return self

    async def __aexit__(self, exc_type, exc, tb):
        """退出异步上下文时关闭订阅。"""
        self.close()
        return False


__all__ = ["EventSubscription", "PluginEvent"]
