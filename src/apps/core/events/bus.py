"""域事件总线：按事件类型同步分发给订阅者（支持 ``*`` 通配订阅）。"""
from __future__ import annotations

from collections import defaultdict
from typing import Callable

from src.apps.core.contracts.events import DomainEvent
from src.util.logger import Log

Subscriber = Callable[[DomainEvent], object]


class DomainEventBus:
    """域事件总线：维护事件类型到订阅者列表的映射并同步分发。"""

    def __init__(self):
        """初始化空的订阅者映射（默认 dict）。"""
        self._subscribers: dict[str, list[Subscriber]] = defaultdict(list)

    def subscribe(self, event_type: str, subscriber: Subscriber) -> None:
        """订阅指定事件类型（``*`` 表示订阅全部事件）。

        Args:
            event_type: 事件类型标识。
            subscriber: 事件处理函数。
        """
        self._subscribers[event_type].append(subscriber)

    def publish(self, event: DomainEvent) -> list[object]:
        """同步分发事件给该类型与 ``*`` 通配的全部订阅者。

        Args:
            event: 待分发的域事件。

        Returns:
            各订阅者返回值的列表。
        """
        results = []
        for subscriber in tuple(self._subscribers.get(event.event_type, ())):
            results.append(subscriber(event))
        for subscriber in tuple(self._subscribers.get("*", ())):
            results.append(subscriber(event))
        return results


default_event_bus = DomainEventBus()

# 注册插件 EventBus 桥接（延迟导入避免循环依赖）
try:
    from src.apps.core.events.plugin_bridge import register_bridge as _register_plugin_bridge
    _register_plugin_bridge()
except Exception as exc:
    Log.warning(f"插件 EventBus 桥接注册失败，将仅使用核心事件总线: {exc}")
