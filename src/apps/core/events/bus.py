from __future__ import annotations

from collections import defaultdict
from typing import Callable

from src.apps.core.contracts.events import DomainEvent
from src.util.logger import Log

Subscriber = Callable[[DomainEvent], object]


class DomainEventBus:
    def __init__(self):
        self._subscribers: dict[str, list[Subscriber]] = defaultdict(list)

    def subscribe(self, event_type: str, subscriber: Subscriber) -> None:
        self._subscribers[event_type].append(subscriber)

    def publish(self, event: DomainEvent) -> list[object]:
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
