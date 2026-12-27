"""运行时事件契约：事件解析、处理器注册表与分发。"""

from __future__ import annotations

import inspect
import json
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from threading import RLock


class RuntimeEventError(ValueError):
    """运行时事件字段或结构校验失败。"""
    pass


class RuntimeEventHandlerUnavailable(RuntimeError):
    """事件所有者未注册处理器。"""
    pass


class RuntimeEventDispatchError(RuntimeError):
    """事件处理器执行或返回值校验失败。"""
    pass


_OWNER_PLUGIN_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_EVENT_FIELDS = frozenset(
    {
        "resource_id",
        "lease_id",
        "fencing_epoch",
        "placement_version",
        "event_type",
        "nonce",
        "deadline",
        "payload",
    }
)


def _uuid(value: object, field: str) -> str:
    """校验并返回规范化的小写 UUID 字符串。"""
    if not isinstance(value, str):
        raise RuntimeEventError(f"{field} must be a UUID")
    try:
        normalized = str(uuid.UUID(value))
    except (AttributeError, TypeError, ValueError) as exc:
        raise RuntimeEventError(f"{field} must be a UUID") from exc
    if normalized != value:
        raise RuntimeEventError(f"{field} must be canonical")
    return normalized


def _positive_integer(value: object, field: str) -> int:
    """校验值为正整数（排除 bool）并原样返回。"""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise RuntimeEventError(f"{field} must be positive")
    return value


@dataclass(frozen=True)
class RuntimeEvent:
    """解析后的运行时事件，绑定所有者插件与租约上下文。"""

    owner_plugin_id: str
    resource_id: str
    lease_id: str
    fencing_epoch: int
    placement_version: int
    event_type: str
    nonce: str
    deadline: int
    payload: Mapping[str, object]

    def to_dict(self) -> dict[str, object]:
        """导出为不含所有者字段的对外字典。"""
        return {
            "resource_id": self.resource_id,
            "lease_id": self.lease_id,
            "fencing_epoch": self.fencing_epoch,
            "placement_version": self.placement_version,
            "event_type": self.event_type,
            "nonce": self.nonce,
            "deadline": self.deadline,
            "payload": dict(self.payload),
        }


def parse_runtime_event(
    value: object,
    *,
    owner_plugin_id: str,
) -> RuntimeEvent:
    """严格校验事件字段集合与取值，构造 RuntimeEvent。"""
    if not isinstance(value, Mapping) or set(value) != _EVENT_FIELDS:
        raise RuntimeEventError("runtime event fields are invalid")
    if not isinstance(owner_plugin_id, str) or not _OWNER_PLUGIN_ID.fullmatch(
        owner_plugin_id
    ):
        raise RuntimeEventError("runtime event owner is invalid")
    event_type = value["event_type"]
    if event_type not in {"activity", "action", "traffic_usage", "volume_usage"}:
        raise RuntimeEventError("runtime event type is invalid")
    payload = value["payload"]
    if not isinstance(payload, Mapping):
        raise RuntimeEventError("runtime event payload must be an object")
    return RuntimeEvent(
        owner_plugin_id=owner_plugin_id,
        resource_id=_uuid(value["resource_id"], "resource_id"),
        lease_id=_uuid(value["lease_id"], "lease_id"),
        fencing_epoch=_positive_integer(value["fencing_epoch"], "fencing_epoch"),
        placement_version=_positive_integer(
            value["placement_version"], "placement_version"
        ),
        event_type=event_type,
        nonce=_uuid(value["nonce"], "nonce"),
        deadline=_positive_integer(value["deadline"], "deadline"),
        payload=dict(payload),
    )


class RuntimeEventHandlerRegistry:
    """运行时事件处理器注册表，按所有者插件 ID 注册同步处理器。"""

    def __init__(self) -> None:
        """初始化空处理器映射与可重入锁。"""
        self._handlers: dict[str, Callable[[RuntimeEvent], object]] = {}
        self._lock = RLock()

    def register(
        self,
        owner_plugin_id: str,
        handler: Callable[[RuntimeEvent], object],
    ) -> None:
        """注册所有者的同步事件处理器，重复注册不同处理器时拒绝。"""
        if not isinstance(owner_plugin_id, str) or not _OWNER_PLUGIN_ID.fullmatch(
            owner_plugin_id
        ):
            raise ValueError("runtime event owner is invalid")
        if not callable(handler) or inspect.iscoroutinefunction(handler):
            raise TypeError("runtime event handler must be synchronous")
        with self._lock:
            current = self._handlers.get(owner_plugin_id)
            if current is not None and current is not handler:
                raise ValueError("runtime event handler owner is already registered")
            self._handlers[owner_plugin_id] = handler

    def unregister(
        self,
        owner_plugin_id: str,
        *,
        expected_handler: Callable[[RuntimeEvent], object] | None = None,
    ) -> bool:
        """注销所有者处理器；指定期望处理器时须为同一对象才注销。"""
        with self._lock:
            current = self._handlers.get(owner_plugin_id)
            if current is None or (
                expected_handler is not None and current is not expected_handler
            ):
                return False
            self._handlers.pop(owner_plugin_id, None)
            return True

    def dispatch(self, event: RuntimeEvent) -> dict[str, object]:
        """分发事件到所有者处理器，校验返回值为可序列化且不超过 64 KiB 的映射。"""
        if not isinstance(event, RuntimeEvent):
            raise TypeError("event must be RuntimeEvent")
        with self._lock:
            handler = self._handlers.get(event.owner_plugin_id)
        if handler is None:
            raise RuntimeEventHandlerUnavailable(
                "runtime event owner has no registered handler"
            )
        try:
            result = handler(event)
        except Exception as exc:
            raise RuntimeEventDispatchError(
                "runtime event handler failed"
            ) from exc
        if inspect.isawaitable(result) or not isinstance(result, Mapping):
            raise RuntimeEventDispatchError(
                "runtime event handler returned invalid result"
            )
        normalized = dict(result)
        try:
            encoded = json.dumps(
                normalized,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise RuntimeEventDispatchError(
                "runtime event handler returned invalid JSON"
            ) from exc
        if len(encoded) > 64 * 1024:
            raise RuntimeEventDispatchError(
                "runtime event handler result exceeds hard limit"
            )
        return normalized


default_runtime_event_registry = RuntimeEventHandlerRegistry()


__all__ = [
    "RuntimeEvent",
    "RuntimeEventDispatchError",
    "RuntimeEventError",
    "RuntimeEventHandlerRegistry",
    "RuntimeEventHandlerUnavailable",
    "default_runtime_event_registry",
    "parse_runtime_event",
]
