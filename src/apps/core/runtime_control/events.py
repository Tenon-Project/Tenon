from __future__ import annotations

import inspect
import json
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from threading import RLock


class RuntimeEventError(ValueError):
    pass


class RuntimeEventHandlerUnavailable(RuntimeError):
    pass


class RuntimeEventDispatchError(RuntimeError):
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
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise RuntimeEventError(f"{field} must be positive")
    return value


@dataclass(frozen=True)
class RuntimeEvent:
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
    def __init__(self) -> None:
        self._handlers: dict[str, Callable[[RuntimeEvent], object]] = {}
        self._lock = RLock()

    def register(
        self,
        owner_plugin_id: str,
        handler: Callable[[RuntimeEvent], object],
    ) -> None:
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
        with self._lock:
            current = self._handlers.get(owner_plugin_id)
            if current is None or (
                expected_handler is not None and current is not expected_handler
            ):
                return False
            self._handlers.pop(owner_plugin_id, None)
            return True

    def dispatch(self, event: RuntimeEvent) -> dict[str, object]:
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
