"""Modern event helpers for the Tenon plugin SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class PluginEvent:
    """Normalized event object exposed to SDK handlers."""

    name: str
    data: Any = None
    source_plugin: str = ""
    timestamp: float | int | None = None
    raw: Any = field(default=None, repr=False, compare=False)

    @classmethod
    def from_any(cls, event: Any, *, default_name: str = "") -> "PluginEvent":
        """Normalize host events, dict payloads, or other event-like objects."""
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
        return self.data

    def __getitem__(self, key: str):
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
        try:
            return self[key]
        except Exception:
            return default

    def to_dict(self) -> dict[str, Any]:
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
    """Closeable subscription handle returned by the SDK."""

    event_name: str
    _close_callback: Callable[[], Any] = field(repr=False)
    handle: Any = field(default=None, repr=False, compare=False)
    active: bool = field(default=True, init=False)

    def __post_init__(self):
        event_name = str(self.event_name or "").strip()
        if not event_name:
            raise ValueError("event_name is required")
        if not callable(self._close_callback):
            raise TypeError("close callback must be callable")
        self.event_name = event_name

    @property
    def closed(self) -> bool:
        return not self.active

    def close(self):
        if not self.active:
            return None
        self.active = False
        return self._close_callback()

    unsubscribe = close

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self.close()
        return False


__all__ = ["EventSubscription", "PluginEvent"]
