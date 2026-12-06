"""插件 Runtime 事件回调端口。"""

from __future__ import annotations

import inspect
from functools import wraps

from src.apps.core.runtime_control.events import (
    RuntimeEvent,
    default_runtime_event_registry,
)
from src.apps.plugin.core.sandbox import PluginSandbox
from src.plugin_sdk.runtime import bind_context, bind_plugin


class PluginRuntimeEventPortAdapter:
    def __init__(self, plugin, context) -> None:
        self._plugin = plugin
        self._context = context
        self._registered_handler = None

    @property
    def plugin_id(self) -> str:
        value = str(
            self._plugin.plugin_id
            or self._context.plugin_id
        ).strip()
        if not value:
            raise ValueError("runtime event plugin identity is unavailable")
        return value

    def _sdk_context(self):
        return self._plugin._bound_sdk_context()

    def _invoke(self, handler, payload):
        with bind_plugin(self._plugin):
            with bind_context(self._sdk_context()):
                return handler(payload)

    def _wrap(self, handler):
        @wraps(handler)
        def wrapped(event: RuntimeEvent):
            if not isinstance(event, RuntimeEvent):
                raise TypeError("event must be RuntimeEvent")

            def invoke(payload):
                return self._invoke(handler, payload)

            payload = event.to_dict()
            if self._context.sandbox_disabled:
                return invoke(payload)
            return PluginSandbox().execute_safe(
                self.plugin_id,
                invoke,
                payload,
                permissions=self._context.permissions,
                plugin_dir=str(self._context.plugin_dir or "."),
                sandbox_disabled=False,
            )

        return wrapped

    def register(self, handler):
        if not callable(handler) or inspect.iscoroutinefunction(handler):
            raise TypeError("runtime event handler must be synchronous")
        if self._registered_handler is not None:
            raise ValueError("runtime event handler is already registered")
        wrapped = self._wrap(handler)
        default_runtime_event_registry.register(self.plugin_id, wrapped)
        self._registered_handler = wrapped
        return {"owner_plugin_id": self.plugin_id, "registered": True}

    def unregister(self):
        wrapped = self._registered_handler
        if wrapped is None:
            return {"owner_plugin_id": self.plugin_id, "registered": False}
        removed = default_runtime_event_registry.unregister(
            self.plugin_id,
            expected_handler=wrapped,
        )
        if not removed:
            raise RuntimeError("runtime event handler could not be removed")
        self._registered_handler = None
        return {"owner_plugin_id": self.plugin_id, "registered": False}


__all__ = ["PluginRuntimeEventPortAdapter"]
