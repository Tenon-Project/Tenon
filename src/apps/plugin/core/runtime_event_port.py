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
    """将插件事件处理函数适配为 Runtime 事件回调端口的适配器。"""

    def __init__(self, plugin, context) -> None:
        """保存插件实例与运行上下文，供后续注册事件回调使用。

        Args:
            plugin: 插件实例。
            context: 插件运行上下文。
        """
        self._plugin = plugin
        self._context = context
        self._registered_handler = None

    @property
    def plugin_id(self) -> str:
        """返回当前适配器绑定的插件标识。

        Returns:
            插件标识字符串。

        Raises:
            ValueError: 插件标识不可用时抛出。
        """
        value = str(
            self._plugin.plugin_id
            or self._context.plugin_id
        ).strip()
        if not value:
            raise ValueError("runtime event plugin identity is unavailable")
        return value

    def _sdk_context(self):
        """返回插件绑定的 SDK 上下文对象。

        Returns:
            插件 SDK 上下文。
        """
        return self._plugin._bound_sdk_context()

    def _invoke(self, handler, payload):
        """在插件与 SDK 上下文绑定下调用事件处理函数。

        Args:
            handler: 事件处理函数。
            payload: 事件载荷字典。

        Returns:
            事件处理函数的返回值。
        """
        with bind_plugin(self._plugin):
            with bind_context(self._sdk_context()):
                return handler(payload)

    def _wrap(self, handler):
        """将事件处理函数包装为带类型校验与沙箱执行的回调。

        Args:
            handler: 原始同步事件处理函数。

        Returns:
            包装后的回调函数，接收 RuntimeEvent 参数。
        """
        @wraps(handler)
        def wrapped(event: RuntimeEvent):
            """校验事件类型后经沙箱（如启用）调用原始处理函数。"""
            if not isinstance(event, RuntimeEvent):
                raise TypeError("event must be RuntimeEvent")

            def invoke(payload):
                """在插件与 SDK 上下文绑定下调用原始处理函数。"""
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
        """注册同步事件处理函数到 Runtime 事件注册表。

        Args:
            handler: 同步事件处理函数（非协程）。

        Returns:
            包含 owner_plugin_id 与 registered 标志的字典。

        Raises:
            TypeError: 处理函数不可调用或为协程函数时抛出。
            ValueError: 已存在注册的处理函数时抛出。
        """
        if not callable(handler) or inspect.iscoroutinefunction(handler):
            raise TypeError("runtime event handler must be synchronous")
        if self._registered_handler is not None:
            raise ValueError("runtime event handler is already registered")
        wrapped = self._wrap(handler)
        default_runtime_event_registry.register(self.plugin_id, wrapped)
        self._registered_handler = wrapped
        return {"owner_plugin_id": self.plugin_id, "registered": True}

    def unregister(self):
        """注销当前已注册的事件处理函数。

        Returns:
            包含 owner_plugin_id 与 registered 标志的字典。

        Raises:
            RuntimeError: 处理函数无法从注册表移除时抛出。
        """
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
