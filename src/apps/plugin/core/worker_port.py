"""插件 Worker 注册端口。

宿主统一负责 Worker handler 的所有权、SDK 调用上下文和沙箱执行边界；
插件只声明 task type 与处理函数，不能直接接触宿主 Worker 注册表。
"""
from __future__ import annotations

import inspect
from functools import wraps
from typing import Callable

from src.apps.plugin.core.sandbox import PluginExecutionError, PluginExecutionUnconfirmed, PluginSandbox, trusted_internal_imports
from src.plugin_sdk.errors import PluginError
from src.plugin_sdk.runtime import bind_context, bind_plugin


MAX_WORKER_HANDLERS_PER_PLUGIN = 64


# Existing internal import path remains compatible.
from src.apps.plugin.core.dedicated_queue import require_reserved_worker_queue_access


class PluginWorkerPortAdapter:
    """将插件 Worker handler 安全绑定到宿主任务队列。"""

    def __init__(self, plugin, context):
        """记录插件实例与上下文，初始化 handler 与终态失败 handler 注册表。"""
        self._plugin = plugin
        self._context = context
        self._registered_handlers: dict[str, Callable] = {}
        self._registered_terminal_failure_handlers: dict[str, Callable] = {}

    @property
    def plugin_id(self) -> str:
        """返回插件标识（优先取插件实例，回退上下文声明）。"""
        return str(self._plugin.plugin_id or self._context.plugin_id).strip()

    def _require_permission(self, permission: str) -> None:
        """校验插件声明了指定权限，缺失时抛 PermissionError。"""
        if not self._context.has_permission(permission):
            raise PermissionError(f"插件 {self.plugin_id} 缺少权限: {permission}")

    def _validate_task_name(self, task_type: str) -> str:
        """校验任务名非空且位于插件自身命名空间内，返回规范化任务名。"""
        task_name = str(task_type or "").strip()
        if not task_name:
            raise ValueError("task_type 不能为空")
        allowed_prefixes = (
            f"{self.plugin_id}.",
            f"{self.plugin_id.replace('-', '_')}.",
        )
        if not task_name.startswith(allowed_prefixes):
            raise PermissionError(
                f"插件 {self.plugin_id} 只能注册自身命名空间内的 Worker handler"
            )
        return task_name

    def _sdk_context(self):
        """返回插件绑定的 SDK 调用上下文。"""
        return self._plugin._bound_sdk_context()

    def _invoke_handler(self, handler: Callable, *args, **kwargs):
        """在调用上下文与 SDK 绑定中执行 handler，异常转为未确认执行错误并捕获转储。

        Args:
            handler: 待执行的 Worker handler。
            *args: 任务负载位置参数。
            **kwargs: 任务负载关键字参数。

        Returns:
            handler 的返回值。

        Raises:
            PluginError: handler 抛出的插件受控错误原样透传。
            PluginExecutionUnconfirmed: 其他异常转为结果待核对错误。
        """
        from src.apps.plugin.core.invocation import (
            InvocationContextManager,
            create_invocation_context,
        )

        invocation = create_invocation_context(
            caller_plugin_id=self.plugin_id,
            target_plugin_id=self.plugin_id,
            capability="plugin.worker",
            callable_name=str(handler.__name__),
        )
        with InvocationContextManager(invocation), bind_plugin(self._plugin):
            with bind_context(self._sdk_context()):
                try:
                    return handler(*args, **kwargs)
                except Exception as exc:
                    from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

                    dump_id = capture_plugin_error_dump(
                        self.plugin_id,
                        exc,
                        context=PluginDumpContext(
                            phase="plugin.worker",
                            callable_name=str(handler.__name__),
                            caller_plugin_id=self.plugin_id,
                            request_id=invocation.request_id,
                        ),
                    )
                    if isinstance(exc, (PluginError, PluginExecutionError)):
                        raise
                    raise PluginExecutionUnconfirmed(
                        self.plugin_id, "处理器执行结果待核对", type(exc).__name__, dump_id=dump_id or "",
                    ) from None

    def _wrap_handler(self, handler: Callable, *, timeout_seconds: int | None = None) -> Callable:
        """把 handler 包装为经沙箱受限执行（或沙箱关闭时直接执行）的队列处理器。"""

        @wraps(handler)
        def wrapped(*args, **kwargs):
            """包装体：按沙箱开关选择直接调用或沙箱执行，未确认结果转为专用错误。"""

            def invoke(*invoke_args, **invoke_kwargs):
                """以本适配器的调用上下文执行原始 handler。"""
                return self._invoke_handler(
                    handler,
                    *invoke_args,
                    **invoke_kwargs,
                )

            if self._context.sandbox_disabled:
                return invoke(*args, **kwargs)
            try:
                return PluginSandbox().execute_safe(
                    self.plugin_id,
                    invoke,
                    *args,
                    permissions=self._context.permissions,
                    plugin_dir=self._context.plugin_dir,
                    sandbox_disabled=False,
                    timeout=timeout_seconds,
                    **kwargs,
                )
            except PluginExecutionError as error:
                if error.outcome_unconfirmed:
                    raise PluginExecutionUnconfirmed(
                        self.plugin_id, "处理器执行结果待核对", error.error_type, dump_id=error.dump_id,
                    ) from None
                raise

        return wrapped

    def enqueue(
        self,
        queue: str,
        task_type: str,
        payload: dict,
        idempotency_key: str | None = None,
        delay_seconds: int = 0,
    ):
        """校验权限与专用队列访问后，把任务投递到宿主任务队列。"""
        self._require_permission("worker.enqueue")
        require_reserved_worker_queue_access(self.plugin_id, queue, task_type)
        with trusted_internal_imports():
            from src.apps.workers.task_queue import TaskQueue

            return TaskQueue.enqueue(
                queue,
                task_type,
                payload,
                idempotency_key=idempotency_key,
                delay_seconds=delay_seconds,
                producer_plugin_id=self.plugin_id,
            )

    def register_handler(self, task_type: str, handler: Callable, timeout_seconds: int | None = None, *, lane: str = ""):
        """注册 Worker handler：校验权限、命名空间、类型与数量上限后包装入宿主注册表。"""
        self._require_permission("worker.handler")
        task_name = self._validate_task_name(task_type)
        from src.apps.plugin.core.dedicated_queue import SHARED_PLUGIN_LANES
        if type(lane) is not str or (lane and lane not in SHARED_PLUGIN_LANES):
            raise PermissionError("Invalid shared worker queue")
        if not callable(handler):
            raise TypeError("handler 必须可调用")
        if inspect.iscoroutinefunction(handler):
            raise TypeError("Worker handler 必须是同步函数")
        if timeout_seconds is not None:
            seconds = int(timeout_seconds)
            if not 60 <= seconds <= 3600:
                raise ValueError(
                    f"Worker handler 超时必须在 60..3600 秒内: {seconds}"
                )
        if (
            task_name not in self._registered_handlers
            and len(self._registered_handlers) >= MAX_WORKER_HANDLERS_PER_PLUGIN
        ):
            raise PermissionError(
                f"插件 {self.plugin_id} 注册的 Worker handler 数量超过上限"
            )

        from src.apps.workers.task_queue import (
            get_handler,
            get_handler_owner,
            register_handler,
            unregister_handler,
        )

        existing = get_handler(task_name)
        owned_handler = self._registered_handlers.get(task_name)
        if owned_handler is not None and existing is owned_handler:
            # 同一运行时重复进入 on_load 时保留原包装器，避免重复注册和
            # 无意义地改变正在消费任务的处理器。
            return handler
        if existing is not None:
            existing_owner = get_handler_owner(task_name)
            if existing_owner != self.plugin_id:
                raise PermissionError(f"Worker handler 已由其他所有者注册: {task_name}")
            # 前一次同插件运行时在 on_load 中途失败，或热恢复时旧实例尚未
            # 完成卸载。宿主已验证所有者一致，因此可以原子替换其包装器；
            # 同时清除旧 terminal-failure 包装器，确保它不会引用旧实例。
            unregister_handler(task_name, expected_handler=existing)

        wrapped = self._wrap_handler(handler, timeout_seconds=timeout_seconds)
        register_handler(task_name, wrapped, owner=self.plugin_id, **({"lane": lane} if lane else {}))
        self._registered_handlers[task_name] = wrapped
        return handler

    def unregister_handler(self, task_type: str) -> bool:
        """注销本插件注册的 Worker handler 与终态失败 handler，返回是否移除成功。"""
        task_name = str(task_type or "").strip()
        wrapped = self._registered_handlers.pop(task_name, None)
        self._registered_terminal_failure_handlers.pop(task_name, None)
        if wrapped is None:
            return False

        from src.apps.workers.task_queue import unregister_handler

        return unregister_handler(task_name, expected_handler=wrapped)

    def register_terminal_failure_handler(
        self,
        task_type: str,
        handler: Callable,
    ):
        """为已注册的 Worker handler 登记终态失败处理器（须先注册主 handler）。"""
        self._require_permission("worker.handler")
        task_name = self._validate_task_name(task_type)
        if task_name not in self._registered_handlers:
            raise ValueError("Worker handler must be registered first")
        if not callable(handler):
            raise TypeError("terminal failure handler 必须可调用")
        if inspect.iscoroutinefunction(handler):
            raise TypeError("terminal failure handler 必须是同步函数")
        if task_name in self._registered_terminal_failure_handlers:
            return handler

        from src.apps.workers.task_queue import register_terminal_failure_handler

        wrapped = self._wrap_handler(handler)
        register_terminal_failure_handler(
            task_name,
            wrapped,
            owner=self.plugin_id,
        )
        self._registered_terminal_failure_handlers[task_name] = wrapped
        return handler

    def list_handlers(self) -> list[str]:
        """返回本插件已注册的 Worker 任务名（排序）。"""
        return sorted(self._registered_handlers)


def ensure_plugin_worker_port(plugin, context) -> PluginWorkerPortAdapter:
    """为插件上下文注入一次通用 Worker 端口。"""
    existing = context.workers
    if isinstance(existing, PluginWorkerPortAdapter):
        return existing
    if existing is not None:
        return existing
    port = PluginWorkerPortAdapter(plugin, context)
    context.workers = port
    return port


__all__ = [
    "MAX_WORKER_HANDLERS_PER_PLUGIN",
    "PluginWorkerPortAdapter",
    "ensure_plugin_worker_port",
]
