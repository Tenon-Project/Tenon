"""Tenon 项目的 ASGI 配置。

以模块级变量 ``application`` 暴露 ASGI 可调用对象。

更多说明参见：
https://docs.djangoproject.com/en/4.2/howto/deployment/asgi/
"""

import os
import sys
import traceback
import threading
import asyncio

import django
from src.apps.plugin.core.python_paths import register_plugin_python_paths

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Tenon.settings')
register_plugin_python_paths()
django.setup()

from src.util.logger import Log
from src.apps.performance.loop_watchdog import watchdog
from src.apps.core.runtime_startup import initialize_runtime_state_once

from src.apps.plugin.startup import load_plugins_once

initialize_runtime_state_once()

# 启动期系统状态同步（幂等增量）：补入 manifest 新权限码、启用内置认证
# 适配器、补种 Playbook 模板与默认 Docker Hub 账户。daphne 的 runserver
# 命令先于 apps.workers 注册（INSTALLED_APPS 顺序），故开发模式的启动链路
# 实际经由本 ASGI 模块级引导，而非 runserver 命令覆盖；生产 Daphne 同样
# 走这里。必须先于插件加载执行，全新库才能在加载插件前启用适配器。
if os.environ.pop("TENON_SYSTEM_SYNC_PID", None) != str(os.getpid()):
    try:
        from src.apps.install.services.system_sync import sync_system_state_with_outcome

        outcome = sync_system_state_with_outcome()
        if outcome.result is None:
            Log.info(f"[ASGI] 系统状态同步跳过: {outcome.skipped_reason}")
    except Exception as _sync_exc:
        Log.error(f"[ASGI] 系统状态同步失败: {_sync_exc}")

load_plugins_once()


# 启动 embedded worker（如配置为 embedded 模式）。
# Daphne 不经过 runserver 命令，因此 ASGI 启动时显式调用。
# 按 AGENTS.md 约定，AppConfig.ready() 不启动调度；此处属于 ASGI 引导层，
# 与 load_plugins_once 同阶段。
try:
    from src.apps.workers.runtime import start_embedded_worker_if_needed
    start_embedded_worker_if_needed()
except Exception as _worker_exc:
    Log.error(f"[ASGI] embedded worker 启动失败: {_worker_exc}")

# 启动数据集 SFTP 上传所需的 SFTPGo 托管进程（embedded 模式）。
# 与 embedded worker 同属 ASGI 引导层，不在 AppConfig.ready() 中执行；
# supervisor 内部通过 Redis 单实例锁选择唯一宿主，失败只降级该能力。
try:
    from src.apps.plugin.core.sftp_gateway.supervisor import start_sftpgo_supervisor_if_needed
    start_sftpgo_supervisor_if_needed()
except Exception as _sftpgo_exc:
    Log.error(f"[ASGI] SFTPGo supervisor 启动失败: {_sftpgo_exc}")

from channels.security.websocket import AllowedHostsOriginValidator
from django.core.asgi import get_asgi_application
from channels.routing import ProtocolTypeRouter
from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
from src.apps.plugin.core.dynamic_ws_router import get_dynamic_ws_router
from src.apps.mcp.asgi_router import McpHttpRouter
from Tenon.url_preload import preload_urlconf
from Tenon.sse_asgi import NativeSSEHttpRouter
from src.apps.audit.services.asgi import AuditDeliveryASGI


def _install_exception_hooks() -> None:
    """安装全局异常钩子，捕获并记录 ASGI/Daphne 层未处理异常。"""

    def _sys_excepthook(exc_type, exc_value, exc_tb):
        """记录未捕获的同步异常，同时保留 KeyboardInterrupt 默认行为。

        Args:
            exc_type: 抛出的异常类型。
            exc_value: 抛出的异常实例。
            exc_tb: 异常对应的调用栈对象。
        """
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        Log.error(f"[sys.excepthook] 未捕获异常: {exc_type.__name__}: {exc_value}")
        Log.error("".join(traceback.format_exception(exc_type, exc_value, exc_tb)))

    sys.excepthook = _sys_excepthook

    def _asyncio_handler(loop, context):
        """记录 asyncio 事件循环上报的未处理异常或事件。

        Args:
            loop: 当前运行的 asyncio 事件循环。
            context: 事件循环错误上下文字典。
        """
        exc = context.get("exception")
        msg = context.get("message", "No message")
        if exc is not None:
            Log.error(
                f"[asyncio] 未处理异常: {type(exc).__name__}: {exc} | message={msg}"
            )
            Log.error("".join(
                traceback.format_exception(type(exc), exc, exc.__traceback__)
            ))
        else:
            Log.warning(f"[asyncio] 未处理事件: {msg} | context={context}")

    try:
        loop = asyncio.get_event_loop()
        loop.set_exception_handler(_asyncio_handler)
    except RuntimeError:
        pass


_install_exception_hooks()
threading.Thread(target=watchdog.run, name="asgi-watchdog", daemon=True).start()
try:
    from src.apps.performance.infra_sampler import start_diagnostics_runtime

    start_diagnostics_runtime()
except Exception as _diag_exc:
    Log.warning(f"[ASGI] 全链路诊断运行时启动失败（不影响主服务）: {_diag_exc}")


class _ExceptionCatchingASGI:
    """包装 ASGI 应用，捕获并记录所有未处理异常后优雅关闭连接。"""

    def __init__(self, app):
        """使用下游 ASGI 应用初始化包装器。

        Args:
            app: 被包装的 ASGI 可调用对象。
        """
        self._app = app

    async def __call__(self, scope, receive, send):
        """转发 ASGI 调用并在重新抛出前记录未处理异常。

        Args:
            scope: ASGI 连接作用域字典。
            receive: 接收 ASGI 事件的异步可调用对象。
            send: 发送 ASGI 事件的异步可调用对象。

        Raises:
            Exception: 原样重新抛出下游应用抛出的异常。
        """
        watchdog.observe()
        try:
            await self._app(scope, receive, send)
        except Exception as exc:
            Log.error(
                f"[ASGI] 应用层异常: {type(exc).__name__}: {exc} | scope path={scope.get('path') if isinstance(scope, dict) else None}"
            )
            Log.error("".join(
                traceback.format_exception(type(exc), exc, exc.__traceback__)
            ))
            if scope.get("type") == "websocket":
                try:
                    await send({"type": "websocket.close", "code": 1011})
                except Exception:
                    pass
            raise


# MCP 入口必须在 Django/DRF 之前分流：/api/mcp 与 /api/mcp/task 走自研
# Bearer（type=mcp）+ JSON-RPC + 流式 ASGI（NativeSSE 的门票通道认 /api/*
# 会先截胡），故挂在 NativeSSEHttpRouter 之前；其余 HTTP 请求透传 SSE → Django。
_dynamic_router = get_dynamic_ws_router()
preload_urlconf()
from django.db import connections
from src.apps.performance.http_admission import DiagnosticTimingASGI, HttpAdmission

_django_http_app = get_asgi_application()
if connections["default"].vendor == "postgresql":
    _django_http_app = HttpAdmission.from_env(_django_http_app)
else:
    _django_http_app = DiagnosticTimingASGI(_django_http_app)

application = AuditDeliveryASGI(_ExceptionCatchingASGI(ProtocolTypeRouter({
    "http": McpHttpRouter(NativeSSEHttpRouter(_django_http_app)),
    "websocket": AllowedHostsOriginValidator(
        JWTAuthMiddleware(
            _dynamic_router
        )
    )
})))
