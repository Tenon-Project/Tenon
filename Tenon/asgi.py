"""
ASGI config for Tenon project.

It exposes the ASGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/4.2/howto/deployment/asgi/
"""

import os
import sys
import traceback
import asyncio

import django
from src.apps.plugin.core.python_paths import register_plugin_python_paths

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Tenon.settings')
register_plugin_python_paths()
django.setup()

from src.util.logger import Log
from src.apps.core.runtime_startup import initialize_runtime_state_once

from src.apps.plugin.startup import load_plugins_once

initialize_runtime_state_once()

# 启动期系统状态同步（幂等增量）：补入 manifest 新权限码、启用内置认证
# 适配器、补种 Playbook 模板与默认 Docker Hub 账户。daphne 的 runserver
# 命令先于 apps.workers 注册（INSTALLED_APPS 顺序），故开发模式的启动链路
# 实际经由本 ASGI 模块级引导，而非 runserver 命令覆盖；生产 Daphne 同样
# 走这里。必须先于插件加载执行，全新库才能在加载插件前启用适配器。
# 同步内部有单实例锁：多进程同时启动时只有一个进程真正执行，其余跳过
# （幂等内容不丢状态），因此这里的 except 只覆盖真实失败。Docker 入口脚本
# 已先行执行一次（fail-fast），此处为进程内双保险；失败仅告警不阻断启动
# （与下方 embedded worker 启动的容错风格一致）。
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
# AGENTS.md 约束：AppConfig.ready() 不启动调度；此处是 ASGI 引导层，
# 与 load_plugins_once 同阶段，不属于 AppConfig.ready。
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


def _install_exception_hooks() -> None:
    """安装全局异常钩子，捕获 ASGI/Daphne 层未处理异常。"""

    def _sys_excepthook(exc_type, exc_value, exc_tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        Log.error(f"[sys.excepthook] 未捕获异常: {exc_type.__name__}: {exc_value}")
        Log.error("".join(traceback.format_exception(exc_type, exc_value, exc_tb)))

    sys.excepthook = _sys_excepthook

    def _asyncio_handler(loop, context):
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


class _ExceptionCatchingASGI:
    """包装 ASGI application，捕获并记录所有未处理异常。"""

    def __init__(self, app):
        self._app = app

    async def __call__(self, scope, receive, send):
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
# 会先截胡），故挂 NativeSSEHttpRouter 之前；其余 http 请求透传 SSE → Django。
_dynamic_router = get_dynamic_ws_router()
preload_urlconf()
_django_http_app = get_asgi_application()

application = _ExceptionCatchingASGI(ProtocolTypeRouter({
    "http": McpHttpRouter(NativeSSEHttpRouter(_django_http_app)),
    "websocket": AllowedHostsOriginValidator(
        JWTAuthMiddleware(
            _dynamic_router
        )
    )
}))
