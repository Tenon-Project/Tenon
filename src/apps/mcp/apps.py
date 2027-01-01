"""MCP 服务端 AppConfig。

``ready()`` 只做**注册**，不启动长任务（约束：AppConfig.ready() 不启动
调度/长线程）：
- 导入 ``services.tasks`` 触发 ``@task_handler("mcp.call_tool")`` 注册
  （worker 进程靠此发现 handler，先例 apps/workers/handlers）；
- 注册工具目录缓存失效的事件订阅者（插件启停 / 权限变更时清缓存）。

真实的 ASGI 会话管理器生命周期由 ``asgi_router.McpHttpRouter`` 在进程
内懒启动并持有（lifespan 语义归属 ASGI 层，不放 ready）。
"""
from __future__ import annotations

from django.apps import AppConfig


class McpConfig(AppConfig):
    """MCP 服务端 Django 应用配置。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.mcp"
    label = "mcp"
    verbose_name = "MCP Server"

    def ready(self) -> None:
        """导入 worker handler 并装配缓存失效接线（纯注册，零副作用）。"""
        from src.apps.mcp.services import delegation, events
        from src.apps.mcp.services import tasks  # noqa: F401 触发 @task_handler 注册

        events.register()
