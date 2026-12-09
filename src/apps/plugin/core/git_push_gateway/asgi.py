"""uvicorn 导入入口：``application`` 为数据面 ASGI app。"""
from __future__ import annotations

from src.apps.plugin.core.git_push_gateway.app import GitPushApplication

application = GitPushApplication()

__all__ = ["application"]
