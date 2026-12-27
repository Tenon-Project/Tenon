"""仪表盘模块注册：内置仪表盘模块的注册表与统一导出。"""

from src.apps.dashboard.modules.registry import (
    DashboardModuleRegistry,
    get_dashboard_registry,
    register_builtin_dashboard_modules,
)

__all__ = [
    "DashboardModuleRegistry",
    "get_dashboard_registry",
    "register_builtin_dashboard_modules",
]
