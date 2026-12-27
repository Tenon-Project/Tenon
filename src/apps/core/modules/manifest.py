"""模块 manifest 规格类型的对外导出（re-export from core.contracts.modules）。"""
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditCategorySpec,
    AuditModuleSpec,
    DashboardProviderSpec,
    ModuleManifest,
    PermissionCategorySpec,
    PermissionRequirement,
    PermissionSpec,
    RouteSpec,
    SchedulerJobSpec,
    WebSocketActionSpec,
)

__all__ = [
    "AuditActionSpec",
    "AuditCategorySpec",
    "AuditModuleSpec",
    "DashboardProviderSpec",
    "ModuleManifest",
    "PermissionCategorySpec",
    "PermissionRequirement",
    "PermissionSpec",
    "RouteSpec",
    "SchedulerJobSpec",
    "WebSocketActionSpec",
]
