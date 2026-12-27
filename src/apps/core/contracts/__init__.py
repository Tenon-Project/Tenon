"""Core 契约包：聚合导出鉴权、模块清单、事件、路由等跨模块中性契约类型。"""

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.cluster_actions import (
    ActionEvent,
    ActionEventType,
    ActionParam,
    ClusterActionProvider,
    ClusterActionSpec,
)
from src.apps.core.contracts.context import RequestContext
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.contracts.modules import (
    DashboardProviderSpec,
    ModuleManifest,
    PermissionCategorySpec,
    PermissionRequirement,
    PermissionSpec,
    RouteSpec,
    SchedulerJobSpec,
    WebSocketActionSpec,
)
from src.apps.core.contracts.node_commands import NodeCommandResult

__all__ = [
    "ActionEvent",
    "ActionEventType",
    "ActionParam",
    "AuthPrincipal",
    "ClusterActionProvider",
    "ClusterActionSpec",
    "DashboardProviderSpec",
    "DomainEvent",
    "ModuleManifest",
    "NodeCommandResult",
    "PermissionCategorySpec",
    "PermissionRequirement",
    "PermissionSpec",
    "RequestContext",
    "RouteSpec",
    "SchedulerJobSpec",
    "WebSocketActionSpec",
]

