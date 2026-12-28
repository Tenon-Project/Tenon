"""调度器模块清单：声明路由前缀、权限与调度器概览路由。"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec
from src.apps.scheduler.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.util.permissions import PERM_SYSTEM_SCHEDULER_READ


MODULE_MANIFEST = ModuleManifest(
    module_id="scheduler",
    label="Scheduler",
    url_prefix="api/scheduler/",
    urls_module="src.apps.scheduler.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec(
            "scheduler",
            "api/scheduler/",
            permission=PermissionRequirement.any(PERM_SYSTEM_SCHEDULER_READ),
        ),
    ),
)
