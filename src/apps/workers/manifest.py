"""Worker 模块清单：声明路由前缀、权限与 Worker 统计路由。"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec
from src.apps.workers.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.util.permissions import PERM_SYSTEM_WORKER_MANAGE, PERM_SYSTEM_WORKER_READ


MODULE_MANIFEST = ModuleManifest(
    module_id="workers",
    label="Worker",
    url_prefix="api/workers/",
    urls_module="src.apps.workers.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec(
            "workers",
            "api/workers/",
            permission=PermissionRequirement.any(PERM_SYSTEM_WORKER_READ, PERM_SYSTEM_WORKER_MANAGE),
        ),
    ),
)
