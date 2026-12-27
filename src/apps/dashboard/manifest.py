"""仪表盘模块清单：声明路由前缀、权限与 SSE 持久化调度任务。"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec, SchedulerJobSpec
from src.apps.dashboard.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="dashboard",
    label="仪表盘",
    url_prefix="api/dashboard/",
    urls_module="src.apps.dashboard.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("dashboard", "api/dashboard/", permission=PermissionRequirement.public("用户级数据在 service 内过滤")),),
    scheduler_jobs=(
        SchedulerJobSpec(
            "dashboard.persist_api_call_counts",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
)
