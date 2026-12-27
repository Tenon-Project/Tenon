"""数据大屏模块清单：声明路由前缀、权限与 SSE 数据发布调度任务。"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec, SchedulerJobSpec
from src.apps.screen.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="screen",
    label="数据大屏",
    url_prefix="api/screen/",
    urls_module="src.apps.screen.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("screen", "api/screen/", permission=PermissionRequirement.any("screen.read")),),
    scheduler_jobs=(
        # 大屏 SSE 数据发布：聚合 view_data 并推送 screen 频道。无此发布方
        # 时 SSE 客户端连接后收不到任何更新（push_screen_data 成为死函数）。
        SchedulerJobSpec(
            "screen.push_data",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
)

