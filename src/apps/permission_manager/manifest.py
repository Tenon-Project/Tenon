"""权限管理模块清单：声明路由、权限、权限预设与调度任务。"""
from src.apps.core.contracts.modules import (
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.permission_manager.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.permission_manager.presets import PERMISSION_PRESETS

MODULE_MANIFEST = ModuleManifest(
    module_id="permission_manager",
    label="权限管理",
    url_prefix="api/permissions/",
    urls_module="src.apps.permission_manager.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    permission_presets=PERMISSION_PRESETS,
    routes=(
        RouteSpec(
            "permissions",
            "api/permissions/",
            permission=PermissionRequirement.any("permission.read", "permission.manage", "permission.inspect"),
            admission_class="base",
        ),
    ),
    scheduler_jobs=(
        SchedulerJobSpec(
            job_id="permission.cleanup_expired",
            permission=PermissionRequirement.internal("定时清理过期临时权限节点与临时成员关系"),
        ),
    ),
)
