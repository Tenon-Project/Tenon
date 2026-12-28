"""集群文件分发模块的清单声明：路由、权限、调度任务与审批 kind。"""

from src.apps.core.contracts.modules import (
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.group.file_send.guard_handlers import build_file_deploy_kind
from src.apps.group.file_send.handlers import FILE_SEND_WORKER_HANDLERS
from src.apps.group.file_send.permissions import PERMISSION_CATEGORIES, PERMISSIONS


WORKER_HANDLERS = FILE_SEND_WORKER_HANDLERS

MODULE_MANIFEST = ModuleManifest(
    module_id="file_send",
    label="文件分发",
    url_prefix="api/files/",
    urls_module="src.apps.group.file_send.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("files", "api/files/", permission=PermissionRequirement.any("cluster.file_send.execute")),),
    scheduler_jobs=(
        SchedulerJobSpec(
            "file_send.recover_v2_distribution_tasks",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "file_send.cleanup_temp_uploads",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    guard_kinds=(build_file_deploy_kind(),),
)
