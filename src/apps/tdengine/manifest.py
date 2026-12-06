"""TDengine 时序数据库模块清单。

纯后端应用（无 HTTP 路由、无业务权限），仅声明 2 个内置调度任务：
- ``tdengine.recovery_migrate``：TDengine 恢复后把降级表数据按原时间戳
  回迁（幂等）。
- ``tdengine.retention``：主库常驻模式下的降级表保留清理。
"""

from src.apps.core.contracts.modules import (
    ModuleManifest,
    PermissionRequirement,
    SchedulerJobSpec,
)

MODULE_MANIFEST = ModuleManifest(
    module_id="tdengine",
    label="TDengine 时序数据库",
    scheduler_jobs=(
        SchedulerJobSpec(
            "tdengine.recovery_migrate",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "tdengine.retention",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
)
