from src.apps.core.contracts.modules import BusinessLogKindSpec, ModuleManifest, PermissionRequirement, RouteSpec, SchedulerJobSpec
from src.apps.cluster_maintenance.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="cluster_maintenance", label="集群滚动维护", url_prefix="api/cluster-maintenance-runs/",
    urls_module="src.apps.cluster_maintenance.urls", permissions=PERMISSIONS, permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("cluster-maintenance-runs", "api/cluster-maintenance-runs/", permission=PermissionRequirement.any("cluster.maintenance.read", "cluster.maintenance.execute")),),
    scheduler_jobs=(
        # 滚动维护语义运行对账：worker 崩溃后将聚合登记行收敛回真实状态。
        SchedulerJobSpec(
            "cluster_maintenance.reconcile_active_runs",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    business_log_kinds=(
        BusinessLogKindSpec("cluster_maintenance", "maintenance_log", "cluster.maintenance.read", permission_codes=("cluster.maintenance.read",)),
    ),
)
