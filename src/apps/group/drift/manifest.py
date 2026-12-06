"""配置漂移检测模块 Manifest。"""
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.group.drift.guard_handlers import build_drift_run_kind
from src.apps.group.drift.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="drift",
    label="配置漂移检测",
    url_prefix="api/drift/",
    urls_module="src.apps.group.drift.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec("drift-profiles", "api/drift/profiles/", permission=PermissionRequirement.any("drift.read", "drift.write")),
        RouteSpec("drift-runs", "api/drift/runs/", permission=PermissionRequirement.any("drift.read")),
        RouteSpec("drift-findings", "api/drift/findings/", permission=PermissionRequirement.any("drift.read")),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="drift",
            module_id="drift",
            label_key="audit.module.drift",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="drift.run.start",
            audit_module_id="drift",
            module_id="drift",
            label_key="audit.action.driftRunStart",
        ),
        AuditActionSpec(
            id="drift.scheduler.fallback_actor",
            audit_module_id="drift",
            module_id="drift",
            label_key="audit.action.driftSchedulerFallbackActor",
            severity="warn",
        ),
        AuditActionSpec(
            id="drift.run.dispatch_denied",
            audit_module_id="drift",
            module_id="drift",
            label_key="audit.action.driftRunDispatchDenied",
            severity="warn",
            requires_actor=False,
        ),
    ),
    scheduler_jobs=(
        # 到期检测档派发：按 profile cron/interval 到期触发漂移检测运行。
        SchedulerJobSpec(
            "drift.run_due_profiles",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 半死态收敛：卡死的漂移运行按阈值收敛 failed。
        SchedulerJobSpec(
            "drift.sweep_stale_runs",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    guard_kinds=(build_drift_run_kind(),),
)
