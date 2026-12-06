"""Playbook模块Manifest。"""
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.group.playbook.guard_handlers import build_playbook_run_kind
from src.apps.group.playbook.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="playbook",
    label="命令模板与Playbook",
    url_prefix="api/playbook/",
    urls_module="src.apps.group.playbook.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec("playbook-templates", "api/playbook/templates/", permission=PermissionRequirement.any("playbook.read", "playbook.edit")),
        RouteSpec("playbook-list", "api/playbook/", permission=PermissionRequirement.any("playbook.read")),
        RouteSpec("playbook-run", "api/playbook/<uuid>/run", permission=PermissionRequirement.any("playbook.run")),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="playbook",
            module_id="playbook",
            label_key="audit.module.playbook",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="playbook.medium_audit",
            audit_module_id="playbook",
            module_id="playbook",
            label_key="audit.action.playbookMediumAudit",
            severity="warn",
            # 运行创建者可能已删除（started_by_id=NULL 时回退 actor=0），
            # 审计必须照写不因 actor 缺失丢弃。
            requires_actor=False,
        ),
    ),
    scheduler_jobs=(
        # 半死态回收：worker 崩溃后卡死的 Playbook 运行收敛 failed。
        SchedulerJobSpec(
            "playbook.recover_stale_runs",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    guard_kinds=(build_playbook_run_kind(),),
)
