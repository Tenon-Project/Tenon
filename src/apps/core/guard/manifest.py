"""Guard 模块 manifest。"""
from __future__ import annotations

from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    MessageCategorySpec,
    MessageTemplateSpec,
    MessageTemplateVariableSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.core.guard.approval.backend import BuiltinApprovalBackend
from src.apps.core.guard.contracts import RiskAssessorSpec, ScopeProviderSpec
from src.apps.core.guard.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.core.guard.registry import GuardBackendRegistration
from src.apps.core.guard.scopes import system_viewers
from src.apps.core.guard.shell.assessor import assess_shell

_MODULE_ID = "guard"

_PERMISSION_ANY_CENTER = PermissionRequirement.any("guard.center.access")
_PERMISSION_POLICY = PermissionRequirement.any("guard.policy.manage")
_PERMISSION_GRANT = PermissionRequirement.any("guard.grant.manage")
_PERMISSION_HISTORY = PermissionRequirement.any(
    "guard.history.read_all", "guard.center.access"
)

MESSAGE_CATEGORIES = (
    MessageCategorySpec(
        id="guard",
        module_id=_MODULE_ID,
        label_key="messages.categories.guard",
        icon="mdi-shield-check-outline",
        color="warning",
        order=30,
    ),
)

_TEMPLATE_DEFINITIONS: tuple[tuple[str, str, str, str], ...] = (
    ("guard.requested", "新的审批请求：{headline}", "你有一个待处理的审批：{summary}", "info"),
    ("guard.stage_activated", "审批进入新阶段：{headline}", "审批单进入第 {stage} 阶段：{summary}", "info"),
    ("guard.confirmation_required", "需要确认操作：{headline}", "请确认操作：{summary}", "warning"),
    ("guard.decided", "审批状态更新：{headline}", "审批状态变为 {status}：{summary}", "info"),
    ("guard.changes_requested", "审批被驳回修订：{headline}", "审批被要求修订：{summary}", "warning"),
    ("guard.withdrawn", "审批已撤回：{headline}", "审批已撤回：{summary}", "info"),
    ("guard.cancelled", "审批已取消：{headline}", "审批已取消：{summary}", "info"),
    ("guard.expired", "操作确认已过期：{headline}", "操作确认已过期：{summary}", "warning"),
    ("guard.invalidated", "审批已失效：{headline}", "审批已失效：{summary}", "warning"),
    ("guard.dispatched", "审批开始执行：{headline}", "审批已通过并开始执行：{summary}", "info"),
    ("guard.executed", "操作执行成功：{headline}", "操作执行成功：{summary}", "success"),
    ("guard.failed", "操作执行失败：{headline}", "操作执行失败：{summary}", "error"),
    ("guard.nudged", "审批催办：{headline}", "有一条审批等待你处理：{summary}", "warning"),
    ("guard.commented", "审批新增评论：{headline}", "审批新增评论：{summary}", "info"),
    ("guard.transferred", "审批已转交：{headline}", "审批已转交给你：{summary}", "info"),
    ("guard.cosigned", "审批加签：{headline}", "你被加签为审批人：{summary}", "info"),
    ("guard.degraded", "审批发生降级：{headline}", "审批发生降级：{summary}", "warning"),
    ("guard.break_glass", "紧急审批：{headline}", "发生紧急审批：{summary}", "error"),
    ("guard.errored", "审批后端异常：{headline}", "审批后端不可用：{summary}", "error"),
)

MESSAGE_TEMPLATES = tuple(
    MessageTemplateSpec(
        key=key,
        module_id=_MODULE_ID,
        category="guard",
        name_key=f"messages.templates.guard.{key.split('.', 1)[1]}",
        title_template=title,
        content_template=content,
        default_level=level,
        variables=(
            MessageTemplateVariableSpec("summary", example="执行命令 rm -rf /tmp/x", required=True),
            MessageTemplateVariableSpec("headline", example="在集群 prod 执行命令（2 台节点）"),
            MessageTemplateVariableSpec("status", example="pending"),
            MessageTemplateVariableSpec("kind_id", example="cluster.command.execute"),
            MessageTemplateVariableSpec("risk", example="3"),
            MessageTemplateVariableSpec("stage", example="1"),
            MessageTemplateVariableSpec("guard_id", example="uuid"),
        ),
    )
    for key, title, content, level in _TEMPLATE_DEFINITIONS
)


MODULE_MANIFEST = ModuleManifest(
    module_id=_MODULE_ID,
    label="审批与确认",
    url_prefix="api/guard/",
    urls_module="src.apps.core.guard.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    message_categories=MESSAGE_CATEGORIES,
    message_templates=MESSAGE_TEMPLATES,
    routes=(
        RouteSpec("guard-preflight", "api/guard/preflight", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-confirm", "api/guard/confirm/<str:challenge_id>", methods=("GET", "POST"), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-confirmations", "api/guard/confirmations", methods=("GET",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-confirmation-cancel", "api/guard/confirmations/<uuid:confirmation_id>/cancel", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-confirmation-undo", "api/guard/confirmations/<uuid:confirmation_id>/undo", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-legacy-archives", "api/guard/legacy-archives", methods=("GET",), permission=_PERMISSION_HISTORY),
        RouteSpec("guard-im-callback", "api/guard/channels/<str:channel>/callback", methods=("POST",), permission=PermissionRequirement.public("IM 渠道签名回调")),
        RouteSpec("guard-requests", "api/guard/requests", methods=("GET",), permission=_PERMISSION_HISTORY),
        RouteSpec("guard-request-detail", "api/guard/requests/<uuid:request_id>", methods=("GET",), permission=_PERMISSION_HISTORY),
        RouteSpec("guard-request-vote", "api/guard/requests/<uuid:request_id>/vote", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-batch-vote", "api/guard/requests/batch-vote", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-comment", "api/guard/requests/<uuid:request_id>/comments", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-withdraw", "api/guard/requests/<uuid:request_id>/withdraw", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-nudge", "api/guard/requests/<uuid:request_id>/nudge", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-revise", "api/guard/requests/<uuid:request_id>/revise", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-transfer", "api/guard/requests/<uuid:request_id>/transfer", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-cosign", "api/guard/requests/<uuid:request_id>/cosign", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-request-break-glass", "api/guard/requests/<uuid:request_id>/break-glass", methods=("POST",), permission=PermissionRequirement.any("guard.break_glass")),
        RouteSpec("guard-grants", "api/guard/grants", methods=("GET", "POST", "DELETE"), permission=_PERMISSION_GRANT),
        RouteSpec("guard-policies", "api/guard/policies", methods=("GET", "PUT"), permission=_PERMISSION_POLICY),
        RouteSpec("guard-runtime-settings", "api/guard/settings", methods=("GET", "PUT"), permission=_PERMISSION_POLICY),
        RouteSpec("guard-center-meta", "api/guard/center-meta", methods=("GET",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-presets", "api/guard/presets", methods=("GET",), permission=_PERMISSION_POLICY),
        RouteSpec("guard-preset-diff", "api/guard/presets/<str:preset>/diff", methods=("GET",), permission=_PERMISSION_POLICY),
        RouteSpec("guard-preset-apply", "api/guard/presets/<str:preset>/apply", methods=("POST",), permission=_PERMISSION_POLICY),
        RouteSpec("guard-act", "api/guard/act/<str:ticket>", methods=("GET", "POST"), permission=PermissionRequirement.public("签名票据校验")),
        RouteSpec("guard-plugin-card", "api/guard/plugin-card", methods=("GET",), permission=_PERMISSION_ANY_CENTER),
        RouteSpec("guard-automation-dry-assess", "api/guard/automation/dry-assess", methods=("POST",), permission=_PERMISSION_ANY_CENTER),
    ),
    scheduler_jobs=(
        SchedulerJobSpec("guard.outbox_sweep", PermissionRequirement.internal("run_scheduler")),
        SchedulerJobSpec("guard.invalidation_sweep", PermissionRequirement.internal("run_scheduler")),
        SchedulerJobSpec("guard.confirmation_expire", PermissionRequirement.internal("run_scheduler")),
        SchedulerJobSpec("guard.escalation_sweep", PermissionRequirement.internal("run_scheduler")),
        SchedulerJobSpec("guard.inbox_reconcile", PermissionRequirement.internal("run_scheduler")),
        SchedulerJobSpec("guard.daily_digest", PermissionRequirement.internal("run_scheduler")),
        SchedulerJobSpec("guard.backend_health", PermissionRequirement.internal("run_scheduler")),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.module.guardWorkflow",
            category="operation",
            permission_to_view="guard.center.access",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="guard.decision",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardDecision",
            severity="info",
            requires_actor=False,
            message_key="audit.content.guardDecision",
            message_params_schema=("kind_id", "risk", "outcome", "reason"),
        ),
        AuditActionSpec(
            id="guard.confirm",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardConfirm",
            severity="warn",
            message_key="audit.content.guardConfirm",
            message_params_schema=("confirmation_id", "kind_id"),
        ),
        AuditActionSpec(
            id="guard.password_step_up",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardConfirm",
            severity="warn",
            message_key="audit.content.guardConfirm",
            message_params_schema=("confirmation_id", "kind_id", "outcome"),
        ),
        AuditActionSpec(
            id="guard.request.create",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardRequestCreate",
            severity="warn",
            message_key="audit.content.guardRequestCreate",
            message_params_schema=("request_id", "kind_id", "risk"),
        ),
        AuditActionSpec(
            id="guard.request.approve",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardRequestApprove",
            severity="warn",
            message_key="audit.content.guardRequestApprove",
            message_params_schema=("request_id", "approved"),
        ),
        AuditActionSpec(
            id="guard.request.reject",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardRequestReject",
            severity="warn",
            message_key="audit.content.guardRequestReject",
            message_params_schema=("request_id",),
        ),
        AuditActionSpec(
            id="guard.grant.issue",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardGrantIssue",
            severity="warn",
            message_key="audit.content.guardGrantIssue",
            message_params_schema=("grant_id", "kind_id", "grantee_user_id"),
        ),
        AuditActionSpec(
            id="guard.grant.revoke",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardGrantRevoke",
            severity="warn",
            message_key="audit.content.guardGrantRevoke",
            message_params_schema=("grant_id",),
        ),
        AuditActionSpec(
            id="guard.preset.change",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardPresetChange",
            severity="warn",
            message_key="audit.content.guardPresetChange",
            message_params_schema=("preset",),
        ),
        AuditActionSpec(
            id="guard.settings.change",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardSettingsChange",
            severity="warn",
            message_key="audit.content.guardSettingsChange",
            message_params_schema=("keys",),
        ),
        AuditActionSpec(
            id="guard.policy.critical_grantable",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardCriticalGrantable",
            severity="critical",
            message_key="audit.content.guardCriticalGrantable",
            message_params_schema=("kind_id",),
        ),
        AuditActionSpec(
            id="guard.break_glass",
            audit_module_id="guard.workflow",
            module_id=_MODULE_ID,
            label_key="audit.action.guardBreakGlass",
            severity="critical",
            message_key="audit.content.guardBreakGlass",
            message_params_schema=("request_id", "reason"),
        ),
    ),
    guard_scope_providers=(
        ScopeProviderSpec(
            kind="system",
            owner=_MODULE_ID,
            reviewers=None,
            viewers=system_viewers,
        ),
    ),
    guard_risk_assessors=(
        RiskAssessorSpec(
            id="shell.command",
            owner=_MODULE_ID,
            applies_to="own",
            assessor=assess_shell,
        ),
    ),
    guard_backends=(
        GuardBackendRegistration(
            backend_id="builtin",
            owner=_MODULE_ID,
            factory=BuiltinApprovalBackend,
        ),
    ),
)
