"""审批工作流 ModuleManifest。

定义审批模块的权限、路由和模块元数据。
"""
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    ModuleManifest,
    PermissionRequirement,
    PermissionSpec,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.core.approval.plugin_services import APPROVAL_EXECUTION_PLUGIN_SERVICE
from src.apps.core.approval.review_plugin_services import APPROVAL_REVIEW_PLUGIN_SERVICE


PERMISSIONS = (
    PermissionSpec(
        code="approval.read",
        module_id="approval",
        label_key="permission.approval.read",
        description_key="permission.approval.read.desc",
        risk_level="read",
        default_roles=("super_admin", "admin"),
    ),
    PermissionSpec(
        code="approval.review",
        module_id="approval",
        label_key="permission.approval.review",
        description_key="permission.approval.review.description",
        risk_level="admin",
        default_roles=("super_admin", "admin"),
    ),
)

PERMISSION_CATEGORIES = ()


MODULE_MANIFEST = ModuleManifest(
    module_id="approval",
    label="审批工作流",
    url_prefix="api/approval/",
    urls_module="src.apps.core.approval.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    plugin_services=(APPROVAL_EXECUTION_PLUGIN_SERVICE, APPROVAL_REVIEW_PLUGIN_SERVICE),
    scheduler_jobs=(
        SchedulerJobSpec("approval.resume_approved_requests", PermissionRequirement.internal("run_scheduler")),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="approval.workflow",
            module_id="approval",
            label_key="audit.module.approvalWorkflow",
            category="operation",
            permission_to_view="approval.review",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="approval.request.create",
            audit_module_id="approval.workflow",
            module_id="approval",
            label_key="audit.action.createApprovalRequest",
            severity="warn",
            message_key="audit.content.approval.request.create",
            message_params_schema=("request_uuid", "subject_type", "danger_level"),
        ),
        AuditActionSpec(
            id="approval.request.approve",
            audit_module_id="approval.workflow",
            module_id="approval",
            label_key="audit.action.approveApprovalRequest",
            severity="warn",
            message_key="audit.content.approval.request.approve",
            message_params_schema=("request_uuid", "approval_count", "required_reviewers"),
        ),
        AuditActionSpec(
            id="approval.request.reject",
            audit_module_id="approval.workflow",
            module_id="approval",
            label_key="audit.action.rejectApprovalRequest",
            severity="warn",
            message_key="audit.content.approval.request.reject",
            message_params_schema=("request_uuid",),
        ),
    ),
    routes=(
        RouteSpec("approval-list", "api/approval/requests", methods=("GET",), permission=PermissionRequirement.any("approval.review")),
        RouteSpec("approval-pending", "api/approval/requests/pending", methods=("GET",), permission=PermissionRequirement.any("approval.review")),
        RouteSpec("approval-detail", "api/approval/requests/<str:request_id>", methods=("GET",), permission=PermissionRequirement.any("approval.review")),
        RouteSpec("approval-approve", "api/approval/requests/<str:request_id>/approve", methods=("POST",), permission=PermissionRequirement.any("approval.review")),
        RouteSpec("approval-reject", "api/approval/requests/<str:request_id>/reject", methods=("POST",), permission=PermissionRequirement.any("approval.review")),
    ),
)
