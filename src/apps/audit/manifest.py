"""审计模块清单：声明路由、权限、审计分类、审计模块与审计动作。"""
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditCategorySpec,
    AuditModuleSpec,
    BusinessLogKindSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
)
from src.apps.audit.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="audit",
    label="审计",
    url_prefix="api/audit/",
    urls_module="src.apps.audit.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("audit", "api/audit/", permission=PermissionRequirement.any("audit.read")),),
    audit_categories=(
        AuditCategorySpec(id="operation", label_key="audit.category.operation", order=10),
        AuditCategorySpec(id="access", label_key="audit.category.access", order=20),
        AuditCategorySpec(id="system", label_key="audit.category.system", order=30),
        AuditCategorySpec(id="file", label_key="audit.category.file", order=40),
        AuditCategorySpec(id="session", label_key="audit.category.session", order=50),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="audit.export",
            module_id="audit",
            label_key="audit.module.auditExport",
            category="operation",
            permission_to_view="audit.read",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="audit.export.unredacted",
            audit_module_id="audit.export",
            module_id="audit",
            label_key="audit.action.exportUnredactedAudit",
            severity="critical",
            sensitive=True,
            message_key="audit.content.audit.exportUnredacted",
            message_params_schema=("row_count",),
        ),
    ),
    business_log_kinds=(
        BusinessLogKindSpec("audit", "operation", "audit.category.operation", critical_audit=True, permission_codes=("audit.read",)),
        BusinessLogKindSpec("audit", "access", "audit.category.access", permission_codes=("audit.read",)),
        BusinessLogKindSpec("audit", "system", "audit.category.system", permission_codes=("audit.read",)),
        BusinessLogKindSpec("audit", "file_change", "audit.category.file", permission_codes=("audit.read",)),
        BusinessLogKindSpec("audit", "user_session", "audit.category.session", permission_codes=("audit.read",)),
        BusinessLogKindSpec("audit", "node_session", "audit.category.session", permission_codes=("audit.read",)),
    ),
)
