"""审计模块权限定义：声明权限分类与审计读取、导出、终端审计等权限项。"""
from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "audit"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="audit", module_id=MODULE_ID, label_key="permission.category.audit", order=100),
)
PERMISSIONS = (
    PermissionSpec("audit.read", MODULE_ID, "permission.audit.read", "permission.audit.read.desc", "audit", "read", ("super_admin", "admin", "operator")),
    PermissionSpec("audit.export", MODULE_ID, "permission.audit.export", "permission.audit.export.desc", "audit", "write", ("super_admin", "admin")),
    PermissionSpec("audit.terminal.read", MODULE_ID, "permission.audit.terminal.read", "permission.audit.terminal.read.desc", "audit", "read", ("super_admin", "admin")),
    PermissionSpec("audit.terminal.analyze", MODULE_ID, "permission.audit.terminal.analyze", "permission.audit.terminal.analyze.desc", "audit", "write", ("super_admin", "admin")),
)
