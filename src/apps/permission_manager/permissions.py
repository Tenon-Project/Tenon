"""权限管理权限定义：声明权限分类与全局、读取、管理与检视权限项。"""
from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "permission_manager"

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="system", module_id=MODULE_ID, label_key="permission.category.system", order=10),
    PermissionCategorySpec(id="permissions", module_id=MODULE_ID, label_key="permission.category.permissions", order=20),
)

PERMISSIONS = (
    PermissionSpec(
        code="*",
        module_id=MODULE_ID,
        label_key="permission.all",
        description_key="permission.all.desc",
        category_id="system",
        risk_level="danger",
        default_roles=("super_admin",),
    ),
    PermissionSpec(
        code="permission.read",
        module_id=MODULE_ID,
        label_key="permission.permission.read",
        description_key="permission.permission.read.desc",
        category_id="permissions",
        risk_level="read",
        default_roles=("super_admin", "admin"),
    ),
    PermissionSpec(
        code="permission.manage",
        module_id=MODULE_ID,
        label_key="permission.permission.manage",
        description_key="permission.permission.manage.desc",
        category_id="permissions",
        risk_level="admin",
        default_roles=("super_admin",),
    ),
    PermissionSpec(
        code="permission.inspect",
        module_id=MODULE_ID,
        label_key="permission.permission.inspect",
        description_key="permission.permission.inspect.desc",
        category_id="permissions",
        risk_level="read",
        default_roles=("super_admin", "admin"),
    ),
)
