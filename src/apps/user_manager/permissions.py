"""用户管理模块的权限定义：声明权限分类与具体权限项，供模块 manifest 聚合到全局权限注册表。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "user_manager"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="users", module_id=MODULE_ID, label_key="permission.category.users", order=90),
)
PERMISSIONS = (
    PermissionSpec("user.read", MODULE_ID, "permission.user.read", "permission.user.read.desc", "users", "read", ("super_admin", "admin")),
    PermissionSpec("user.manage", MODULE_ID, "permission.user.manage", "permission.user.manage.desc", "users", "admin", ("super_admin",)),
    PermissionSpec("user.security.manage", MODULE_ID, "permission.user.security.manage", "permission.user.security.manage.desc", "users", "danger", ("super_admin",)),
)
