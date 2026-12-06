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
