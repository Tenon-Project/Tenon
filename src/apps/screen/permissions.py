"""数据大屏权限声明：大屏读取与大屏管理权限项。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "screen"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="screen", module_id=MODULE_ID, label_key="permission.category.screen", order=110),
)
PERMISSIONS = (
    PermissionSpec("screen.read", MODULE_ID, "permission.screen.read", "permission.screen.read.desc", "screen", "read", ("super_admin", "admin", "operator", "user")),
    PermissionSpec("screen.manage", MODULE_ID, "permission.screen.manage", "permission.screen.manage.desc", "screen", "write", ("super_admin", "admin")),
)
