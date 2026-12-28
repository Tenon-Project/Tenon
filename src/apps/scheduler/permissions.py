"""调度器模块的权限定义：声明权限分类与具体权限项，供模块 manifest 聚合到全局权限注册表。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "scheduler"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="system", module_id=MODULE_ID, label_key="permission.category.system", order=16),
)
PERMISSIONS = (
    PermissionSpec("system.scheduler.read", MODULE_ID, "permission.system.scheduler.read", "permission.system.scheduler.read.desc", "system", "read", ("super_admin", "admin")),
)
