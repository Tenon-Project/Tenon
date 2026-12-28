"""Worker 模块权限定义：声明权限分类与 Worker 读取、管理权限项，供模块 manifest 聚合到全局权限注册表。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "workers"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="system", module_id=MODULE_ID, label_key="permission.category.system", order=15),
)
PERMISSIONS = (
    PermissionSpec("system.worker.read", MODULE_ID, "permission.system.worker.read", "permission.system.worker.read.desc", "system", "read", ("super_admin", "admin")),
    PermissionSpec("system.worker.manage", MODULE_ID, "permission.system.worker.manage", "permission.system.worker.manage.desc", "system", "admin", ("super_admin",)),
)
