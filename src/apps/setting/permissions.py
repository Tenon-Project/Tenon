"""系统设置权限声明：设置读取、设置管理与环境管理权限项。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "setting"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="settings", module_id=MODULE_ID, label_key="permission.category.settings", order=80),
)
PERMISSIONS = (
    PermissionSpec("setting.read", MODULE_ID, "permission.setting.read", "permission.setting.read.desc", "settings", "read", ("super_admin",)),
    PermissionSpec("setting.manage", MODULE_ID, "permission.setting.manage", "permission.setting.manage.desc", "settings", "admin", ("super_admin",)),
    PermissionSpec("setting.environment.manage", MODULE_ID, "permission.setting.environment.manage", "permission.setting.environment.manage.desc", "settings", "danger", ("super_admin",)),
    PermissionSpec("setting.log_storage.read", MODULE_ID, "permission.setting.log_storage.read", "permission.setting.log_storage.read.desc", "settings", "read", ("super_admin",)),
    PermissionSpec("setting.log_storage.manage", MODULE_ID, "permission.setting.log_storage.manage", "permission.setting.log_storage.manage.desc", "settings", "danger", ("super_admin",)),
    PermissionSpec("setting.log_storage.probe", MODULE_ID, "permission.setting.log_storage.probe", "permission.setting.log_storage.probe.desc", "settings", "write", ("super_admin",)),
    PermissionSpec("setting.log_storage.migrate", MODULE_ID, "permission.setting.log_storage.migrate", "permission.setting.log_storage.migrate.desc", "settings", "danger", ("super_admin",)),
)
