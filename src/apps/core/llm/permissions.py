"""LLM 模块权限声明：供应商读取与管理权限项。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "llm"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="settings", module_id=MODULE_ID, label_key="permission.category.settings", order=82),
)
PERMISSIONS = (
    PermissionSpec("llm.provider.read", MODULE_ID, "permission.llm.provider.read", "permission.llm.provider.read.desc", "settings", "read", ("super_admin",)),
    PermissionSpec("llm.provider.manage", MODULE_ID, "permission.llm.provider.manage", "permission.llm.provider.manage.desc", "settings", "admin", ("super_admin",)),
)
