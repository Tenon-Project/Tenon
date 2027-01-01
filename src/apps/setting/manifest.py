"""系统设置模块清单：声明路由前缀与权限要求。"""

from src.apps.core.contracts.modules import BusinessLogKindSpec, ModuleManifest, PermissionRequirement, RouteSpec
from src.apps.setting.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="setting",
    label="系统设置",
    url_prefix="api/settings/",
    urls_module="src.apps.setting.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec("settings", "api/settings/", permission=PermissionRequirement.any("setting.manage"), admission_class="base"),
        RouteSpec("settings-log-storage", "api/settings/log-storage/", permission=PermissionRequirement.any("setting.log_storage.read", "setting.log_storage.manage"), admission_class="base"),
    ),
    business_log_kinds=(
        BusinessLogKindSpec("setting", "config_audit", "permission.category.settings", critical_audit=True, permission_codes=("setting.log_storage.read",)),
    ),
)

