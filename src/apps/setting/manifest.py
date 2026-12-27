"""系统设置模块清单：声明路由前缀与权限要求。"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec
from src.apps.setting.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="setting",
    label="系统设置",
    url_prefix="api/settings/",
    urls_module="src.apps.setting.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("settings", "api/settings/", permission=PermissionRequirement.any("setting.manage")),),
)

