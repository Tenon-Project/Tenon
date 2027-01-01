"""用户管理模块清单：声明路由前缀、权限、路由与插件服务。"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec
from src.apps.user_manager.plugin_services import USERS_PLUGIN_SERVICE
from src.apps.user_manager.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="user_manager",
    label="用户管理",
    url_prefix="api/users/",
    urls_module="src.apps.user_manager.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("users", "api/users/", permission=PermissionRequirement.any("user.manage"), admission_class="base"),),
    plugin_services=(USERS_PLUGIN_SERVICE,),
)
