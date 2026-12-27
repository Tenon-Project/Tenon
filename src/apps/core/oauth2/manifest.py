"""OAuth2 核心模块清单：声明路由前缀与公共路由的权限要求。"""
from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec


MODULE_MANIFEST = ModuleManifest(
    module_id="oauth2",
    label="OAuth2 核心",
    url_prefix="api/oauth2/",
    urls_module="src.apps.core.oauth2.urls",
    routes=(
        RouteSpec(
            name="oauth2.public",
            path="api/oauth2/",
            permission=PermissionRequirement.public("OAuth2 公共入口自行校验 state/ticket"),
        ),
    ),
)
