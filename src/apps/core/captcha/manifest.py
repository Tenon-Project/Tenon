"""验证码核心模块清单：声明模块 ID、路由前缀与公共入口路由。"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec


MODULE_MANIFEST = ModuleManifest(
    module_id="captcha",
    label="验证码核心",
    url_prefix="api/captcha/",
    urls_module="src.apps.core.captcha.urls",
    routes=(
        RouteSpec(
            name="captcha.public",
            path="api/captcha/",
            permission=PermissionRequirement.public("验证码公共入口自行校验"),
        ),
    ),
)
