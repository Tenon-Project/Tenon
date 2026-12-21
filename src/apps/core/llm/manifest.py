"""LLM 连接器核心模块 ModuleManifest。"""
from src.apps.core.contracts.modules import (
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
)
from src.apps.core.llm.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.core.llm.plugin_services import LLM_RELAY_PLUGIN_SERVICE
from src.apps.core.llm.text_generate_service import LLM_PLUGIN_SERVICE


MODULE_MANIFEST = ModuleManifest(
    module_id="llm",
    label="LLM 连接器",
    url_prefix="api/llm/",
    urls_module="src.apps.core.llm.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    plugin_services=(LLM_RELAY_PLUGIN_SERVICE, LLM_PLUGIN_SERVICE),
    routes=(
        RouteSpec(
            "llm-connectors",
            "api/llm/connectors",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("llm.provider.read", "llm.provider.manage", "setting.manage"),
        ),
        RouteSpec(
            "llm-models",
            "api/llm/models",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("llm.provider.read", "llm.provider.manage", "setting.manage"),
        ),
        RouteSpec(
            "llm-providers",
            "api/llm/providers",
            methods=("GET",),
            permission=PermissionRequirement.any(
                "llm.provider.read",
                "llm.provider.manage",
                "setting.manage",
                "guard.policy.manage",
            ),
        ),
        RouteSpec(
            "llm-provider-models",
            "api/llm/providers/models",
            methods=("GET",),
            permission=PermissionRequirement.any(
                "llm.provider.read",
                "llm.provider.manage",
                "setting.manage",
                "guard.policy.manage",
            ),
        ),
        RouteSpec(
            "llm-complete",
            "api/llm/complete",
            methods=("POST",),
            permission=PermissionRequirement.public("视图层要求登录，启用与否由 editor_assist.enable 决定"),
        ),
        RouteSpec(
            "llm-completion-config",
            "api/llm/completion-config",
            methods=("GET",),
            permission=PermissionRequirement.public("视图层要求登录，仅返回是否启用与预算参数"),
        ),
        RouteSpec(
            "llm-relay",
            "api/llm/relay",
            methods=("POST",),
            permission=PermissionRequirement.public("视图层校验一次性中转票据或 JWT"),
        ),
    ),
)
