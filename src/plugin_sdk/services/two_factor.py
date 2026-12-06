"""二次验证适配器 SDK 服务接口。

提供给适配器插件调用的稳定二次验证注册接口，替代
``from apps.core.two_factor.registry import two_factor_registry`` 直接导入。

使用方式::

    from src.plugin_sdk.services import two_factor
    two_factor.register_adapter({
        "id": "totp",
        "name": "TOTP 动态口令",
        "verifier_styles": [{
            "id": "totp.code.inline",
            "style": "code_input",
            "component": "builtin:two-factor-code",
            "layout": "inline",
            "scopes": ["login", "operation"],
            "input": {"name": "code", "mode": "numeric", "length": 6},
        }],
    })
    two_factor.unregister_adapter("totp")
    two_factor.list_adapters()

适配器插件应在 ``on_load`` / ``on_enable`` 时调用 ``register_adapter``，
在 ``on_disable`` / ``on_unload`` 时调用 ``unregister_adapter``。
``verifier_styles`` 用于声明前端可嵌入的验证器样式；核心会校验并暴露
``id/style/component/layout/scopes/input/challenge/props/i18n`` 等稳定字段。
"""
from __future__ import annotations


def register_adapter(definition: dict[str, object]) -> dict[str, object]:
    """注册二次验证适配器。

    由适配器插件在 ``on_load`` / ``on_enable`` 时调用。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.two_factor.registry import two_factor_registry

        return two_factor_registry.register_provider(definition)


def unregister_adapter(provider_id: str) -> dict[str, object]:
    """注销二次验证适配器。

    由适配器插件在 ``on_disable`` / ``on_unload`` 时调用。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.two_factor.registry import two_factor_registry

        return two_factor_registry.unregister_provider(provider_id)


def list_adapters(include_disabled: bool = False) -> list[dict[str, object]]:
    """列出所有已注册的二次验证适配器。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.two_factor.registry import two_factor_registry

        return two_factor_registry.list_providers(include_disabled=include_disabled)


def get_adapter(provider_id: str) -> dict[str, object] | None:
    """获取指定二次验证适配器详情。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.two_factor.registry import two_factor_registry

        return two_factor_registry.get_provider(provider_id)
