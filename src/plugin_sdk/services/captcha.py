"""验证码适配器 SDK 服务接口。

提供给适配器插件调用的稳定验证码注册接口，替代
``from apps.core.captcha.registry import captcha_registry`` 直接导入。

使用方式::

    from src.plugin_sdk.services import captcha
    captcha.register_adapter({...})
    captcha.unregister_adapter("hcaptcha")
    captcha.list_adapters()

适配器插件应在 ``on_load`` / ``on_enable`` 时调用 ``register_adapter``，
在 ``on_disable`` / ``on_unload`` 时调用 ``unregister_adapter``。
"""
from __future__ import annotations


def register_adapter(definition: dict[str, object]) -> dict[str, object]:
    """注册验证码适配器。

    由适配器插件在 ``on_load`` / ``on_enable`` 时调用。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.captcha.registry import captcha_registry

        return captcha_registry.register_provider(definition)


def unregister_adapter(provider_id: str) -> dict[str, object]:
    """注销验证码适配器。

    由适配器插件在 ``on_disable`` / ``on_unload`` 时调用。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.captcha.registry import captcha_registry

        return captcha_registry.unregister_provider(provider_id)


def list_adapters(include_disabled: bool = False) -> list[dict[str, object]]:
    """列出所有已注册的验证码适配器。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.captcha.registry import captcha_registry

        return captcha_registry.list_providers(include_disabled=include_disabled)


def get_adapter(provider_id: str) -> dict[str, object] | None:
    """获取指定验证码适配器详情。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.captcha.registry import captcha_registry

        return captcha_registry.get_provider(provider_id)
