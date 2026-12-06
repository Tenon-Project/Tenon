"""LLM 连接器 SDK 服务接口。

提供给插件调用的稳定 LLM 连接器注册和模型构建接口。
替代原 call_plugin_api('llm-core', 'register_connector', ...) 调用模式。

使用方式：
    from src.plugin_sdk.services import llm
    llm.register_connector({...})
    model = llm.build_model(connector_id='openai-compatible', model_name='gpt-4')
"""
from __future__ import annotations


def register_connector(definition: dict[str, object]) -> dict[str, object]:
    """注册 LLM 连接器。

    由连接器插件在 on_load / on_enable 时调用。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.registry import connector_registry

        return connector_registry.register(definition)


def unregister_connector(connector_id: str) -> dict[str, object]:
    """注销 LLM 连接器。

    由连接器插件在 on_disable / on_unload 时调用。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.registry import connector_registry

        return connector_registry.unregister(connector_id)


def list_connectors(include_disabled: bool = False) -> list[dict[str, object]]:
    """列出所有已注册的 LLM 连接器。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.registry import connector_registry

        return connector_registry.list_all(include_disabled=include_disabled)


def build_gateway_model(
    provider_key: str = "",
    model_name: str = "",
    *,
    purpose: str = "chat",
    options: dict[str, object] | None = None,
) -> object:
    """通过宿主 LLM 网关构建模型。

    这是插件侧**推荐**的入口：插件只需要说明「用哪个供应商的哪个模型」，
    协议差异、凭据解密、限流重试计量全部由宿主处理。与之相比，
    ``build_model()`` 需要调用方自己知道 connector_id，属于底层接口。

    Parameters
    ----------
    provider_key:
        供应商标识；为空表示用默认供应商。
    model_name:
        模型名；为空表示用该供应商目录里的首个启用模型。
    purpose:
        调用用途，用于计量。
    options:
        协议特定参数，例如 ``{"thinking_mode": "off"}``。

    Returns
    -------
    object
        pydantic_ai 模型对象（已套限流/重试/计量）。

    Raises
    ------
    RuntimeError
        供应商/模型不可用、凭据缺失或协议构建失败时抛出；
        异常消息可直接展示给管理员。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.gateway import LLMGatewayError, build_model as gateway_build_model

        try:
            result = gateway_build_model(
                provider_key,
                model_name,
                purpose=purpose,
                model_settings=options,
            )
        except LLMGatewayError as exc:
            raise RuntimeError(str(exc)) from exc
        return result.model


def resolve_gateway_model_info(
    provider_key: str = "",
    model_name: str = "",
) -> dict[str, object]:
    """查询网关会为某次选择解析出什么（不构建模型、不发请求）。

    适合插件在展示「当前使用的模型」时调用，避免重复实现解析逻辑。

    Parameters
    ----------
    provider_key:
        供应商标识；为空表示默认供应商。
    model_name:
        模型名；为空表示供应商默认模型。

    Returns
    -------
    dict[str, object]
        ``provider_key`` / ``display_name`` / ``connector_id`` / ``model_name``
        / ``context_window`` / ``max_output_tokens`` / ``supports_tools``。
        ``model_entry`` 内的敏感字段不会出现在这里的只读投影之外。

    Raises
    ------
    RuntimeError
        供应商或模型不可用时抛出。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.gateway import LLMGatewayError, resolve_provider

        try:
            resolved = resolve_provider(provider_key, model_name)
        except LLMGatewayError as exc:
            raise RuntimeError(str(exc)) from exc
        return {
            "provider_key": resolved.provider_key,
            "display_name": resolved.display_name,
            "connector_id": resolved.connector_id,
            "model_name": resolved.model_name,
            "context_window": resolved.context_window,
            "max_output_tokens": resolved.max_output_tokens,
            "supports_tools": resolved.supports_tools,
        }


def list_gateway_models() -> list[dict[str, object]]:
    """列出网关下所有可用模型（供应商目录展开）。

    Returns
    -------
    list[dict[str, object]]
        每项含 ``provider_key`` / ``model_name`` / ``display_name`` /
        ``context_window`` / ``input_types`` / ``is_default`` 等展示字段；
        绝不含端点或凭据。
    """
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.gateway import list_available_models

        return list_available_models()


def build_model(
    connector_id: str = "",
    model_name: str = "",
    *,
    purpose: str = "chat",
    **kwargs: object,
) -> object:
    """构建 LLM 模型对象。

    通过连接器插件的 build_llm_model hook 分发到具体厂商实现。
    """
    payload = {"connector_id": connector_id, "model_name": model_name, "purpose": purpose, **kwargs}
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.registry import connector_registry

        return connector_registry.build_model(payload)


def list_models(
    connector_id: str = "",
    *,
    purpose: str = "chat",
    **kwargs: object,
) -> dict[str, object]:
    """获取模型列表。

    通过连接器插件的 list_models hook 分发到具体厂商实现。
    """
    payload = {"connector_id": connector_id, "purpose": purpose, **kwargs}
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    with trusted_internal_imports():
        from src.apps.core.llm.registry import connector_registry

        return connector_registry.list_models(payload)
