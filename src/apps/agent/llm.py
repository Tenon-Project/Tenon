"""Agent 侧的模型选择与解析。

本模块只负责「会话选了哪个模型」这一件事：
- 复合键（``provider::model``）的拼装与拆分，前端选择器与会话持久化共用
- 把选择交给宿主 LLM 网关（``apps.core.llm.gateway``）解析并构建模型

协议差异（OpenAI Chat / Responses / Anthropic）、凭据解密、限流、重试、
计量全部由网关承担，本模块不持有任何厂商实现或密钥。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pydantic_ai.models import Model

#: 模型选择复合键的分隔符；前端 ``modelSelectionKey`` 使用同一约定。
MODEL_SELECTION_SEPARATOR = "::"

#: 网关未提供上下文窗口时的保守兜底值。
DEFAULT_CONTEXT_WINDOW = 32_000


def model_selection_key(provider_key: str, model_name: str) -> str:
    """模型选择的稳定复合键。

    一个供应商可以挂多个模型，只用 ``provider_key`` 无法定位选择。
    复合键统一为 ``provider::model``；未声明模型时退化为纯供应商标识，
    与历史会话里只存 provider_key 的数据保持兼容。

    Parameters
    ----------
    provider_key:
        供应商标识。
    model_name:
        供应商目录里的模型名。

    Returns
    -------
    str
        ``provider::model`` 或 ``provider``。
    """
    provider = str(provider_key or "").strip()
    model = str(model_name or "").strip()
    if not model or model == provider:
        return provider
    return f"{provider}{MODEL_SELECTION_SEPARATOR}{model}"


def split_model_selection(value: str) -> tuple[str, str]:
    """把复合键拆回供应商与模型两段。

    Parameters
    ----------
    value:
        选择值，可能是 ``provider`` 或 ``provider::model``。

    Returns
    -------
    tuple[str, str]
        ``(provider_key, model_name)``；单段时 model_name 为空串。
    """
    raw = str(value or "")
    index = raw.find(MODEL_SELECTION_SEPARATOR)
    if index == -1:
        return raw.strip(), ""
    return raw[:index].strip(), raw[index + len(MODEL_SELECTION_SEPARATOR):].strip()


@dataclass(frozen=True)
class ResolvedModel:
    """一次请求实际使用的模型与其展示信息。

    Attributes
    ----------
    model:
        pydantic_ai 模型实例（网关已套限流/重试/计量）。
    display_name:
        面向用户的模型名，用于会话标题栏与选择器，不含内部 key。
    provider_key:
        会话持久化用的供应商标识。
    model_name:
        供应商目录里的具体模型名。
    context_window:
        该模型的上下文窗口，用于用量展示与压缩阈值。
    """

    model: "Model"
    display_name: str
    provider_key: str
    model_name: str
    context_window: int


def resolve_model(
    provider_key: str = "",
    model_name: str = "",
    *,
    purpose: str = "chat",
    options: dict[str, object] | None = None,
) -> ResolvedModel:
    """按会话选择解析模型。

    Parameters
    ----------
    provider_key:
        会话已选择的供应商；为空表示使用默认供应商。
    model_name:
        供应商目录里的具体模型名；为空时用该供应商的默认模型。
    purpose:
        调用用途，用于用量统计（chat / compact / subagent …）。
    options:
        协议特定参数，例如 ``{"thinking_mode": "off"}``。

    Returns
    -------
    ResolvedModel
        模型对象与展示信息。

    Raises
    ------
    ValueError
        供应商/模型不可用、凭据缺失或协议构建失败时抛出，消息可直接展示。
    """
    from src.apps.core.llm.providers import LLMProviderRepository
    from src.apps.core.llm.gateway import LLMGatewayError, build_model, resolve_provider

    # 缓存默认开启，但**尊重供应商配置**：OpenAI Chat 协议下只有部分提供商
    # 支持顶层 `cache` 语义（多数需要走 provider 专有字段），一律开启可能
    # 让某些网关报错。`LLMProvider.limits["prompt_cache"]` 可配置：
    #   "on"（默认）/ "off"
    # 调用方仍可显式覆盖（如对照实验需要关缓存）。
    resolved = resolve_provider(provider_key, model_name)
    provider_row = LLMProviderRepository.get(resolved.provider_key)
    limits = provider_row.limits if provider_row is not None and isinstance(provider_row.limits, dict) else {}
    configured = str(limits.get("prompt_cache", "on")).strip().lower()
    default_cache = configured != "off"

    merged_options: dict[str, object] = {"cache": default_cache}
    if options:
        merged_options.update(options)

    try:
        built = build_model(
            provider_key,
            model_name,
            purpose=purpose,
            model_settings=merged_options,
        )
    except LLMGatewayError as error:
        # 网关错误直接上抛为 ValueError：调用方（consumer / toolset）只关心
        # "能不能用"，并会把消息展示给用户。
        raise ValueError(str(error)) from error

    context_window = resolved.context_window or DEFAULT_CONTEXT_WINDOW
    # 展示名优先取目录里的 display_name（用户配置的友好名），
    # 其次模型标识，与选择器的口径保持一致。
    display_name = str(resolved.model_entry.get("display_name") or "").strip()
    return ResolvedModel(
        model=built.model,
        display_name=display_name or resolved.model_name,
        provider_key=resolved.provider_key,
        model_name=resolved.model_name,
        context_window=context_window,
    )


def list_available_models() -> list[dict[str, Any]]:
    """列出网关下所有可用模型，供会话选择器使用。

    每个「供应商 + 模型」是一条独立选项；绝不包含端点或凭据。
    每条额外带 `selection_key`（复合键），前端直接把它的值回传，
    后端用 `split_model_selection` 拆开——两端口径由这一个函数保证一致。

    Returns
    -------
    list[dict[str, Any]]
        每项含 ``provider_key`` / ``model_name`` / ``selection_key`` /
        ``display_name`` / ``context_window`` / ``supports_tools`` /
        ``input_types`` / ``supports_reasoning`` / ``reasoning_levels`` /
        ``is_default``。

    ``reasoning_levels`` 必须下发：不同模型支持的档位不同（有的只有开/关
    两档），前端据此决定滑块档位。缺少它会让所有模型都展示同一套档位，
    选中不支持的档位后适配器只能忽略，用户看到的是"设置没生效"。
    """
    from src.apps.core.llm.gateway import list_available_models as gateway_list

    entries: list[dict[str, Any]] = []
    for item in gateway_list():
        provider_key = str(item.get("provider_key") or "")
        model_name = str(item.get("model_name") or "")
        levels = [str(level) for level in (item.get("reasoning_levels") or ())]
        entries.append({
            "provider_key": provider_key,
            "provider_display_name": str(item.get("provider_display_name") or provider_key),
            "model_name": model_name,
            "selection_key": model_selection_key(provider_key, model_name),
            "display_name": str(item.get("display_name") or model_name),
            "context_window": int(item.get("context_window") or DEFAULT_CONTEXT_WINDOW),
            "supports_tools": bool(item.get("supports_tools")),
            "input_types": list(item.get("input_types") or ["text"]),
            "supports_reasoning": bool(levels),
            "reasoning_levels": levels,
            "is_default": bool(item.get("is_default")),
        })
    return entries


def available_selection_keys() -> set[str]:
    """全部可选模型的复合键集合，用于校验前端提交的选择。

    Returns
    -------
    set[str]
        复合键集合。
    """
    return {str(item["selection_key"]) for item in list_available_models()}


def default_selection_key() -> str:
    """默认供应商的模型复合键；没有默认供应商时返回空串。

    Returns
    -------
    str
        默认选择键，或空串。
    """
    entries = list_available_models()
    for item in entries:
        if item["is_default"]:
            return str(item["selection_key"])
    return str(entries[0]["selection_key"]) if entries else ""


__all__ = [
    "DEFAULT_CONTEXT_WINDOW",
    "MODEL_SELECTION_SEPARATOR",
    "ResolvedModel",
    "available_selection_keys",
    "default_selection_key",
    "list_available_models",
    "model_selection_key",
    "resolve_model",
    "split_model_selection",
]
