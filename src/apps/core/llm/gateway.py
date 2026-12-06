"""LLM 统一中转（gateway）。

这是所有 LLM 调用的**唯一入口**。上层（Agent 对话、行内补全、终端审计、
未来任何调用方）只需要说「用哪个供应商/模型 + 要什么」，不需要知道对方是
OpenAI Chat、OpenAI Responses 还是 Anthropic 协议。

分层：
- 本模块：解析供应商标识 → 取加密凭据 → 委派连接器插件做协议翻译
  → 套上横切能力（限流/重试/计量）
- `ConnectorRegistry`：连接器元数据与插件 Hook 调度
- `agent-llm-*` 插件：只做协议翻译
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from src.apps.core.llm.adapters import AdapterError, AdapterRequest, get_adapter
from src.apps.core.llm.governance import build_governed_model
from src.apps.core.llm.providers import (
    LLMProviderCredentialService,
    LLMProviderRepository,
    ProviderValidationError,
    REASONING_LEVELS,
)
from src.util.logger import Log


class LLMGatewayError(RuntimeError):
    """网关层可预期的失败（配置缺失、模型不可用等）。

    与适配器抛出的底层异常区分开：上层可以据此给用户可执行的提示，
    而不必理解具体厂商的错误码。
    """


@dataclass(frozen=True)
class ResolvedProvider:
    """一次解析出的供应商运行视图（不含明文凭据）。"""

    provider_key: str
    display_name: str
    connector_id: str
    base_url: str
    model_name: str
    model_entry: Mapping[str, object] = field(default_factory=dict)

    @property
    def context_window(self) -> int:
        """模型声明的上下文窗口；未声明时为 0（由调用方回退默认值）。"""
        value = self.model_entry.get("context_window")
        return int(value) if isinstance(value, int) and value > 0 else 0

    @property
    def max_output_tokens(self) -> int:
        """模型声明的最大输出 token；未声明时为 0。"""
        value = self.model_entry.get("max_output_tokens")
        return int(value) if isinstance(value, int) and value > 0 else 0

    @property
    def supports_tools(self) -> bool:
        """该模型是否声明支持工具调用（默认支持）。"""
        return bool(self.model_entry.get("supports_tools", True))


@dataclass(frozen=True)
class ModelBuildResult:
    """构建结果：模型对象 + 解析信息。"""

    model: Any
    resolved: ResolvedProvider


def resolve_provider(
    provider_key: str = "",
    model_name: str = "",
) -> ResolvedProvider:
    """解析本次请求要用的供应商与模型。

    Parameters
    ----------
    provider_key:
        供应商标识；为空表示用默认供应商。
    model_name:
        模型名；为空表示用该供应商目录里的首个启用模型。

    Returns
    -------
    ResolvedProvider
        解析结果（不含明文凭据）。

    Raises
    ------
    LLMGatewayError
        未配置任何供应商、指定供应商不可用、或模型不可用时抛出。
    """
    key = str(provider_key or "").strip()
    if key:
        provider = LLMProviderRepository.get(key)
        if provider is None:
            raise LLMGatewayError(f"供应商不存在: {key}")
        if not provider.enabled:
            raise LLMGatewayError(f"供应商已停用: {provider.display_name or key}")
    else:
        provider = LLMProviderRepository.get_default()
        if provider is None:
            raise LLMGatewayError("尚未配置任何模型供应商，请先在「LLM 供应商」中添加并启用一个")

    try:
        effective_model, entry = LLMProviderRepository.resolve_default_model(provider, model_name)
    except ProviderValidationError as exc:
        raise LLMGatewayError(str(exc)) from exc

    return ResolvedProvider(
        provider_key=provider.provider_key,
        display_name=provider.display_name or provider.provider_key,
        connector_id=provider.connector_id,
        base_url=provider.base_url,
        model_name=effective_model,
        model_entry=dict(entry or {}),
    )


def build_model(
    provider_key: str = "",
    model_name: str = "",
    *,
    purpose: str = "chat",
    model_settings: Mapping[str, object] | None = None,
) -> ModelBuildResult:
    """构建可直接交给 pydantic_ai 使用的模型。

    这是网关对外的核心入口：返回的模型已经套好限流/重试/计量，调用方直接
    `build_ops_agent(result.model)` 即可，不需要也不应该再碰协议细节。

    Parameters
    ----------
    provider_key:
        供应商标识；为空用默认供应商。
    model_name:
        模型名；为空用供应商目录首个启用模型。
    purpose:
        调用用途，仅用于计量与日志。
    model_settings:
        透传给适配器的额外参数（如 thinking_mode）。

    Returns
    -------
    ModelBuildResult
        模型对象与解析信息。

    Raises
    ------
    LLMGatewayError
        供应商/模型不可用、凭据缺失或适配器构建失败时抛出。
    """
    resolved = resolve_provider(provider_key, model_name)
    provider = LLMProviderRepository.get(resolved.provider_key)
    if provider is None:  # 理论上不可达，防御并发删除
        raise LLMGatewayError(f"供应商不存在: {resolved.provider_key}")

    plaintext = LLMProviderCredentialService.resolve(provider.provider_key)
    if not plaintext:
        raise LLMGatewayError(
            f"供应商「{resolved.display_name}」的 API 密钥未配置或无法解密，"
            "请在「LLM 供应商」中重新填写"
        )

    # 协议翻译由宿主内置适配器完成：不再经插件 Hook，避免跨 venv 的
    # pydantic_ai 版本冲突，也让凭据只在宿主进程内传递。
    adapter = get_adapter(resolved.connector_id)
    try:
        raw_model = adapter.build_model(AdapterRequest(
            connector_id=resolved.connector_id,
            base_url=resolved.base_url,
            api_key=plaintext,
            model_name=resolved.model_name,
            options=dict(model_settings or {}),
        ))
    except AdapterError as exc:
        raise LLMGatewayError(str(exc)) from exc
    except Exception as exc:
        Log.warning(f"[LLM] 适配器构建模型失败 provider={resolved.provider_key}: {exc}")
        raise LLMGatewayError(f"构建模型失败: {exc}") from exc

    limits = provider.limits if isinstance(provider.limits, Mapping) else {}
    rate = limits.get("rate_per_second")
    burst = limits.get("burst")
    governed = build_governed_model(
        raw_model,
        provider_key=resolved.provider_key,
        model_name=resolved.model_name,
        purpose=purpose,
        rate_per_second=float(rate) if isinstance(rate, (int, float)) and rate > 0 else 8.0,
        burst=int(burst) if isinstance(burst, int) and burst > 0 else 16,
    )
    return ModelBuildResult(model=governed, resolved=resolved)


def list_available_models() -> list[dict[str, object]]:
    """列出所有可用的模型，供前端选择器使用。

    每个「供应商 + 模型」是一条独立选项：一个供应商可以挂多个模型，
    用户选择的是模型，而不是供应商。

    Returns
    -------
    list[dict[str, object]]
        只含展示所需字段；绝不含 base_url 或凭据。
    """
    items: list[dict[str, object]] = []
    for provider in LLMProviderRepository.list_enabled():
        if not provider.secret_key:
            continue
        catalog = provider.enabled_models()
        if not catalog:
            continue
        for index, entry in enumerate(catalog):
            name = str(entry.get("name") or "").strip()
            if not name:
                continue
            window = entry.get("context_window")
            input_types = entry.get("input_types")
            items.append({
                "provider_key": provider.provider_key,
                "provider_display_name": provider.display_name or provider.provider_key,
                "connector_id": provider.connector_id,
                "model_name": name,
                "display_name": str(entry.get("display_name") or name),
                "context_window": (
                    int(window) if isinstance(window, int) and window > 0 else 0
                ),
                "max_output_tokens": int(entry.get("max_output_tokens") or 0),
                "input_types": (
                    [str(item) for item in input_types]
                    if isinstance(input_types, (list, tuple)) else ["text"]
                ),
                "supports_tools": bool(entry.get("supports_tools", True)),
                # 模型声明的思考档位；空表示不支持推理。前端据此决定滑块
                # 档位数量（有的模型只有开/关两档）。
                "reasoning_levels": [
                    str(level)
                    for level in (entry.get("reasoning_levels") or ())
                    if str(level) in REASONING_LEVELS
                ],
                # 只有默认供应商的首个模型标记为默认，避免多个默认项。
                "is_default": bool(provider.is_default) and index == 0,
            })
    return items


def discover_models(provider_key: str) -> dict[str, object]:
    """向供应商端点的 /models 拉取可用模型清单。

    这是「在线发现」能力：与供应商目录里手工维护的条目互补，
    管理员拉取后可一键并入目录。

    Parameters
    ----------
    provider_key:
        供应商标识。

    Returns
    -------
    dict[str, object]
        ``{"ok": bool, "models": [{name, display_name}], "message": str}``。

    Raises
    ------
    LLMGatewayError
        供应商不存在或凭据不可用时抛出。
    """
    provider = LLMProviderRepository.get(provider_key)
    if provider is None:
        raise LLMGatewayError(f"供应商不存在: {provider_key}")
    plaintext = LLMProviderCredentialService.resolve(provider.provider_key)
    if not plaintext:
        raise LLMGatewayError("该供应商的 API 密钥未配置或无法解密")

    adapter = get_adapter(provider.connector_id)
    try:
        result = adapter.list_models(AdapterRequest(
            connector_id=provider.connector_id,
            base_url=provider.base_url,
            api_key=plaintext,
            model_name="",
            options={},
        ))
    except AdapterError as exc:
        raise LLMGatewayError(str(exc)) from exc
    if not isinstance(result, dict):
        return {"ok": False, "models": [], "message": "适配器返回的模型列表格式无效"}
    return result


__all__ = [
    "LLMGatewayError",
    "ModelBuildResult",
    "ResolvedProvider",
    "build_model",
    "discover_models",
    "list_available_models",
    "resolve_provider",
]