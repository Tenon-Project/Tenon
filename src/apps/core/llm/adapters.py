"""内置 LLM 协议适配器。

原来这些能力分散在 `plugins/agent-llm-*` 三个插件里，各自带一份 pydantic_ai
和一份明文 api_key 设置。内置到宿主后：
- 只保留「协议翻译」这一件事：把统一请求转成厂商协议、把厂商响应转回
  pydantic_ai 模型对象
- 凭据由 `apps.core.llm.gateway` 从加密存储解出后下发，本模块不接触设置
- 不再有跨 venv 的 pydantic_ai 版本冲突

新增协议只需在本文件加一个实现类并注册到 `ADAPTERS`。
"""
from __future__ import annotations

import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol


#: 模型清单响应体上限：``/models`` 只需要 JSON 清单，防止异常端点回传大文件。
MAX_LLM_MODELS_RESPONSE_BYTES = 2 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """拒绝所有 HTTP 重定向，防止合法端点被劫持到内网地址。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - urllib 协议方法
        return None


class AdapterError(RuntimeError):
    """适配器无法按给定配置构建模型。"""


@dataclass(frozen=True)
class AdapterRequest:
    """一次模型构建请求。

    Attributes
    ----------
    connector_id:
        协议标识（openai-compatible / openai-responses / anthropic-compatible）。
    base_url:
        供应商端点地址。
    api_key:
        已解密的凭据明文；只在本对象生命周期内存在。
    model_name:
        模型标识。
    options:
        协议特定参数，例如 ``thinking_mode``。
    """

    connector_id: str
    base_url: str
    api_key: str
    model_name: str
    options: Mapping[str, object]

    def require(self) -> None:
        """校验构建模型的最小必要条件。

        Raises
        ------
        AdapterError
            端点、凭据或模型名缺失时抛出，并指明缺哪一项。
        """
        missing = [
            label for label, value in (
                ("API 地址", self.base_url),
                ("API 密钥", self.api_key),
                ("模型名称", self.model_name),
            ) if not str(value or "").strip()
        ]
        if missing:
            raise AdapterError(f"缺少 {('、'.join(missing))}")


class ProtocolAdapter(Protocol):
    """协议适配器契约。

    实现者只需把 `AdapterRequest` 翻译成 pydantic_ai 的模型对象。
    限流、重试、计量由网关统一施加，适配器不重复实现。
    """

    #: 协议标识，与前端/供应商配置里的 connector_id 对应。
    connector_id: str
    #: 面向用户的协议名称。
    display_name: str

    def build_model(self, request: AdapterRequest) -> Any:
        """构建 pydantic_ai 模型对象。"""
        ...

    def list_models(self, request: AdapterRequest) -> dict[str, object]:
        """向厂商端点拉取可用模型清单。"""
        ...


def _api_base_url(base_url: str) -> str:
    """把端点补成以 /v1 结尾的 API 根。

    Parameters
    ----------
    base_url:
        管理员填写的端点，可能带或不带 ``/v1``。

    Returns
    -------
    str
        以 ``/v1`` 结尾的地址。
    """
    url = str(base_url or "").strip().rstrip("/")
    if not url:
        return ""
    if url.endswith("/v1"):
        return url
    return f"{url}/v1"


def _provider_base_url(base_url: str) -> str:
    """把端点归一成 provider 期望的形式（去掉末尾 /v1）。

    Anthropic SDK 会自己拼 ``/v1/messages``，若端点已带 ``/v1`` 会变成
    ``/v1/v1/messages``，因此这里剥掉。

    Parameters
    ----------
    base_url:
        管理员填写的端点。

    Returns
    -------
    str
        不含末尾 ``/v1`` 的地址；为空时返回空串（由 SDK 用默认值）。
    """
    url = str(base_url or "").strip().rstrip("/")
    if url.endswith("/v1"):
        url = url[: -len("/v1")]
    return url


def _thinking_mode(options: Mapping[str, object]) -> str:
    """读取思考档位参数。

    Parameters
    ----------
    options:
        协议特定参数。

    Returns
    -------
    str
        ``auto`` / ``off`` / ``low`` / ``medium`` / ``high`` / ``max`` / ``xhigh``。
    """
    value = str(options.get("thinking_mode") or "auto").strip().lower()
    if value not in {"auto", "off", "low", "medium", "high", "max", "xhigh"}:
        return "auto"
    return value


def _model_settings_for_reasoning(model_name: str, thinking_mode: str) -> dict[str, object] | None:
    """把思考档位翻译成厂商侧参数。

    不同模型族的参数名不一致，这里按模型名特征分流；识别不了的模型返回
    ``None``，让厂商用自己的默认值（最安全）。

    Parameters
    ----------
    model_name:
        模型标识。
    thinking_mode:
        思考档位。

    Returns
    -------
    dict[str, object] | None
        可直接作为 ``extra_body`` 的参数；``auto`` 或无法识别时返回 None。
    """
    if thinking_mode == "auto":
        return None
    name = str(model_name or "").lower()

    # OpenAI 推理系列：reasoning_effort（off 映射为 none，max/xhigh 折算 high）。
    if any(marker in name for marker in ("gpt-5", "o1", "o3", "o4")):
        if thinking_mode == "off":
            return {"reasoning_effort": "none"}
        effort = "high" if thinking_mode in ("max", "xhigh") else thinking_mode
        return {"reasoning_effort": effort}

    # 国内开源模型族：通过 chat_template_kwargs 关闭思考。
    if any(marker in name for marker in ("qwen", "deepseek", "kimi", "moonshot")):
        if thinking_mode == "off":
            return {
                "thinking": False,
                "chat_template_kwargs": {"enable_thinking": False},
            }
        # low/medium/high 各家未统一，交给厂商默认，避免传错参数导致 400。
        return None

    return None


def _shared_model_settings(options: Mapping[str, object]) -> dict[str, object]:
    """把网关传入的 options 转成 pydantic_ai 的 `ModelSettings` 共用项。

    为什么必须有这一步：此前三个适配器**完全忽略**了 options 里的缓存开关，
    于是网关传进来的 `cache=True` 根本没到模型手上——前缀缓存永不生效。
    提示词侧做得再稳（前缀 91% 稳定）也没用，因为请求里没有 cache 断点。

    只透传白名单键：未知键被忽略比让 pydantic_ai 报错更合适（网关可能带
    业务侧的自定义字段），但白名单要覆盖真正影响请求行为的项。

    Parameters
    ----------
    options:
        网关传入的额外参数。

    Returns
    -------
    dict[str, object]
        可直接并入 `settings=` 的字典；无有效项时为空。
    """
    if not isinstance(options, Mapping):
        return {}
    allowed = (
        "cache",
        "temperature",
        "max_tokens",
        "top_p",
        "top_k",
        "stop_sequences",
        "timeout",
        "seed",
        "parallel_tool_calls",
    )
    returned: dict[str, object] = {}
    for key in allowed:
        if key in options and options[key] is not None:
            returned[key] = options[key]
    return returned


class OpenAICompatibleAdapter:
    """OpenAI Chat Completions 协议。"""

    connector_id = "openai-compatible"
    display_name = "OpenAI 兼容"

    def build_model(self, request: AdapterRequest) -> Any:
        """构建 OpenAI Chat 模型。

        Parameters
        ----------
        request:
            构建请求。

        Returns
        -------
        Any
            pydantic_ai 的 OpenAI Chat 模型实例。
        """
        request.require()
        from src.apps.core.llm.chat_model import CompatibleChatModel
        from pydantic_ai.providers.openai import OpenAIProvider

        provider = OpenAIProvider(
            base_url=_api_base_url(request.base_url),
            api_key=request.api_key,
        )
        settings = _shared_model_settings(request.options)
        extra = _model_settings_for_reasoning(request.model_name, _thinking_mode(request.options))
        if extra:
            settings["extra_body"] = extra
        kwargs: dict[str, object] = {"model_name": request.model_name, "provider": provider}
        if settings:
            kwargs["settings"] = settings
        return CompatibleChatModel(**kwargs)

    def list_models(self, request: AdapterRequest) -> dict[str, object]:
        """拉取 ``/models`` 清单。"""
        return _fetch_models(
            base_url=_api_base_url(request.base_url),
            api_key=request.api_key,
            headers={"Authorization": f"Bearer {request.api_key}"},
        )


class OpenAIResponsesAdapter:
    """OpenAI Responses 协议。"""

    connector_id = "openai-responses"
    display_name = "OpenAI Responses"

    def build_model(self, request: AdapterRequest) -> Any:
        """构建 OpenAI Responses 模型。"""
        request.require()
        from pydantic_ai.models.openai import OpenAIResponsesModel
        from pydantic_ai.providers.openai import OpenAIProvider

        provider = OpenAIProvider(
            base_url=_api_base_url(request.base_url),
            api_key=request.api_key,
        )
        settings = _shared_model_settings(request.options)
        return OpenAIResponsesModel(
            model_name=request.model_name,
            provider=provider,
            settings=settings or None,
        )

    def list_models(self, request: AdapterRequest) -> dict[str, object]:
        """拉取 ``/models`` 清单（Responses 与 Chat 共用同一发现端点）。"""
        return _fetch_models(
            base_url=_api_base_url(request.base_url),
            api_key=request.api_key,
            headers={"Authorization": f"Bearer {request.api_key}"},
        )


class AnthropicCompatibleAdapter:
    """Anthropic Messages 协议。"""

    connector_id = "anthropic-compatible"
    display_name = "Anthropic 兼容"

    def build_model(self, request: AdapterRequest) -> Any:
        """构建 Anthropic 模型。

        Anthropic 的 prompt cache 需要 `cache_control` 断点才生效；
        `cache=True` 让 pydantic_ai 在稳定前缀处自行放置断点。
        """
        request.require()
        from pydantic_ai.models.anthropic import AnthropicModel
        from pydantic_ai.providers.anthropic import AnthropicProvider

        provider = AnthropicProvider(
            api_key=request.api_key,
            base_url=_provider_base_url(request.base_url) or None,
        )
        settings = _shared_model_settings(request.options)
        return AnthropicModel(
            model_name=request.model_name,
            provider=provider,
            settings=settings or None,
        )

    def list_models(self, request: AdapterRequest) -> dict[str, object]:
        """拉取 Anthropic 的 ``/v1/models`` 清单。"""
        return _fetch_models(
            base_url=_api_base_url(request.base_url),
            api_key=request.api_key,
            headers={
                "x-api-key": request.api_key,
                "anthropic-version": "2023-06-01",
            },
        )


def _fetch_models(
    *,
    base_url: str,
    api_key: str,
    headers: Mapping[str, str],
) -> dict[str, object]:
    """向厂商端点拉取模型清单。

    Parameters
    ----------
    base_url:
        以 ``/v1`` 结尾的 API 根。
    api_key:
        凭据明文，用于错误脱敏时避免回显。
    headers:
        厂商鉴权头。

    Returns
    -------
    dict[str, object]
        ``{"ok": bool, "models": [{name, display_name}], "message": str}``。
    """
    import json
    import urllib.error
    import urllib.request

    from src.apps.core.validation.network_rules import (
        SSRFBlockedError,
        resolve_outbound_url,
    )

    if not base_url:
        return {"ok": False, "models": [], "message": "API 地址未配置"}
    if not api_key:
        return {"ok": False, "models": [], "message": "API 密钥未配置"}

    models_url = f"{base_url}/models"
    # 出站 SSRF 防护：供应商地址由管理员配置，但仍不允许指向回环/私网/云元数据。
    try:
        resolve_outbound_url(models_url)
    except SSRFBlockedError:
        return {"ok": False, "models": [], "message": "模型列表接口地址不安全"}
    except ValueError:
        return {"ok": False, "models": [], "message": "模型列表接口地址非法"}

    request = urllib.request.Request(
        models_url,
        headers={**headers, "Accept": "application/json"},
        method="GET",
    )
    try:
        # 不跟随重定向：避免合法端点被 302 劫持到内网地址。
        opener = urllib.request.build_opener(_NoRedirectHandler)
        with opener.open(request, timeout=8) as response:
            body = response.read(MAX_LLM_MODELS_RESPONSE_BYTES + 1)
        if len(body) > MAX_LLM_MODELS_RESPONSE_BYTES:
            return {"ok": False, "models": [], "message": "模型列表响应过大"}
        payload = json.loads(body.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return {"ok": False, "models": [], "message": f"模型列表接口返回 {exc.code}"}
    except Exception as exc:
        # 错误信息里可能带完整 URL 或凭据，统一用类别描述。
        return {"ok": False, "models": [], "message": f"模型列表接口不可达: {type(exc).__name__}"}

    raw_items = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(raw_items, list):
        return {"ok": False, "models": [], "message": "模型列表格式无法识别"}

    models: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw_items:
        if isinstance(item, str):
            name, display = item, item
        elif isinstance(item, Mapping):
            name = str(item.get("id") or item.get("name") or "").strip()
            display = str(item.get("display_name") or item.get("displayName") or name).strip()
        else:
            continue
        if not name or name in seen:
            continue
        seen.add(name)
        models.append({"name": name, "display_name": display or name})
    if not models:
        return {"ok": False, "models": [], "message": "模型列表为空"}
    return {"ok": True, "models": models, "message": ""}


#: 协议注册表：connector_id → 适配器实例。新增协议在这里追加即可。
ADAPTERS: dict[str, ProtocolAdapter] = {
    adapter.connector_id: adapter
    for adapter in (
        OpenAICompatibleAdapter(),
        OpenAIResponsesAdapter(),
        AnthropicCompatibleAdapter(),
    )
}


def get_adapter(connector_id: str) -> ProtocolAdapter:
    """按协议标识取适配器。

    Parameters
    ----------
    connector_id:
        协议标识。

    Returns
    -------
    ProtocolAdapter
        对应适配器。

    Raises
    ------
    AdapterError
        协议未注册时抛出，并列出可用协议。
    """
    key = str(connector_id or "").strip()
    adapter = ADAPTERS.get(key)
    if adapter is None:
        raise AdapterError(
            f"不支持的协议「{key or '(空)'}」，可用协议: {', '.join(sorted(ADAPTERS))}"
        )
    return adapter


def list_adapters() -> list[dict[str, str]]:
    """列出所有内置协议，供供应商表单的下拉选项使用。

    Returns
    -------
    list[dict[str, str]]
        ``[{"connector_id": ..., "display_name": ...}]``。
    """
    return [
        {"connector_id": adapter.connector_id, "display_name": adapter.display_name}
        for adapter in ADAPTERS.values()
    ]


__all__ = [
    "ADAPTERS",
    "AdapterError",
    "AdapterRequest",
    "AnthropicCompatibleAdapter",
    "OpenAICompatibleAdapter",
    "OpenAIResponsesAdapter",
    "ProtocolAdapter",
    "get_adapter",
    "list_adapters",
]
