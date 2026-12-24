"""宿主任意文本生成的声明式系统服务。

给插件一个中性入口生成单轮短文本（标题、摘要、命名建议），避免它们各自
import 宿主 LLM 模块（会被插件边界检查拦截），也避免为每个插件开专用通道。

与 ``llm_relay`` 的分工：
- ``llm_relay``：给**宿主外的容器**签发中转票据，凭据不出宿主。
- ``llm``：给**宿主内插件**直接生成文本，模型解析与调用都在本进程内完成。
"""
from __future__ import annotations

import asyncio
from typing import Any

from src.apps.core.llm.gateway import LLMGatewayError, build_model, resolve_provider
from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationSpec,
    SystemServiceSpec,
)
from src.plugin_sdk.system.llm_generate import GenerateTextRequest, GenerateTextResult


def _clean_output(raw: Any, max_chars: int) -> str:
    """去掉模型常见的包裹符号并按上限截断。"""
    text = str(raw or "").strip()
    for pair in ('""', "''", "“”", "「」", "『』"):
        if len(text) >= 2 and text[0] == pair[0] and text[-1] == pair[1]:
            text = text[1:-1].strip()
            break
    text = text.strip().strip('"“”\'「」『』').strip()
    limit = max(1, min(int(max_chars), 2000))
    return text[:limit]


def _generate_text(
    identity: PluginInvocationIdentity, request: object,
) -> GenerateTextResult:
    """用宿主 LLM 网关生成一段短文本。

    失败统一转成 ``ok=False``：未配置供应商、模型不可用、上游超时都属可预期
    情况，调用方据此降级即可，不应把异常抛回插件业务路径。
    """
    if not isinstance(request, GenerateTextRequest):
        raise ValueError("文本生成请求类型不符合契约")
    prompt = str(request.prompt or "").strip()
    if not prompt:
        return GenerateTextResult(ok=False, error="缺少生成输入")
    user_initiated = identity.source in {"http", "websocket", "plugin_api"}
    try:
        if user_initiated:
            from src.apps.agent.services.model_access import ensure_model_allowed
            from src.apps.user_manager.models import User

            if not identity.final_user_id or not User.objects.filter(
                pk=identity.final_user_id, disable=False,
            ).exists():
                return GenerateTextResult(ok=False, error="模型使用授权不可用")
            resolved = resolve_provider()
            ensure_model_allowed(identity.final_user_id, resolved.provider_key, resolved.model_name)
            # Pin the authorized selection; never switch to another provider after the check.
            built = build_model(resolved.provider_key, resolved.model_name, purpose="plugin_text_generate")
        else:
            built = build_model(purpose="plugin_text_generate")
    except (LLMGatewayError, PermissionError):
        return GenerateTextResult(ok=False, error="模型不可用或没有使用权限")

    instructions = str(request.instructions or "").strip() or "只输出结果本身，不要解释。"
    timeout_s = max(1.0, min(float(request.timeout_seconds or 20), 60.0))

    async def _run() -> str:
        from pydantic_ai import Agent as PydanticAgent

        agent = PydanticAgent(
            built.model,
            output_type=str,
            instructions=instructions,
        )
        if user_initiated:
            result = await agent.run(prompt, model_settings={"max_tokens": 128})
        else:
            result = await agent.run(prompt)
        return str(result.output or "")

    try:
        raw = asyncio.run(asyncio.wait_for(_run(), timeout=timeout_s))
    except asyncio.TimeoutError:
        return GenerateTextResult(ok=False, error=f"模型响应超时（{int(timeout_s)}s）")
    except Exception as exc:  # noqa: BLE001 - 上游形态多样，统一降级
        return GenerateTextResult(ok=False, error=f"{type(exc).__name__}: {exc}")

    text = _clean_output(raw, request.max_chars)
    if not text:
        return GenerateTextResult(ok=False, error="模型返回空内容")
    return GenerateTextResult(ok=True, text=text)


LLM_PLUGIN_SERVICE = SystemServiceSpec(
    name="llm",
    operations=(
        SystemOperationSpec(
            "text.generate",
            GenerateTextRequest,
            GenerateTextResult,
            _generate_text,
            "write",
            "write",
            20,
            60,
        ),
    ),
)


__all__ = ["GenerateTextRequest", "GenerateTextResult", "LLM_PLUGIN_SERVICE"]
