"""宿主任意文本生成（单轮）的固定系统服务客户端。

插件需要「让模型生成一小段文本」时用这个入口，而不是自己拼协议或读供应
商凭据：凭据解密、协议差异、限流与计量都在宿主内完成。

设计约束：
- 只做**单轮、无工具、短输出**的生成，不承担多轮会话（多轮属 Agent 运行时）。
- 失败是正常路径：未配置模型、上游不可用、超时都返回 ``ok=False``，
  调用方据此降级，不应把它当成异常处理。
"""
from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


@dataclass(frozen=True)
class GenerateTextRequest:
    """一次文本生成请求。

    ``prompt`` 是给模型的输入正文；``instructions`` 是系统级约束（角色、输出
    格式、字数上限）。``max_chars`` 供宿主做输出截断，防止模型超出预期长度。
    """

    prompt: str
    instructions: str = ""
    max_chars: int = 200
    timeout_seconds: int = 20


@dataclass(frozen=True)
class GenerateTextResult:
    """生成结果；``ok`` 为假时 ``error`` 说明原因，``text`` 为空。"""

    ok: bool
    text: str = ""
    error: str = ""


class LLMGenerateClient(FixedSystemClient):
    """通过宿主 LLM 网关生成单轮短文本。"""

    __slots__ = ()

    def text(
        self,
        *,
        prompt: str,
        instructions: str = "",
        max_chars: int = 200,
        timeout_seconds: int = 20,
    ) -> GenerateTextResult:
        """生成一段文本。

        Args:
            prompt: 输入正文。
            instructions: 系统级约束（角色、格式、字数）。
            max_chars: 输出字符上限，宿主会截断。
            timeout_seconds: 超时秒数。

        Returns:
            生成结果；失败时 ``ok=False`` 且 ``error`` 说明原因。
        """
        raw = self._dispatch(
            "llm",
            "text.generate",
            GenerateTextRequest(
                prompt=str(prompt),
                instructions=str(instructions),
                max_chars=int(max_chars),
                timeout_seconds=int(timeout_seconds),
            ),
        )
        if isinstance(raw, GenerateTextResult):
            return raw
        if not isinstance(raw, dict):
            return GenerateTextResult(ok=False, error="宿主返回的生成结果不符合契约")
        return GenerateTextResult(
            ok=bool(raw.get("ok")),
            text=str(raw.get("text") or ""),
            error=str(raw.get("error") or ""),
        )


__all__ = ["GenerateTextRequest", "GenerateTextResult", "LLMGenerateClient"]
