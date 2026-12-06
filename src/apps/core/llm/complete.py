"""通用 LLM 文本补全服务。

本模块为代码编辑器的行内补全（ghost text）提供后端能力：把编辑器上下文
转成提示词，经核心 LLM 连接器注册表调用模型，返回一段可直接插入的文本。

设计要点：

- 只做「一次性补全」，不做对话或多轮；输出长度与超时都受严格限制，
  因为补全失败或过慢时前端会静默放弃，不能让用户等待。
- 任何失败（未配置、超时、上游报错、返回格式异常）都返回结构化错误，
  绝不向调用方抛异常——补全属于增强能力，不能影响编辑与保存。
- 提示词不得包含凭据；日志与错误信息统一走脱敏工具。
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any

from django.core.cache import cache

from src.util.logger import Log

# 单次补全允许的最大输出 token 数：补全只补一两行，给过多会拖慢响应。
MAX_COMPLETION_TOKENS = 160
# 提示词中光标前文本的最大字符数硬上限（跨插件 hook payload 上限为 32KB）。
MAX_PREFIX_CHARS = 12000
# 提示词中光标后文本的最大字符数，仅用于让模型了解后续结构。
MAX_SUFFIX_CHARS = 2000
# 结果缓存条数与时长，用于抑制同一上下文反复输入造成的重复请求。
CACHE_TTL_SECONDS = 120
# 补全服务支持的语言，与前端编辑器语言标识保持一致。
SUPPORTED_LANGUAGES = frozenset({
    "shell",
    "bat",
    "powershell",
    "json",
    "yaml",
    "dockerfile",
    "python",
    "javascript",
    "typescript",
    "markdown",
    "ini",
    "xml",
    "html",
    "css",
    "sql",
    "go",
    "java",
    "c",
    "cpp",
    "requirements",
    "known-hosts",
    "regex-list",
    "plaintext",
})

# 语言到提示词说明的映射，帮助模型产出符合该语法习惯的补全。
LANGUAGE_HINTS: dict[str, str] = {
    "shell": "POSIX shell 命令",
    "bat": "Windows CMD 批处理命令",
    "powershell": "PowerShell 命令",
    "json": "JSON 数据",
    "yaml": "YAML 配置",
    "dockerfile": "Dockerfile 指令",
    "python": "Python 代码",
    "javascript": "JavaScript 代码",
    "typescript": "TypeScript 代码",
    "markdown": "Markdown 文本",
    "ini": "INI 配置",
    "xml": "XML 文档",
    "html": "HTML 标记",
    "css": "CSS 样式",
    "sql": "SQL 语句",
    "go": "Go 代码",
    "java": "Java 代码",
    "c": "C 代码",
    "cpp": "C++ 代码",
    "requirements": "Python 依赖清单（每行一个包约束）",
    "known-hosts": "OpenSSH known_hosts 条目",
    "regex-list": "逐行正则表达式列表",
    "plaintext": "纯文本",
}

SYSTEM_PROMPT = (
    "你是代码编辑器的行内补全引擎。用户会给你一段代码上下文，光标位置用 "
    "`<CURSOR>` 标记。请只输出应插入在光标处的内容，要求：\n"
    "1. 只输出补全文本本身，不加解释、不加 Markdown 代码块围栏、不加前后缀。\n"
    "2. 补全应当短小，通常一到三行；能补全当前未完成的行就优先补完它。\n"
    "3. 严格遵循上下文的缩进、语法与命名风格。\n"
    "4. 如果无法给出有把握的补全，输出单个空字符串，不要编造。\n"
    "5. 不要复述光标前已经存在的内容。"
)


@dataclass(frozen=True)
class CompletionRequest:
    """一次补全请求的输入。"""

    language: str
    prefix: str
    suffix: str = ""
    # 用于稳定缓存的上下文标识（如文件路径或编辑器用途），可为空。
    context_key: str = ""


@dataclass(frozen=True)
class CompletionResult:
    """补全结果。`ok=False` 时 `text` 为空且 `error` 说明原因。"""

    ok: bool
    text: str = ""
    error: str = ""
    cached: bool = False
    latency_ms: int = 0
    model: str = ""
    diagnostics: dict[str, Any] = field(default_factory=dict)


def _sanitize_error(exc: BaseException) -> str:
    """把异常转成可安全展示的短描述，隐去潜在的密钥与 URL 细节。

    Args:
        exc: 原始异常。

    Returns:
        str: 脱敏后的错误描述，长度受限。
    """
    message = f"{type(exc).__name__}: {exc}"
    # 隐去常见密钥形态与 Bearer 头
    message = re.sub(r"(sk-|gsk_|xai-)[A-Za-z0-9_\-]{8,}", r"\1***", message)
    message = re.sub(r"Bearer\s+[A-Za-z0-9._\-]+", "Bearer ***", message, flags=re.IGNORECASE)
    # 隐去 URL 中的凭据
    message = re.sub(r"//[^/\s]+:[^/\s]+@", "//***:***@", message)
    return message[:400]


def _clip(value: str, limit: int) -> str:
    """按字符上限截断文本，保留尾部以避免切断光标附近的上下文。

    Args:
        value: 原始文本。
        limit: 最大字符数。

    Returns:
        str: 截断后的文本。
    """
    text = str(value or "")
    if len(text) <= limit:
        return text
    return text[-limit:]


def build_prompt(request: CompletionRequest) -> str:
    """构造发送给模型的用户提示词。

    Args:
        request: 补全请求。

    Returns:
        str: 包含语言说明、光标前文本与光标后文本的提示词。
    """
    hint = LANGUAGE_HINTS.get(request.language, "代码")
    prefix = _clip(request.prefix, MAX_PREFIX_CHARS)
    suffix = _clip(request.suffix, MAX_SUFFIX_CHARS)
    parts = [f"语言：{hint}（language id: {request.language}）", "上下文：", prefix, "<CURSOR>"]
    if suffix:
        parts.extend(["光标之后的内容（仅供理解结构，不要重复输出）：", suffix])
    return "\n".join(parts)


def _cache_key(request: CompletionRequest) -> str:
    """计算缓存键：上下文与语言共同决定，避免不同场景互相命中。

    Args:
        request: 补全请求。

    Returns:
        str: Django cache 键。
    """
    digest = hashlib.sha256(
        "\x00".join([
            request.language,
            request.context_key,
            request.prefix,
            request.suffix,
        ]).encode("utf-8")
    ).hexdigest()[:32]
    return f"editor_assist:completion:{digest}"


def _normalize_completion(raw: str) -> str:
    """清洗模型输出，去掉常见的围栏与多余前缀。

    Args:
        raw: 模型原始输出。

    Returns:
        str: 可直接插入编辑器的文本；无有效内容时为空串。
    """
    text = str(raw or "")
    if not text.strip():
        return ""
    fenced = re.match(r"^\s*```[A-Za-z0-9_+-]*\n(.*?)\n?```\s*$", text, flags=re.DOTALL)
    if fenced:
        text = fenced.group(1)
    # 模型偶尔会回显标记，去掉
    text = text.replace("<CURSOR>", "")
    for prefix in ("补全：", "补全内容：", "completion:", "Completion:"):
        if text.lstrip().startswith(prefix):
            text = text.lstrip()[len(prefix):]
            break
    # 去尾部空白行，但保留首行缩进
    text = text.rstrip()
    text = text.lstrip("\n")
    return text


def _create_text_agent(model: Any, system_prompt: str) -> Any:
    """创建只产出纯文本的 pydantic-ai Agent。

    兼容不同 pydantic-ai 版本的输出类型参数命名。

    Args:
        model: pydantic-ai 模型对象。
        system_prompt: 系统提示词。

    Returns:
        Agent 实例。
    """
    from pydantic_ai import Agent

    try:
        return Agent(model=model, system_prompt=system_prompt, output_type=str)
    except TypeError:
        return Agent(model=model, system_prompt=system_prompt, result_type=str)


def _result_text(result: Any) -> str:
    """从 pydantic-ai 运行结果中取出文本。

    Args:
        result: run_sync 的返回值。

    Returns:
        str: 文本内容。
    """
    if isinstance(result, str):
        return result
    for attribute in ("output", "data"):
        value = getattr(result, attribute, None)
        if isinstance(value, str):
            return value
    return str(result or "")


def _build_model(provider_key: str, model_name: str, thinking_mode: str = "auto") -> Any:
    """通过宿主 LLM 网关构造模型对象。

    Args:
        provider_key: 供应商标识，为空表示使用默认供应商。
        model_name: 模型名，为空表示使用该供应商目录里的首个启用模型。
        thinking_mode: 思考档位（auto/off/low/medium/high/xhigh）；非 auto 时
            经网关传给适配器，由适配器按模型族翻译成厂商参数。

    Returns:
        pydantic-ai 模型对象（网关已套限流/重试/计量）。

    Raises:
        RuntimeError: 供应商或模型不可用时抛出，由调用方转成结构化错误。
    """
    from src.apps.core.llm.gateway import LLMGatewayError, build_model

    build_settings: dict[str, object] | None = None
    if thinking_mode and thinking_mode != "auto":
        # thinking_mode 只在构建期进入适配器（翻译成 extra_body），运行期
        # run_sync 的 model_settings 不含该键，浅合并不会把它覆盖掉。
        build_settings = {"thinking_mode": thinking_mode}
    try:
        built = build_model(
            provider_key,
            model_name,
            purpose="editor_assist",
            model_settings=build_settings,
        )
    except LLMGatewayError as exc:
        # 网关统一了「没有供应商 / 模型不在目录 / 凭据缺失」这些可预期失败，
        # 直接透出其可读消息，调用方会把它展示给用户。
        raise RuntimeError(str(exc)) from exc
    return built.model


def complete(
    request: CompletionRequest,
    *,
    provider_key: str = "",
    model_name: str = "",
    timeout_ms: int = 3000,
    use_cache: bool = True,
    thinking_mode: str = "auto",
) -> CompletionResult:
    """执行一次行内文本补全。

    所有异常都被转换为 `ok=False` 的结果，调用方无需 try/except。

    Args:
        request: 补全请求（语言、光标前后文本）。
        provider_key: 供应商标识，为空时使用默认供应商。
        model_name: 模型名，为空时使用该供应商目录里的首个启用模型。
        timeout_ms: 超时毫秒数，超时后放弃并返回错误。
        use_cache: 是否使用短期结果缓存。
        thinking_mode: 思考档位；来自 editor_assist.thinking_mode 配置。

    Returns:
        CompletionResult: 补全结果。
    """
    started = time.monotonic()

    language = str(request.language or "").strip().lower()
    if language not in SUPPORTED_LANGUAGES:
        return CompletionResult(ok=False, error=f"不支持的补全语言: {language}")
    if not request.prefix.strip():
        return CompletionResult(ok=False, error="没有可用于补全的上下文")

    cache_key = _cache_key(request)
    if use_cache:
        cached_value = cache.get(cache_key)
        if isinstance(cached_value, str):
            return CompletionResult(
                ok=True,
                text=cached_value,
                cached=True,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

    timeout_s = max(0.5, min(float(timeout_ms) / 1000.0, 30.0))
    prompt = build_prompt(request)

    try:
        model = _build_model(provider_key, model_name, thinking_mode)
    except Exception as exc:  # noqa: BLE001 - 连接器缺失/未配置属预期情况
        return CompletionResult(
            ok=False,
            error=_sanitize_error(exc),
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    try:
        agent = _create_text_agent(model, SYSTEM_PROMPT)
        try:
            result = agent.run_sync(
                prompt,
                model_settings={
                    "timeout": timeout_s,
                    "max_tokens": MAX_COMPLETION_TOKENS,
                    "temperature": 0.1,
                },
            )
        except TypeError:
            # 旧版 pydantic-ai 不支持 model_settings，退回最小调用。
            result = agent.run_sync(prompt)
        text = _normalize_completion(_result_text(result))
    except Exception as exc:  # noqa: BLE001 - 上游错误不应影响编辑器
        Log.warning(f"行内补全调用失败: {_sanitize_error(exc)}")
        return CompletionResult(
            ok=False,
            error=_sanitize_error(exc),
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    if use_cache and text:
        cache.set(cache_key, text, CACHE_TTL_SECONDS)

    return CompletionResult(
        ok=True,
        text=text,
        latency_ms=int((time.monotonic() - started) * 1000),
        model=model_name,
        diagnostics={"language": language, "prefix_chars": len(request.prefix)},
    )


__all__ = [
    "CompletionRequest",
    "CompletionResult",
    "MAX_COMPLETION_TOKENS",
    "SUPPORTED_LANGUAGES",
    "build_prompt",
    "complete",
]
