"""行内补全服务的单元测试。

覆盖提示词构造、输出清洗、失败降级、缓存与未知语言拒绝。模型调用本身用
桩替代，重点验证"任何失败都不抛异常"这一硬要求。
"""

from __future__ import annotations

from typing import Any

import pytest

from src.apps.core.llm import complete as completion


class _FakeAgent:
    """替代 pydantic-ai Agent，返回预设文本或抛出预设异常。"""

    def __init__(self, text: str = "", error: BaseException | None = None) -> None:
        """保存预设返回文本与预设异常。"""
        self.text = text
        self.error = error
        self.prompts: list[str] = []
        self.model_settings: list[dict[str, Any]] = []

    def run_sync(self, prompt: str, model_settings: dict[str, Any] | None = None) -> Any:
        """记录调用参数并返回预设结果。"""
        self.prompts.append(prompt)
        if model_settings is not None:
            self.model_settings.append(model_settings)

        class _Result:
            """携带预设输出文本的桩结果对象。"""

            output = self.text

        if self.error is not None:
            raise self.error
        return _Result()


@pytest.fixture(autouse=True)
def _isolate_dependencies(monkeypatch: pytest.MonkeyPatch) -> None:
    """把模型构造与缓存全部替换为进程内桩，避免真实 IO。"""
    monkeypatch.setattr(
        completion,
        "_build_model",
        lambda provider_key, model_name, thinking_mode="auto": object(),
    )

    store: dict[str, str] = {}

    class _Cache:
        """基于进程内字典的缓存桩。"""

        def get(self, key: str) -> str | None:
            """按键读取缓存值，未命中返回 None。"""
            return store.get(key)

        def set(self, key: str, value: str, timeout: int) -> None:
            """写入缓存值（忽略 timeout）。"""
            store[key] = value

    monkeypatch.setattr(completion, "cache", _Cache())


def _install_agent(monkeypatch: pytest.MonkeyPatch, agent: _FakeAgent) -> None:
    """把 Agent 工厂替换为返回给定桩。"""
    monkeypatch.setattr(completion, "_create_text_agent", lambda model, prompt: agent)


class TestBuildPrompt:
    """验证补全提示词的构造规则。"""

    def test_includes_language_hint_cursor_marker_and_context(self) -> None:
        """验证提示词包含语言提示、光标标记与前后文。"""
        prompt = completion.build_prompt(
            completion.CompletionRequest(language="shell", prefix="echo he", suffix="llo")
        )
        assert "POSIX shell 命令" in prompt
        assert "echo he" in prompt
        assert "<CURSOR>" in prompt
        assert "llo" in prompt

    def test_suffix_section_omitted_when_empty(self) -> None:
        """验证 suffix 为空时提示词省略光标之后段落。"""
        prompt = completion.build_prompt(
            completion.CompletionRequest(language="json", prefix='{"a": 1}')
        )
        assert "光标之后" not in prompt

    def test_prefix_is_clipped_keeping_tail(self) -> None:
        """验证超长 prefix 被截断但保留尾部内容。"""
        prefix = "X" * 20000 + "TAIL"
        prompt = completion.build_prompt(
            completion.CompletionRequest(language="python", prefix=prefix)
        )
        assert "TAIL" in prompt
        # 超长部分被截断，提示词总量受限
        assert len(prompt) < completion.MAX_PREFIX_CHARS + 2000


class TestNormalizeCompletion:
    """验证补全输出清洗规则。"""

    def test_strips_markdown_fence(self) -> None:
        """验证剥除 Markdown 代码围栏。"""
        assert completion._normalize_completion("```sh\nls -al\n```") == "ls -al"

    def test_strips_echoed_cursor_marker(self) -> None:
        """验证剥除模型回显的光标标记。"""
        assert completion._normalize_completion("echo hi<CURSOR>") == "echo hi"

    def test_strips_leading_chatter(self) -> None:
        """验证剥除开头的无意义应答词。"""
        assert completion._normalize_completion("补全：ls -al") == "ls -al"

    def test_blank_output_becomes_empty(self) -> None:
        """验证纯空白输出被规整为空串。"""
        assert completion._normalize_completion("   \n\n") == ""

    def test_preserves_leading_indentation(self) -> None:
        """验证保留输出自带的前导缩进。"""
        assert completion._normalize_completion("    print(x)") == "    print(x)"


class TestComplete:
    """验证补全主流程的成功、降级与缓存行为。"""

    def test_returns_text_on_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """验证成功时返回清洗后的文本与耗时。"""
        agent = _FakeAgent(text="ls -al")
        _install_agent(monkeypatch, agent)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l")
        )
        assert result.ok is True
        assert result.text == "ls -al"
        assert result.latency_ms >= 0

    def test_passes_timeout_and_token_budget(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """验证超时与 token 预算作为模型设置透传。"""
        agent = _FakeAgent(text="x")
        _install_agent(monkeypatch, agent)
        completion.complete(
            completion.CompletionRequest(language="shell", prefix="l"),
            timeout_ms=1500,
        )
        settings = agent.model_settings[0]
        assert settings["timeout"] == pytest.approx(1.5)
        assert settings["max_tokens"] == completion.MAX_COMPLETION_TOKENS

    def test_thinking_mode_forwarded_to_model_build(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """思考档位经模型构建参数透传给网关适配器翻译。"""
        agent = _FakeAgent(text="x")
        _install_agent(monkeypatch, agent)
        captured: dict[str, str] = {}

        def _fake_build(provider_key: str, model_name: str, thinking_mode: str = "auto") -> Any:
            """捕获 thinking_mode 参数并返回桩模型。"""
            captured["thinking_mode"] = thinking_mode
            return object()

        monkeypatch.setattr(completion, "_build_model", _fake_build)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l"),
            thinking_mode="high",
        )
        assert result.ok is True
        assert captured["thinking_mode"] == "high"

    def test_thinking_mode_defaults_to_auto(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """不配置思考档位时不给适配器传 thinking_mode（走厂商默认）。"""
        agent = _FakeAgent(text="x")
        _install_agent(monkeypatch, agent)
        captured: dict[str, str] = {}

        def _fake_build(provider_key: str, model_name: str, thinking_mode: str = "auto") -> Any:
            """捕获 thinking_mode 参数并返回桩模型。"""
            captured["thinking_mode"] = thinking_mode
            return object()

        monkeypatch.setattr(completion, "_build_model", _fake_build)
        completion.complete(completion.CompletionRequest(language="shell", prefix="l"))
        assert captured["thinking_mode"] == "auto"

    def test_upstream_error_is_reported_not_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """验证上游异常被记录为失败结果而非向外抛出。"""
        agent = _FakeAgent(error=RuntimeError("upstream 500"))
        _install_agent(monkeypatch, agent)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l")
        )
        assert result.ok is False
        assert "upstream 500" in result.error

    def test_model_build_error_is_reported_not_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """验证模型构建失败被记录为失败结果而非向外抛出。"""
        def _boom(provider_key: str, model_name: str, thinking_mode: str = "auto") -> Any:
            """模拟无可用连接器时抛出异常。"""
            raise RuntimeError("没有可用的 LLM 连接器")

        monkeypatch.setattr(completion, "_build_model", _boom)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l")
        )
        assert result.ok is False
        assert "连接器" in result.error

    def test_unsupported_language_rejected(self) -> None:
        """验证不支持的语言被拒绝并给出错误信息。"""
        result = completion.complete(
            completion.CompletionRequest(language="brainfuck", prefix="x")
        )
        assert result.ok is False
        assert "不支持的补全语言" in result.error

    def test_empty_prefix_rejected(self) -> None:
        """验证空上下文请求被拒绝。"""
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="   ")
        )
        assert result.ok is False
        assert "上下文" in result.error

    def test_second_identical_request_hits_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """验证相同上下文键的重复请求命中缓存且只调用一次模型。"""
        agent = _FakeAgent(text="ls")
        _install_agent(monkeypatch, agent)
        request = completion.CompletionRequest(language="shell", prefix="l", context_key="k")
        first = completion.complete(request)
        second = completion.complete(request)
        assert first.cached is False
        assert second.cached is True
        assert second.text == "ls"
        # 只调用了一次模型
        assert len(agent.prompts) == 1

    def test_cache_disabled_calls_model_each_time(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """验证关闭缓存后每次请求都调用模型。"""
        agent = _FakeAgent(text="ls")
        _install_agent(monkeypatch, agent)
        request = completion.CompletionRequest(language="shell", prefix="l")
        completion.complete(request, use_cache=False)
        completion.complete(request, use_cache=False)
        assert len(agent.prompts) == 2

    def test_different_context_does_not_share_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """验证不同上下文键之间不共享缓存。"""
        agent = _FakeAgent(text="ls")
        _install_agent(monkeypatch, agent)
        completion.complete(completion.CompletionRequest(language="shell", prefix="l", context_key="a"))
        second = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l", context_key="b")
        )
        assert second.cached is False

    def test_empty_model_output_is_still_ok(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """模型说不出有把握的补全时返回空串，前端据此不显示幽灵文本。"""
        agent = _FakeAgent(text="")
        _install_agent(monkeypatch, agent)
        result = completion.complete(
            completion.CompletionRequest(language="json", prefix='{"a"')
        )
        assert result.ok is True
        assert result.text == ""


class TestSanitizeError:
    """验证错误信息脱敏与截断。"""

    def test_masks_api_keys(self) -> None:
        """验证 API key 被掩码。"""
        message = completion._sanitize_error(RuntimeError("bad key sk-abcdefghijklmnop"))
        assert "sk-abcdefghijklmnop" not in message
        assert "sk-***" in message

    def test_masks_bearer_tokens(self) -> None:
        """验证 Bearer token 被掩码。"""
        message = completion._sanitize_error(RuntimeError("401 Bearer abc.def.ghi"))
        assert "abc.def.ghi" not in message

    def test_masks_url_credentials(self) -> None:
        """验证 URL 内嵌凭据被掩码。"""
        message = completion._sanitize_error(RuntimeError("connect https://user:pass@host/x"))
        assert "user:pass" not in message

    def test_truncates_long_messages(self) -> None:
        """验证超长错误信息被截断到限定长度。"""
        message = completion._sanitize_error(RuntimeError("x" * 5000))
        assert len(message) <= 400
