"""shell 命令规则评估器与 AI 评分映射测试。"""
from __future__ import annotations

import re

import pytest

from src.apps.core.guard.contracts import GuardKindSpec, Risk
from src.apps.core.guard.shell import assessor as shell_assessor
from src.apps.core.guard.shell.ai_assessor import AIAssessor, AIResult


def _kind() -> GuardKindSpec:
    """构造测试类型。"""
    return GuardKindSpec(
        id="test.shell",
        owner="test",
        label_key="test",
        payload_schema=dict,
        base_risk=Risk.NONE,
        scope_kind="system",
        assessors=("shell.command",),
        grant_match_fields=(),
    )


@pytest.fixture
def no_custom(monkeypatch: pytest.MonkeyPatch) -> None:
    """默认不读取数据库自定义规则。"""
    monkeypatch.setattr(shell_assessor, "_custom_patterns", lambda: ())


def test_shell_from_payload_prefers_known_fields() -> None:
    """按 shell/command/cmd 顺序提取非空命令。"""
    assert shell_assessor.shell_from_payload({"shell": "ls"}) == "ls"
    assert shell_assessor.shell_from_payload({"command": "pwd"}) == "pwd"
    assert shell_assessor.shell_from_payload({"cmd": "id"}) == "id"
    assert shell_assessor.shell_from_payload({"shell": "  "}) == ""
    assert shell_assessor.shell_from_payload({}) == ""


def test_assess_shell_ignores_empty_command(no_custom) -> None:
    """没有命令文本时不产生发现。"""
    assert shell_assessor.assess_shell(_kind(), {}) is None


def test_assess_shell_ignores_off_mode(monkeypatch, no_custom) -> None:
    """评估器关闭时即使命中规则也不产生发现。"""
    monkeypatch.setattr(shell_assessor, "get_shell_mode", lambda: "off")

    assert shell_assessor.assess_shell(_kind(), {"shell": "rm -rf /"}) is None


def test_assess_shell_returns_none_when_no_pattern_matches(monkeypatch, no_custom) -> None:
    """普通命令不产生风险发现。"""
    monkeypatch.setattr(shell_assessor, "get_shell_mode", lambda: "block")

    assert shell_assessor.assess_shell(_kind(), {"shell": "echo hello"}) is None


def test_assess_shell_warn_mode_caps_risk(monkeypatch, no_custom) -> None:
    """warn 模式把高危规则降为 LOW。"""
    monkeypatch.setattr(shell_assessor, "get_shell_mode", lambda: "warn")

    finding = shell_assessor.assess_shell(_kind(), {"shell": "shutdown -h now"})

    assert finding is not None
    assert finding.risk is Risk.LOW
    assert finding.metadata["mode"] == "warn"


def test_assess_shell_custom_patterns_add_category(monkeypatch) -> None:
    """自定义规则命中时归入自定义分类。"""
    monkeypatch.setattr(shell_assessor, "get_shell_mode", lambda: "block")
    monkeypatch.setattr(
        shell_assessor,
        "_custom_patterns",
        lambda: ((re.compile(r"deploy-prod"), Risk.HIGH),),
    )

    finding = shell_assessor.assess_shell(_kind(), {"shell": "deploy-prod"})

    assert finding is not None
    assert finding.risk is Risk.HIGH
    assert "自定义规则" in finding.categories


def test_custom_patterns_reads_settings_and_skips_invalid(monkeypatch) -> None:
    """合法自定义规则被编译，非法正则被忽略。"""
    monkeypatch.setattr(
        shell_assessor,
        "get_settings_values",
        lambda keys: {
            "terminal_audit.disable_command_list": "drop-database",
            "terminal_audit.danger_command_list": "[invalid",
            "terminal_audit.warn_command_list": "\n  slow-query  \n",
        },
    )

    patterns = shell_assessor._custom_patterns()

    assert [item[1] for item in patterns] == [Risk.CRITICAL, Risk.LOW]
    assert patterns[0][0].search("drop-database")
    assert patterns[1][0].search("slow-query")


def test_custom_patterns_returns_empty_on_settings_failure(monkeypatch) -> None:
    """读取设置失败时退回内置规则。"""

    def _raise(keys):
        """模拟设置读取服务故障。"""
        raise RuntimeError("settings down")

    monkeypatch.setattr(shell_assessor, "get_settings_values", _raise)

    assert shell_assessor._custom_patterns() == ()


class _FakeAssessor:
    """固定分值的 AI 评估器。"""

    threshold = 0.6

    def __init__(self, result: AIResult) -> None:
        """保存预设的评估结果。"""
        self.result = result

    def assess(self, command: str) -> AIResult:
        """直接返回预设结果，不发起真实调用。"""
        return self.result


def test_assess_ai_maps_scores(monkeypatch: pytest.MonkeyPatch) -> None:
    """评分按阈值映射到风险等级。"""
    cases = (
        (0.9, Risk.CRITICAL),
        (0.7, Risk.HIGH),
        (0.5, Risk.MEDIUM),
        (0.1, Risk.LOW),
        (0.0, Risk.NONE),
    )
    for score, expected in cases:
        fake = _FakeAssessor(AIResult(risk_score=score, provider="fake"))
        monkeypatch.setattr(
            AIAssessor, "from_guard_settings", staticmethod(lambda fake=fake: fake)
        )
        risk, categories, explanation = shell_assessor._assess_ai("echo hello")
        assert risk is expected
        assert categories == []
        assert explanation == ""


def test_assess_ai_returns_none_without_assessor(monkeypatch) -> None:
    """未配置 AI 评估器时返回无结论。"""
    monkeypatch.setattr(
        AIAssessor, "from_guard_settings", staticmethod(lambda: None)
    )

    assert shell_assessor._assess_ai("echo hello") == (Risk.NONE, [], "")


def test_assess_ai_swallows_provider_errors(monkeypatch) -> None:
    """提供者异常与错误结果都按无结论处理。"""
    monkeypatch.setattr(
        AIAssessor,
        "from_guard_settings",
        staticmethod(lambda: _FakeAssessor(AIResult(error="boom"))),
    )

    assert shell_assessor._assess_ai("echo hello") == (Risk.NONE, [], "")

    class _Raising(_FakeAssessor):
        """评估时抛异常的提供者，用于验证故障吞没。"""

        def assess(self, command: str) -> AIResult:
            """抛出异常，模拟提供者故障。"""
            raise RuntimeError("llm down")

    monkeypatch.setattr(
        AIAssessor, "from_guard_settings", staticmethod(lambda: _Raising(AIResult()))
    )

    assert shell_assessor._assess_ai("echo hello") == (Risk.NONE, [], "")


def test_assess_shell_appends_ai_explanation(monkeypatch, no_custom) -> None:
    """规则命中且 AI 有说明时合并进解释。"""
    monkeypatch.setattr(shell_assessor, "get_shell_mode", lambda: "ai")
    monkeypatch.setattr(
        shell_assessor,
        "_assess_ai",
        lambda shell: (Risk.LOW, ["remote"], "远程执行风险"),
    )

    finding = shell_assessor.assess_shell(_kind(), {"shell": "rm -rf /"})

    assert finding is not None
    assert finding.risk is Risk.CRITICAL
    assert "LLM：远程执行风险" in finding.explanation
