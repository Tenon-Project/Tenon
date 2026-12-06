"""API 调用计数中间件的热路径降级日志节流器契约测试。"""
from __future__ import annotations

import pytest

import src.middleware.APICallCounterMiddleware as mod


@pytest.fixture(autouse=True)
def _reset_state():
    """每个测试前清空调度状态。"""
    mod.degraded_reset_state()
    yield
    mod.degraded_reset_state()


def test_first_failure_warns_and_repeats_are_suppressed() -> None:
    """首条失败打 WARNING，窗口内后续失败静默（返回 False）。"""
    assert mod.degraded_note_failure("redis-caching", ValueError("boom")) is True
    assert mod.degraded_note_failure("redis-caching", ValueError("boom2")) is False


def test_different_components_are_independent() -> None:
    """不同组件独立计数，互不静默。"""
    assert mod.degraded_note_failure("redis-caching", ValueError("a")) is True
    assert mod.degraded_note_failure("tdengine-writer", ValueError("b")) is True


def test_recovery_reports_degraded_then_quiet_after_recovery() -> None:
    """恢复只在从降级态回到健康时返回 True；健康态调用恒 False。"""
    assert mod.degraded_note_recovery("redis-caching") is False
    assert mod.degraded_note_failure("redis-caching", ValueError("x")) is True
    assert mod.degraded_note_recovery("redis-caching") is True
    # 恢复后再次失败应重新打首条 WARNING
    assert mod.degraded_note_failure("redis-caching", ValueError("y")) is True
    assert mod.degraded_note_recovery("redis-caching") is True


def test_rewrite_after_window(monkeypatch: pytest.MonkeyPatch) -> None:
    """超过补发窗口后再次失败重新打 WARNING。"""
    now = 1_000_000.0
    monkeypatch.setattr(mod.time, "time", lambda: now)
    assert mod.degraded_note_failure("redis-caching", ValueError("first")) is True
    assert mod.degraded_note_failure("redis-caching", ValueError("second")) is False
    monkeypatch.setattr(mod.time, "time", lambda: now + mod._DEGRADED_REWARN_SECONDS + 1)
    assert mod.degraded_note_failure("redis-caching", ValueError("third")) is True


def test_summary_truncation_and_type_name() -> None:
    """失败摘要截断 200 字符且含异常类型名，避免超长/凭证回声。"""
    long_msg = "泄" * 500
    summary = mod._summary_of(ValueError(long_msg))
    assert len(summary) <= 200 + len("ValueError: ")
    assert summary.startswith("ValueError:")
    assert mod._summary_of(Exception()).startswith("Exception:")


def test_state_is_bounded() -> None:
    """组件键有界：超过上限时 LRU 淘汰，不无界膨胀。"""
    for i in range(mod._DEGRADED_STATE_MAX_COMPONENTS + 200):
        assert mod.degraded_note_failure(f"component-{i}", ValueError("x")) is True
    state = mod._degraded_log_state
    assert len(state._rewarn_at) <= mod._DEGRADED_STATE_MAX_COMPONENTS
    assert len(state._degraded) <= mod._DEGRADED_STATE_MAX_COMPONENTS
