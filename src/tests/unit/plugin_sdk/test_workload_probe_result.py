"""验证插件 SDK 负载探测结果 ProbeResult 的字段约束。"""

from __future__ import annotations

import pytest

from src.plugin_sdk.workload import ProbeResult


def test_probe_result_keeps_finish_time_optional_for_existing_runners() -> None:
    """验证既有 Runner 不传完成时间时 finished_at 保持为 None。"""
    result = ProbeResult(
        handle_id="handle-1",
        state="running",
        exit_code=None,
        last_heartbeat=None,
    )

    assert result.finished_at is None


def test_probe_result_accepts_a_terminal_finish_time() -> None:
    """验证终态结果可携带合法的完成时间戳。"""
    result = ProbeResult(
        handle_id="handle-1",
        state="completed",
        exit_code=0,
        last_heartbeat=None,
        finished_at=1_700_000_010,
    )

    assert result.finished_at == 1_700_000_010


@pytest.mark.parametrize("finished_at", (True, -1, 1.5, "1700000010"))
def test_probe_result_rejects_invalid_finish_time(finished_at: object) -> None:
    """验证布尔、负数、浮点与字符串等非法完成时间被拒绝。"""
    with pytest.raises(ValueError, match="finished_at"):
        ProbeResult(
            handle_id="handle-1",
            state="completed",
            exit_code=0,
            last_heartbeat=None,
            finished_at=finished_at,  # type: ignore[arg-type]
        )
