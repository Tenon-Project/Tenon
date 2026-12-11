from __future__ import annotations

import pytest

from src.plugin_sdk.workload import ProbeResult


def test_probe_result_keeps_finish_time_optional_for_existing_runners() -> None:
    result = ProbeResult(
        handle_id="handle-1",
        state="running",
        exit_code=None,
        last_heartbeat=None,
    )

    assert result.finished_at is None


def test_probe_result_accepts_a_terminal_finish_time() -> None:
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
    with pytest.raises(ValueError, match="finished_at"):
        ProbeResult(
            handle_id="handle-1",
            state="completed",
            exit_code=0,
            last_heartbeat=None,
            finished_at=finished_at,  # type: ignore[arg-type]
        )
