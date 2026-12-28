"""遥测降级入库及节点内存总和辅助函数单测。"""
from __future__ import annotations

from src.apps.node_manager.services.telemetry_ingest import (
    TelemetryIngestService,
)
from src.apps.node_manager.workers.telemetry_fallback import _fval, _ival, _opt_fval, _opt_ival


def test_fallback_numeric_coercion_handles_missing_values():
    """验证降级入库的数值强转辅助函数正确处理缺失与非法值。"""
    assert _ival(None) == 0
    assert _ival("1024") == 1024
    assert _ival("bad", default=5) == 5
    assert _opt_ival(None) is None
    assert _fval(None) == 0.0
    assert _fval("25.5") == 25.5
    assert _opt_fval("bad") is None
    assert TelemetryIngestService is not None
