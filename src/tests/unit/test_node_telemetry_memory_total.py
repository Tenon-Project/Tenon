from types import SimpleNamespace

from src.apps.node_manager.node_client.telemetry import (
    resolve_memory_total_for_usage,
    safe_calculate_percentage,
)


def test_resolve_memory_total_uses_payload_when_base_info_is_empty():
    base_info = SimpleNamespace(memory_total=None)

    memory_total = resolve_memory_total_for_usage(base_info, {"total": 1024, "used": 256})

    assert memory_total == 1024
    assert base_info.memory_total == 1024
    assert safe_calculate_percentage(256, memory_total) == 25.0


def test_safe_calculate_percentage_returns_zero_for_missing_total():
    assert safe_calculate_percentage(256, None) == 0
    assert safe_calculate_percentage(256, 0) == 0
