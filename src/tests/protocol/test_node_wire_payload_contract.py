"""验证标准遥测与基础信息结构解析器可处理合法数据。"""
from __future__ import annotations

from src.apps.node_manager.services.telemetry_schemas import (
    parse_node_refresh_info_payload,
    parse_telemetry_payload,
)


def test_node_refresh_schema_accepts_expected_payload() -> None:
    """验证节点基础信息结构解析器可接受字段完整的合法上报数据。"""
    payload, errors = parse_node_refresh_info_payload({
        "system": "Linux",
        "system_release": "6.12",
        "system_build_version": "build-1",
        "hostname": "node-wire",
        "boot_time": "2025-01-15T14:30:00+00:00",
        "cpu": {"architecture": "x86_64", "processor": 8, "core": 4},
        "memory_total": 4096,
        "disks": [],
    })
    assert errors == []
    assert payload is not None
    assert payload.hostname == "node-wire"


def test_telemetry_schema_accepts_expected_payload() -> None:
    """验证标准遥测结构解析器可接受覆盖各族指标的合法数据。"""
    payload, errors = parse_telemetry_payload({
        "cpu": {"usage": 15.0, "core_usage": [10.0, 20.0]},
        "memory": {"total": 4096, "used": 2048},
        "swap": {"total": 1024, "used": 256},
        "disk": {"partition_list": [], "io": {"read_bytes": 1, "write_bytes": 2}},
        "network": {"io": {"eth0": {"bytes_sent": 3, "bytes_recv": 4}}},
        "loadavg": [1.0, 0.8, 0.5],
    })
    assert errors == []
    assert payload is not None
