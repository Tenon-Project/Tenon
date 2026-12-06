"""GPU 健康链路的跨仓端到端契约测试。

单侧测试无法发现跨层漂移：Node 采集器的真实输出、Panel 的闭集校验与
下发帧结构三者各自自洽，串起来却可能整条链路静默无数据。本文件把三段
串成一条断言链。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_NODE_ROOT = Path(__file__).resolve().parents[3] / "node"
if str(_NODE_ROOT) not in sys.path:
    sys.path.insert(0, str(_NODE_ROOT))


def _exit_on_missing_node_repo():
    """Node 仓库不存在时跳过，保持本仓可独立测试。"""
    if not (_NODE_ROOT / "node_agent" / "services" / "gpu_health.py").exists():
        pytest.skip("Tenon-Node 仓库不可用")


_IDENTITY = (
    "0, GPU-aaa11111-2222-3333-4444-555566667777, NVIDIA H100 80GB HBM3, 00000000:17:00.0, 1650000000001, 550.54.15\n"
    "1, GPU-bbb11111-2222-3333-4444-555566667777, NVIDIA H100 80GB HBM3, 00000000:3B:00.0, 1650000000002, 550.54.15"
)
# SXM 卡没有风扇：fan.speed 恒为 [N/A]，这是数据中心最常见的形态。
_THERMAL = (
    "0, 45, 120.50, 700.00, 1980, 2619, 1980, 2619, P0, [N/A], 87, 81559, 12000\n"
    "1, 52, 310.75, 700.00, 1965, 2619, 1980, 2619, P0, [N/A], 92, 81559, 64000"
)
_ECC = "0, Enabled, 0, 0, 3, 0\n1, Enabled, 2, 1, 17, 4"
_REMAPPED = "0, No, No, 0\n1, Yes, No, 2"
_THROTTLE = "0, Not Active, Not Active, Not Active, Not Active, Not Active, Not Active\n1, Not Active, Not Active, Not Active, Active, Not Active, Not Active"
# 驱动 535+ 的 topo 输出含 "GPU NUMA ID" 列，不能被当成第三块卡。
_TOPO = (
    "\tGPU0\tGPU1\tGPU NUMA ID\tNIC0\n"
    "GPU0\t X \tNV12\t0\tNODE\n"
    "GPU1\tNV12\t X \t1\tNODE\n"
    "NIC0\tNODE\tNODE\t\t X \n"
    "\nLegend:\n\n  X    = Self\n  NV#  = Connection traversing a bonded set of # NVLinks"
)
_NVLINK = (
    "GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-aaa11111-2222-3333-4444-555566667777)\n"
    "\t Link 0: 26.562 GB/s\n"
    "GPU 1: NVIDIA H100 80GB HBM3 (UUID: GPU-bbb11111-2222-3333-4444-555566667777)\n"
    "\t Link 0: 26.562 GB/s\n"
)


def _node_report() -> dict[str, object]:
    """用 Node 真实采集器（注入固定输出）产出一份报告。"""
    _exit_on_missing_node_repo()
    from node_agent.services.gpu_health import collect_gpu_health

    responses = {
        "pci.bus_id": _IDENTITY,
        "temperature.gpu": _THERMAL,
        "ecc.mode.current": _ECC,
        "retired_pages.pending": _REMAPPED,
        "clocks_throttle_reasons.gpu_idle": _THROTTLE,
        "nvlink --status": _NVLINK,
        "topo -m": _TOPO,
    }

    def runner(argv):
        joined = " ".join(argv)
        for key, output in responses.items():
            if key in joined:
                return output
        return ""

    return collect_gpu_health(runner=runner, resolver=lambda _name: "/usr/bin/nvidia-smi")


def test_node_report_is_accepted_by_panel_normalizer() -> None:
    """Node 采集器的真实输出必须能通过 Panel 的闭集校验。

    回归保护：Panel 曾把 ``null`` 视为非法值，而 SXM 卡的 fan.speed 恒为
    ``[N/A]``，导致所有数据中心 GPU 的报告被整份丢弃。
    """
    from src.apps.node_manager.services.gpu_health import _normalize_report

    report = _node_report()

    normalized, reason = _normalize_report(report)
    assert normalized is not None, f"Panel 拒绝了 Node 报告: {reason}"
    assert normalized["supported"] is True
    assert len(normalized["devices"]) == 2
    # 风扇字段缺失而不是 null 或被当成 0。
    assert "fan_percent" not in normalized["devices"][0]


def test_node_topology_survives_numa_column_and_panel_validation() -> None:
    """带 GPU NUMA ID 列的拓扑必须解析为方阵并通过 Panel 维度校验。"""
    from src.apps.node_manager.services.gpu_health import _normalize_report

    report = _node_report()
    topology = report["topology"]
    assert topology is not None
    assert topology["labels"] == ["GPU0", "GPU1"], "NUMA 列被误当成 GPU"
    assert len(topology["matrix"]) == len(topology["labels"])
    normalized, reason = _normalize_report(report)
    assert normalized is not None, reason


def test_node_ecc_and_nvlink_reach_panel_health_derivation() -> None:
    """Node 上报的 ECC 与 NVLink 必须驱动 Panel 的 health 派生。"""
    _exit_on_missing_node_repo()
    from src.apps.node_manager.services.gpu_health import (
        LEVEL_CRITICAL,
        _normalize_report,
        derive_device_health,
    )

    normalized, reason = _normalize_report(_node_report())
    assert normalized is not None, reason
    second = normalized["devices"][1]
    # 第二块卡 ECC 不可纠正=1 且 hw_thermal_slowdown 生效。
    health = derive_device_health(second, None)
    assert health["level"] == LEVEL_CRITICAL


def _build_node_frame(payload_key: str, request_id: str) -> dict:
    """完整复现服务端到节点的装帧过程，返回节点实际收到的 data。

    链路：NodeChannelMessage → _channel_message_to_event → runtime.send_message
    按 payload_key 取值 → AsyncConsumer.send_action 包成 {"action", "data"}。
    """
    from src.apps.core.contracts.node_commands import NodeChannelMessage
    from src.apps.core.realtime.node_command_bus import NodeCommandBus

    message = NodeChannelMessage(
        node_uuid="node-uuid",
        event_type="send.message",
        action="node:gpu_health_collect",
        payload={"request_id": request_id},
        payload_key=payload_key,
        request_id=request_id,
    )
    event = NodeCommandBus()._channel_message_to_event(message)

    # runtime.send_message 的取值逻辑
    payload = event.get("data", event.get("payload"))
    if payload_key == "inline":
        if payload is None:
            reserved = {
                "type", "action", "payload_key", "payload", "data",
                "sender", "response_cache_key", "request_user_id",
            }
            payload = {key: value for key, value in event.items() if key not in reserved}
        frame_data = payload
    else:
        frame_data = {payload_key: payload}
    return {"action": event["action"], "data": frame_data}


def test_collect_frame_passes_flat_request_id_to_node_parser() -> None:
    """Panel 下发的帧必须让 Node 解析器收到扁平的 request_id。

    回归保护：``payload`` 与 ``data`` 都会让 runtime 再包一层，Node 收到
    ``{"payload": {...}}`` 而解析器只接受 ``{request_id}``，整条链路静默失败。
    """
    _exit_on_missing_node_repo()
    from node_agent.protocol.parsers import parse_gpu_health_collect

    request_id = "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0"
    frame = _build_node_frame("inline", request_id)

    # Node 侧只取帧的 data 字段作为 handler payload。
    parsed = parse_gpu_health_collect(frame["data"])
    assert parsed.request_id == request_id


@pytest.mark.parametrize("payload_key", ["payload", "data"])
def test_wrapping_payload_keys_are_rejected_by_node_parser(payload_key: str) -> None:
    """非 inline 模式会被节点拒绝，锁死这条易踩的装帧陷阱。"""
    _exit_on_missing_node_repo()
    from node_agent.protocol.parsers import parse_gpu_health_collect

    frame = _build_node_frame(payload_key, "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0")
    with pytest.raises(ValueError):
        parse_gpu_health_collect(frame["data"])


def test_service_uses_inline_payload_key_for_gpu_collection() -> None:
    """服务层必须使用 inline，否则重新引入装帧漂移。"""
    from src.apps.node_manager.services import gpu_health as service

    source = Path(service.__file__).read_text(encoding="utf-8")
    assert 'action="node:gpu_health_collect"' in source
    for block in source.split('action="node:gpu_health_collect"')[1:]:
        assert 'payload_key="inline"' in block.split("))")[0]