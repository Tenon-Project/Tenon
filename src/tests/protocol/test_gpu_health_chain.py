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
        """替身命令执行器：按 argv 关键字匹配预置输出。"""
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


def test_collect_frame_passes_flat_request_id_to_node_parser() -> None:
    """DiagnosticsRpcClient.collect_gpu_health 构造的请求字段可被 Node 解析器接受。"""
    _exit_on_missing_node_repo()
    from unittest.mock import patch
    from node_agent.protocol.parsers import parse_gpu_health_collect
    from src.apps.node_manager.rpc.diagnostics import DiagnosticsRpcClient
    from src.gen.tenon_proto.tenon.node.v1 import diagnostics_pb2

    request_id = "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0"
    captured: dict[str, object] = {}

    def _fake_unary(self, node_uuid, full_method, req, resp_cls, **kwargs):
        """替身 RPC 调用：捕获请求并返回成功响应。"""
        captured["req"] = req
        return diagnostics_pb2.CollectGpuHealthResponse(request_id=req.request_id, ok=True)

    with patch.object(DiagnosticsRpcClient, "_unary_sync", _fake_unary):
        DiagnosticsRpcClient().collect_gpu_health("node-uuid", request_id=request_id)

    parsed = parse_gpu_health_collect({"request_id": captured["req"].request_id})
    assert parsed.request_id == request_id


def test_wrapping_payload_keys_are_rejected_by_node_parser() -> None:
    """非扁平包装字段仍会被节点解析器拒绝。"""
    _exit_on_missing_node_repo()
    from node_agent.protocol.parsers import parse_gpu_health_collect

    for wrapper in ("payload", "data"):
        with pytest.raises(ValueError):
            parse_gpu_health_collect({wrapper: {"request_id": "5e51c5ea-98d4-4c6a-bf98-a9d33a5b81a0"}})


def test_service_uses_typed_diagnostics_rpc_for_gpu_collection() -> None:
    """服务层必须通过 default_diagnostics_rpc.collect_gpu_health 下发。"""
    from src.apps.node_manager.services import gpu_health as service

    source = Path(service.__file__).read_text(encoding="utf-8")
    assert "default_diagnostics_rpc.collect_gpu_health" in source