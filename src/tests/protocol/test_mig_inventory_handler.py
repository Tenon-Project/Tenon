"""节点加速器清单持久化与转发边界测试（经 mig_inventory + gateway_presence_handlers）。"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.node_manager.services.mig_inventory import normalize_mig_inventory
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_inventory_reported

pytestmark = pytest.mark.unit


def _payload(node_uuid: str) -> dict[str, object]:
    """构造一份启用 MIG 切分的 NVIDIA 加速器清单上报载荷。"""
    return {
        "node_uuid": node_uuid,
        "gpus": [{
            "gpu_uuid": "GPU-parent-0",
            "gpu_index": 0,
            "name": "NVIDIA A100-SXM4-80GB",
            "mig_mode": "enabled",
            "memory_total_mib": 81920,
            "slices": [{
                "slice_uuid": "MIG-GPU-parent-0/1/0",
                "parent_gpu_uuid": "GPU-parent-0",
                "gpu_index": 0,
                "gi_id": 1,
                "ci_id": 0,
                "profile": "1g.10gb",
                "memory_size_mib": 10240,
                "compute_slices": 1,
            }],
        }],
    }


def _hygon_payload(node_uuid: str) -> dict[str, object]:
    """构造一份带多厂商语义字段的国产 DCU 加速器清单上报载荷。"""
    return {
        "node_uuid": node_uuid,
        "gpus": [{
            "gpu_uuid": "TCA24619050501",
            "gpu_index": 0,
            "name": "Hygon DCU BW",
            "mig_mode": "",
            "memory_total_mib": 65520,
            "slices": [],
            "vendor": "Hygon",
            "accelerator_backend": "hip",
            "architecture": "BW",
            "generation": "BW",
            "sdk_family": "dtk",
            "sdk_version": "25.04",
            "compute_capability": "0x6320",
            "driver_version": "6.3.31-V1.5.0a",
        }],
    }


def test_upload_inventory_only_enqueues_generic_host_event() -> None:
    """验证清单上报只入队中性宿主任务，且载荷被裁剪为契约字段。"""
    captured: dict[str, object] = {}

    def enqueue(**kwargs: object) -> str:
        """捕获入队参数并返回固定任务 id。"""
        captured.update(kwargs)
        return "task-1"

    with patch("src.apps.workers.task_queue.TaskQueue.enqueue", enqueue):
        handle_node_inventory_reported("node-1", {"mig_inventory": _payload("node-1"), "_gateway_stream_id":"100-0", "_gateway_stream_gateway_id":"gw"})

    assert captured["task_type"] == "node.accelerator_inventory.publish"
    assert captured["payload"] == {
        "node_uuid": "node-1",
        "stream_id": "100-0",
        "stream_gateway_id": "gw",
        "accelerators": [{
            "gpu_uuid": "GPU-parent-0",
            "name": "NVIDIA A100-SXM4-80GB",
            "memory_total_mib": 81920,
            "mig_mode": "enabled",
            "slices": [{
                "slice_uuid": "MIG-GPU-parent-0/1/0",
                "profile": "1g.10gb",
                "memory_size_mib": 10240,
            }],
        }],
    }


def test_upload_inventory_rejects_unknown_accelerator_fields() -> None:
    """验证白名单外的加速器字段会导致归一化失败。"""
    payload = _payload("node-2")
    payload["gpus"][0]["unexpected"] = "forbidden"  # type: ignore[index]
    with pytest.raises(ValueError, match="未知字段"):
        normalize_mig_inventory(payload["gpus"])  # type: ignore[arg-type]


def test_upload_inventory_forwards_vendor_metadata_for_non_nvidia_devices() -> None:
    """验证非 NVIDIA 设备的厂商元数据被完整透传到宿主任务载荷。"""
    captured: dict[str, object] = {}

    def enqueue(**kwargs: object) -> str:
        """捕获入队参数并返回固定任务 id。"""
        captured.update(kwargs)
        return "task-2"

    with patch("src.apps.workers.task_queue.TaskQueue.enqueue", enqueue):
        handle_node_inventory_reported("node-dcu", {"mig_inventory": _hygon_payload("node-dcu"), "_gateway_stream_id":"100-0", "_gateway_stream_gateway_id":"gw"})

    accelerator = captured["payload"]["accelerators"][0]  # type: ignore[index]
    assert accelerator["vendor"] == "Hygon"
    assert accelerator["accelerator_backend"] == "hip"
    assert accelerator["architecture"] == "BW"
    assert accelerator["sdk_family"] == "dtk"
    assert accelerator["compute_capability"] == "0x6320"


def test_upload_inventory_omits_vendor_fields_when_absent() -> None:
    """验证未声明厂商信息时归一化结果不注入空的厂商字段。"""
    accelerators = normalize_mig_inventory(_payload("node-1")["gpus"])  # type: ignore[arg-type]
    assert "vendor" not in accelerators[0]
    assert "accelerator_backend" not in accelerators[0]


def test_upload_inventory_rejects_non_string_vendor_metadata() -> None:
    """验证厂商元数据为非字符串类型时被拒绝。"""
    payload = _hygon_payload("node-dcu")
    payload["gpus"][0]["vendor"] = 42  # type: ignore[index]
    with pytest.raises(ValueError, match="vendor"):
        normalize_mig_inventory(payload["gpus"])  # type: ignore[arg-type]


def test_upload_inventory_rejects_overlong_vendor_metadata() -> None:
    """验证厂商元数据超长时被拒绝，避免污染下游存储。"""
    payload = _hygon_payload("node-dcu")
    payload["gpus"][0]["architecture"] = "x" * 65  # type: ignore[index]
    with pytest.raises(ValueError, match="architecture"):
        normalize_mig_inventory(payload["gpus"])  # type: ignore[arg-type]
