"""宿主加速器清单契约测试：Node 产出与宿主白名单的对齐。

这里只验证宿主（Panel）自身两个通道的字段约定：

- 硬件清单通道（``node:inventory_collect``）的字段白名单必须覆盖节点实际
  产出的键，否则整份清单会被归一化拒绝并静默丢弃。
- MIG/加速器清单通道（``node:upload_mig_inventory``）的厂商元数据透传必须
  保留多厂商设备的语义字段。

下游调度插件对该事件的接受情况由插件自己的测试覆盖，公共测试不点名具体插件。
"""
from __future__ import annotations

import pytest

pytestmark = pytest.mark.unit


def _node_hardware_inventory_payload() -> dict[str, object]:
    """Node 硬件清单通道产出的精确形状。

    对应 Tenon-Node ``node_agent/services/inventory.py::_gpu_inventory``
    把采集器输出裁剪为宿主白名单字段后的结果。
    """
    return {
        "gpus": [{
            "name": "Hygon DCU BW",
            "memory_mib": 65520,
            "driver_version": "6.3.31-V1.5.0a",
            "vendor": "Hygon",
            "accelerator_backend": "hip",
            "architecture": "BW",
            "generation": "BW",
            "sdk_family": "dtk",
            "sdk_version": "1.24.0",
            "compute_capability": "0x6320",
        }],
        "mig_enabled": False,
    }


def test_panel_accepts_node_hardware_inventory_with_dcu_metadata() -> None:
    """硬件清单归一化必须原样保留厂商元数据。"""
    from src.apps.node_manager.services.inventory import _normalize_inventory

    source = _node_hardware_inventory_payload()
    assert _normalize_inventory(source) == source


def test_panel_gpu_fields_cover_node_hardware_output() -> None:
    """宿主允许的硬件清单字段必须是节点实际产出的超集。"""
    from src.apps.node_manager.services.inventory import GPU_INVENTORY_FIELDS

    produced = set(_node_hardware_inventory_payload()["gpus"][0])  # type: ignore[index]
    missing = produced - GPU_INVENTORY_FIELDS
    assert not missing, f"宿主白名单缺少字段: {sorted(missing)}"


def test_panel_rejects_unknown_hardware_gpu_field() -> None:
    """白名单之外的硬件字段仍必须让整份清单失效。"""
    from src.apps.node_manager.services.inventory import _normalize_inventory

    source = _node_hardware_inventory_payload()
    source["gpus"][0]["unexpected"] = "forbidden"  # type: ignore[index]
    assert _normalize_inventory(source) is None


def test_accelerator_channel_forwards_every_vendor_field_it_declares() -> None:
    """加速器清单通道声明的厂商字段必须全部被透传，不被裁掉。"""
    from src.apps.node_manager.node_client import mig_inventory

    declared = set(mig_inventory._GPU_OPTIONAL_TEXT_FIELDS)  # noqa: SLF001
    normalized = mig_inventory._normalize_inventory([{  # noqa: SLF001
        "gpu_uuid": "TCA24619050501",
        "name": "Hygon DCU BW",
        "memory_total_mib": 65520,
        "mig_mode": "",
        "slices": [],
        "vendor": "Hygon",
        "accelerator_backend": "hip",
        "architecture": "BW",
        "generation": "BW",
        "sdk_family": "dtk",
        "sdk_version": "1.24.0",
        "compute_capability": "0x6320",
        "driver_version": "6.3.31-V1.5.0a",
    }])

    assert declared <= set(normalized[0])
    assert normalized[0]["vendor"] == "Hygon"
    assert normalized[0]["accelerator_backend"] == "hip"


def test_accelerator_channel_rejects_overlong_vendor_field() -> None:
    """厂商字段超长必须在宿主边界拒绝，不得透传到下游。"""
    from src.apps.node_manager.node_client import mig_inventory

    with pytest.raises(ValueError):
        mig_inventory._normalize_inventory([{  # noqa: SLF001
            "gpu_uuid": "x",
            "name": "n",
            "memory_total_mib": 1,
            "mig_mode": "",
            "slices": [],
            "architecture": "x" * 65,
        }])