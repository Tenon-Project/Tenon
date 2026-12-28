"""节点资产清单中加速器厂商字段的收敛测试。

覆盖范围：
- 海光 DCU 厂商元数据（vendor / accelerator_backend / architecture / SDK 等）能穿过校验。
- 旧版仅含 NVIDIA 三字段的清单保持兼容。
- 未知字段、超长值、错误类型一律拒绝整个清单。
"""
from __future__ import annotations

import pytest


def _gpu(**overrides: object) -> dict[str, object]:
    """构造最小合法加速器条目，按需覆盖字段。"""
    base: dict[str, object] = {
        "name": "NVIDIA H100 80GB HBM3",
        "memory_mib": 81559,
        "driver_version": "550.54.15",
    }
    base.update(overrides)
    return base


def _normalize(gpus: list[object]) -> dict[str, object] | None:
    """调用清单归一化函数校验给定加速器条目列表。"""
    from src.apps.node_manager.services.inventory import _normalize_inventory

    return _normalize_inventory({"gpus": gpus})


def test_legacy_three_field_gpu_entry_stays_valid() -> None:
    """旧版节点只上报三个字段，必须继续通过校验且不加额外键。"""
    result = _normalize([_gpu()])
    assert result is not None
    assert result["gpus"] == [_gpu()]


def test_hygon_dcu_metadata_is_preserved() -> None:
    """海光 DCU 的厂商元数据必须原样保留。"""
    entry = _gpu(
        name="Hygon DCU BW",
        memory_mib=65520,
        driver_version="6.3.31-V1.5.0a",
        vendor="Hygon",
        accelerator_backend="hip",
        architecture="BW",
        generation="BW",
        sdk_family="dtk",
        sdk_version="25.04",
        compute_capability="0x6320",
    )
    result = _normalize([entry])
    assert result is not None
    assert result["gpus"] == [entry]


def test_unknown_gpu_field_is_rejected() -> None:
    """未声明的加速器字段必须拒绝整份清单。"""
    assert _normalize([_gpu(unexpected="x")]) is None


def test_overlong_vendor_field_is_rejected() -> None:
    """厂商字段超长必须拒绝，避免下游存储被撑爆。"""
    assert _normalize([_gpu(vendor="v" * 65)]) is None


def test_non_string_vendor_field_is_rejected() -> None:
    """厂商字段必须为字符串，禁止隐式转换。"""
    assert _normalize([_gpu(vendor=123)]) is None


@pytest.mark.parametrize("field", [
    "vendor", "accelerator_backend", "architecture", "generation",
    "sdk_family", "sdk_version", "compute_capability",
])
def test_each_vendor_field_is_bounded(field: str) -> None:
    """每个厂商字段都受同一长度上限约束。"""
    assert _normalize([_gpu(**{field: "v" * 64})]) is not None
    assert _normalize([_gpu(**{field: "v" * 65})]) is None