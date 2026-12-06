"""节点列表加速器使用率聚合的收敛测试。

覆盖范围：
- 空载设备真实上报 0% 时，聚合结果必须是 0.0 而不是「未采集」。
- 未上报 usage 的设备（如非 root 读不到 debugfs 的 NPU）不得被当成 0%。
- 部分设备上报、部分未上报时，只对已上报设备求平均。
- 无加速器与非法输入返回空集合语义。
"""
from __future__ import annotations

import pytest

from src.apps.node_manager.api.node_manager import _usage_accelerators


def test_idle_device_reporting_zero_is_a_real_reading() -> None:
    """真实空载 0% 必须保留为 0.0，不能与「未采集」混淆。"""
    count, usage = _usage_accelerators({"accelerators": [{"uuid": "gpu-0", "usage": 0}]})
    assert count == 1
    assert usage == 0.0


def test_device_without_usage_is_counted_but_yields_no_average() -> None:
    """设备在但没上报使用率时，只统计数量，平均值为 None。"""
    count, usage = _usage_accelerators({"accelerators": [{"uuid": "rockchip-npu-rk3566-0"}]})
    assert count == 1
    assert usage is None


def test_mixed_reporting_averages_only_measured_devices() -> None:
    """部分设备未上报时，平均值只按已上报设备计算，避免被 0 拉低。"""
    count, usage = _usage_accelerators({"accelerators": [
        {"uuid": "gpu-0", "usage": 40},
        {"uuid": "rockchip-npu-rk3566-0"},
        {"uuid": "gpu-1", "usage": 60},
    ]})
    assert count == 3
    assert usage == 50.0


def test_bool_usage_is_not_treated_as_a_measurement() -> None:
    """bool 是 int 子类，但不能当成有效使用率。"""
    count, usage = _usage_accelerators({"accelerators": [{"uuid": "gpu-0", "usage": True}]})
    assert count == 1
    assert usage is None


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_usage_is_not_a_measurement(value: float) -> None:
    """非有限值不能进入平均值，否则接口会输出 "nan%" 这类文案。"""
    count, usage = _usage_accelerators({"accelerators": [{"uuid": "gpu-0", "usage": value}]})
    assert count == 1
    assert usage is None


@pytest.mark.parametrize("usage", [
    {},
    {"accelerators": []},
    {"accelerators": None},
    {"accelerators": "not-a-list"},
])
def test_missing_or_invalid_accelerators_yield_no_devices(usage: dict) -> None:
    """无加速器数据时数量与平均值都必须为空语义。"""
    assert _usage_accelerators(usage) == (0, None)


def test_non_dict_entries_are_ignored() -> None:
    """数组里的非对象元素不计入设备数。"""
    count, usage = _usage_accelerators({"accelerators": ["gpu", None, {"usage": 100}]})
    assert count == 1
    assert usage == 100.0
