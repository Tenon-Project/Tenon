"""GPU 健康服务测试：闭集校验、健康等级派生与告警状态机。

重点覆盖容易被误判的语义边界：

* 驱动上报 ``[N/A]`` 表示“不支持 ECC”，与“零个错误”完全相反。
* ECC 绝对计数在长跑卡上天然很高，只有相对上一份快照的增长才代表新错误。
* 事件关闭不得依赖“是否已通知”，否则无节点组的节点事件永远无法关闭。
"""
from __future__ import annotations

import pytest

from src.apps.node_manager.services.gpu_health import (
    LEVEL_CRITICAL,
    LEVEL_OK,
    LEVEL_UNKNOWN,
    LEVEL_WARNING,
    REASON_ECC_CORRECTED_INCREASED,
    REASON_ECC_UNCORRECTED,
    REASON_NVLINK_DOWN,
    REASON_POWER_NEAR_LIMIT,
    REASON_RETIRED_PAGES,
    REASON_TEMPERATURE_HIGH,
    REASON_THROTTLE_ACTIVE,
    _normalize_report,
    derive_device_health,
)


def _normalize(payload: object) -> dict[str, object] | None:
    """断言型的校验封装：拒绝时必须给出原因，供用例直接断言报告。"""
    report, reason = _normalize_report(payload)
    if report is None:
        assert reason, "拒绝必须附带字段级原因"
        return None
    return report


def _device(**overrides: object) -> dict[str, object]:
    """构造一块健康 H100 的最小条目。"""
    base: dict[str, object] = {
        "gpu_index": 0,
        "gpu_uuid": "GPU-aaa",
        "name": "NVIDIA H100 80GB HBM3",
        "driver_version": "550.54.15",
        "ecc_mode": "enabled",
        "ecc": {
            "corrected_volatile": 0,
            "uncorrected_volatile": 0,
            "corrected_aggregate": 0,
            "uncorrected_aggregate": 0,
        },
        "temperature_c": 45,
        "power_w": 120.5,
        "power_limit_w": 700,
        "nvlink": {"supported": True, "links": [{"link_id": 0, "state": "active", "speed_gbps": 26.562}]},
        "throttle_reasons": [],
    }
    base.update(overrides)
    return base


def _report(**overrides: object) -> dict[str, object]:
    """构造一份完整报告。"""
    base: dict[str, object] = {
        "supported": True,
        "source": "nvidia-smi",
        "driver_version": "550.54.15",
        "devices": [_device()],
        "topology": {
            "labels": ["GPU0", "GPU1"],
            "matrix": [["X", "NV12"], ["NV12", "X"]],
            "links": [{"source": 0, "target": 1, "kind": "NV12", "link_count": 12}],
            "nic_links": [{"gpu": 0, "nic": "NIC0", "kind": "NODE"}],
        },
    }
    base.update(overrides)
    return base


class TestNormalization:
    """闭集校验必须拒绝整份报告而不是部分降级。"""

    def test_valid_report_round_trips(self) -> None:
        """合规报告必须原样通过。"""
        result = _normalize(_report())
        assert result["supported"] is True
        assert len(result["devices"]) == 1

    def test_unknown_top_level_field_rejects_whole_report(self) -> None:
        """未声明的顶层字段必须拒绝整份报告。"""
        payload = _report()
        payload["unexpected"] = "x"
        assert _normalize(payload) is None

    def test_unknown_device_field_rejects_whole_report(self) -> None:
        """未声明的设备字段必须拒绝整份报告。"""
        payload = _report(devices=[_device(unexpected="x")])
        assert _normalize(payload) is None

    def test_unsupported_report_must_not_carry_devices(self) -> None:
        """声明不支持采集时却带设备条目属自相矛盾，必须拒绝。"""
        payload = _report(supported=False, devices=[_device()], topology=None)
        assert _normalize(payload) is None

    def test_unsupported_report_without_devices_is_valid(self) -> None:
        """无 NVIDIA 驱动的节点只上报 supported=False。"""
        payload = _report(supported=False, devices=[], topology=None)
        result = _normalize(payload)
        assert result["supported"] is False

    def test_bool_masquerading_as_int_is_rejected(self) -> None:
        """布尔值不得当作整数通过校验。"""
        payload = _report(devices=[_device(gpu_index=True)])
        assert _normalize(payload) is None

    def test_negative_counter_is_rejected(self) -> None:
        """错误计数器不得为负。"""
        payload = _report(devices=[_device(ecc={"uncorrected_volatile": -1})])
        assert _normalize(payload) is None

    def test_ecc_counters_with_unsupported_mode_are_rejected(self) -> None:
        """声明不支持 ECC 时不得同时上报计数。"""
        payload = _report(devices=[_device(ecc_mode="unsupported")])
        assert _normalize(payload) is None

    def test_unknown_ecc_mode_is_rejected(self) -> None:
        """ECC 模式只接受固定枚举。"""
        payload = _report(devices=[_device(ecc_mode="maybe")])
        assert _normalize(payload) is None

    def test_unknown_throttle_reason_is_rejected(self) -> None:
        """降频原因只接受固定枚举。"""
        payload = _report(devices=[_device(throttle_reasons=["made_up"])])
        assert _normalize(payload) is None

    def test_topology_matrix_dimension_must_match_labels(self) -> None:
        """矩阵维度与标签数量不一致必须拒绝。"""
        payload = _report(topology={
            "labels": ["GPU0", "GPU1"],
            "matrix": [["X", "NV12"]],
            "links": [],
            "nic_links": [],
        })
        assert _normalize(payload) is None

    def test_topology_may_be_absent(self) -> None:
        """无法解析拓扑时允许省略。"""
        payload = _report(topology=None)
        result = _normalize(payload)
        assert result["topology"] is None

    def test_device_without_identity_is_rejected(self) -> None:
        """既无索引也无 UUID 的设备无法归因，必须拒绝。"""
        payload = _report(devices=[{"name": "unknown"}])
        assert _normalize(payload) is None

    def test_explicit_null_optional_field_is_treated_as_absent(self) -> None:
        """显式 null 表示"驱动未提供"，必须视为缺省而不是非法值。

        回归保护：SXM 卡没有风扇，fan.speed 恒为 [N/A]。若把 null 当非法，
        所有数据中心 GPU 的报告都会被整份丢弃。
        """
        payload = _report(devices=[_device(fan_percent=None, power_w=None)])
        result = _normalize(payload)
        assert "fan_percent" not in result["devices"][0]
        assert "power_w" not in result["devices"][0]

    def test_wrong_type_still_rejected_even_though_null_is_allowed(self) -> None:
        """null 被容忍不等于类型校验放宽：字符串数值仍必须拒绝。"""
        payload = _report(devices=[_device(temperature_c="45")])
        assert _normalize(payload) is None

    def test_nvlink_link_state_is_enumerated(self) -> None:
        """链路状态只接受 active/inactive。"""
        payload = _report(devices=[_device(nvlink={"supported": True, "links": [{"link_id": 0, "state": "down"}]})])
        assert _normalize(payload) is None


class TestHealthDerivation:
    """健康等级必须反映真实硬件语义。"""

    def test_healthy_device_is_ok(self) -> None:
        """全零计数器且温度正常即为 ok。"""
        health = derive_device_health(_device())
        assert health["level"] == LEVEL_OK
        assert health["reasons"] == []

    def test_uncorrected_ecc_is_critical(self) -> None:
        """存在不可纠正 ECC 即为 critical。"""
        health = derive_device_health(_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 2,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        }))
        assert health["level"] == LEVEL_CRITICAL
        assert REASON_ECC_UNCORRECTED in health["reasons"]

    def test_corrected_ecc_growth_is_warning(self) -> None:
        """可纠正计数相对上一份增长即为 warning。"""
        previous = _device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 0,
            "corrected_aggregate": 5, "uncorrected_aggregate": 0,
        })
        current = _device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 0,
            "corrected_aggregate": 9, "uncorrected_aggregate": 0,
        })
        health = derive_device_health(current, previous)
        assert health["level"] == LEVEL_WARNING
        assert health["reasons"] == [REASON_ECC_CORRECTED_INCREASED]

    def test_stable_corrected_ecc_does_not_realarm(self) -> None:
        """计数未变时不得反复告警，否则长跑卡会永久处于 warning。"""
        previous = _device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 0,
            "corrected_aggregate": 900, "uncorrected_aggregate": 0,
        })
        current = _device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 0,
            "corrected_aggregate": 900, "uncorrected_aggregate": 0,
        })
        health = derive_device_health(current, previous)
        assert health["level"] == LEVEL_OK

    def test_first_observation_of_high_corrected_count_is_ok(self) -> None:
        """没有历史基线时不能把存量计数当成新错误。"""
        device = _device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 0,
            "corrected_aggregate": 500, "uncorrected_aggregate": 0,
        })
        health = derive_device_health(device, None)
        assert health["level"] == LEVEL_OK

    def test_retired_pages_pending_is_critical(self) -> None:
        """待退役页说明显存出现不可恢复缺陷。"""
        health = derive_device_health(_device(retired_pages_pending=True))
        assert health["level"] == LEVEL_CRITICAL
        assert REASON_RETIRED_PAGES in health["reasons"]

    def test_inactive_nvlink_is_critical(self) -> None:
        """NVLink 链路速率归零说明卡间互联降级。"""
        health = derive_device_health(_device(nvlink={
            "supported": True,
            "links": [
                {"link_id": 0, "state": "active", "speed_gbps": 26.562},
                {"link_id": 1, "state": "inactive", "speed_gbps": 0},
            ],
        }))
        assert health["level"] == LEVEL_CRITICAL
        assert REASON_NVLINK_DOWN in health["reasons"]

    def test_throttling_is_warning(self) -> None:
        """存在降频原因即为 warning。"""
        health = derive_device_health(_device(throttle_reasons=["hw_thermal_slowdown"]))
        assert health["level"] == LEVEL_WARNING
        assert REASON_THROTTLE_ACTIVE in health["reasons"]

    def test_high_temperature_is_warning(self) -> None:
        """达到高温阈值即为 warning。"""
        health = derive_device_health(_device(temperature_c=86))
        assert health["level"] == LEVEL_WARNING
        assert REASON_TEMPERATURE_HIGH in health["reasons"]

    def test_power_near_limit_is_warning(self) -> None:
        """功耗接近上限说明可能触顶。"""
        health = derive_device_health(_device(power_w=680, power_limit_w=700))
        assert health["level"] == LEVEL_WARNING
        assert REASON_POWER_NEAR_LIMIT in health["reasons"]

    def test_non_ecc_device_is_unknown_not_ok(self) -> None:
        """消费级卡不支持 ECC 时无法判断显存健康，必须是 unknown。"""
        device = _device(ecc_mode="unsupported")
        device.pop("ecc")
        health = derive_device_health(device)
        assert health["level"] == LEVEL_UNKNOWN
        assert health["reasons"] == []

    def test_critical_outranks_warning(self) -> None:
        """同时存在两类原因时以 critical 为准，但保留全部原因码。"""
        health = derive_device_health(_device(temperature_c=90, retired_pages_pending=True))
        assert health["level"] == LEVEL_CRITICAL
        assert REASON_RETIRED_PAGES in health["reasons"]
        assert REASON_TEMPERATURE_HIGH in health["reasons"]

    def test_pcie_only_fabric_with_inactive_nvlink_stays_ok(self) -> None:
        """只用 PCIe/SYS 互联的机器不该因 NVLink inactive 报警。

        回归保护：4×Tesla V100-SXM2 未装 NVLink 桥时，驱动同样回
        "all links are inActive"，而 topo 里全是 PHB/SYS。原实现直接判
        critical，让这类机器长期亮红。
        """
        topology = {
            "labels": ["GPU0", "GPU1"],
            "matrix": [["X", "PHB"], ["PHB", "X"]],
            "links": [{"source": 0, "target": 1, "kind": "PHB", "link_count": 0}],
            "nic_links": [],
        }
        device = _device(nvlink={"supported": True, "links": [], "all_links_inactive": True})

        health = derive_device_health(device, None, topology=topology)

        assert health["level"] == LEVEL_OK
        assert health["reasons"] == []

    def test_nvlink_fabric_with_all_links_inactive_is_critical(self) -> None:
        """拓扑里确实有 NV# 链路而驱动报全断，才是真故障。"""
        topology = {
            "labels": ["GPU0", "GPU1"],
            "matrix": [["X", "NV12"], ["NV12", "X"]],
            "links": [{"source": 0, "target": 1, "kind": "NV12", "link_count": 12}],
            "nic_links": [],
        }
        device = _device(nvlink={"supported": True, "links": [], "all_links_inactive": True})

        health = derive_device_health(device, None, topology=topology)

        assert health["level"] == LEVEL_CRITICAL
        assert REASON_NVLINK_DOWN in health["reasons"]

    def test_pcie_only_fabric_without_nvlink_links_is_not_unknown(self) -> None:
        """纯 PCIe 机器没有 NVLink 链路时不该判为无法判断。"""
        topology = {
            "labels": ["GPU0", "GPU1"],
            "matrix": [["X", "SYS"], ["SYS", "X"]],
            "links": [{"source": 0, "target": 1, "kind": "SYS", "link_count": 0}],
            "nic_links": [],
        }
        device = _device(nvlink={"supported": True, "links": []})

        health = derive_device_health(device, None, topology=topology)

        assert health["level"] == LEVEL_OK

    def test_disabled_reason_switch_suppresses_alert(self) -> None:
        """关闭某项原因后即使命中也不得告警。"""
        health = derive_device_health(
            _device(temperature_c=95),
            enabled_reasons={REASON_TEMPERATURE_HIGH: False},
        )
        assert health["level"] == LEVEL_OK


@pytest.mark.parametrize("field,value", [
    ("gpu_index", -1),
    ("gpu_index", 10_000),
    ("temperature_c", -5),
    ("power_w", "120"),
    ("memory_total_mib", True),
])
def test_invalid_device_numbers_are_rejected(field: str, value: object) -> None:
    """非法数值必须拒绝，不做隐式转换。"""
    assert _normalize(_report(devices=[_device(**{field: value})])) is None