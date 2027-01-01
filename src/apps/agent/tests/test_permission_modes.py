"""执行模型（权限档位）测试。

四档的边界必须精确：
- 只读 / 计划：写操作**直接拒绝**，不弹审批（反序会让用户白点一次）
- 自动执行 / 完全访问：写操作免审批
- **系统级操作在任何档位都要审批 + 2FA**（含 full_access）

最后一条是这套模型的核心断言：用户选"完全访问"是为了少点确认，
不是为了允许不加验证地重启生产节点。
"""
from __future__ import annotations

import pytest

from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.agent.tools.modes import (
    POLICIES,
    PermissionMode,
    decide_for_mode,
    from_legacy_confirm_mode,
    policy_for,
)


def _spec(level: RiskLevel, name: str = "t") -> ToolSpec:
    """构造指定风险等级的工具。"""
    return ToolSpec(
        name=name,
        description="测试",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=level,
    )


def test_all_four_modes_have_policies():
    """四个档位都有策略，不留洞。"""
    assert set(POLICIES) == PermissionMode.ALL


def test_read_only_and_plan_forbid_write():
    """只读与计划档位不允许写操作。"""
    for mode in (PermissionMode.READ_ONLY, PermissionMode.PLAN):
        policy = policy_for(mode)
        assert policy.allows_write is False
        assert policy.auto_approve_writes is False


def test_execute_modes_allow_write_without_approval():
    """自动执行与完全访问档位的写操作免审批。"""
    for mode in (PermissionMode.ACCEPT_EDITS, PermissionMode.FULL_ACCESS):
        policy = policy_for(mode)
        assert policy.allows_write is True
        assert policy.auto_approve_writes is True


def test_unknown_mode_falls_back_to_read_only():
    """未知档位按最保守的只读处理（失败关闭）。"""
    policy = policy_for("some-future-mode")

    assert policy.mode == PermissionMode.READ_ONLY
    assert policy.allows_write is False


@pytest.mark.parametrize("mode", sorted(PermissionMode.ALL))
def test_read_tools_allowed_in_every_mode(mode):
    """只读工具在任何档位都允许，且不需审批。"""
    decision = decide_for_mode(_spec(RiskLevel.READ), mode=mode, has_two_factor=False)

    assert decision.allowed is True
    assert decision.requires_approval is False
    assert decision.requires_two_factor is False


def test_write_denied_in_read_only_mode():
    """只读档位拒绝写操作，且**不进审批**。"""
    decision = decide_for_mode(
        _spec(RiskLevel.WRITE), mode=PermissionMode.READ_ONLY, has_two_factor=False,
    )

    assert decision.allowed is False
    assert decision.requires_approval is False
    assert "不允许执行写操作" in decision.reason


def test_write_denied_in_plan_mode():
    """计划档位拒绝写操作。"""
    decision = decide_for_mode(
        _spec(RiskLevel.WRITE), mode=PermissionMode.PLAN, has_two_factor=False,
    )

    assert decision.allowed is False


def test_write_auto_approved_in_accept_edits():
    """自动执行档位的写操作免审批。"""
    decision = decide_for_mode(
        _spec(RiskLevel.WRITE), mode=PermissionMode.ACCEPT_EDITS, has_two_factor=False,
    )

    assert decision.allowed is True
    assert decision.requires_approval is False


def test_write_auto_approved_in_full_access():
    """完全访问档位的写操作免审批。"""
    decision = decide_for_mode(
        _spec(RiskLevel.WRITE), mode=PermissionMode.FULL_ACCESS, has_two_factor=False,
    )

    assert decision.allowed is True
    assert decision.requires_approval is False


@pytest.mark.parametrize("mode", sorted(PermissionMode.ALL))
def test_system_requires_two_factor_in_every_mode(mode):
    """**任何档位**下，未绑二次验证的系统级操作都必须拒绝。

    包括 `full_access`——"完全访问"授权的是可撤销操作，不是关机器。
    """
    with pytest.raises(PermissionError, match="二次验证"):
        decide_for_mode(_spec(RiskLevel.SYSTEM), mode=mode, has_two_factor=False)


@pytest.mark.parametrize("mode", sorted(PermissionMode.ALL))
def test_system_requires_approval_in_every_mode(mode):
    """绑了二次验证后，**任何档位**下系统级操作都要审批。"""
    decision = decide_for_mode(_spec(RiskLevel.SYSTEM), mode=mode, has_two_factor=True)

    assert decision.allowed is True
    assert decision.requires_approval is True
    assert decision.requires_two_factor is True


def test_full_access_does_not_exempt_system_operation():
    """单独钉住 full_access：它不能豁免系统级审批。"""
    decision = decide_for_mode(
        _spec(RiskLevel.SYSTEM), mode=PermissionMode.FULL_ACCESS, has_two_factor=True,
    )

    assert decision.requires_approval is True
    assert decision.requires_two_factor is True


def test_legacy_approve_maps_to_plan():
    """旧的 `approve`（每步确认）映射到计划档。"""
    assert from_legacy_confirm_mode("approve") == PermissionMode.PLAN


def test_legacy_full_auto_maps_to_accept_edits():
    """旧的 `full-auto` 映射到自动执行档。"""
    assert from_legacy_confirm_mode("full-auto") == PermissionMode.ACCEPT_EDITS


def test_legacy_yolo_does_not_map_to_full_access():
    """旧的 `yolo` **不**映射到完全访问。

    `yolo` 的历史语义含糊（曾是"尝试自动审批"），把它解读成"用户授权了
    一切"是对用户意图的过度推断。
    """
    assert from_legacy_confirm_mode("yolo") == PermissionMode.ACCEPT_EDITS


def test_unknown_legacy_maps_to_plan():
    """未知旧值按最保守处理。"""
    assert from_legacy_confirm_mode("") == PermissionMode.PLAN
    assert from_legacy_confirm_mode("something-else") == PermissionMode.PLAN

@pytest.mark.parametrize("mode", sorted(PermissionMode.WRITE_ALLOWED))
def test_automatic_writes_never_bypass_danger_or_required_verification(mode):
    from dataclasses import replace

    assert decide_for_mode(_spec(RiskLevel.DANGER), mode=mode, has_two_factor=False).requires_approval
    for risk in (RiskLevel.READ, RiskLevel.WRITE):
        spec = replace(_spec(risk), requires_two_factor=True)
        decision = decide_for_mode(spec, mode=mode, has_two_factor=True)
        assert decision.requires_approval and decision.requires_two_factor
        with pytest.raises(PermissionError):
            decide_for_mode(spec, mode=mode, has_two_factor=False)
