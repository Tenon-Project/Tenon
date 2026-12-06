"""Guard 策略序列化、反序列化与预设对比测试。"""
from __future__ import annotations

import pytest

from src.apps.core.guard.contracts import ConfirmStrength, Risk
from src.apps.core.guard.services.policy import (
    _optional_int,
    _parse_sources,
    policy_from_dict,
    preset_diff,
    preset_policy,
)


def test_preset_policy_rejects_unknown_preset() -> None:
    """未知预设直接失败。"""
    with pytest.raises(ValueError):
        preset_policy(Risk.HIGH, "missing-preset")


def test_policy_from_dict_skips_malformed_parts() -> None:
    """畸形阶段、来源与强度退回安全默认值。"""
    policy = policy_from_dict(
        {
            "outcome": "approval",
            "confirm_strength": "not-a-strength",
            "stages": [
                None,
                {"sources": "bad", "quorum": "n", "required": 1},
                {
                    "sources": [{"kind": "role", "value": "admin"}, {"bad": 1}],
                    "quorum": "all",
                    "required": 2,
                },
            ],
            "remind_after_hours": "not-a-number",
            "escalate_after_hours": None,
            "escalate_to": "bad",
            "cooldown_seconds": -5,
        }
    )

    assert policy.outcome == "approval"
    assert policy.confirm_strength is ConfirmStrength.CLICK
    assert policy.cooldown_seconds == 0
    assert len(policy.stages) == 2
    assert policy.stages[0].sources == ()
    assert len(policy.stages[1].sources) == 2
    assert any(source.kind == "" for source in policy.stages[1].sources)
    assert policy.stages[1].quorum == "all"
    assert policy.stages[1].required == 2
    assert policy.remind_after_hours is None
    assert policy.escalate_after_hours is None
    assert policy.escalate_to == ()


def test_optional_int_parses_and_rejects() -> None:
    """可选整数只接受可转换值。"""
    assert _optional_int(None) is None
    assert _optional_int("12") == 12
    assert _optional_int("x") is None


def test_parse_sources_skips_invalid_entries() -> None:
    """来源数组只保留合法项。"""
    assert _parse_sources("bad") == ()
    parsed = _parse_sources([{"kind": "role", "value": "admin"}, {"bad": 1}])
    assert len(parsed) == 2
    assert parsed[0].kind == "role"
    assert parsed[1].kind == ""


@pytest.mark.django_db
def test_preset_diff_lists_outcome_changes(monkeypatch) -> None:
    """预设对比返回风险等级维度的差异行。"""
    from src.apps.core.guard.services import policy as policy_service

    monkeypatch.setattr(policy_service, "get_preset", lambda: "personal")

    rows = preset_diff("small_team")

    assert rows
    assert all({"kind_id", "risk", "before", "after"} <= set(row) for row in rows)
    assert any(row["before"] != row["after"] for row in rows)
