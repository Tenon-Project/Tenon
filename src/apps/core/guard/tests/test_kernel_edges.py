"""Guard 内核契约、规范化与哈希边界测试。"""
from __future__ import annotations

import dataclasses
from datetime import date, datetime, time
from decimal import Decimal
from enum import Enum
from uuid import uuid4

import pytest

from src.apps.core.guard.canonical import (
    canonical_json,
    fingerprint,
    normalized_payload,
    payload_hash,
)
from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardIntent,
    ReviewerSourceRef,
    Risk,
    RiskPolicy,
    ScopeRef,
    StagePolicy,
)


class _SampleEnum(Enum):
    """规范化用枚举。"""

    FIRST = "first"


def test_canonical_normalizes_supported_types() -> None:
    """枚举、时间、UUID、Decimal、bytes 与元组都转换为稳定 JSON 值。"""
    token = uuid4()
    normalized = normalized_payload(
        {
            "enum": _SampleEnum.FIRST,
            "datetime": datetime(2026, 1, 2, 3, 4, 5),
            "date": date(2026, 1, 2),
            "time": time(3, 4, 5),
            "uuid": token,
            "decimal": Decimal("1.50"),
            "bytes": b"hi",
            "tuple": (1, "a"),
        }
    )

    assert normalized == {
        "enum": "first",
        "datetime": "2026-01-02T03:04:05",
        "date": "2026-01-02",
        "time": "03:04:05",
        "uuid": str(token),
        "decimal": "1.50",
        "bytes": "aGk=",
        "tuple": [1, "a"],
    }


def test_canonical_normalizes_dataclass() -> None:
    """dataclass 按字段递归规范化。"""

    @dataclasses.dataclass
    class Sample:
        """携带整型字段的规范化样例。"""

        value: int

    assert normalized_payload({"item": Sample(3)}) == {"item": {"value": 3}}


def test_canonical_rejects_non_finite_numbers() -> None:
    """NaN 与无穷大不得进入哈希。"""
    with pytest.raises(ValueError):
        canonical_json({"value": float("nan")})
    with pytest.raises(ValueError):
        canonical_json({"value": float("inf")})


def test_canonical_rejects_unsupported_values() -> None:
    """非字符串键与不可序列化类型直接拒绝。"""
    with pytest.raises(TypeError):
        canonical_json({1: "x"})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        canonical_json({"value": {1, 2}})
    with pytest.raises(TypeError):
        canonical_json({"value": object()})


def test_fingerprint_selects_existing_fields() -> None:
    """指纹只取存在的字段，空选择返回空串。"""
    payload = {"a": 1, "b": 2}

    assert fingerprint(payload, ()) == ""
    assert fingerprint(payload, ("missing",)) == ""
    assert fingerprint(payload, ("a", "b")) == payload_hash({"a": 1, "b": 2})


def test_scope_ref_roundtrip_and_rejects_malformed() -> None:
    """范围链可序列化恢复，非法结构失败关闭。"""
    parent = ScopeRef(kind="group", id="1")
    child = ScopeRef(kind="node", id="2", parent=parent)

    assert ScopeRef.from_dict(child.to_dict()) == child
    assert child.chain() == (child, parent)
    assert ScopeRef.from_dict(None) is None
    assert ScopeRef.from_dict({"kind": "", "id": "2"}) is None
    assert ScopeRef.from_dict({"kind": "node"}) is None


def test_risk_parse_rejects_unknown_value() -> None:
    """未知风险等级必须失败关闭。"""
    with pytest.raises(ValueError):
        Risk.parse("bogus")


def test_actor_and_intent_validation() -> None:
    """发起者与意图的必填约束。"""
    with pytest.raises(ValueError):
        GuardActor(kind=ActorKind.USER, user_id=0)
    with pytest.raises(ValueError):
        GuardActor(kind=ActorKind.USER, user_id=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        GuardActor(
            kind=ActorKind.AUTOMATION,
            user_id=None,
            automation_ref="task:1",
            owner_user_id=-1,
        )
    with pytest.raises(ValueError):
        GuardIntent(kind_id="  ", payload={})
    with pytest.raises(TypeError):
        GuardIntent(kind_id="demo.action", payload=[])  # type: ignore[arg-type]


def test_stage_and_risk_policy_validation() -> None:
    """阶段与策略枚举值非法时拒绝。"""
    with pytest.raises(ValueError):
        StagePolicy(sources=(), quorum="majority")
    with pytest.raises(ValueError):
        StagePolicy(sources=(), required=0)
    with pytest.raises(ValueError):
        RiskPolicy(outcome="execute")
    with pytest.raises(ValueError):
        RiskPolicy(outcome="pass", degrade="sometimes")
    with pytest.raises(ValueError):
        RiskPolicy(outcome="pass", transfer="always")


def test_reviewer_source_ref_parse() -> None:
    """来源引用解析支持字符串与空值拒绝。"""
    assert ReviewerSourceRef.parse("role:admin") == ReviewerSourceRef(
        kind="role", value="admin"
    )
    with pytest.raises(ValueError):
        ReviewerSourceRef.parse("")
