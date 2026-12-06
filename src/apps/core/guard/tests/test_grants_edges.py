"""预授权指纹、范围匹配、发放与撤销边界测试。"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.core.guard.contracts import ActorKind, GuardActor, GuardKindSpec, Risk, ScopeRef
from src.apps.core.guard.models import GuardGrant
from src.apps.core.guard.services.grants import (
    GrantError,
    _priority,
    _scope_matches,
    grant_fingerprint,
    issue_grant,
    match_grant,
    revoke_grant,
)

pytestmark = pytest.mark.django_db


def _kind() -> GuardKindSpec:
    """带参数指纹字段的测试类型。"""
    return GuardKindSpec(
        id="demo.grant",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.LOW,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("path",),
    )


def _actor(user_id: int | None = 1, automation_ref: str = "") -> GuardActor:
    """构造预授权持有者。"""
    return GuardActor(
        kind=ActorKind.USER if user_id is not None else ActorKind.AUTOMATION,
        user_id=user_id,
        automation_ref=automation_ref,
    )


def test_grant_fingerprint_only_uses_mapping_fields() -> None:
    """非映射载荷不产生指纹，映射只取声明字段。"""
    assert grant_fingerprint(_kind(), "not-a-mapping") == ""
    assert grant_fingerprint(_kind(), {"path": "/x", "other": 1}) != ""
    assert grant_fingerprint(_kind(), {"other": 1}) == ""


def test_scope_matches_exact_and_inherited() -> None:
    """空范围覆盖全部，继承范围可命中父级。"""
    unscoped = GuardGrant(kind_id="demo.grant")
    scoped = GuardGrant(kind_id="demo.grant", scope_kind="group", scope_id="7")

    assert _scope_matches(unscoped, None) is True
    assert _scope_matches(scoped, None) is False
    assert _scope_matches(
        scoped,
        ScopeRef(kind="node", id="n-1", parent=ScopeRef(kind="group", id="7")),
    )
    assert _scope_matches(scoped, ScopeRef(kind="node", id="n-2")) is False


def test_match_requires_grantee_identity() -> None:
    """没有用户或自动化标识的发起者不会命中。"""
    assert (
        match_grant(
            _kind(),
            {"path": "/x"},
            None,
            GuardActor(kind=ActorKind.USER, user_id=None),
            Risk.LOW,
        )
        is None
    )


def test_match_skips_low_max_risk_and_scope_mismatch() -> None:
    """风险上限不足或范围不覆盖时跳过。"""
    GuardGrant.objects.create(
        kind_id="demo.grant",
        grantee_user_id=1,
        lifetime="once",
        max_risk=int(Risk.LOW),
    )
    assert (
        match_grant(_kind(), {"path": "/x"}, None, _actor(), Risk.HIGH) is None
    )

    GuardGrant.objects.create(
        kind_id="demo.grant",
        scope_kind="group",
        scope_id="7",
        grantee_user_id=2,
        lifetime="once",
        max_risk=int(Risk.HIGH),
    )
    assert (
        match_grant(
            _kind(),
            {"path": "/x"},
            ScopeRef(kind="node", id="n-1"),
            _actor(user_id=2),
            Risk.HIGH,
        )
        is None
    )


def test_match_session_lifetime_requires_same_session() -> None:
    """会话预授权必须与会话标识一致。"""
    GuardGrant.objects.create(
        kind_id="demo.grant",
        grantee_user_id=3,
        lifetime="session",
        session_ref="session-a",
        max_risk=int(Risk.HIGH),
    )

    assert (
        match_grant(
            _kind(),
            {"path": "/x"},
            None,
            _actor(user_id=3),
            Risk.HIGH,
            session_ref="session-b",
        )
        is None
    )
    matched = match_grant(
        _kind(),
        {"path": "/x"},
        None,
        _actor(user_id=3),
        Risk.HIGH,
        session_ref="session-a",
    )
    assert matched is not None


def test_priority_prefers_specific_scope_and_fingerprint() -> None:
    """优先级按范围与指纹的具体程度排序。"""
    grant = GuardGrant(kind_id="demo.grant")
    exact_scope = ScopeRef(kind="group", id="7")

    exact_fp = GuardGrant(
        kind_id="demo.grant",
        scope_kind="group",
        scope_id="7",
        match_fingerprint="fp",
    )
    scoped_no_fp = GuardGrant(
        kind_id="demo.grant", scope_kind="group", scope_id="7"
    )
    assert _priority(exact_fp, exact_scope, "fp") == 1
    assert _priority(exact_fp, exact_scope, "") == 0
    assert _priority(scoped_no_fp, exact_scope, "fp") == 2
    any_scope_exact_fp = GuardGrant(kind_id="demo.grant", match_fingerprint="fp")
    assert _priority(any_scope_exact_fp, exact_scope, "fp") == 3
    assert _priority(grant, exact_scope, "") == 4

    inherited = GuardGrant(
        kind_id="demo.grant", scope_kind="group", scope_id="7", match_fingerprint="fp"
    )
    node_scope = ScopeRef(kind="node", id="n-1", parent=exact_scope)
    assert _priority(inherited, node_scope, "fp") == 5
    inherited_no_fp = GuardGrant(
        kind_id="demo.grant", scope_kind="group", scope_id="7"
    )
    assert _priority(inherited_no_fp, node_scope, "") == 6


def test_issue_grant_validates_lifetime_and_grantee() -> None:
    """非法有效期与缺少持有者都拒绝。"""
    with pytest.raises(GrantError):
        issue_grant(
            kind_id="demo.grant",
            scope=None,
            grantee_user_id=1,
            lifetime="invalid",
            max_risk=Risk.LOW,
            issued_by=1,
        )
    with pytest.raises(GrantError):
        issue_grant(
            kind_id="demo.grant",
            scope=None,
            grantee_user_id=None,
            lifetime="once",
            max_risk=Risk.LOW,
            issued_by=1,
        )


def test_issue_grant_sets_expiry_by_lifetime() -> None:
    """until 默认 24 小时，其它有效期清空过期时间。"""
    until = issue_grant(
        kind_id="demo.grant",
        scope=None,
        grantee_user_id=1,
        lifetime="until",
        max_risk=Risk.LOW,
        issued_by=1,
    )
    assert until.expires_at is not None
    assert until.expires_at > timezone.now() + timedelta(hours=23)

    session = issue_grant(
        kind_id="demo.grant",
        scope=None,
        grantee_user_id=1,
        lifetime="session",
        max_risk=Risk.LOW,
        issued_by=1,
        session_ref="session-a",
        expires_at=timezone.now() + timedelta(hours=1),
    )
    assert session.expires_at is None
    assert session.session_ref == "session-a"


def test_revoke_grant_is_idempotent() -> None:
    """重复撤销第二次返回 False。"""
    grant = issue_grant(
        kind_id="demo.grant",
        scope=None,
        grantee_user_id=1,
        lifetime="once",
        max_risk=Risk.LOW,
        issued_by=1,
    )

    assert revoke_grant(str(grant.id), 1) is True
    assert revoke_grant(str(grant.id), 1) is False
