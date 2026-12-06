"""预授权匹配、发放与撤销。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone

from src.apps.core.guard.canonical import fingerprint
from src.apps.core.guard.contracts import (
    GrantLifetime,
    GuardActor,
    GuardKindSpec,
    Risk,
    ScopeRef,
)
from src.apps.core.guard.models import GuardGrant, GuardGrantHit


class GrantError(ValueError):
    """预授权参数或状态非法。"""


@dataclass(frozen=True)
class GrantMatch:
    """命中的预授权。"""

    grant: GuardGrant
    priority: int


def grant_fingerprint(kind: GuardKindSpec, payload: object) -> str:
    """计算类型的参数指纹。"""
    if not isinstance(payload, dict):
        return ""
    return fingerprint(payload, kind.grant_match_fields)


def _scope_matches(grant: GuardGrant, scope: ScopeRef | None) -> bool:
    """判断预授权范围是否覆盖当前范围。"""
    if not grant.scope_kind and not grant.scope_id:
        return True
    if scope is None:
        return False
    return any(
        item.kind == grant.scope_kind and item.id == grant.scope_id
        for item in scope.chain()
    )


def match_grant(
    kind: GuardKindSpec,
    payload: object,
    scope: ScopeRef | None,
    actor: GuardActor,
    risk: Risk,
    *,
    session_ref: str = "",
    now: datetime | None = None,
) -> GrantMatch | None:
    """按方案优先级查找第一个命中的预授权。"""
    moment = now or timezone.now()
    fp = grant_fingerprint(kind, payload)
    queryset = GuardGrant.objects.filter(
        kind_id=kind.id,
        revoked_at__isnull=True,
    ).filter(
        models_q_expiry(moment)
    )
    if actor.user_id is not None or actor.automation_ref:
        from django.db.models import Q

        grantee_filter = Q()
        if actor.user_id is not None:
            grantee_filter |= Q(grantee_user_id=actor.user_id)
        if actor.automation_ref:
            grantee_filter |= Q(grantee_automation_ref=actor.automation_ref)
        queryset = queryset.filter(grantee_filter)
    else:
        return None

    candidates = list(queryset.order_by("created_at"))
    best: GrantMatch | None = None
    for grant in candidates:
        if grant.max_risk < int(risk):
            continue
        if grant.lifetime == GrantLifetime.SESSION.value and grant.session_ref != session_ref:
            continue
        if grant.lifetime == GrantLifetime.UNTIL.value and grant.expires_at is not None and grant.expires_at <= moment:
            continue
        if not _scope_matches(grant, scope):
            continue
        priority = _priority(grant, scope, fp)
        if priority == 0:
            continue
        if best is None or priority < best.priority:
            best = GrantMatch(grant=grant, priority=priority)
    return best


def _priority(grant: GuardGrant, scope: ScopeRef | None, fp: str) -> int:
    """返回匹配优先级，0 表示不匹配。"""
    exact_scope = bool(scope) and grant.scope_kind == scope.kind and grant.scope_id == scope.id
    any_scope = not grant.scope_kind and not grant.scope_id
    exact_fp = bool(fp) and grant.match_fingerprint == fp
    any_fp = not grant.match_fingerprint
    if exact_scope and exact_fp:
        return 1
    if exact_scope and any_fp:
        return 2
    if any_scope and exact_fp:
        return 3
    if any_scope and any_fp:
        return 4
    inherited_scope = bool(grant.scope_kind) and bool(scope) and _scope_matches(grant, scope)
    if inherited_scope and exact_fp:
        return 5
    if inherited_scope and any_fp:
        return 6
    return 0


def models_q_expiry(now: datetime):
    """构造"未过期"查询条件。"""
    from django.db.models import Q

    return Q(expires_at__isnull=True) | Q(expires_at__gt=now)


@transaction.atomic
def issue_grant(
    *,
    kind_id: str,
    scope: ScopeRef | None,
    grantee_user_id: int | None,
    grantee_automation_ref: str = "",
    lifetime: str,
    max_risk: Risk,
    issued_by: int | None,
    issued_via: str = "decision",
    source_guard_id: str | None = None,
    session_ref: str = "",
    expires_at: datetime | None = None,
    match_fingerprint: str = "",
) -> GuardGrant:
    """发放预授权。"""
    if lifetime not in {item.value for item in GrantLifetime}:
        raise GrantError("未知预授权有效期类型")
    if grantee_user_id is None and not grantee_automation_ref:
        raise GrantError("预授权必须指定用户或自动化负责人")
    if lifetime == GrantLifetime.UNTIL.value and expires_at is None:
        expires_at = timezone.now() + timedelta(hours=24)
    if lifetime != GrantLifetime.UNTIL.value:
        expires_at = None
    grant = GuardGrant.objects.create(
        kind_id=kind_id,
        scope_kind=scope.kind if scope is not None else "",
        scope_id=scope.id if scope is not None else "",
        match_fingerprint=match_fingerprint,
        grantee_user_id=grantee_user_id,
        grantee_automation_ref=grantee_automation_ref,
        lifetime=lifetime,
        session_ref=session_ref if lifetime == GrantLifetime.SESSION.value else "",
        expires_at=expires_at,
        max_risk=int(max_risk),
        issued_by=issued_by,
        issued_via=issued_via,
        source_guard_id=source_guard_id,
    )
    return grant


@transaction.atomic
def revoke_grant(grant_id: str, revoked_by: int | None) -> bool:
    """撤销预授权。"""
    updated = GuardGrant.objects.filter(
        id=grant_id,
        revoked_at__isnull=True,
    ).update(revoked_at=timezone.now(), revoked_by=revoked_by)
    return bool(updated)


@transaction.atomic
def record_hit(grant: GuardGrant, decision_log_id: str, payload_hash: str) -> bool:
    """记录命中并按需撤销一次性预授权；已消费时返回 False。"""
    locked = GuardGrant.objects.select_for_update().get(id=grant.pk)
    if locked.lifetime == GrantLifetime.ONCE.value and locked.revoked_at is not None:
        return False
    locked.hit_count += 1
    locked.last_hit_at = timezone.now()
    update_fields = ["hit_count", "last_hit_at", "updated_at"]
    if locked.lifetime == GrantLifetime.ONCE.value:
        locked.revoked_at = timezone.now()
        update_fields.append("revoked_at")
    locked.save(update_fields=update_fields)
    GuardGrantHit.objects.create(
        grant=locked,
        decision_log_id=decision_log_id,
        payload_hash=payload_hash,
    )
    return True
