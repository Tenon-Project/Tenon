"""跨后端全局逻辑删除规则服务。

删除规则以追加方式落主库并递增 revision。读、写、补写、历史迁移与导出均须检查
有效规则，防止已删除数据通过迁移、重传、切回旧后端复活。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Mapping, Sequence
import uuid

from django.db import transaction
from django.db.models import Max, Q
from django.utils import timezone as dj_timezone

from src.apps.core.business_logs.contracts import LogDeletionSelector, LogEventV1, LogScope
from src.apps.core.business_logs.models import LogDeletionRule


@dataclass(frozen=True)
class DeletionRuleSnapshot:
    """供跨层与适配器无 ORM 依赖消费的冻结删除规则快照。"""

    id: str
    owner: str
    scope_id: str
    kind: str
    selector_type: str
    resource_ref: str | None
    event_id: str | None
    cutoff_at: datetime | None
    revision: int


def make_resource_ref(resource_type: str, resource_id: str) -> str:
    """构建规范化的资源引用键（含代次信息）。"""
    return f"{resource_type}:{resource_id}"


def current_deletion_revision(owner: str | None = None, scope_id: str | None = None) -> int:
    """返回全局或指定作用域内最新的删除规则版本号。"""
    qs = LogDeletionRule.objects.all()
    if owner is not None:
        qs = qs.filter(owner=owner)
    if scope_id is not None:
        qs = qs.filter(scope_id=scope_id)
    val = qs.aggregate(max_rev=Max("revision"))["max_rev"]
    return int(val or 0)


def create_deletion_rule(
    scope: LogScope,
    selector: LogDeletionSelector,
    *,
    created_by: str,
    effective_at: datetime | None = None,
) -> DeletionRuleSnapshot:
    """原子创建删除规则并递增 revision。"""
    now = (effective_at or dj_timezone.now()).astimezone(timezone.utc)
    with transaction.atomic():
        max_rev = (
            LogDeletionRule.objects.select_for_update()
            .filter(owner=scope.owner, scope_id=scope.scope_id, kind=selector.kind)
            .aggregate(max_rev=Max("revision"))["max_rev"]
        )
        next_rev = int(max_rev or 0) + 1
        row = LogDeletionRule.objects.create(
            id=uuid.uuid4(),
            owner=scope.owner,
            scope_id=scope.scope_id,
            kind=selector.kind,
            selector_type=selector.selector_type,
            resource_ref=selector.resource_ref,
            event_id=uuid.UUID(selector.event_id) if selector.event_id else None,
            cutoff_at=selector.cutoff_at,
            effective_at=now,
            revision=next_rev,
            created_by=created_by,
        )
    return _row_to_snapshot(row)


def active_deletion_rules(
    owner: str,
    scope_id: str,
    kinds: Sequence[str] = (),
) -> tuple[DeletionRuleSnapshot, ...]:
    """读取指定作用域内生效的删除规则快照。"""
    qs = LogDeletionRule.objects.filter(owner=owner, scope_id=scope_id)
    if kinds:
        qs = qs.filter(kind__in=tuple(kinds))
    return tuple(_row_to_snapshot(row) for row in qs.order_by("revision", "effective_at"))


def rule_matches_fields(
    rule: DeletionRuleSnapshot,
    *,
    owner: str,
    scope_id: str,
    kind: str,
    occurred_at: datetime,
    resource_type: str,
    resource_id: str,
    event_id: str,
    execution_id: str | None = None,
) -> bool:
    """判断单条事件字段是否命中某条删除规则。"""
    if rule.owner != owner or rule.scope_id != scope_id or rule.kind != kind:
        return False
    ts = occurred_at.astimezone(timezone.utc) if occurred_at.tzinfo else occurred_at.replace(tzinfo=timezone.utc)
    if rule.selector_type == "time":
        return rule.cutoff_at is not None and ts < rule.cutoff_at.astimezone(timezone.utc)
    if rule.selector_type == "event":
        return rule.event_id is not None and str(rule.event_id) == str(event_id)
    res_candidates = {resource_id, make_resource_ref(resource_type, resource_id)}
    if execution_id:
        res_candidates.add(f"{resource_id}:{execution_id}")
        res_candidates.add(f"{resource_type}:{resource_id}:{execution_id}")
    if rule.selector_type == "resource":
        return rule.resource_ref is not None and rule.resource_ref in res_candidates
    if rule.selector_type == "resource_time":
        return (
            rule.resource_ref is not None
            and rule.resource_ref in res_candidates
            and rule.cutoff_at is not None
            and ts < rule.cutoff_at.astimezone(timezone.utc)
        )
    return False


def event_is_deleted(event: LogEventV1, rules: Iterable[DeletionRuleSnapshot]) -> bool:
    """判断事件是否命中任意一条生效的逻辑删除规则。"""
    for rule in rules:
        if rule_matches_fields(
            rule,
            owner=event.owner,
            scope_id=event.scope_id,
            kind=event.kind,
            occurred_at=event.occurred_at,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            event_id=event.event_id,
            execution_id=event.execution_id,
        ):
            return True
    return False


def record_matches_rules(row: Mapping[str, object], rules: Iterable[DeletionRuleSnapshot]) -> bool:
    """按字典字段检查是否被删除规则命中。"""
    for rule in rules:
        if rule_matches_fields(
            rule,
            owner=str(row["owner"]),
            scope_id=str(row["scope_id"]),
            kind=str(row["kind"]),
            occurred_at=row["occurred_at"],  # type: ignore[arg-type]
            resource_type=str(row["resource_type"]),
            resource_id=str(row["resource_id"]),
            event_id=str(row["event_id"]),
            execution_id=str(row["execution_id"]) if row.get("execution_id") else None,
        ):
            return True
    return False


def build_django_exclude_q(rules: Iterable[DeletionRuleSnapshot]) -> Q:
    """把删除规则集合编译为 Django ORM 排除条件 Q 对象（跨方言兼容）。"""
    combined = Q()
    for rule in rules:
        base = Q(owner=rule.owner, scope_id=rule.scope_id, kind=rule.kind)
        if rule.selector_type == "time" and rule.cutoff_at is not None:
            combined |= base & Q(occurred_at__lt=rule.cutoff_at)
        elif rule.selector_type == "event" and rule.event_id is not None:
            combined |= base & Q(event_id=rule.event_id)
        elif rule.selector_type == "resource" and rule.resource_ref is not None:
            combined |= base & _resource_ref_q(rule.resource_ref)
        elif rule.selector_type == "resource_time" and rule.resource_ref is not None and rule.cutoff_at is not None:
            combined |= base & _resource_ref_q(rule.resource_ref) & Q(occurred_at__lt=rule.cutoff_at)
    return combined


def _resource_ref_q(resource_ref: str) -> Q:
    """把 resource_ref 匹配到 resource_id / resource_type:resource_id / 执行句柄组合。"""
    q = Q(resource_id=resource_ref)
    parts = resource_ref.split(":", 2)
    if len(parts) == 2:
        q |= Q(resource_type=parts[0], resource_id=parts[1])
        q |= Q(resource_id=parts[0], execution_id=parts[1])
    elif len(parts) == 3:
        q |= Q(resource_type=parts[0], resource_id=parts[1], execution_id=parts[2])
        q |= Q(resource_id=parts[0], execution_id=parts[1])
    return q


def _row_to_snapshot(row: LogDeletionRule) -> DeletionRuleSnapshot:
    cutoff = row.cutoff_at.astimezone(timezone.utc) if row.cutoff_at is not None else None
    return DeletionRuleSnapshot(
        id=str(row.id),
        owner=row.owner,
        scope_id=row.scope_id,
        kind=row.kind,
        selector_type=row.selector_type,
        resource_ref=row.resource_ref,
        event_id=str(row.event_id) if row.event_id else None,
        cutoff_at=cutoff,
        revision=int(row.revision),
    )
