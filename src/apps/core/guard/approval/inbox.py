"""待办索引维护。"""
from __future__ import annotations

from django.core.cache import cache
from django.db import transaction

from src.apps.core.guard.approval.resolver import (
    allow_self_approval,
    assignment_user_ids,
    resolve_stage,
)
from src.apps.core.guard.models import GuardInboxIndex, GuardStage
from src.apps.core.guard.registry import GuardRegistry, default_guard_registry
from src.util.cache_keys import (
    CACHE_PREFIX_GUARD_SWEEP_CURSOR,
    CACHE_TTL_GUARD_SWEEP_CURSOR,
)

_INBOX_SWEEP_CURSOR_KEY = f"{CACHE_PREFIX_GUARD_SWEEP_CURSOR}inbox"


def rebuild_stage_index(stage: GuardStage, registry: GuardRegistry | None = None) -> int:
    """全量重建某个阶段的待办索引。"""
    active_registry = registry or default_guard_registry()
    request = stage.request
    candidates: dict[int, str] = {}
    transferred_out = set(
        stage.assignments.filter(kind="transfer_out", active=False).values_list(
            "user_id", flat=True
        )
    )
    for user_id in resolve_stage(stage, request, active_registry):
        if user_id not in transferred_out:
            candidates[user_id] = "source"
    for user_id in assignment_user_ids(stage):
        candidates[user_id] = "assignment"
    if request.requester_user_id in candidates and not allow_self_approval(request):
        candidates.pop(request.requester_user_id, None)
    with transaction.atomic():
        GuardInboxIndex.objects.filter(stage=stage).delete()
        GuardInboxIndex.objects.bulk_create(
            [
                GuardInboxIndex(
                    user_id=user_id,
                    request=request,
                    stage=stage,
                    reason=reason,
                )
                for user_id, reason in candidates.items()
            ],
            ignore_conflicts=True,
        )
    return len(candidates)


def clear_stage_index(stage: GuardStage) -> None:
    """清空阶段待办。"""
    GuardInboxIndex.objects.filter(stage=stage).delete()


def refresh_active_stage(request_id: str, registry: GuardRegistry | None = None) -> int:
    """刷新请求当前活动阶段的索引。"""
    from src.apps.core.guard.models import GuardRequest

    request = GuardRequest.objects.filter(id=request_id).first()
    if request is None:
        return 0
    stage = request.stages.filter(
        revision=request.revision,
        status="active",
    ).first()
    if stage is None:
        return 0
    return rebuild_stage_index(stage, registry)


def refresh_scope_members(scope_kind: str, scope_id: str, limit: int = 200) -> int:
    """刷新指定资源范围内所有活动阶段的待办索引。

    插件在范围成员变化后通过 SDK 调用；只处理仍处于 pending /
    changes_requested 且范围完全匹配的请求，避免跨范围误刷新。
    """
    from src.apps.core.guard.models import GuardRequest

    normalized_kind = str(scope_kind or "").strip()
    normalized_id = str(scope_id or "").strip()
    if not normalized_kind or not normalized_id:
        return 0
    request_ids = list(
        GuardRequest.objects.filter(
            scope_kind=normalized_kind,
            scope_id=normalized_id,
            status__in=("pending", "changes_requested"),
        )
        .order_by("created_at")
        .values_list("id", flat=True)[:limit]
    )
    refreshed = 0
    for request_id in request_ids:
        stage = GuardStage.objects.filter(
            request_id=request_id,
            status="active",
        ).select_related("request").first()
        if stage is None:
            continue
        rebuild_stage_index(stage)
        refreshed += 1
    return refreshed


def reconcile_inbox(limit: int = 500, *, cursor: str | None = None) -> dict[str, int]:
    """批量校对活动阶段的索引，按游标推进避免永远只扫第一页。"""
    page_size = max(1, int(limit))
    if cursor is None:
        cursor = str(cache.get(_INBOX_SWEEP_CURSOR_KEY) or "")
    queryset = GuardStage.objects.filter(status="active")
    if cursor:
        queryset = queryset.filter(id__gt=cursor)
    stages = list(
        queryset.select_related("request")
        .order_by("id")[:page_size]
    )
    if len(stages) < page_size:
        cache.delete(_INBOX_SWEEP_CURSOR_KEY)
    elif stages:
        cache.set(
            _INBOX_SWEEP_CURSOR_KEY,
            str(stages[-1].id),
            CACHE_TTL_GUARD_SWEEP_CURSOR,
        )
    refreshed = 0
    for stage in stages:
        if stage.request.status not in {"pending", "changes_requested"}:
            clear_stage_index(stage)
            continue
        rebuild_stage_index(stage)
        refreshed += 1
    return {"refreshed": refreshed, "scanned": len(stages)}
