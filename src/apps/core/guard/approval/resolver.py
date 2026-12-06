"""团队审批的审批人解析与资格判定。"""
from __future__ import annotations

from src.apps.core.guard.contracts import ReviewerSourceRef, Risk, ScopeRef
from src.apps.core.guard.registry import GuardRegistry
from src.apps.core.guard.services.reviewers import resolve_source


def scope_from_request(request) -> ScopeRef | None:
    """从审批请求恢复单层范围。"""
    if not request.scope_kind or not request.scope_id:
        return None
    return ScopeRef(kind=request.scope_kind, id=request.scope_id)


def stage_sources(stage) -> tuple[ReviewerSourceRef, ...]:
    """解析阶段来源 JSON。"""
    raw = stage.sources if isinstance(stage.sources, list) else []
    result: list[ReviewerSourceRef] = []
    for item in raw:
        try:
            result.append(ReviewerSourceRef.parse(item))
        except ValueError:
            continue
    return tuple(result)


def resolve_stage(stage, request, registry: GuardRegistry) -> frozenset[int]:
    """解析阶段的动态候选人。"""
    scope = scope_from_request(request)
    result: set[int] = set()
    for source in stage_sources(stage):
        result.update(
            resolve_source(
                source,
                scope,
                registry,
                {"kind_id": request.kind_id, "request_id": str(request.id)},
            )
        )
    if request.requester_user_id is not None and not allow_self_approval(request):
        result.discard(request.requester_user_id)
    return frozenset(result)


def assignment_user_ids(stage) -> frozenset[int]:
    """返回阶段内有效的显式分配用户。"""
    return frozenset(
        stage.assignments.filter(active=True).values_list("user_id", flat=True)
    )


def allow_self_approval(request) -> bool:
    """读取策略快照中的自审开关。"""
    from src.apps.core.guard.services.policy import policy_from_dict

    snapshot = request.policy_snapshot
    if not isinstance(snapshot, dict):
        return False
    try:
        return bool(policy_from_dict(snapshot).allow_self_approval)
    except (TypeError, ValueError):
        return False


def is_eligible(user_id: int, stage, request, registry: GuardRegistry) -> bool:
    """判断用户是否可对当前阶段投票。"""
    if user_id <= 0:
        return False
    from src.apps.core.guard.services.identity import user_is_enabled

    if not user_is_enabled(user_id):
        return False
    if request.requester_user_id == user_id and not allow_self_approval(request):
        return False
    if stage.assignments.filter(
        user_id=user_id,
        kind="transfer_out",
        active=False,
    ).exists():
        return False
    if user_id in assignment_user_ids(stage):
        return True
    return user_id in resolve_stage(stage, request, registry)


def eligibility_basis(
    user_id: int,
    stage,
    request,
    registry: GuardRegistry,
) -> dict[str, object]:
    """记录资格判定依据。"""
    scope = scope_from_request(request)
    dynamic: list[str] = []
    for source in stage_sources(stage):
        if user_id in resolve_source(
            source,
            scope,
            registry,
            {"kind_id": request.kind_id, "request_id": str(request.id)},
        ):
            dynamic.append(f"{source.kind}:{source.value}".rstrip(":"))
    assignment = stage.assignments.filter(user_id=user_id, active=True).first()
    return {
        "dynamic_sources": dynamic,
        "assignment": assignment.kind if assignment is not None else "",
        "requester": request.requester_user_id,
    }


def can_view_request(user_id: int, request, registry: GuardRegistry, *, allow_all: bool = False) -> bool:
    """IDOR 检查：发起人、候选人、已投票人或全量历史权限。"""
    if allow_all:
        return True
    if request.requester_user_id == user_id:
        return True
    if request.stages.filter(votes__user_id=user_id).exists():
        return True
    for stage in request.stages.filter(revision=request.revision):
        if is_eligible(user_id, stage, request, registry):
            return True
    return False


def can_transfer_target(
    user_id: int,
    request,
    registry: GuardRegistry,
    *,
    risk: Risk,
    transfer_mode: str,
) -> bool:
    """校验转交目标。"""
    from src.apps.core.guard.services.identity import user_is_enabled

    if not user_is_enabled(user_id):
        return False
    if request.requester_user_id == user_id and not allow_self_approval(request):
        return False
    scope = scope_from_request(request)
    if risk >= Risk.CRITICAL or transfer_mode == "eligible_only":
        for stage in request.stages.filter(revision=request.revision, status="active"):
            if is_eligible(user_id, stage, request, registry):
                return True
        return False
    return user_id in registry.viewers_for_scope(scope) or user_id in registry.reviewers_for_scope(scope)


def request_is_visible_in_scope(user_id: int, scope_id: str, registry: GuardRegistry, scope: ScopeRef | None) -> bool:
    """判断用户对资源范围是否可见。"""
    if not scope_id:
        return False
    return user_id in registry.viewers_for_scope(scope) or user_id in registry.reviewers_for_scope(scope)
