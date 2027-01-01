"""Guard preflight 入口的资源范围与对象级鉴权。"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import Mapping

from django.db.models import Q

from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.core.authz.service import default_authorization_service
from src.apps.core.guard.contracts import GuardDenied, GuardKindSpec, ScopeRef
from src.apps.core.guard.registry import GuardRegistry, default_guard_registry
from src.apps.group.manager.repositories.node_membership_repository import (
    node_membership_repo,
)


def _scope_key(scope: ScopeRef | None) -> tuple[object, ...]:
    """把范围链转换为可比较的元组。"""
    if scope is None:
        return ()
    return (scope.kind, scope.id, _scope_key(scope.parent))


def _resolve_preflight_scope(
    kind: GuardKindSpec,
    payload: Mapping[str, object],
    explicit_scope: ScopeRef | None,
    registry: GuardRegistry,
) -> ScopeRef | None:
    """解析真实 scope，并校验与显式 scope 不冲突。"""
    handlers = registry.handlers_for(kind)
    try:
        resolved = handlers.resolve_scope(payload)
    except AttributeError:
        resolved = None
    if resolved is not None:
        if not isinstance(resolved, ScopeRef):
            raise ValueError("resolve_scope 必须返回 ScopeRef 或 None")
        if explicit_scope is not None and _scope_key(explicit_scope) != _scope_key(resolved):
            raise GuardDenied("显式范围与操作内容不一致")
        return resolved
    return explicit_scope


def _parse_positive_int(raw: object, *, message: str) -> int:
    """解析正整数，布尔或非正数一律拒绝。"""
    if isinstance(raw, bool):
        raise GuardDenied(message)
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise GuardDenied(message) from exc
    if value <= 0:
        raise GuardDenied(message)
    return value


def _parse_uuids(raw_items: object, *, message: str) -> list[_uuid.UUID]:
    """解析并去重 UUID 列表；任一项非法即拒绝。"""
    if not isinstance(raw_items, (list, tuple, set, frozenset)):
        return []
    parsed: list[_uuid.UUID] = []
    seen: set[_uuid.UUID] = set()
    for item in raw_items:
        try:
            uid = _uuid.UUID(str(item).strip())
        except (TypeError, ValueError, AttributeError) as exc:
            raise GuardDenied(message) from exc
        if uid not in seen:
            seen.add(uid)
            parsed.append(uid)
    return parsed


def _authorize_group_scope(
    user,
    group_id_raw: object,
    payload: Mapping[str, object],
) -> None:
    """校验集群级 scope 及可选 node_uuids 权限与归属。"""
    from src.apps.group.manager.models import NodeGroupRule
    from src.apps.node_manager.models import Node

    group_id = _parse_positive_int(group_id_raw, message="无效的集群范围标识")
    if not default_resource_authz_service.can_group(user, group_id, "cluster.group.read"):
        raise GuardDenied("无权访问目标集群")

    raw_node_uuids = payload.get("node_uuids")
    if isinstance(raw_node_uuids, (list, tuple, set, frozenset)) and len(raw_node_uuids) > 0:
        node_uuids = _parse_uuids(raw_node_uuids, message="节点标识无效")
        uuid_strs = [str(u) for u in node_uuids]
        permitted = {
            str(u)
            for u in node_membership_repo.filter_nodes_by_permission(
                uuid_strs, user, permission_code="node.view"
            )
        }
        if len(permitted) != len(uuid_strs):
            raise GuardDenied("无权访问目标节点")

        is_dynamic = NodeGroupRule.objects.filter(group_id=group_id, kind="dynamic").exists()
        if is_dynamic:
            member_count = (
                Node.objects.filter(
                    uuid__in=node_uuids,
                    group_resolutions__group_id=group_id,
                    group_resolutions__source="rule",
                )
                .distinct()
                .count()
            )
        else:
            member_count = (
                Node.objects.filter(
                    uuid__in=node_uuids,
                    group_memberships__group_id=group_id,
                )
                .distinct()
                .count()
            )
        if member_count != len(node_uuids):
            raise GuardDenied("目标节点不属于指定集群")


def _authorize_node_scope(user, node_id_raw: object) -> None:
    """校验单节点 scope 的访问权限。"""
    node_id = str(node_id_raw or "").strip()
    if not node_id:
        raise GuardDenied("缺少节点范围标识")
    permitted = node_membership_repo.filter_nodes_by_permission(
        [node_id], user, permission_code="node.view"
    )
    if not permitted:
        raise GuardDenied("无权访问目标节点")


def _authorize_agent_tool_call(user, payload: Mapping[str, object]) -> None:
    """校验 Agent 工具调用审批/会话归属。"""
    from src.apps.agent.models import AgentApproval, AgentSession

    raw_approval_id = payload.get("approval_id")
    if raw_approval_id not in (None, "", 0):
        approval_id = _parse_positive_int(raw_approval_id, message="无效的审批标识")
        allowed = (
            AgentApproval.objects.filter(pk=approval_id)
            .filter(Q(approver_id=user.id) | Q(session__user_id=user.id))
            .exists()
        )
        if not allowed:
            raise GuardDenied("无权访问该 Agent 审批记录")
        return

    raw_session_id = payload.get("session_id")
    if raw_session_id not in (None, "", 0):
        session_id = _parse_positive_int(raw_session_id, message="无效的会话标识")
        if not AgentSession.objects.filter(pk=session_id, user_id=user.id).exists():
            raise GuardDenied("无权访问该 Agent 会话")
        return

    raise GuardDenied("缺少 Agent 审批或会话归属信息")


def _authorize_federation_execute(user, payload: Mapping[str, object]) -> None:
    """校验集群联邦执行的成员集群权限。"""
    from src.apps.group.manager.models import ClusterFederation, FederationMember

    target_gids: set[int] = set()
    fed_uuid_raw = str(payload.get("federation_uuid") or "").strip()
    if fed_uuid_raw:
        try:
            fed_uuid = _uuid.UUID(fed_uuid_raw)
        except (TypeError, ValueError) as exc:
            raise GuardDenied("无效的集群联邦标识") from exc
        federation = ClusterFederation.objects.filter(uuid=fed_uuid).first()
        if federation is None:
            raise GuardDenied("无权访问目标集群联邦")
        target_gids.update(
            int(gid)
            for gid in FederationMember.objects.filter(federation=federation).values_list(
                "group_id", flat=True
            )
        )

    raw_gids = payload.get("group_ids")
    if isinstance(raw_gids, (list, tuple, set, frozenset)) and len(raw_gids) > 0:
        for item in raw_gids:
            target_gids.add(_parse_positive_int(item, message="无效的集群标识"))

    if target_gids:
        for gid in target_gids:
            if not default_resource_authz_service.can_group(user, gid, "cluster.group.read"):
                raise GuardDenied("无权访问联邦成员集群")
        return

    if not default_authorization_service.check_user_permission(
        user,
        ("cluster.federation.execute", "cluster.federation.read", "cluster.group.view_all"),
        mode="any",
    ):
        raise GuardDenied("缺少集群联邦执行权限")


def _authorize_cluster_maintenance(user, payload: Mapping[str, object]) -> None:
    """校验集群滚动维护的全局维护权限或节点+集群权限。"""
    if default_authorization_service.check_user_permission(
        user,
        (
            "cluster.maintenance.execute",
            "cluster.maintenance.read",
            "cluster.maintenance.release",
        ),
        mode="any",
    ):
        return

    node_uuids = _parse_uuids(payload.get("node_uuids"), message="节点标识无效")
    run_id_raw = str(payload.get("run_id") or "").strip()
    if run_id_raw:
        from src.apps.node_manager.models import (
            ClusterMaintenanceBatch,
            ClusterMaintenanceRun,
        )

        try:
            run_uuid = _uuid.UUID(run_id_raw)
        except (TypeError, ValueError) as exc:
            raise GuardDenied("无效的维护运行标识") from exc
        run_row = ClusterMaintenanceRun.objects.filter(run_id=run_uuid).first()
        if run_row is not None:
            snapshot_ids: list[object] = []
            if isinstance(run_row.target_snapshot, list):
                snapshot_ids.extend(
                    item.get("node_uuid")
                    for item in run_row.target_snapshot
                    if isinstance(item, Mapping) and item.get("node_uuid")
                )
            for batch_snap in ClusterMaintenanceBatch.objects.filter(
                run=run_row
            ).values_list("target_snapshot", flat=True):
                if isinstance(batch_snap, list):
                    snapshot_ids.extend(
                        item.get("node_uuid")
                        for item in batch_snap
                        if isinstance(item, Mapping) and item.get("node_uuid")
                    )
            snapshot_uuids = _parse_uuids(
                snapshot_ids, message="维护运行目标节点无效"
            )
            seen = set(node_uuids)
            for uid in snapshot_uuids:
                if uid not in seen:
                    seen.add(uid)
                    node_uuids.append(uid)

    if not node_uuids:
        raise GuardDenied("缺少集群维护权限")

    uuid_strs = [str(u) for u in node_uuids]
    permitted = {
        str(u)
        for u in node_membership_repo.filter_nodes_by_permission(
            uuid_strs, user, permission_code="node.view"
        )
    }
    if len(permitted) != len(uuid_strs):
        raise GuardDenied("无权访问集群维护目标节点")

    if default_authorization_service.check_user_permission(user, "cluster.group.read"):
        return

    from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution

    groups_by_node: dict[str, set[int]] = {u: set() for u in uuid_strs}
    for nid, gid in NodeGroupMembership.objects.filter(node_id__in=node_uuids).values_list(
        "node_id", "group_id"
    ):
        groups_by_node.setdefault(str(nid), set()).add(int(gid))
    for nid, gid in NodeGroupResolution.objects.filter(
        node_id__in=node_uuids, source="rule"
    ).values_list("node_id", "group_id"):
        groups_by_node.setdefault(str(nid), set()).add(int(gid))

    for u in uuid_strs:
        gids = groups_by_node.get(u, set())
        if not any(
            default_resource_authz_service.can_group(user, gid, "cluster.group.read")
            for gid in gids
        ):
            raise GuardDenied("缺少目标节点所属集群的读取权限")


def _authorize_runtime_host_force_release(user) -> None:
    """校验 Runtime Host 强制释放权限。"""
    if not default_authorization_service.check_user_permission(user, "runtime.force_release"):
        raise GuardDenied("缺少 runtime.force_release 权限")


def authorize_preflight(
    user,
    kind: GuardKindSpec,
    payload: Mapping[str, object],
    explicit_scope: ScopeRef | None = None,
    *,
    registry: GuardRegistry | None = None,
) -> None:
    """在 GuardEntry.preflight 前强制执行交互能力、用户状态、范围与对象级鉴权。"""
    if user is None or not getattr(user, "id", None):
        raise GuardDenied("未认证用户无法发起预检")

    principal = default_authorization_service._principal_from_user(user)
    if principal.is_disabled:
        raise GuardDenied("当前用户已停用")

    if not kind.interactive_capable:
        raise GuardDenied("该操作类型不支持交互式预检")

    is_superuser = default_authorization_service.is_superuser(user)
    # Reject an unauthorized gateway preflight before resolving the supplied
    # policy/route identifiers; it must not act as an object-existence probe.
    gateway_permission = {
        "plugin.gateway.policy_write": "plugin.gateway.manage",
        "plugin.gateway.route_revoke": "plugin.gateway.revoke",
    }.get(kind.id)
    if gateway_permission and not is_superuser:
        if not default_authorization_service.check_user_permission(user, gateway_permission):
            raise GuardDenied(f"缺少 {gateway_permission} 权限")

    active_registry = registry or default_guard_registry()
    scope = _resolve_preflight_scope(kind, payload, explicit_scope, active_registry)

    if is_superuser:
        return

    if kind.scope_kind in {"group", "node"}:
        if scope is None or scope.kind != kind.scope_kind:
            raise GuardDenied("资源范围类型不匹配")

    if scope is not None:
        if scope.kind == "group":
            _authorize_group_scope(user, scope.id, payload)
        elif scope.kind == "node":
            _authorize_node_scope(user, scope.id)

    if kind.id == "agent.tool.call":
        _authorize_agent_tool_call(user, payload)
    elif kind.id == "cluster.federation.execute":
        _authorize_federation_execute(user, payload)
    elif kind.id == "cluster.maintenance.run":
        _authorize_cluster_maintenance(user, payload)
    elif kind.id == "runtime.host.force_release":
        _authorize_runtime_host_force_release(user)
    elif kind.id == "plugin.delegated.execute":
        raw_req_uid = payload.get("requester_user_id")
        if raw_req_uid is not None and _parse_positive_int(
            raw_req_uid, message="无效的委托发起人"
        ) != int(user.id):
            raise GuardDenied("无权预检他人的插件委托操作")
    elif kind.id.endswith(".undo"):
        from src.apps.core.guard.services.undo import load_original

        row = load_original(str(payload.get("undo_of") or ""))
        if row is None:
            raise GuardDenied("待撤销记录不存在或标识无效")
        actor_uid = getattr(row, "actor_user_id", None) or getattr(
            row, "requester_user_id", None
        )
        owner_uid = getattr(row, "owner_user_id", None)
        if int(user.id) not in {actor_uid, owner_uid} and not (
            default_authorization_service.check_user_permission(
                user, "guard.history.read_all"
            )
        ):
            raise GuardDenied("无权预检他人的撤销操作")


__all__ = ["authorize_preflight"]
