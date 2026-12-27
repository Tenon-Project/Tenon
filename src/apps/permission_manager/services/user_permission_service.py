"""LP 用户权限服务：多组管理、个人权限节点覆写与权限溯源检查器。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from src.apps.auth.service import current_permission_generation, get_active_permission_codes, get_permission_snapshot
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.permission_manager.engine import (
    InvalidPermissionContextError,
    compile_user_snapshot,
    resolve_effective_codes,
    resolve_permission,
    validate_contexts,
)
from src.apps.permission_manager.models import (
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
    UserPermissionNode,
    UserPermissionRevision,
    compute_context_hash,
)
from src.apps.permission_manager.services.group_service import (
    MSG_PERM_VERSION_CONFLICT,
    PermissionServiceError,
    _acquire_inheritance_graph_lock,
    _validate_node_entries,
    parse_optional_expiry,
)
from src.apps.user_manager.models import User
from src.apps.user_manager.services.admin_guard import (
    nodes_exceed_operator,
    role_exceeds_operator,
    snapshot_exceeds_operator,
    target_exceeds_operator,
)
from src.util.messages import (
    MSG_PERM_CONTEXT_INVALID,
    MSG_PERM_GROUP_NOT_FOUND,
    MSG_PERM_SUPER_GRANT_DENIED,
    MSG_PERM_WILDCARD_ESCALATION,
    MSG_USER_NOT_FOUND,
)
from src.util.permissions import PERM_PERMISSION_MANAGE


def _assert_user_within_operator_ceiling(operator, user_id: int) -> None:
    """事务内后置校验：用户编译后的最终权限不得超出非超管操作者天花板。

    必须在写入之后、提交之前调用，且强制绕过共享缓存（``use_cache=False``），
    以拦住“删除个人 deny 节点后暴露继承权限”“换组后叠加已有个人节点”等场景。

    Args:
        operator: 操作者用户。
        user_id: 目标用户 ID。

    Raises:
        PermissionServiceError: 最终权限快照超出操作者天花板时抛出。
    """
    if authz.is_superuser(operator):
        return
    uid = int(user_id)
    snapshot = compile_user_snapshot(uid, use_cache=False)
    if snapshot.is_superuser or snapshot_exceeds_operator(
        operator,
        snapshot,
        compile_target_at=lambda dt, target_uid=uid: compile_user_snapshot(target_uid, now=dt, use_cache=False),
        compile_operator_at=lambda dt: compile_user_snapshot(operator.id, now=dt, use_cache=False),
    ):
        raise PermissionServiceError(
            MSG_PERM_SUPER_GRANT_DENIED,
            "变更后的用户最终权限超出操作者范围",
            code="PERMISSION_ESCALATION_DENIED",
            http_status=403,
        )


def _assert_super_admin_account_intact(user_id: int) -> None:
    """校验内置超管账户（``id=1``）写入后仍保有全局 super_admin 权限。

    Args:
        user_id: 目标用户 ID。

    Raises:
        PermissionServiceError: 超管权限丢失时抛出以触发事务回滚。
    """
    if int(user_id) != 1:
        return
    if not compile_user_snapshot(1, use_cache=False).is_superuser:
        raise PermissionServiceError(
            MSG_PERM_SUPER_GRANT_DENIED,
            "不能移除内置超级管理员账户的永久 super_admin 组",
            code="PERMISSION_ESCALATION_DENIED",
            http_status=403,
        )


def _get_user_revision(user_id: int) -> int:
    """获取用户当前的乐观锁修订号。

    Args:
        user_id: 目标用户 ID。

    Returns:
        已存储的修订号整数，无记录时默认返回 ``1``。
    """
    rev = UserPermissionRevision.objects.filter(user_id=user_id).values_list("revision", flat=True).first()
    return int(rev) if rev is not None else 1


def _lock_and_check_user_revision(user_id: int, expected_revision: int | None) -> UserPermissionRevision:
    """锁定用户修订号行并在提供 ``expected_revision`` 时校验一致。

    Args:
        user_id: 目标用户 ID。
        expected_revision: 可选的客户端传入乐观锁修订号。

    Returns:
        已加锁的 ``UserPermissionRevision`` 行。

    Raises:
        PermissionServiceError: 当前修订号与 ``expected_revision`` 不一致时返回 409。
    """
    row, _ = UserPermissionRevision.objects.get_or_create(user_id=user_id, defaults={"revision": 1})
    locked = UserPermissionRevision.objects.select_for_update().get(user_id=row.user_id)
    if expected_revision is not None and int(locked.revision) != int(expected_revision):
        raise PermissionServiceError(
            MSG_PERM_VERSION_CONFLICT,
            "用户权限已被其他人修改，请刷新后重试",
            code="VERSION_CONFLICT",
            http_status=409,
        )
    return locked


def _bump_user_revision(user_id: int) -> None:
    """在当前事务内递增 ``user_id`` 的乐观锁修订号。

    Args:
        user_id: 目标用户 ID。
    """
    updated = UserPermissionRevision.objects.filter(user_id=user_id).update(
        revision=F("revision") + 1,
        updated_at=timezone.now(),
    )
    if updated == 0:
        UserPermissionRevision.objects.get_or_create(user_id=user_id, defaults={"revision": 2})


def get_user_permission_detail(user_id: int, *, preview_context: Mapping[str, str] | None = None) -> dict[str, Any]:
    """一致性读取用户的权限组、直授节点与生效权限。

    若读取期间发生并发修订号或全局代次变化，最多重试 3 次。

    Args:
        user_id: 目标用户 ID。
        preview_context: 可选的生效权限解析上下文映射。

    Returns:
        包含用户信息、修订号、成员关系、直授节点及生效裁决的字典。

    Raises:
        PermissionServiceError: 用户不存在或并发修改导致无法获得一致快照时抛出。
    """
    target = User.objects.filter(id=user_id).first()
    if target is None:
        raise PermissionServiceError(MSG_USER_NOT_FOUND, "用户不存在", code="NOT_FOUND", http_status=404)

    memberships = []
    direct_nodes = []
    snapshot = None
    consistent = False
    rev_before = _get_user_revision(target.id)
    for _ in range(3):
        with transaction.atomic():
            generation_before = current_permission_generation()
            rev_before = _get_user_revision(target.id)
            memberships = list(
                UserGroupMembership.objects.filter(user=target)
                .select_related("group")
                .order_by("-group__weight", "group_id")
            )
            direct_nodes = list(UserPermissionNode.objects.filter(user=target).order_by("node", "id"))
            snapshot = compile_user_snapshot(target.id, use_cache=False)
            catalog_codes = get_active_permission_codes()
            rev_after = _get_user_revision(target.id)
            generation_after = current_permission_generation()
        if rev_before == rev_after and generation_before == generation_after:
            consistent = True
            break
    if not consistent or snapshot is None:
        raise PermissionServiceError(
            MSG_PERM_VERSION_CONFLICT,
            "用户权限正在并发修改，请重试",
            code="VERSION_CONFLICT",
            http_status=409,
        )
    decisions = resolve_effective_codes(snapshot, catalog_codes, context=preview_context)

    return {
        "userId": target.id,
        "userName": target.userName,
        "realName": target.realName,
        "revision": rev_before,
        "isSuperuser": snapshot.is_superuser,
        "maxWeight": snapshot.max_weight,
        "groups": [
            {
                "id": m.id,
                "groupId": m.group_id,
                "groupKey": m.group.key,
                "groupName": m.group.name,
                "groupNameKey": m.group.name_key,
                "weight": m.group.weight,
                "badgeColor": m.group.badge_color,
                "builtin": m.group.builtin,
                "disable": m.group.disable,
                "contexts": m.contexts or {},
                "expiresAt": m.expires_at,
            }
            for m in memberships
        ],
        "nodes": [
            {
                "id": n.id,
                "node": n.node,
                "value": n.value,
                "contexts": n.contexts or {},
                "expiresAt": n.expires_at,
                "remark": n.remark,
                "createdAt": n.created_at,
                "updatedAt": n.updated_at,
            }
            for n in direct_nodes
        ],
        "effectivePermissions": {
            code: {
                "allowed": dec.allowed,
                "value": dec.value,
                "reason": dec.reason,
                "sourceGroupKey": dec.matched_rule.source_group_key if dec.matched_rule else "",
                "sourceGroupName": dec.matched_rule.source_group_name if dec.matched_rule else "",
                "matchedNode": dec.matched_rule.node if dec.matched_rule else "",
                "weight": dec.matched_rule.weight if dec.matched_rule else 0,
                "inheritanceChain": list(dec.matched_rule.inheritance_chain) if dec.matched_rule else [],
            }
            for code, dec in decisions.items()
            if dec.value is not None or dec.reason == "super_admin"
        },
    }


def set_user_groups(
    operator,
    user_id: int,
    memberships: Sequence[Mapping[str, Any]],
    *,
    expected_revision: int | None = None,
    _skip_ceiling_check: bool = False,
    _version_checked: bool = False,
    _bump_revision: bool = True,
    _skip_precheck: bool = False,
    _skip_graph_lock: bool = False,
) -> dict[str, Any]:
    """原子替换用户权限组成员关系，并在统一锁序事务内校验重复项与最终权限未超出操作者天花板。

    Args:
        operator: 执行更新的操作者用户。
        user_id: 目标用户 ID。
        memberships: 替换后的成员关系条目序列。
        expected_revision: 可选的用户权限乐观锁修订号。
        _skip_ceiling_check: 内部参数，供 ``save_user_permissions_bundle`` 批处理延后校验。
        _version_checked: 内部参数，表示已完成修订号校验。
        _bump_revision: 内部参数，控制是否递增修订号。
        _skip_precheck: 内部参数，表示已完成操作者前置校验。
        _skip_graph_lock: 内部参数，表示已持有继承图锁。

    Returns:
        更新后的用户权限详情字典。

    Raises:
        PermissionServiceError: 参数、锁冲突、内置保护或防提权校验失败时抛出。
    """
    now = timezone.now()
    with transaction.atomic():
        if not _skip_graph_lock:
            _acquire_inheritance_graph_lock()
        locked_target = User.objects.select_for_update().filter(id=user_id).first()
        if locked_target is None:
            raise PermissionServiceError(MSG_USER_NOT_FOUND, "用户不存在", code="NOT_FOUND", http_status=404)
        if not _version_checked:
            _lock_and_check_user_revision(locked_target.id, expected_revision)

        is_super = authz.is_superuser(operator)
        if not is_super and not _skip_precheck:
            if locked_target.id == operator.id:
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "非超管无法修改自身所属权限组", code="PERMISSION_ESCALATION_DENIED", http_status=403)
            if target_exceeds_operator(operator, locked_target):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无权修改权限高于或等于自身的账户", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        existing_expiries = {
            (m.group_id, m.context_hash): m.expires_at for m in UserGroupMembership.objects.filter(user=locked_target)
        }
        parsed, group_ids = _parse_memberships(memberships, existing_expiries=existing_expiries)
        existing_groups = {g.id: g for g in PermissionGroup.objects.filter(id__in=group_ids)}
        if len(existing_groups) != len(group_ids):
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "指定的权限组不存在", code="NOT_FOUND", http_status=404)

        active_gids_to_check: set[int] = set()
        for entry in parsed:
            gid = entry["group_id"]
            chash = compute_context_hash(entry["contexts"])
            exp = entry["expires_at"]
            prev_exp = existing_expiries.get((gid, chash))
            if not (exp is not None and exp <= now and prev_exp is not None and exp == prev_exp):
                active_gids_to_check.add(gid)

        for gid in sorted(active_gids_to_check):
            assignments = [
                (entry["contexts"], entry["expires_at"])
                for entry in parsed
                if entry["group_id"] == gid and not (entry["expires_at"] is not None and entry["expires_at"] <= now)
            ]
            if role_exceeds_operator(operator, gid, assignments=assignments):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无法为用户分配超出自身权重或权限的组", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        # 保护内置超管账户（id=1）至少保留全局 super_admin 组
        if locked_target.id == 1:
            has_global_super = any(
                existing_groups[p["group_id"]].key == "super_admin" and not p["contexts"] and p["expires_at"] is None
                for p in parsed
            )
            if not has_global_super:
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "不能移除内置超级管理员账户的永久 super_admin 组", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        UserGroupMembership.objects.filter(user=locked_target).delete()
        for entry in parsed:
            UserGroupMembership.objects.update_or_create(
                user=locked_target,
                group_id=entry["group_id"],
                context_hash=compute_context_hash(entry["contexts"]),
                defaults={
                    "contexts": entry["contexts"],
                    "expires_at": entry["expires_at"],
                    "created_by": operator,
                },
            )
        if _bump_revision:
            _bump_user_revision(locked_target.id)
        if not _skip_ceiling_check:
            _assert_user_within_operator_ceiling(operator, locked_target.id)
            _assert_super_admin_account_intact(locked_target.id)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                "更新用户权限组",
                "用户权限管理",
                f"target={locked_target.userName}(uid={locked_target.id}), groups={sorted(group_ids)}",
            )
        )
    return get_user_permission_detail(locked_target.id)


def _entry_group_id(entry: Mapping[str, Any]) -> int:
    """提取成员关系条目中的权限组 ID（非法值返回 0）。

    Args:
        entry: 成员关系条目字典。

    Returns:
        解析出的权限组 ID，缺失或非法时返回 ``0``。
    """
    try:
        return int(entry.get("groupId") or entry.get("group_id") or 0)
    except (TypeError, ValueError):
        return 0


def _parse_memberships(
    memberships: Sequence[Mapping[str, Any]],
    *,
    existing_expiries: Mapping[tuple[int, str], Any] | None = None,
) -> tuple[list[dict[str, Any]], set[int]]:
    """校验并归一化成员关系条目。

    Args:
        memberships: 原始成员关系条目序列。
        existing_expiries: 现有 ``(group_id, context_hash) -> expires_at`` 映射，用于放行未修改的历史过期时间。

    Returns:
        ``(归一化条目列表, 权限组 ID 集合)`` 二元组。

    Raises:
        PermissionServiceError: 条目非法、重复或过期时间无效时抛出。
    """
    parsed: list[dict[str, Any]] = []
    group_ids: set[int] = set()
    seen_pairs: set[tuple[int, str]] = set()
    for entry in memberships:
        gid = _entry_group_id(entry)
        if gid <= 0:
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "权限组 ID 无效")
        try:
            ctx = validate_contexts(entry.get("contexts"))
        except InvalidPermissionContextError as exc:
            raise PermissionServiceError(MSG_PERM_CONTEXT_INVALID, str(exc), code="INVALID_CONTEXT") from exc
        ctx_hash = compute_context_hash(ctx)
        if (gid, ctx_hash) in seen_pairs:
            raise PermissionServiceError(
                MSG_PERM_CONTEXT_INVALID,
                "同一请求中包含重复的权限组与上下文成员关系",
                code="DUPLICATE_ENTRY",
            )
        seen_pairs.add((gid, ctx_hash))
        exp = parse_optional_expiry(
            entry.get("expiresAt") or entry.get("expires_at"),
            allow_existing_dt=(existing_expiries or {}).get((gid, ctx_hash)),
        )
        group_ids.add(gid)
        parsed.append({"group_id": gid, "contexts": ctx, "expires_at": exp})
    return parsed, group_ids


def update_user_nodes(
    operator,
    user_id: int,
    *,
    upsert: Sequence[Mapping[str, Any]] = (),
    remove: Sequence[Mapping[str, Any]] = (),
    replace_all: bool = False,
    expected_revision: int | None = None,
    _skip_ceiling_check: bool = False,
    _version_checked: bool = False,
    _bump_revision: bool = True,
    _skip_precheck: bool = False,
    _skip_graph_lock: bool = False,
) -> dict[str, Any]:
    """原子增删用户直授权限节点，并在统一锁序事务内校验最终权限未超出操作者天花板。

    Args:
        operator: 执行更新的操作者用户。
        user_id: 目标用户 ID。
        upsert: 待新增或更新的节点条目序列。
        remove: 当 ``replace_all`` 为 False 时待删除的节点条目序列。
        replace_all: 为 True 时先清空现有直授节点再写入 ``upsert``。
        expected_revision: 可选的用户权限乐观锁修订号。
        _skip_ceiling_check: 内部参数，供 ``save_user_permissions_bundle`` 批处理延后校验。
        _version_checked: 内部参数，表示已完成修订号校验。
        _bump_revision: 内部参数，控制是否递增修订号。
        _skip_precheck: 内部参数，表示已完成操作者前置校验。
        _skip_graph_lock: 内部参数，表示已持有继承图锁。

    Returns:
        更新后的用户权限详情字典。

    Raises:
        PermissionServiceError: 校验、锁冲突或防提权检查失败时抛出。
    """
    with transaction.atomic():
        if not _skip_graph_lock:
            _acquire_inheritance_graph_lock()
        locked_target = User.objects.select_for_update().filter(id=user_id).first()
        if locked_target is None:
            raise PermissionServiceError(MSG_USER_NOT_FOUND, "用户不存在", code="NOT_FOUND", http_status=404)
        if not _version_checked:
            _lock_and_check_user_revision(locked_target.id, expected_revision)

        if not authz.is_superuser(operator) and not _skip_precheck:
            if locked_target.id == operator.id:
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "非超管无法修改自身直授权限节点", code="PERMISSION_ESCALATION_DENIED", http_status=403)
            if target_exceeds_operator(operator, locked_target):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无权修改权限高于或等于自身的账户节点", code="PERMISSION_ESCALATION_DENIED", http_status=403)
        existing_expiries = {
            (n.node, n.context_hash): n.expires_at for n in UserPermissionNode.objects.filter(user=locked_target)
        }
        normalized_upsert = _validate_node_entries(upsert, existing_expiries=existing_expiries)
        if normalized_upsert and nodes_exceed_operator(operator, normalized_upsert):
            raise PermissionServiceError(MSG_PERM_WILDCARD_ESCALATION, "待授予的用户节点超出操作者权限范围", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        if replace_all:
            UserPermissionNode.objects.filter(user=locked_target).delete()
        else:
            for item in remove:
                node_id = item.get("id")
                if node_id:
                    UserPermissionNode.objects.filter(user=locked_target, id=node_id).delete()
                else:
                    node_str = str(item.get("node") or "").strip()
                    ctx_hash = compute_context_hash(item.get("contexts") if isinstance(item.get("contexts"), Mapping) else {})
                    if node_str:
                        UserPermissionNode.objects.filter(user=locked_target, node=node_str, context_hash=ctx_hash).delete()

        for item in normalized_upsert:
            UserPermissionNode.objects.update_or_create(
                user=locked_target,
                node=item["node"],
                context_hash=compute_context_hash(item["contexts"]),
                defaults={
                    "value": item["value"],
                    "contexts": item["contexts"],
                    "expires_at": item["expires_at"],
                    "remark": item["remark"],
                    "created_by": operator,
                },
            )
        if _bump_revision:
            _bump_user_revision(locked_target.id)
        if not _skip_ceiling_check:
            _assert_user_within_operator_ceiling(operator, locked_target.id)
            _assert_super_admin_account_intact(locked_target.id)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                "更新用户直授权限节点",
                "用户权限管理",
                f"target={locked_target.userName}(uid={locked_target.id}), replace={replace_all}, upsert={len(normalized_upsert)}, remove={len(remove)}",
            )
        )
    return get_user_permission_detail(locked_target.id)


def save_user_permissions_bundle(
    operator,
    user_id: int,
    *,
    groups: Sequence[Mapping[str, Any]] | None = None,
    nodes: Sequence[Mapping[str, Any]] | None = None,
    expected_revision: int | None = None,
) -> dict[str, Any]:
    """在单个统一锁序事务内原子更新用户权限组与个人权限节点。

    全量写入完成后统一校验最终拟议权限与内置超管账户完整性。

    Args:
        operator: 执行更新的操作者用户。
        user_id: 目标用户 ID。
        groups: 可选的替换权限组成员关系列表。
        nodes: 可选的替换个人直授权限节点列表。
        expected_revision: 可选的用户权限乐观锁修订号。

    Returns:
        更新后的用户权限详情字典。

    Raises:
        PermissionServiceError: 权限不足、校验失败、锁冲突或防提权检查失败时抛出。
    """
    if nodes is not None and not authz.is_superuser(operator) and not authz.check_user_permission(operator, PERM_PERMISSION_MANAGE):
        raise PermissionServiceError(
            MSG_PERM_SUPER_GRANT_DENIED,
            "缺少修改用户直授节点的 permission.manage 权限",
            code="PERMISSION_DENIED",
            http_status=403,
        )

    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        locked_target = User.objects.select_for_update().filter(id=user_id).first()
        if locked_target is None:
            raise PermissionServiceError(MSG_USER_NOT_FOUND, "用户不存在", code="NOT_FOUND", http_status=404)
        _lock_and_check_user_revision(locked_target.id, expected_revision)
        if not authz.is_superuser(operator):
            if locked_target.id == operator.id:
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "非超管无法修改自身权限", code="PERMISSION_ESCALATION_DENIED", http_status=403)
            if target_exceeds_operator(operator, locked_target):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无权修改权限高于或等于自身的账户", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        if groups is not None:
            set_user_groups(
                operator,
                locked_target.id,
                groups,
                _skip_ceiling_check=True,
                _version_checked=True,
                _bump_revision=False,
                _skip_precheck=True,
                _skip_graph_lock=True,
            )
        if nodes is not None:
            update_user_nodes(
                operator,
                locked_target.id,
                upsert=nodes,
                replace_all=True,
                _skip_ceiling_check=True,
                _version_checked=True,
                _bump_revision=False,
                _skip_precheck=True,
                _skip_graph_lock=True,
            )
        _bump_user_revision(locked_target.id)
        _assert_user_within_operator_ceiling(operator, locked_target.id)
        _assert_super_admin_account_intact(locked_target.id)
    return get_user_permission_detail(locked_target.id)


def inspect_user_permission(
    user_id: int,
    permission_code: str,
    contexts: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """评估指定用户的单个权限码并返回完整裁决溯源信息。

    Args:
        user_id: 目标用户 ID。
        permission_code: 待检查的权限码。
        contexts: 可选的上下文映射。

    Returns:
        包含用户标识、裁决结果与规则溯源链的字典。

    Raises:
        PermissionServiceError: 用户不存在或上下文非法时抛出。
    """
    target = User.objects.filter(id=user_id).first()
    if target is None:
        raise PermissionServiceError(MSG_USER_NOT_FOUND, "用户不存在", code="NOT_FOUND", http_status=404)
    try:
        validated_ctx = validate_contexts(contexts)
    except InvalidPermissionContextError as exc:
        raise PermissionServiceError(MSG_PERM_CONTEXT_INVALID, str(exc), code="INVALID_CONTEXT") from exc

    if target.disable:
        return {
            "userId": target.id,
            "userName": target.userName,
            "allowed": False,
            "code": permission_code,
            "value": False,
            "reason": "disabled",
            "matchedRule": None,
            "overriddenRules": [],
            "queryContexts": validated_ctx,
        }

    snapshot = get_permission_snapshot(target.id)
    decision = resolve_permission(snapshot, permission_code, validated_ctx)
    return {
        "userId": target.id,
        "userName": target.userName,
        **decision.to_dict(),
    }
