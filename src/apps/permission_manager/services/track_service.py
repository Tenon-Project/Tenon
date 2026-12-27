"""LP 晋升轨道（Track）服务：管理有序权限组步骤及用户一键升/降级。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from django.db import transaction
from django.db.models import Prefetch, Q
from django.utils import timezone

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.permission_manager.default_roles import SUPER_ADMIN_GROUP_KEY
from src.apps.permission_manager.engine import (
    InvalidPermissionContextError,
    compile_user_snapshot,
    validate_contexts,
)
from src.apps.permission_manager.models import (
    PermissionGroup,
    PermissionTrack,
    PermissionTrackStep,
    UserGroupMembership,
    compute_context_hash,
)
from src.apps.permission_manager.services.group_service import PermissionServiceError, derive_group_key
from src.apps.user_manager.models import User
from src.apps.user_manager.services.admin_guard import role_exceeds_operator, target_exceeds_operator
from src.util.messages import (
    MSG_PERM_CONTEXT_INVALID,
    MSG_PERM_GROUP_NOT_FOUND,
    MSG_PERM_SUPER_GRANT_DENIED,
    MSG_PERM_TRACK_AT_BOTTOM,
    MSG_PERM_TRACK_AT_TOP,
    MSG_PERM_TRACK_CANNOT_DELETE_BUILTIN,
    MSG_PERM_TRACK_EXISTS,
    MSG_PERM_TRACK_NOT_FOUND,
    MSG_USER_NOT_FOUND,
)


def _track_queryset():
    """构造带有序步骤预取的轨道查询集（单次查询加载全部步骤与权限组）。

    Returns:
        以常数级查询加载轨道及其有序步骤的 Django 查询集。
    """
    return PermissionTrack.objects.prefetch_related(
        Prefetch(
            "steps",
            queryset=PermissionTrackStep.objects.select_related("group").order_by("order", "id"),
            to_attr="ordered_steps",
        )
    )


def _load_track(track_id: int) -> PermissionTrack | None:
    """按 ID 加载已预取步骤的轨道。

    Args:
        track_id: 晋升轨道 ID。

    Returns:
        带有 ``ordered_steps`` 的 ``PermissionTrack`` 实例，不存在时返回 None。
    """
    return _track_queryset().filter(id=track_id).first()


def serialize_track(track: PermissionTrack) -> dict[str, Any]:
    """序列化已预取 ``ordered_steps`` 的轨道（不产生额外查询）。

    Args:
        track: 带有 ``ordered_steps`` 属性的 ``PermissionTrack`` 实例。

    Returns:
        含轨道信息及有序步骤描述的字典。
    """
    steps = track.ordered_steps
    return {
        "id": track.id,
        "key": track.key,
        "name": track.name,
        "nameKey": track.name_key,
        "description": track.description,
        "builtin": track.builtin,
        "createdAt": track.created_at,
        "updatedAt": track.updated_at,
        "steps": [
            {
                "order": step.order,
                "groupId": step.group_id,
                "groupKey": step.group.key,
                "groupName": step.group.name,
                "groupNameKey": step.group.name_key,
                "weight": step.group.weight,
                "badgeColor": step.group.badge_color,
            }
            for step in steps
        ],
    }


def list_tracks() -> list[dict[str, Any]]:
    """列出全部晋升轨道（常数级查询：轨道 1 条 + 步骤 1 条，与轨道数量无关）。

    Returns:
        序列化后的晋升轨道字典列表。
    """
    tracks = _track_queryset().order_by("-builtin", "id")
    return [serialize_track(t) for t in tracks]


def create_track(
    operator,
    *,
    name: str,
    key: str = "",
    description: str = "",
    group_ids: Sequence[int] = (),
) -> dict[str, Any]:
    """创建自定义晋升轨道及其有序权限组步骤。

    Args:
        operator: 执行创建的操作者用户。
        name: 轨道唯一显示名称。
        key: 可选显式唯一键，留空时由 ``name`` 推导。
        description: 可选轨道描述。
        group_ids: 构成轨道的有序权限组 ID 序列。

    Returns:
        新建轨道的序列化字典。

    Raises:
        PermissionServiceError: 名称/键为空、已存在或引用了不存在的权限组时抛出。
    """
    from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock

    clean_name = str(name or "").strip()
    clean_key = derive_group_key(clean_name, key)
    if not clean_name or not clean_key:
        raise PermissionServiceError(MSG_PERM_TRACK_NOT_FOUND, "轨道名称或 key 不能为空")

    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        if PermissionTrack.objects.filter(key__iexact=clean_key).exists() or PermissionTrack.objects.filter(name__iexact=clean_name).exists():
            raise PermissionServiceError(MSG_PERM_TRACK_EXISTS, "晋升轨道已存在", code="TRACK_EXISTS")
        ordered_ids = _validate_track_group_ids(group_ids)
        track = PermissionTrack.objects.create(
            key=clean_key,
            name=clean_name,
            description=str(description or "").strip()[:500],
            builtin=False,
            creator=operator,
        )
        for idx, gid in enumerate(ordered_ids, start=1):
            PermissionTrackStep.objects.create(track=track, group_id=gid, order=idx)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator, "创建晋升轨道", "用户权限管理", f"track={track.key}, steps={ordered_ids}"
            )
        )
    return serialize_track(_load_track(track.id))


def update_track(
    operator,
    track_id: int,
    *,
    name: str | None = None,
    description: str | None = None,
    group_ids: Sequence[int] | None = None,
) -> dict[str, Any]:
    """更新现有晋升轨道的元数据和/或有序权限组步骤。

    Args:
        operator: 执行更新的操作者用户。
        track_id: 目标晋升轨道 ID。
        name: 可选新轨道唯一名称。
        description: 可选新描述。
        group_ids: 可选替换后的权限组 ID 序列。

    Returns:
        更新后轨道的序列化字典。

    Raises:
        PermissionServiceError: 轨道不存在、名称冲突或引用了不存在的权限组时抛出。
    """
    from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock

    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        track = PermissionTrack.objects.select_for_update().filter(id=track_id).first()
        if track is None:
            raise PermissionServiceError(MSG_PERM_TRACK_NOT_FOUND, "晋升轨道不存在", code="NOT_FOUND", http_status=404)

        if name is not None:
            clean_name = str(name).strip()
            if clean_name and clean_name != track.name:
                if PermissionTrack.objects.filter(name__iexact=clean_name).exclude(id=track.id).exists():
                    raise PermissionServiceError(MSG_PERM_TRACK_EXISTS, "晋升轨道名称已存在", code="TRACK_EXISTS")
                track.name = clean_name
        if description is not None:
            track.description = str(description).strip()[:500]

        ordered_ids = _validate_track_group_ids(group_ids) if group_ids is not None else None
        track.save()
        if ordered_ids is not None:
            PermissionTrackStep.objects.filter(track=track).delete()
            for idx, gid in enumerate(ordered_ids, start=1):
                PermissionTrackStep.objects.create(track=track, group_id=gid, order=idx)
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator, "更新晋升轨道", "用户权限管理", f"track={track.key}, steps={ordered_ids}"
            )
        )
    return serialize_track(_load_track(track.id))


def delete_track(operator, track_id: int) -> None:
    """删除非内置晋升轨道。

    Args:
        operator: 执行删除的操作者用户。
        track_id: 目标晋升轨道 ID。

    Raises:
        PermissionServiceError: 轨道不存在或为内置轨道时抛出。
    """
    from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock

    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        track = PermissionTrack.objects.select_for_update().filter(id=track_id).first()
        if track is None:
            raise PermissionServiceError(MSG_PERM_TRACK_NOT_FOUND, "晋升轨道不存在", code="NOT_FOUND", http_status=404)
        if track.builtin:
            raise PermissionServiceError(MSG_PERM_TRACK_CANNOT_DELETE_BUILTIN, "不允许删除内置晋升轨道", code="BUILTIN_IMMUTABLE")
        key = track.key
        track.delete()
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(operator, "删除晋升轨道", "用户权限管理", f"track={key}")
        )


def _permanent_super_admin_memberships(target) -> list[UserGroupMembership]:
    """读取内置超管账户（``id=1``）的永久全局 ``super_admin`` 成员关系。

    其他账户返回空列表。

    Args:
        target: 目标用户实例。

    Returns:
        需在轨道变更后保留的成员关系列表。
    """
    if target.id != 1:
        return []
    return list(
        UserGroupMembership.objects.filter(
            user=target,
            group__key=SUPER_ADMIN_GROUP_KEY,
            context_hash=compute_context_hash({}),
            expires_at__isnull=True,
        ).select_related("group")
    )


def _restore_memberships(target, memberships: Sequence[UserGroupMembership]) -> None:
    """恢复被轨道步骤覆盖的永久成员关系。

    Args:
        target: 目标用户实例。
        memberships: 事先记录的待恢复永久成员关系列表。
    """
    for item in memberships:
        UserGroupMembership.objects.get_or_create(
            user=target,
            group_id=item.group_id,
            context_hash=item.context_hash,
            defaults={
                "contexts": item.contexts,
                "expires_at": item.expires_at,
                "created_by": item.created_by,
            },
        )


def move_user_on_track(
    operator,
    track_id: int,
    user_id: int,
    *,
    direction: str,
    contexts: Mapping[str, Any] | None = None,
    expected_revision: int | None = None,
) -> dict[str, Any]:
    """在升/降级轨道上移动用户（读取、校验与写入均在同一事务内加行锁完成）。

    Args:
        operator: 执行变更的操作者用户。
        track_id: 轨道 ID。
        user_id: 目标用户 ID。
        direction: 移动方向（``"promote"`` 或 ``"demote"``）。
        contexts: 可选的成员关系权限上下文映射。
        expected_revision: 可选的用户权限乐观锁修订号。

    Returns:
        轨道变更结果摘要字典。

    Raises:
        PermissionServiceError: 校验失败、已达边界、锁冲突或越权时抛出。
    """
    from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock
    from src.apps.permission_manager.services.user_permission_service import (
        _assert_super_admin_account_intact,
        _assert_user_within_operator_ceiling,
        _bump_user_revision,
        _lock_and_check_user_revision,
    )

    if direction not in ("promote", "demote"):
        raise PermissionServiceError(MSG_PERM_TRACK_NOT_FOUND, "轨道移动方向无效")
    try:
        norm_ctx = validate_contexts(contexts)
    except InvalidPermissionContextError as exc:
        raise PermissionServiceError(MSG_PERM_CONTEXT_INVALID, str(exc), code="INVALID_CONTEXT") from exc
    ctx_hash = compute_context_hash(norm_ctx)
    now = timezone.now()

    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        track = PermissionTrack.objects.select_for_update().filter(id=track_id).first()
        if track is None:
            raise PermissionServiceError(MSG_PERM_TRACK_NOT_FOUND, "晋升轨道不存在", code="NOT_FOUND", http_status=404)
        target = User.objects.select_for_update().filter(id=user_id).first()
        if target is None:
            raise PermissionServiceError(MSG_USER_NOT_FOUND, "用户不存在", code="NOT_FOUND", http_status=404)
        _lock_and_check_user_revision(target.id, expected_revision)

        if not authz.is_superuser(operator):
            if target.id == operator.id or target_exceeds_operator(operator, target):
                raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "无权调整该用户的轨道等级", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        steps = list(track.steps.select_related("group").order_by("order", "id"))
        active_steps = [s for s in steps if not s.group.disable]
        if not active_steps:
            raise PermissionServiceError(MSG_PERM_TRACK_NOT_FOUND, "轨道未配置任何可用的启用权限组步骤")

        all_step_group_ids = [s.group_id for s in steps]
        active_step_group_ids = [s.group_id for s in active_steps]
        active_memberships = list(
            UserGroupMembership.objects.filter(
                Q(expires_at__isnull=True) | Q(expires_at__gt=now),
                user=target,
                group_id__in=active_step_group_ids,
                context_hash=ctx_hash,
            )
        )
        # 替换集合覆盖轨道全部步骤（含已禁用步骤的旧成员关系），避免旧组重新启用后并发双生效
        all_step_rows = list(
            UserGroupMembership.objects.filter(user=target, group_id__in=all_step_group_ids, context_hash=ctx_hash)
        )
        current_set = {m.group_id for m in active_memberships}

        # 找到用户在轨道可用（未禁用）步骤中的当前最高有效位置（忽略已过期的旧步骤）
        current_idx = -1
        for idx, step in enumerate(active_steps):
            if step.group_id in current_set:
                current_idx = idx

        if direction == "promote":
            if current_idx >= len(active_steps) - 1:
                raise PermissionServiceError(MSG_PERM_TRACK_AT_TOP, "用户已处于轨道最高等级", code="TRACK_AT_TOP")
            next_step = active_steps[current_idx + 1]
        else:
            if current_idx <= 0:
                raise PermissionServiceError(MSG_PERM_TRACK_AT_BOTTOM, "用户已处于轨道最低等级或不在该轨道内", code="TRACK_AT_BOTTOM")
            next_step = active_steps[current_idx - 1]

        if role_exceeds_operator(operator, next_step.group_id, assignments=[(norm_ctx, None)]):
            raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "目标权限组超出操作者权重或权限范围", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        if target.id == 1 and direction == "demote" and not norm_ctx and active_steps[current_idx].group.key == SUPER_ADMIN_GROUP_KEY:
            raise PermissionServiceError(MSG_PERM_SUPER_GRANT_DENIED, "不能降级内置超级管理员账户", code="PERMISSION_ESCALATION_DENIED", http_status=403)

        preserved = _permanent_super_admin_memberships(target)
        from_group_key = active_steps[current_idx].group.key if current_idx >= 0 else None
        if all_step_rows:
            UserGroupMembership.objects.filter(id__in=[m.id for m in all_step_rows]).delete()
        UserGroupMembership.objects.update_or_create(
            user=target,
            group=next_step.group,
            context_hash=ctx_hash,
            defaults={"contexts": norm_ctx, "expires_at": None, "created_by": operator},
        )
        _restore_memberships(target, preserved)

        _bump_user_revision(target.id)
        _assert_user_within_operator_ceiling(operator, target.id)
        _assert_super_admin_account_intact(target.id)

        action_label = "轨道晋升用户" if direction == "promote" else "轨道降级用户"
        transaction.on_commit(
            lambda: default_audit_publisher.write_audit(
                operator,
                action_label,
                "用户权限管理",
                f"track={track.key}, user={target.userName}(uid={target.id}), {from_group_key} -> {next_step.group.key}",
            )
        )

    return {
        "trackKey": track.key,
        "userId": target.id,
        "fromGroupKey": from_group_key,
        "toGroupKey": next_step.group.key,
        "toGroupName": next_step.group.name,
        "contexts": norm_ctx,
    }


def _validate_track_group_ids(group_ids: Sequence[int]) -> list[int]:
    """保序去重权限组 ID 并校验其全部存在。

    Args:
        group_ids: 原始权限组 ID 序列。

    Returns:
        保序去重且均存在的权限组 ID 列表。

    Raises:
        PermissionServiceError: 存在未找到的权限组时抛出。
    """
    deduped: list[int] = []
    seen: set[int] = set()
    for raw in group_ids:
        gid = int(raw)
        if gid not in seen:
            seen.add(gid)
            deduped.append(gid)
    if deduped:
        found = set(PermissionGroup.objects.filter(id__in=deduped).values_list("id", flat=True))
        if len(found) != len(deduped):
            raise PermissionServiceError(MSG_PERM_GROUP_NOT_FOUND, "轨道中包含不存在的权限组", code="NOT_FOUND", http_status=404)
    return deduped
