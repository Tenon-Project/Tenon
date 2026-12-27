"""定时清理已过期的 LP 临时权限节点、临时继承边与临时成员关系。"""
from __future__ import annotations

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from src.apps.core.authz.resource.cache import invalidate_resource_authz_cache
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
    UserPermissionNode,
    UserPermissionRevision,
)
from src.apps.permission_manager.signals import suppress_permission_invalidation_signals
from src.util.logger import Log

DEFAULT_CLEANUP_BATCH_SIZE = 500


def cleanup_expired_permissions(*, batch_size: int = DEFAULT_CLEANUP_BATCH_SIZE) -> dict[str, int]:
    """按有界批次删除已过期的临时授权记录。

    无过期项时零写入，并合并触发单次缓存失效。

    Args:
        batch_size: 每张表每轮最多清理的记录条数。

    Returns:
        包含各类别清理计数与是否仍有剩余（``hasMore``）的字典。
    """
    from src.apps.auth.service import (
        bump_global_permission_version_in_tx,
        invalidate,
        invalidate_all,
    )
    from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock

    limit = max(1, int(batch_size or DEFAULT_CLEANUP_BATCH_SIZE))
    now = timezone.now()
    affected_group_ids: set[int] = set()
    affected_user_ids: set[int] = set()
    g_nodes = u_nodes = g_links = u_groups = 0
    has_more = False

    def _delete_expired_locked(model, owner_field: str) -> tuple[int, set[int], bool]:
        """锁定并删除指定模型中最多 ``limit`` 条已过期记录。

        Args:
            model: 含有 ``expires_at`` 字段的 Django 模型类。
            owner_field: 标识所属权限组或用户的外键列名。

        Returns:
            ``(删除条数, 受影响归属者 ID 集合, 是否仍有更多待清理记录)`` 三元组。
        """
        cand_ids = list(
            model.objects.filter(expires_at__isnull=False, expires_at__lte=now)
            .order_by("id")
            .values_list("id", flat=True)[: limit + 1]
        )
        more = len(cand_ids) > limit
        target_ids = cand_ids[:limit]
        if not target_ids:
            return 0, set(), more
        # 锁定候选记录后再次核对过期条件，避免删除事务间刚刚续期的规则
        verified = list(
            model.objects.select_for_update()
            .filter(id__in=target_ids, expires_at__isnull=False, expires_at__lte=now)
            .order_by("id")
            .values_list("id", owner_field)
        )
        if not verified:
            return 0, set(), more
        owners = {int(owner_id) for _, owner_id in verified}
        deleted, _ = model.objects.filter(id__in=[rid for rid, _ in verified]).delete()
        return deleted, owners, more

    with transaction.atomic(), suppress_permission_invalidation_signals():
        _acquire_inheritance_graph_lock()
        g_nodes, gn_owners, gn_more = _delete_expired_locked(GroupPermissionNode, "group_id")
        g_links, gl_owners, gl_more = _delete_expired_locked(GroupInheritance, "child_id")
        u_nodes, un_owners, un_more = _delete_expired_locked(UserPermissionNode, "user_id")
        u_groups, ug_owners, ug_more = _delete_expired_locked(UserGroupMembership, "user_id")
        has_more = gn_more or gl_more or un_more or ug_more
        affected_group_ids = gn_owners | gl_owners
        affected_user_ids = un_owners | ug_owners

        if affected_group_ids:
            PermissionGroup.objects.select_for_update().filter(id__in=sorted(affected_group_ids)).update(
                revision=F("revision") + 1,
                updated_at=now,
            )
            bump_global_permission_version_in_tx()
        if affected_user_ids:
            uid_list = sorted(affected_user_ids)
            existing_rev_uids = set(
                UserPermissionRevision.objects.select_for_update()
                .filter(user_id__in=uid_list)
                .values_list("user_id", flat=True)
            )
            if existing_rev_uids:
                UserPermissionRevision.objects.filter(user_id__in=existing_rev_uids).update(
                    revision=F("revision") + 1,
                    updated_at=now,
                )
            missing_rev = [
                UserPermissionRevision(user_id=uid, revision=2)
                for uid in uid_list
                if uid not in existing_rev_uids
            ]
            if missing_rev:
                UserPermissionRevision.objects.bulk_create(missing_rev, ignore_conflicts=True)

        total = g_nodes + u_nodes + g_links + u_groups
        if g_nodes or g_links:
            transaction.on_commit(invalidate_all)
        elif u_nodes or u_groups:
            uid_snapshot = sorted(affected_user_ids)

            def _invalidate_affected_users() -> None:
                """失效全部受影响用户的权限快照缓存。"""
                for uid in uid_snapshot:
                    invalidate(uid)

            transaction.on_commit(_invalidate_affected_users)
        if total > 0:
            invalidate_resource_authz_cache()

    if total:
        Log.info(
            f"[LP清理] 已清理过期临时权限记录: group_nodes={g_nodes}, user_nodes={u_nodes}, "
            f"inheritances={g_links}, memberships={u_groups}, has_more={has_more}"
        )
    return {
        "groupNodes": g_nodes,
        "userNodes": u_nodes,
        "inheritances": g_links,
        "memberships": u_groups,
        "hasMore": has_more,
    }
