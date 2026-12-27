"""权限模型变更后的精细化缓存失效钩子。

- 单用户表变更在事务内推进用户修订，提交后失效该用户缓存。
- 全局权限结构变更在事务内推进全局代次，提交后失效组拓扑图、目录与用户快照。
"""
from __future__ import annotations

from contextlib import contextmanager
import threading

from django.db import transaction
from django.db.models import QuerySet
from django.db.models.signals import post_delete, post_save

from src.apps.auth.service import (
    bump_global_permission_version_in_tx,
    bump_user_permission_revision_in_tx,
    invalidate,
    invalidate_all,
)
from src.apps.core.authz.resource.cache import invalidate_resource_authz_cache
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    ResourceGrant,
    ResourceRoleTemplate,
    UserGroupMembership,
    UserPermissionNode,
)
from src.apps.user_manager.models import User

_SIGNAL_LOCAL = threading.local()


@contextmanager
def suppress_permission_invalidation_signals():
    """在批量事务清理期间抑制逐行 post_save/post_delete 缓存失效。

    由调用方在批量操作结束后统一合并触发一次失效。
    """
    depth = int(getattr(_SIGNAL_LOCAL, "suppress_depth", 0) or 0)
    _SIGNAL_LOCAL.suppress_depth = depth + 1
    try:
        yield
    finally:
        _SIGNAL_LOCAL.suppress_depth = max(0, int(getattr(_SIGNAL_LOCAL, "suppress_depth", 1)) - 1)


def _is_invalidation_suppressed() -> bool:
    """判断当前线程是否处于权限缓存失效信号抑制状态。

    Returns:
        抑制深度大于 0 时返回 True。
    """
    return bool(getattr(_SIGNAL_LOCAL, "suppress_depth", 0))


def _invalidate_all_after_commit(**kwargs) -> None:
    """同事务内立即推进主库权威全局代次，提交后再通知共享缓存与资源鉴权失效。

    Args:
        **kwargs: 信号附加关键字参数（本处理器忽略）。
    """
    if _is_invalidation_suppressed():
        return
    bump_global_permission_version_in_tx()
    transaction.on_commit(invalidate_all)
    invalidate_resource_authz_cache()


def _invalidate_single_user_after_commit(instance, origin=None, **kwargs) -> None:
    """同事务内立即推进单用户权威修订号，提交后再失效该用户缓存。

    Args:
        instance: 发生变更的用户权限模型实例。
        origin: 信号来源对象或查询集（用于识别级联删除用户）。
        **kwargs: 其他信号关键字参数。
    """
    if _is_invalidation_suppressed():
        return
    user_id = getattr(instance, "user_id", None)
    if user_id:
        uid = int(user_id)
        deleting_user = isinstance(origin, User) or (
            isinstance(origin, QuerySet) and origin.model is User
        )
        if not deleting_user:
            bump_user_permission_revision_in_tx(uid)
        transaction.on_commit(lambda: invalidate(uid))
    else:
        bump_global_permission_version_in_tx()
        transaction.on_commit(invalidate_all)
    invalidate_resource_authz_cache()


def _refresh_guard_inbox_after_commit(instance, **kwargs) -> None:
    """成员/个人权限变化后触发 Guard 待办索引重算。

    Args:
        instance: 发生变更的用户权限模型实例。
        **kwargs: 其他信号关键字参数。
    """
    if _is_invalidation_suppressed():
        return
    if not getattr(instance, "user_id", None):
        return

    def _enqueue() -> None:
        """将 Guard 待办索引对账任务入队。"""
        try:
            from src.apps.core.guard.tasks import enqueue_inbox_reconcile

            enqueue_inbox_reconcile()
        except Exception as exc:
            from src.util.logger import Log

            Log.warning(f"Guard 待办索引刷新入队失败: {exc}")

    transaction.on_commit(_enqueue)


for _global_model in (
    PermissionCode,
    PermissionGroup,
    GroupInheritance,
    GroupPermissionNode,
    ResourceRoleTemplate,
    ResourceGrant,
):
    post_save.connect(_invalidate_all_after_commit, sender=_global_model)
    post_delete.connect(_invalidate_all_after_commit, sender=_global_model)

for _user_model in (
    UserGroupMembership,
    UserPermissionNode,
):
    post_save.connect(_invalidate_single_user_after_commit, sender=_user_model)
    post_delete.connect(_invalidate_single_user_after_commit, sender=_user_model)
    post_save.connect(_refresh_guard_inbox_after_commit, sender=_user_model)
    post_delete.connect(_refresh_guard_inbox_after_commit, sender=_user_model)
