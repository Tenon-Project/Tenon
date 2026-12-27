"""插件声明式数据事务及副作用禁止门。

事务对象与 Django connection 只保留在宿主 ContextVar 中；SDK 只拥有 begin /
commit / rollback 三个固定信号，不能取得 callback、savepoint 或连接对象。
"""

from __future__ import annotations

import logging
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from threading import Lock
from typing import Callable

from django.db import connection, transaction

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.plugin_sdk.errors import PluginConflictError, PluginQuotaError


logger = logging.getLogger(__name__)

MAX_DEFERRED_CALLBACKS = 64
MAX_DEFERRED_CALLBACK_ATTEMPTS = 1_000
_SQLITE_WRITE_LOCK = Lock()


@dataclass(slots=True)
class _DeferredCallback:
    """事务结束后延迟执行的宿主回调记录。"""

    callback: Callable[[int, bool], None]
    attempt_count: int = 1
    truncated: bool = False


@dataclass
class _DataTransactionState:
    """当前活跃插件数据事务的宿主侧状态。"""

    plugin_id: str
    identity_key: tuple[object, ...]
    atomic_context: object
    token: Token | None = None
    after_finish: dict[str, _DeferredCallback] = field(default_factory=dict)
    sqlite_lock_acquired: bool = False


_ACTIVE_DATA_TRANSACTION: ContextVar[_DataTransactionState | None] = ContextVar(
    "active_plugin_data_transaction", default=None,
)


def _identity_key(identity: PluginInvocationIdentity) -> tuple[object, ...]:
    """把调用身份折叠为可比较的元组键。"""
    return (
        identity.caller_plugin_id,
        identity.final_user_id,
        tuple(identity.project_ids),
        identity.invocation_id,
        identity.source,
        identity.delegation_id,
    )


def _matches(state: _DataTransactionState, plugin_id: str, identity: PluginInvocationIdentity) -> bool:
    """判断活跃事务状态与给定插件及调用身份是否匹配。"""
    return state.plugin_id == plugin_id and state.identity_key == _identity_key(identity)


def begin_plugin_data_transaction(plugin_id: str, identity: PluginInvocationIdentity) -> None:
    """开启插件数据事务：进入原子块并登记活跃事务状态。

    Args:
        plugin_id: 事务归属的插件 ID，须与调用方一致。
        identity: 发起调用的调用身份。

    Raises:
        PluginConflictError: 事务嵌套、身份不匹配或已处于宿主原子块内。
    """
    active = _ACTIVE_DATA_TRANSACTION.get()
    if active is not None:
        raise PluginConflictError("插件数据事务不允许嵌套")
    if identity.caller_plugin_id != plugin_id:
        raise PluginConflictError("插件数据事务身份不匹配")
    if connection.in_atomic_block:
        raise PluginConflictError("插件数据事务不允许嵌套在宿主数据库事务内")
    sqlite_lock_acquired = connection.vendor == "sqlite"
    if sqlite_lock_acquired:
        _SQLITE_WRITE_LOCK.acquire()
    try:
        atomic_context = transaction.atomic()
        atomic_context.__enter__()
    except BaseException:
        if sqlite_lock_acquired:
            _SQLITE_WRITE_LOCK.release()
        raise
    state = _DataTransactionState(
        plugin_id=plugin_id,
        identity_key=_identity_key(identity),
        atomic_context=atomic_context,
        sqlite_lock_acquired=sqlite_lock_acquired,
    )
    token = _ACTIVE_DATA_TRANSACTION.set(state)
    state.token = token


def finish_plugin_data_transaction(
    plugin_id: str,
    identity: PluginInvocationIdentity,
    *,
    rollback: bool,
) -> None:
    """结束插件数据事务：提交或回滚原子块、释放锁并执行延迟回调。

    Args:
        plugin_id: 事务归属的插件 ID。
        identity: 发起调用的调用身份，须与活跃事务匹配。
        rollback: 为 True 时回滚事务，否则提交。

    Raises:
        PluginConflictError: 无活跃事务、身份不匹配或事务状态无效。
    """
    active = _ACTIVE_DATA_TRANSACTION.get()
    if active is None or not _matches(active, plugin_id, identity):
        raise PluginConflictError("插件数据事务身份不匹配")
    if active.token is None:
        raise PluginConflictError("插件数据事务状态无效")
    _ACTIVE_DATA_TRANSACTION.reset(active.token)
    transaction_error: BaseException | None = None
    try:
        if rollback:
            active.atomic_context.__exit__(RuntimeError, RuntimeError("插件数据事务回滚"), None)
        else:
            active.atomic_context.__exit__(None, None, None)
    except BaseException as exc:
        transaction_error = exc
    finally:
        if active.sqlite_lock_acquired:
            _SQLITE_WRITE_LOCK.release()

    for deferred in tuple(active.after_finish.values()):
        try:
            deferred.callback(deferred.attempt_count, deferred.truncated)
        except Exception:
            logger.exception(
                "插件数据事务结束回调失败，已隔离: plugin_id=%s invocation_id=%s",
                active.plugin_id,
                active.identity_key[3],
            )

    if transaction_error is not None:
        raise transaction_error


def defer_until_data_transaction_finished(
    plugin_id: str,
    identity: PluginInvocationIdentity,
    merge_key: str,
    callback: Callable[[int, bool], None],
) -> bool:
    """在活跃原子块退出后登记一个有界、按 owner 绑定的宿主回调。

    Args:
        plugin_id: 回调归属的插件 ID。
        identity: 发起调用的调用身份。
        merge_key: 回调合并键，同键重复登记只累加尝试计数。
        callback: 事务结束后执行的回调，接收尝试计数与截断标记。

    Returns:
        登记成功返回 True；无活跃事务时返回 False。

    Raises:
        PluginConflictError: 活跃事务身份不匹配。
        ValueError: 合并键类型、长度或内容非法。
        TypeError: 回调不可调用。
        PluginQuotaError: 单事务结束回调数量超过上限。
    """
    active = _ACTIVE_DATA_TRANSACTION.get()
    if active is None:
        return False
    if not _matches(active, plugin_id, identity):
        raise PluginConflictError("插件数据事务结束回调身份不匹配")
    if type(merge_key) is not str or not merge_key or len(merge_key) > 128:
        raise ValueError("数据事务结束回调合并键无效")
    if not callable(callback):
        raise TypeError("数据事务结束回调必须可调用")
    existing = active.after_finish.get(merge_key)
    if existing is not None:
        if existing.attempt_count < MAX_DEFERRED_CALLBACK_ATTEMPTS:
            existing.attempt_count += 1
        else:
            existing.truncated = True
        return True
    if len(active.after_finish) >= MAX_DEFERRED_CALLBACKS:
        raise PluginQuotaError("单个插件数据事务的结束回调数量超过上限")
    active.after_finish[merge_key] = _DeferredCallback(callback=callback)
    return True


def assert_data_transaction_owner(plugin_id: str, identity: PluginInvocationIdentity) -> None:
    """断言当前调用身份与活跃数据事务属主一致。

    Args:
        plugin_id: 期望的插件 ID。
        identity: 当前调用的调用身份。

    Raises:
        PluginConflictError: 存在活跃事务但身份不匹配。
    """
    active = _ACTIVE_DATA_TRANSACTION.get()
    if active is not None and not _matches(active, plugin_id, identity):
        raise PluginConflictError("插件数据事务调用身份不匹配")


def assert_external_side_effect_allowed(operation: str) -> None:
    """断言当前不在数据事务内，允许执行外部副作用操作。

    Args:
        operation: 被拦截的外部能力操作名。

    Raises:
        PluginConflictError: 数据事务活跃时调用外部能力。
    """
    if _ACTIVE_DATA_TRANSACTION.get() is not None:
        raise PluginConflictError(f"数据事务中禁止调用外部能力: {operation}")


def is_plugin_data_transaction_active() -> bool:
    """返回当前上下文是否存在活跃的插件数据事务。"""
    return _ACTIVE_DATA_TRANSACTION.get() is not None


__all__ = [
    "MAX_DEFERRED_CALLBACKS",
    "MAX_DEFERRED_CALLBACK_ATTEMPTS",
    "assert_data_transaction_owner",
    "assert_external_side_effect_allowed",
    "begin_plugin_data_transaction",
    "defer_until_data_transaction_finished",
    "finish_plugin_data_transaction",
    "is_plugin_data_transaction_active",
]
