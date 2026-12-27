"""将数据库并发冲突归类为插件可重试错误。"""

from __future__ import annotations

from django.db import InterfaceError, OperationalError

from src.plugin_sdk.errors import PluginConflictError, PluginError, PluginUnavailableError


_TRANSIENT_CONFLICT_SQLSTATES = frozenset({"40001", "40P01"})


def is_transient_database_conflict(error: OperationalError) -> bool:
    """识别 SQLite 锁争用及 PostgreSQL 序列化失败和死锁。"""

    message = str(error).lower()
    if "locked" in message or "busy" in message:
        return True
    cause = error.__cause__
    if cause is None:
        return False
    try:
        sqlstate = cause.sqlstate
    except AttributeError:
        try:
            sqlstate = cause.pgcode
        except AttributeError:
            return False
    return str(sqlstate or "").upper() in _TRANSIENT_CONFLICT_SQLSTATES


def plugin_data_error(error: InterfaceError | OperationalError) -> PluginError:
    """将数据库底层异常映射为插件域错误类型。

    Args:
        error: 捕获到的数据库接口错误或操作错误。

    Returns:
        瞬时并发冲突时返回 PluginConflictError，否则返回 PluginUnavailableError。
    """
    if isinstance(error, OperationalError) and is_transient_database_conflict(error):
        return PluginConflictError("数据操作发生瞬时并发冲突")
    return PluginUnavailableError("插件数据存储暂时不可用")
