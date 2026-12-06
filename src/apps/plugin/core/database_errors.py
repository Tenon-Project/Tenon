"""将数据库并发冲突归类为插件可重试错误。"""

from __future__ import annotations

from django.db import OperationalError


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
