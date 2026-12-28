"""跨进程动态插件 schema 同步的回归测试。"""
from __future__ import annotations

from src.apps.plugin.core import database as plugin_db


class _Cursor:
    """记录 execute 调用的测试游标替身。"""

    def __init__(self) -> None:
        """初始化调用记录列表。"""
        self.calls: list[tuple[str, list[int]]] = []

    def __enter__(self):
        """支持上下文管理器协议，返回自身。"""
        return self

    def __exit__(self, exc_type, exc, tb):
        """退出不吞异常。"""
        return False

    def execute(self, sql, params):
        """记录 SQL 与参数。"""
        self.calls.append((sql, params))


class _Connection:
    """模拟数据库连接的测试替身，可指定 vendor。"""

    vendor = "postgresql"

    def __init__(self, cursor: _Cursor) -> None:
        """绑定测试游标。"""
        self._cursor = cursor

    def cursor(self):
        """返回绑定的测试游标。"""
        return self._cursor


class _SchemaEditor:
    """schema editor 的最小替身，仅携带连接。"""

    def __init__(self, connection) -> None:
        """保存连接引用。"""
        self.connection = connection


def test_schema_sync_uses_transaction_advisory_lock_for_postgresql(monkeypatch):
    """PostgreSQL 下 schema 同步使用事务级 advisory lock。"""
    cursor = _Cursor()
    monkeypatch.setattr(plugin_db.connection, "vendor", "postgresql")

    plugin_db._acquire_schema_sync_lock(
        _SchemaEditor(_Connection(cursor)),
        "plugin_example_sso_assertion",
    )

    assert len(cursor.calls) == 1
    sql, params = cursor.calls[0]
    assert sql == "SELECT pg_advisory_xact_lock(%s)"
    assert params == [
        plugin_db._schema_sync_lock_key("plugin_example_sso_assertion")
    ]


def test_schema_sync_skips_advisory_lock_for_non_postgresql(monkeypatch):
    """非 PostgreSQL 数据库跳过 advisory lock。"""
    cursor = _Cursor()
    monkeypatch.setattr(plugin_db.connection, "vendor", "sqlite")

    plugin_db._acquire_schema_sync_lock(
        _SchemaEditor(_Connection(cursor)),
        "plugin_test_model",
    )

    assert cursor.calls == []
