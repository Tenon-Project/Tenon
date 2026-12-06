"""Regression tests for cross-process dynamic plugin schema synchronization."""
from __future__ import annotations

from src.apps.plugin.core import database as plugin_db


class _Cursor:
    def __init__(self) -> None:
        self.calls: list[tuple[str, list[int]]] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params):
        self.calls.append((sql, params))


class _Connection:
    vendor = "postgresql"

    def __init__(self, cursor: _Cursor) -> None:
        self._cursor = cursor

    def cursor(self):
        return self._cursor


class _SchemaEditor:
    def __init__(self, connection) -> None:
        self.connection = connection


def test_schema_sync_uses_transaction_advisory_lock_for_postgresql(monkeypatch):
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
    cursor = _Cursor()
    monkeypatch.setattr(plugin_db.connection, "vendor", "sqlite")

    plugin_db._acquire_schema_sync_lock(
        _SchemaEditor(_Connection(cursor)),
        "plugin_test_model",
    )

    assert cursor.calls == []
