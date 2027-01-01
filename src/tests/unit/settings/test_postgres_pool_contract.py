"""PostgreSQL 原生池配置与安装动态切库的兼容契约。"""
from unittest.mock import Mock

import pytest

from Tenon import postgres_pool


def test_disabled_and_other_backends_are_unchanged(monkeypatch):
    monkeypatch.setenv("TENON_ASGI_PG_POOL_SIZE", "8")
    monkeypatch.delenv("TENON_ASGI_PROCESS", raising=False)
    pg = {"ENGINE": "django.db.backends.postgresql", "OPTIONS": {}}
    postgres_pool.configure_asgi_postgres_pool(pg)
    assert pg["OPTIONS"] == {}

    monkeypatch.setenv("TENON_ASGI_PROCESS", "1")
    for engine in ("django.db.backends.sqlite3", "django.db.backends.mysql", "Tenon.db_backends.oceanbase"):
        data = {"ENGINE": engine, "OPTIONS": {}}
        postgres_pool.configure_asgi_postgres_pool(data)
        assert data["OPTIONS"] == {}
        assert "CONN_MAX_AGE" not in data

    monkeypatch.setenv("TENON_ASGI_PG_POOL_SIZE", "0")
    postgres_pool.configure_asgi_postgres_pool(pg)
    assert pg["OPTIONS"] == {}


def test_explicit_pool_is_bounded_and_does_not_extend_wrapper_lifetime(monkeypatch):
    monkeypatch.setenv("TENON_ASGI_PROCESS", "1")
    monkeypatch.setenv("TENON_ASGI_PG_POOL_SIZE", "8")
    monkeypatch.setattr(postgres_pool.importlib.util, "find_spec", lambda name: object())
    pg = {"ENGINE": "django.db.backends.postgresql", "OPTIONS": {"connect_timeout": 5}, "CONN_MAX_AGE": 60}
    postgres_pool.configure_asgi_postgres_pool(pg)
    assert pg["CONN_MAX_AGE"] == 0
    assert pg["CONN_HEALTH_CHECKS"] is True
    assert pg["OPTIONS"]["connect_timeout"] == 5
    options = pg["OPTIONS"]["pool"]
    assert options["min_size"] == 1 and options["max_size"] == 8
    assert options["max_waiting"] == 16 and options["timeout"] == 3.0


def test_missing_optional_driver_or_bad_capacity_fails_explicitly(monkeypatch):
    monkeypatch.setenv("TENON_ASGI_PROCESS", "1")
    monkeypatch.setenv("TENON_ASGI_PG_POOL_SIZE", "8")
    monkeypatch.setattr(postgres_pool.importlib.util, "find_spec", lambda name: None)
    pg = {"ENGINE": "django.db.backends.postgresql"}
    with pytest.raises(RuntimeError, match="requirements-postgres-pool"):
        postgres_pool.configure_asgi_postgres_pool(pg)
    monkeypatch.setenv("TENON_ASGI_PG_POOL_SIZE", "65")
    with pytest.raises(ValueError):
        postgres_pool.configure_asgi_postgres_pool(pg)


def test_switch_returns_wrappers_before_closing_existing_pool():
    calls = []
    db = Mock(alias="default", _connection_pools={"default": object()})
    db.close_pool.side_effect = lambda: calls.append("pool")
    unpooled = Mock(alias="unpooled", _connection_pools={})
    connections = Mock()
    connections.all.return_value = [db, unpooled]
    connections.close_all.side_effect = lambda: calls.append("wrappers")
    postgres_pool.close_runtime_database_connections(connections)
    assert calls == ["wrappers", "pool"]
    unpooled.close_pool.assert_not_called()
