"""可选 PostgreSQL ASGI 连接池配置，按进程和数据库别名限制物理连接。"""
from __future__ import annotations

import importlib.util
import os


def configure_asgi_postgres_pool(database: dict) -> None:
    """仅显式启用的 ASGI PostgreSQL 进程使用 Django 原生池。"""
    if database.get("ENGINE") != "django.db.backends.postgresql":
        return
    if os.getenv("TENON_ASGI_PROCESS") != "1":
        return
    size = int(os.getenv("TENON_ASGI_PG_POOL_SIZE", "0"))
    if not 0 <= size <= 64:
        raise ValueError("TENON_ASGI_PG_POOL_SIZE must be between 0 and 64")
    if not size:
        return
    if any(importlib.util.find_spec(name) is None for name in ("psycopg", "psycopg_pool")):
        raise RuntimeError("PostgreSQL ASGI pool requires requirements-postgres-pool.txt")
    # ASGI 请求收尾仍关闭 Django wrapper；原生池负责物理连接复用。
    database["CONN_MAX_AGE"] = 0
    database["CONN_HEALTH_CHECKS"] = True
    database.setdefault("OPTIONS", {})["pool"] = {
        "min_size": 1,
        "max_size": size,
        "max_waiting": 2 * size,
        "timeout": 3.0,
        "max_idle": 60.0,
        "max_lifetime": 300.0,
        "reconnect_timeout": 10.0,
    }


def close_runtime_database_connections(connections) -> None:
    """安装向导切换数据库前归还连接并关闭原生池，防止复用旧 DSN。"""
    databases = connections.all(initialized_only=True)
    connections.close_all()
    for db in databases:
        if db.alias in getattr(db, "_connection_pools", {}):
            db.close_pool()
