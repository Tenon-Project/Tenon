"""install 运行时数据库设置契约回归测试。

``apply_runtime_config`` 会把 ``build_database_settings`` 的结果直接赋给
``settings.DATABASES['default']`` 与 ``connections.settings``，绕过 Django
``ConnectionHandler.configure_settings`` 的缺省填充。Django 5.2 的
postgresql 后端在 ``ensure_connection`` 中直接索引 ``TIME_ZONE``、在
``pool`` 中直接索引 ``OPTIONS``——缺失时首装 migrate 即 KeyError（实测
KeyError: 'OPTIONS' → KeyError: 'TIME_ZONE' 双连炸）。
"""
from __future__ import annotations

import os

import django
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")

pytestmark = pytest.mark.unit

# Django 5.2 ConnectionHandler.configure_settings 对每个连接配置填充的缺省键；
# 绕过它直接构造 settings.DATABASES 时必须自带这些键。
_REQUIRED_KEYS = {
    "ATOMIC_REQUESTS",
    "AUTOCOMMIT",
    "CONN_MAX_AGE",
    "CONN_HEALTH_CHECKS",
    "ENGINE",
    "OPTIONS",
    "TIME_ZONE",
    "NAME",
    "USER",
    "PASSWORD",
    "HOST",
    "PORT",
}


def _build(database_config: dict) -> dict:
    """按需完成 django.setup 后调用 build_database_settings 并返回结果。"""
    from django.apps import apps

    if not apps.ready:
        django.setup()
    from src.apps.install.api.runtime_config import build_database_settings

    return build_database_settings(database_config)


def test_postgresql_settings_contain_django52_required_keys() -> None:
    """PostgreSQL 配置包含 Django 5.2 直接索引所需的全部键。"""
    built = _build({
        "type": "postgresql",
        "host": "postgres",
        "port": 5432,
        "user": "tenon",
        "password": "secret",
        "name": "tenon",
    })
    assert built["ENGINE"] == "django.db.backends.postgresql"
    assert _REQUIRED_KEYS <= set(built)
    assert built["TIME_ZONE"] is None
    assert isinstance(built["OPTIONS"], dict)


def test_mysql_settings_contain_django52_required_keys() -> None:
    """MySQL 配置包含必需键，且 OPTIONS 自带 charset。"""
    built = _build({"type": "mysql", "host": "db", "port": 3306})
    assert built["ENGINE"] == "django.db.backends.mysql"
    assert _REQUIRED_KEYS <= set(built)
    assert built["TIME_ZONE"] is None
    assert "charset" in built["OPTIONS"]


def test_sqlite_settings_contain_django52_required_keys() -> None:
    """SQLite 配置同样包含必需键，避免绕过后缺省填充。"""
    built = _build({"type": "sqlite"})
    assert built["ENGINE"] == "django.db.backends.sqlite3"
    assert _REQUIRED_KEYS <= set(built)


def test_sqlite_db_path_lives_in_data_dir() -> None:
    """默认 SQLite 库必须收敛在 data 目录，且 settings 常量是唯一来源。"""
    from django.conf import settings

    assert settings.DATA_DIR == settings.BASE_DIR / "data"
    assert settings.SQLITE_DB_PATH == settings.DATA_DIR / "db.sqlite3"
    # 回归护栏：不得再落回仓库根目录。
    assert settings.SQLITE_DB_PATH != settings.BASE_DIR / "db.sqlite3"
    assert settings.DATA_DIR.is_dir()


def test_sqlite_settings_name_uses_sqlite_db_path() -> None:
    """install 构建的 sqlite NAME 必须与 settings.SQLITE_DB_PATH 同源。"""
    from django.conf import settings

    built = _build({"type": "sqlite"})
    assert built["NAME"] == settings.SQLITE_DB_PATH

    # settings 自身在 sqlite 模式下（默认开发环境）也必须指向同一文件。
    # 测试期 Django 会把 SQLite 测试库换成内存库（sqlite3/creation.py 的
    # memorydb_* 命名），因此这里校验配置来源，而非测试运行期被 Django
    # 改写后的 DATABASES["default"]["NAME"]。
    if settings.DATABASES["default"]["ENGINE"] == "django.db.backends.sqlite3":
        from Tenon import settings as settings_module

        assert settings_module.SQLITE_DB_PATH == settings.SQLITE_DB_PATH
        assert settings.SQLITE_DB_PATH.name == "db.sqlite3"
        assert settings.SQLITE_DB_PATH.parent == settings.DATA_DIR
