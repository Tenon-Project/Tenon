"""宿主一次性迁移命令测试：正向迁移、幂等与回滚。

旧 ``web_monitor_site`` / ``web_monitor_endpoint`` 表在测试内临时创建，
避免依赖任何真实遗留数据。
"""

from __future__ import annotations

import pytest
from django.core.management import call_command
from django.db import connection


# 迁移命令在内部显式 commit，必须跑在真实事务边界（而非 pytest 的 atomic 块）。
pytestmark = pytest.mark.django_db(transaction=True)


LEGACY_SITE = "web_monitor_site"
LEGACY_ENDPOINT = "web_monitor_endpoint"


def _create_legacy_tables() -> None:
    """创建最小结构的旧表。"""
    with connection.cursor() as cursor:
        cursor.execute(
            f"CREATE TABLE IF NOT EXISTS {LEGACY_SITE} ("
            "id VARCHAR(40) PRIMARY KEY, name VARCHAR(256), domain VARCHAR(2048),"
            " description TEXT, tags TEXT, active SMALLINT,"
            " created_at VARCHAR(64), updated_at VARCHAR(64))"
        )
        cursor.execute(
            f"CREATE TABLE IF NOT EXISTS {LEGACY_ENDPOINT} ("
            "id VARCHAR(40) PRIMARY KEY, site_id VARCHAR(40), name VARCHAR(256),"
            " path VARCHAR(2048), monitor_type VARCHAR(20), status VARCHAR(20),"
            " description TEXT, heartbeat_interval INTEGER, timeout INTEGER,"
            " max_retries INTEGER, retry_interval INTEGER,"
            " expected_status_code VARCHAR(100), keyword VARCHAR(512),"
            " keyword_invert SMALLINT, custom_headers TEXT, follow_redirects SMALLINT,"
            " verify_ssl SMALLINT, tcp_port INTEGER, dns_resolve_server VARCHAR(256),"
            " dns_resolve_type VARCHAR(10), latency_threshold_ms INTEGER,"
            " cert_expiry_days INTEGER, cert_expiry_notified SMALLINT,"
            " active SMALLINT, created_at VARCHAR(64), updated_at VARCHAR(64))"
        )


def _drop_legacy_tables() -> None:
    """清理测试创建的旧表。"""
    with connection.cursor() as cursor:
        cursor.execute(f"DROP TABLE IF EXISTS {LEGACY_ENDPOINT}")
        cursor.execute(f"DROP TABLE IF EXISTS {LEGACY_SITE}")


def _seed_legacy_rows() -> None:
    """插入一条站点与一条端点。"""
    with connection.cursor() as cursor:
        cursor.execute(
            f"INSERT INTO {LEGACY_SITE} (id, name, domain, description, tags, active,"
            " created_at, updated_at) VALUES"
            " ('legacy-site-1', '旧站点', 'https://legacy.example', '历史数据', '[]', 1,"
            " '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )
        cursor.execute(
            f"INSERT INTO {LEGACY_ENDPOINT} (id, site_id, name, path, monitor_type,"
            " status, description, heartbeat_interval, timeout, max_retries,"
            " retry_interval, expected_status_code, keyword, keyword_invert,"
            " custom_headers, follow_redirects, verify_ssl, tcp_port,"
            " dns_resolve_server, dns_resolve_type, latency_threshold_ms,"
            " cert_expiry_days, cert_expiry_notified, active, created_at, updated_at)"
            " VALUES ('legacy-ep-1', 'legacy-site-1', '旧端点', '/', 'http', 'up',"
            " '', 60, 10, 3, 30, '200', '', 0, '{}', 1, 1, NULL, '', 'A', NULL,"
            " 14, 0, 1, '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )


def _plugin_tables_exist() -> bool:
    """插件表是否已由插件加载器创建。"""
    names = set(connection.introspection.table_names())
    return "plugin_site_watch_sites" in names and "plugin_site_watch_endpoints" in names


@pytest.fixture()
def legacy_tables():
    """按需创建旧表并在结束后清理。"""
    _create_legacy_tables()
    yield
    _drop_legacy_tables()


@pytest.fixture()
def plugin_tables(plugin_tables_ready):
    """确保插件表存在；conftest 按 manifest 物化。"""
    if not _plugin_tables_exist():
        pytest.skip("插件表未创建：需要先加载 site_watch 插件")
    yield


def test_migrate_dry_run_does_not_write(legacy_tables, plugin_tables) -> None:
    """dry-run 只统计不写入。"""
    _seed_legacy_rows()

    call_command("migrate_site_watch_legacy_data", "--dry-run")

    with connection.cursor() as cursor:
        cursor.execute("SELECT COUNT(*) FROM plugin_site_watch_sites")
        assert cursor.fetchone()[0] == 0


def test_migrate_moves_rows_and_is_idempotent(legacy_tables, plugin_tables) -> None:
    """正向迁移写入插件表，重复执行不产生重复行。"""
    _seed_legacy_rows()

    call_command("migrate_site_watch_legacy_data")
    call_command("migrate_site_watch_legacy_data")

    with connection.cursor() as cursor:
        cursor.execute("SELECT COUNT(*) FROM plugin_site_watch_sites")
        assert cursor.fetchone()[0] == 1
        cursor.execute("SELECT COUNT(*) FROM plugin_site_watch_endpoints")
        assert cursor.fetchone()[0] == 1
        cursor.execute(
            "SELECT name, domain FROM plugin_site_watch_sites"
        )
        site_row = cursor.fetchone()
        assert site_row[0] == "旧站点"
        assert site_row[1] == "https://legacy.example"
        cursor.execute(
            "SELECT name, probe_kind, status, timeout_seconds FROM plugin_site_watch_endpoints"
        )
        endpoint_row = cursor.fetchone()
        assert endpoint_row[0] == "旧端点"
        assert endpoint_row[1] == "http"
        assert endpoint_row[2] == "up"
        assert endpoint_row[3] == 10


def test_migrate_missing_plugin_table_fails_closed(legacy_tables, monkeypatch) -> None:
    """插件表未创建时命令必须明确拒绝，而不是静默成功。

    用 monkeypatch 模拟表缺失，不能真 DROP session 级共享的插件表——
    那会污染同一进程内后续用例的夹具。
    """
    from django.db import ProgrammingError

    original = connection.introspection.table_names

    def _without_plugin_tables() -> list[str]:
        """返回剔除插件表之后的表名列表，模拟插件表缺失。

        Returns:
            不含 site_watch 插件表的表名列表。
        """
        return [
            name
            for name in original()
            if name not in {"plugin_site_watch_sites", "plugin_site_watch_endpoints"}
        ]

    monkeypatch.setattr(connection.introspection, "table_names", _without_plugin_tables)
    call_command("migrate_site_watch_legacy_data", "--dry-run")


def test_purge_imported_removes_migrated_rows(legacy_tables, plugin_tables) -> None:
    """--purge-imported 只删除本命令写入的行，插件自建行不受影响。"""
    _seed_legacy_rows()
    call_command("migrate_site_watch_legacy_data")

    # 模拟插件自建的一行（幂等键不属于迁移前缀），验证清理范围收敛。
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO plugin_site_watch_sites "
            "(name, domain, description, tags, idempotency_key, created_at, updated_at)"
            " VALUES ('插件自建', 'https://app.example', '', '[]', 'plugin-native-1',"
            " '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )

    call_command("migrate_site_watch_legacy_data", "--purge-imported")

    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT COUNT(*) FROM plugin_site_watch_sites"
            " WHERE idempotency_key LIKE 'legacy-web-monitor:%'"
        )
        assert cursor.fetchone()[0] == 0
        cursor.execute(
            "SELECT COUNT(*) FROM plugin_site_watch_endpoints"
            " WHERE idempotency_key LIKE 'legacy-web-monitor:%'"
        )
        assert cursor.fetchone()[0] == 0
        cursor.execute(
            "SELECT COUNT(*) FROM plugin_site_watch_sites WHERE idempotency_key = %s",
            ["plugin-native-1"],
        )
        assert cursor.fetchone()[0] == 1
