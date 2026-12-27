"""一次性迁移旧站点监控数据到站点观测插件表。

旧 ``apps/web_status`` 已从主程序剥离，历史数据位于 ``web_monitor_site`` /
``web_monitor_endpoint``。本命令把两张表按字段映射写入插件表
``plugin_site_watch_sites`` / ``plugin_site_watch_endpoints``，用于插件启用后
完成数据交接。

设计要点：

- 幂等：以旧记录主键的确定性摘要作为 ``idempotency_key``，重复执行只跳过，
  不会产生重复站点或端点。
- 安全：插件表不存在时直接退出并提示先启用插件；不隐式建表。
- 可回滚：``--purge-imported`` 只删除本命令写入的插件行（按幂等键前缀识别），
  不动插件内其他数据。
- 不破坏源数据：默认不删除旧表，确认迁移结果后再由运维清理。
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from django.core.management.base import BaseCommand
from django.db import connection

from Tenon.table_prefix import prefixed_name


LEGACY_SITE_TABLE = "web_monitor_site"
LEGACY_ENDPOINT_TABLE = "web_monitor_endpoint"
PLUGIN_SITE_TABLE = "plugin_site_watch_sites"
PLUGIN_ENDPOINT_TABLE = "plugin_site_watch_endpoints"

#: 迁移写入行的幂等键前缀，用于识别与回滚本命令产生的数据。
MIGRATION_KEY_PREFIX = "legacy-web-monitor:"

_STATUS_MAP = {"up": "up", "down": "down", "maintenance": "maintenance", "pending": "pending"}
_PROBE_KIND_MAP = {"http": "http", "keyword": "http", "tcp": "tcp", "ping": "ping", "dns": "dns"}


def _migration_key(kind: str, legacy_id: object) -> str:
    """由旧记录主键派生稳定的幂等键。"""
    digest = hashlib.sha256(str(legacy_id).encode("utf-8")).hexdigest()
    return f"{MIGRATION_KEY_PREFIX}{kind}:{digest}"


def _table_columns(cursor, table: str) -> list[str]:
    """返回指定表的列名列表。"""
    cursor.execute(f"SELECT * FROM {table} WHERE 1 = 0")
    return [item[0] for item in cursor.description]


def _json_text(value: object, default: str) -> str:
    """把旧 JSON 字段规范为字符串。"""
    if not value:
        return default
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return default


class Command(BaseCommand):
    """把旧站点监控数据迁移到站点观测插件表的一次性管理命令。"""

    help = "把旧 web_monitor_site / web_monitor_endpoint 数据迁移到站点观测插件表"

    def add_arguments(self, parser):
        """注册命令行参数：``--dry-run`` 与 ``--purge-imported``。"""
        parser.add_argument("--dry-run", action="store_true", help="只统计将迁移的记录数，不写入")
        parser.add_argument(
            "--purge-imported",
            action="store_true",
            help="删除本命令此前写入的插件行（按幂等键前缀识别）",
        )

    def handle(self, *args, **options):
        """执行迁移或清理。"""
        if options["purge_imported"]:
            self._purge_imported(dry_run=options["dry_run"])
        else:
            self._migrate(dry_run=options["dry_run"])

    def _migrate(self, *, dry_run: bool) -> None:
        """执行正向迁移。"""
        site_table = prefixed_name(LEGACY_SITE_TABLE)
        endpoint_table = prefixed_name(LEGACY_ENDPOINT_TABLE)
        plugin_site_table = prefixed_name(PLUGIN_SITE_TABLE)
        plugin_endpoint_table = prefixed_name(PLUGIN_ENDPOINT_TABLE)

        existing = set(connection.introspection.table_names())
        if site_table not in existing:
            self.stdout.write(self.style.WARNING(f"旧表 {site_table} 不存在，无需迁移"))
            return
        if plugin_site_table not in existing or plugin_endpoint_table not in existing:
            self.stdout.write(self.style.ERROR(
                f"插件表 {plugin_site_table} / {plugin_endpoint_table} 尚未创建。"
                "请先安装并启用 site_watch 插件，再执行本命令。"
            ))
            return

        site_id_map: dict[str, object] = {}
        migrated_sites = skipped_sites = 0
        migrated_endpoints = skipped_endpoints = 0
        with connection.cursor() as cursor:
            site_columns = _table_columns(cursor, site_table)
            endpoint_columns = _table_columns(cursor, endpoint_table)
            site_rows = self._fetch(cursor, site_table, site_columns)
            endpoint_rows = self._fetch(cursor, endpoint_table, endpoint_columns)

            for row in site_rows:
                legacy_id = str(row.get("id") or "")
                if not legacy_id:
                    skipped_sites += 1
                    continue
                key = _migration_key("site", legacy_id)
                existing_id = self._plugin_id_by_key(cursor, plugin_site_table, key)
                if existing_id is not None:
                    site_id_map[legacy_id] = existing_id
                    skipped_sites += 1
                    continue
                if dry_run:
                    migrated_sites += 1
                    continue
                site_id_map[legacy_id] = self._insert_site(cursor, plugin_site_table, row, key)
                migrated_sites += 1

            for row in endpoint_rows:
                legacy_id = str(row.get("id") or "")
                legacy_site = str(row.get("site_id") or "")
                if not legacy_id or legacy_site not in site_id_map:
                    skipped_endpoints += 1
                    continue
                key = _migration_key("endpoint", legacy_id)
                if self._plugin_id_by_key(cursor, plugin_endpoint_table, key) is not None:
                    skipped_endpoints += 1
                    continue
                if dry_run:
                    migrated_endpoints += 1
                    continue
                self._insert_endpoint(
                    cursor, plugin_endpoint_table, row, key, site_id_map[legacy_site]
                )
                migrated_endpoints += 1

            if not dry_run:
                connection.commit()

        prefix = "（dry-run）" if dry_run else ""
        self.stdout.write(self.style.SUCCESS(
            f"{prefix}站点：迁移 {migrated_sites}，跳过 {skipped_sites}；"
            f"端点：迁移 {migrated_endpoints}，跳过 {skipped_endpoints}"
        ))

    def _purge_imported(self, *, dry_run: bool) -> None:
        """删除本命令写入的插件行。"""
        plugin_site_table = prefixed_name(PLUGIN_SITE_TABLE)
        plugin_endpoint_table = prefixed_name(PLUGIN_ENDPOINT_TABLE)
        existing = set(connection.introspection.table_names())
        if plugin_site_table not in existing:
            self.stdout.write(self.style.WARNING(f"插件表 {plugin_site_table} 不存在"))
            return

        like = f"{MIGRATION_KEY_PREFIX}%"
        site_count = endpoint_count = 0
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT COUNT(*) FROM {plugin_site_table} WHERE idempotency_key LIKE %s",
                [like],
            )
            site_count = cursor.fetchone()[0]
            if plugin_endpoint_table in existing:
                cursor.execute(
                    f"SELECT COUNT(*) FROM {plugin_endpoint_table} WHERE idempotency_key LIKE %s",
                    [like],
                )
                endpoint_count = cursor.fetchone()[0]
            if not dry_run:
                if plugin_endpoint_table in existing:
                    cursor.execute(
                        f"DELETE FROM {plugin_endpoint_table} WHERE idempotency_key LIKE %s",
                        [like],
                    )
                cursor.execute(
                    f"DELETE FROM {plugin_site_table} WHERE idempotency_key LIKE %s",
                    [like],
                )
                connection.commit()

        prefix = "（dry-run）" if dry_run else ""
        self.stdout.write(self.style.SUCCESS(
            f"{prefix}已清理导入站点 {site_count} 个、端点 {endpoint_count} 个"
        ))

    @staticmethod
    def _fetch(cursor, table: str, columns: list[str]) -> list[dict]:
        """按已知列读取整表数据。"""
        if not columns:
            return []
        cursor.execute(f"SELECT * FROM {table}")
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

    @staticmethod
    def _plugin_id_by_key(cursor, table: str, key: str):
        """按幂等键读取插件行主键；不存在返回 None。"""
        cursor.execute(f"SELECT id FROM {table} WHERE idempotency_key = %s", [key])
        row = cursor.fetchone()
        return row[0] if row else None

    def _insert_site(self, cursor, table: str, row: dict, key: str):
        """插入插件站点行并返回新主键。"""
        now = datetime.now(timezone.utc).isoformat(sep=" ")
        cursor.execute(
            f"INSERT INTO {table} "
            "(name, domain, description, tags, idempotency_key, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            [
                str(row.get("name") or "")[:256],
                str(row.get("domain") or "")[:2048],
                str(row.get("description") or "")[:4096],
                _json_text(row.get("tags"), "[]"),
                key,
                row.get("created_at") or now,
                row.get("updated_at") or now,
            ],
        )
        return cursor.lastrowid

    def _insert_endpoint(self, cursor, table: str, row: dict, key: str, site_id) -> None:
        """插入插件端点行。"""
        now = datetime.now(timezone.utc).isoformat(sep=" ")
        legacy_type = str(row.get("monitor_type") or "http")
        cursor.execute(
            f"INSERT INTO {table} ("
            "site_id, name, path, probe_kind, status, description,"
            " heartbeat_interval, timeout_seconds, max_retries, retry_interval,"
            " expected_status, keyword, keyword_invert, custom_headers,"
            " follow_redirects, verify_tls, tcp_port, dns_server, dns_record_type,"
            " latency_threshold_ms, failure_threshold, cert_expiry_days,"
            " cert_expiry_notified, consecutive_failures, active,"
            " maintenance_previous_status,"
            " idempotency_key, created_at, updated_at"
            ") VALUES ("
            "%s, %s, %s, %s, %s, %s,"
            " %s, %s, %s, %s,"
            " %s, %s, %s, %s,"
            " %s, %s, %s, %s, %s,"
            " %s, %s, %s,"
            " %s, 0, %s, %s,"
            " %s, %s, %s"
            ")",
            [
                site_id,
                str(row.get("name") or "")[:256],
                str(row.get("path") or "/")[:2048],
                _PROBE_KIND_MAP.get(legacy_type, "http"),
                _STATUS_MAP.get(str(row.get("status") or "pending"), "pending"),
                str(row.get("description") or "")[:4096],
                int(row.get("heartbeat_interval") or 60),
                int(row.get("timeout") or 10),
                int(row.get("max_retries") or 3),
                int(row.get("retry_interval") or 30),
                str(row.get("expected_status_code") or "200")[:100],
                str(row.get("keyword") or "")[:512],
                1 if row.get("keyword_invert") else 0,
                _json_text(row.get("custom_headers"), "{}"),
                1 if row.get("follow_redirects", True) else 0,
                1 if row.get("verify_ssl", True) else 0,
                row.get("tcp_port"),
                str(row.get("dns_resolve_server") or "")[:256],
                str(row.get("dns_resolve_type") or "A")[:10],
                row.get("latency_threshold_ms"),
                3,
                row.get("cert_expiry_days"),
                1 if row.get("cert_expiry_notified") else 0,
                1 if row.get("active", True) else 0,
                _STATUS_MAP.get(str(row.get("status") or "pending"), "pending"),
                key,
                row.get("created_at") or now,
                row.get("updated_at") or now,
            ],
        )
