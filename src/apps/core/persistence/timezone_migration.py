"""将 ``USE_TZ=False`` 遗留的数据库时间值迁移为 UTC 存储。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone as datetime_timezone
import os
from typing import Iterable
from zoneinfo import ZoneInfo

import yaml

from django.apps import apps as django_apps
from django.conf import settings
from django.db import connections, models, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from Tenon.table_prefix import prefixed_name


TIMEZONE_MIGRATION_STATE_TABLE = prefixed_name("timezone_migration_state")


class TimezoneMigrationError(RuntimeError):
    """遗留时间数据无法被无歧义地转换时抛出。"""


@dataclass(frozen=True)
class DateTimeColumnSpec:
    """时区迁移的目标列规格：表名、主键列与 datetime 列名。"""

    table_name: str
    primary_key_column: str
    column_name: str


@dataclass(frozen=True)
class TimezoneMigrationReport:
    """时区迁移执行报告：扫描/转换行数、处理表数与各类结果标记。"""

    rows_scanned: int = 0
    rows_converted: int = 0
    tables_processed: int = 0
    applied: bool = False
    already_applied: bool = False
    backend_skipped: bool = False


def convert_legacy_datetime(value, source_timezone: ZoneInfo) -> datetime:
    """将旧库值转换成 UTC-aware datetime。

    ``USE_TZ=False`` 时无偏移值代表 ``source_timezone`` 中的墙上时间；
    已包含偏移的值则保留其实际时间点，不再二次偏移。
    """
    if isinstance(value, str):
        parsed = parse_datetime(value)
        if parsed is None:
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError as exc:
                raise TimezoneMigrationError(f"无法解析 datetime 值: {value!r}") from exc
        value = parsed
    if not isinstance(value, datetime):
        raise TimezoneMigrationError(f"datetime 列包含不支持的值: {value!r}")
    if timezone.is_naive(value):
        value = timezone.make_aware(value, source_timezone)
    return value.astimezone(datetime_timezone.utc)


def discover_datetime_columns(using: str = "default") -> tuple[DateTimeColumnSpec, ...]:
    """发现主系统及插件清单中声明、且实际存在的 DateTimeField。"""
    connection = connections[using]
    existing_tables = set(connection.introspection.table_names())
    table_columns: dict[str, set[str]] = {}

    def columns_for(table_name: str) -> set[str]:
        """查询并缓存指定表的列名集合。"""
        if table_name not in table_columns:
            with connection.cursor() as cursor:
                table_columns[table_name] = {
                    description.name
                    for description in connection.introspection.get_table_description(cursor, table_name)
                }
        return table_columns[table_name]

    model_classes = set(django_apps.get_models(include_auto_created=False))
    try:
        from src.apps.plugin.core.database import (
            PluginModelRegistry,
            _create_dynamic_model,
            normalize_database_models,
        )
        from src.apps.plugin.core.loader import MANIFEST_FILENAME, PluginLoader

        model_classes.update(PluginModelRegistry._models.values())
        loader = PluginLoader()
        # 插件根已拆分为内置根（src/plugins，支持一层分组嵌套布局）与外置根
        # （plugins/）；对两个根各做一次嵌套感知发现，直接使用返回的绝对路径。
        plugin_dirs = (
            *loader.discover_plugin_dirs(settings.BUILTIN_PLUGINS_DIR),
            *loader.discover_plugin_dirs(settings.PLUGINS_DIR),
        )
        for plugin_dir in plugin_dirs:
            directory_name = os.path.basename(plugin_dir)
            try:
                # 这里只读取声明式 schema，不能触发完整 manifest 校验：后者会
                # 校验运行时 Secret/缓存能力，导致离线迁移命令依赖插件运行态。
                with open(os.path.join(plugin_dir, MANIFEST_FILENAME), encoding="utf-8") as manifest_file:
                    manifest = yaml.safe_load(manifest_file)
                if not isinstance(manifest, dict):
                    raise ValueError("plugin.yaml 必须是对象")
                plugin_id = str(manifest.get("id") or directory_name)
                definitions = normalize_database_models(manifest.get("database_models", []))
                for definition in definitions:
                    model_classes.add(_create_dynamic_model(plugin_id, definition))
            except Exception as exc:
                raise TimezoneMigrationError(
                    f"无法读取插件 {directory_name!r} 的 datetime 模型声明: {exc}"
                ) from exc
    except TimezoneMigrationError:
        raise
    except Exception as exc:
        raise TimezoneMigrationError(f"无法发现插件 datetime 模型声明: {exc}") from exc

    specs: list[DateTimeColumnSpec] = []
    seen: set[tuple[str, str]] = set()
    for model_class in model_classes:
        meta = model_class._meta
        if meta.proxy or not meta.pk or meta.db_table not in existing_tables:
            continue
        for field in meta.concrete_fields:
            if not isinstance(field, models.DateTimeField):
                continue
            # 多表继承的子类会把父类字段列在 concrete_fields 中，但物理列
            # 仍位于父表；必须按字段所属 model 选择表与主键。
            owner_meta = field.model._meta
            if owner_meta.db_table not in existing_tables or not owner_meta.pk:
                continue
            if field.column not in columns_for(owner_meta.db_table):
                # 插件 manifest 可能已升级而旧表尚未应用对应 schema；不能让
                # 时区迁移引用不存在的列，也不能在本命令中顺带做 schema 变更。
                continue
            key = (owner_meta.db_table, field.column)
            if key in seen:
                continue
            seen.add(key)
            specs.append(
                DateTimeColumnSpec(owner_meta.db_table, owner_meta.pk.column, field.column)
            )
    return tuple(sorted(specs, key=lambda spec: (spec.table_name, spec.column_name)))


class TimezoneDataMigrationRunner:
    """以单事务、持久化标记的方式执行旧 datetime 数据转换。"""

    def __init__(
        self,
        *,
        using: str,
        source_timezone: ZoneInfo,
        migration_key: str,
        batch_size: int = 500,
    ):
        """初始化迁移执行器，记录目标库、源时区、迁移键与批大小。"""
        self.using = using
        self.connection = connections[using]
        self.source_timezone = source_timezone
        self.migration_key = migration_key
        self.batch_size = max(1, int(batch_size))

    @property
    def state_table_name(self) -> str:
        """迁移状态表名。"""
        return TIMEZONE_MIGRATION_STATE_TABLE

    def _quote(self, identifier: str) -> str:
        """按当前数据库后端方言引用 SQL 标识符。"""
        return self.connection.ops.quote_name(identifier)

    def _state_table_exists(self) -> bool:
        """判断迁移状态表是否已存在。"""
        return self.state_table_name in self.connection.introspection.table_names()

    def _ensure_state_table(self) -> None:
        """状态表不存在时创建之。"""
        table = self._quote(self.state_table_name)
        with self.connection.cursor() as cursor:
            cursor.execute(
                f"CREATE TABLE IF NOT EXISTS {table} ("
                "migration_key varchar(128) NOT NULL PRIMARY KEY, "
                "source_timezone varchar(128) NOT NULL, "
                "status varchar(16) NOT NULL, "
                "applied_at varchar(64) NULL"
                ")"
            )

    def _state_status(self) -> str | None:
        """读取当前迁移键的状态；状态表不存在或无记录时返回 None。"""
        if not self._state_table_exists():
            return None
        table = self._quote(self.state_table_name)
        with self.connection.cursor() as cursor:
            cursor.execute(
                f"SELECT status FROM {table} WHERE migration_key = %s",
                [self.migration_key],
            )
            row = cursor.fetchone()
        return str(row[0]) if row else None

    def _reserve_migration(self) -> None:
        """插入 running 状态记录，保留本次迁移执行权（防并发重复执行）。"""
        table = self._quote(self.state_table_name)
        with self.connection.cursor() as cursor:
            cursor.execute(
                f"INSERT INTO {table} (migration_key, source_timezone, status, applied_at) "
                "VALUES (%s, %s, %s, NULL)",
                [self.migration_key, self.source_timezone.key, "running"],
            )

    def _mark_completed(self) -> None:
        """将本次迁移标记为 completed 并记录完成时间。"""
        table = self._quote(self.state_table_name)
        with self.connection.cursor() as cursor:
            cursor.execute(
                f"UPDATE {table} SET status = %s, applied_at = %s WHERE migration_key = %s",
                ["completed", timezone.now().isoformat(), self.migration_key],
            )

    @staticmethod
    def _database_value(value: datetime) -> str:
        """以 Django 在非 PostgreSQL 后端的 UTC-naive 约定序列化。"""
        return value.astimezone(datetime_timezone.utc).replace(tzinfo=None).isoformat(sep=" ")

    def _process_columns(
        self,
        columns: Iterable[DateTimeColumnSpec],
        *,
        apply: bool,
    ) -> TimezoneMigrationReport:
        """分批扫描并转换 datetime 列，按 apply 决定是否写回转换值。

        Args:
            columns: 待处理的列规格。
            apply: 是否将转换后的值写回数据库。

        Returns:
            执行报告（含扫描/转换行数与处理表数）。

        Raises:
            TimezoneMigrationError: 存在无法无歧义转换的值。
        """
        rows_scanned = 0
        rows_converted = 0
        tables_processed = 0
        for spec in columns:
            table = self._quote(spec.table_name)
            pk_column = self._quote(spec.primary_key_column)
            value_column = self._quote(spec.column_name)
            with self.connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT {pk_column}, {value_column} FROM {table} "
                    f"WHERE {value_column} IS NOT NULL"
                )
                table_had_rows = False
                while rows := cursor.fetchmany(self.batch_size):
                    table_had_rows = True
                    updates = []
                    for primary_key, value in rows:
                        rows_scanned += 1
                        try:
                            converted = convert_legacy_datetime(value, self.source_timezone)
                        except TimezoneMigrationError as exc:
                            raise TimezoneMigrationError(
                                f"{spec.table_name}.{spec.column_name} 主键 {primary_key!r}: {exc}"
                            ) from exc
                        rows_converted += 1
                        if apply:
                            updates.append((self._database_value(converted), primary_key))
                    if updates:
                        cursor.executemany(
                            f"UPDATE {table} SET {value_column} = %s WHERE {pk_column} = %s",
                            updates,
                        )
                if table_had_rows:
                    tables_processed += 1
        return TimezoneMigrationReport(
            rows_scanned=rows_scanned,
            rows_converted=rows_converted,
            tables_processed=tables_processed,
            applied=apply,
        )

    def run(
        self,
        columns: Iterable[DateTimeColumnSpec],
        *,
        apply: bool,
    ) -> TimezoneMigrationReport:
        """执行预览或写入；PostgreSQL 由数据库时区类型保证，直接跳过。"""
        if self.connection.vendor == "postgresql":
            return TimezoneMigrationReport(backend_skipped=True)

        status = self._state_status()
        if status == "completed":
            return TimezoneMigrationReport(already_applied=True)
        if status == "running":
            raise TimezoneMigrationError(
                f"时区迁移 {self.migration_key!r} 已被另一个执行器保留，请确认其状态后再试"
            )
        if not apply:
            return self._process_columns(columns, apply=False)

        with transaction.atomic(using=self.using):
            self._ensure_state_table()
            status = self._state_status()
            if status == "completed":
                return TimezoneMigrationReport(already_applied=True)
            if status == "running":
                raise TimezoneMigrationError(
                    f"时区迁移 {self.migration_key!r} 已被另一个执行器保留，请确认其状态后再试"
                )
            self._reserve_migration()
            report = self._process_columns(columns, apply=True)
            self._mark_completed()
            return report
