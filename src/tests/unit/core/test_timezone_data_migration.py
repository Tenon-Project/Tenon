"""时区数据迁移的单元测试：旧 naive datetime 的识别、转换与幂等重跑。"""
from __future__ import annotations

from datetime import datetime, timezone as utc
from uuid import uuid4
from zoneinfo import ZoneInfo

from django.db import connection
from django.core.management import call_command
from django.test import TransactionTestCase
from io import StringIO
import pytest


sqlite_only = pytest.mark.skipif(
    connection.vendor != 'sqlite',
    reason='旧 naive datetime 数据重写只适用于 SQLite',
)


def test_convert_legacy_naive_datetime_interprets_old_values_in_source_timezone():
    """旧 naive datetime 按源时区解释后换算成等价的 UTC 时刻。"""
    from src.apps.core.persistence.timezone_migration import convert_legacy_datetime

    converted = convert_legacy_datetime(
        datetime(2024, 1, 1, 8, 0),
        ZoneInfo('Asia/Shanghai'),
    )

    assert converted == datetime(2024, 1, 1, 0, 0, tzinfo=utc.utc)


@pytest.mark.django_db
@sqlite_only
def test_migrate_naive_datetimes_command_defaults_to_preview_mode():
    """migrate_naive_datetimes 命令默认走预览模式，不真正写库。"""
    output = StringIO()

    call_command('migrate_naive_datetimes', stdout=output)

    assert '预览完成' in output.getvalue()


@pytest.mark.django_db
def test_datetime_discovery_uses_the_owning_parent_table_for_inherited_fields():
    """继承字段的 datetime 列归属父表，不在子表重复发现。"""
    from src.apps.core.persistence.timezone_migration import discover_datetime_columns

    columns = discover_datetime_columns()

    assert any(
        spec.table_name == 'node_manager_base_alarmrule' and spec.column_name == 'created_at'
        for spec in columns
    )
    assert not any(
        spec.table_name == 'node_manager_generalalarmrule' and spec.column_name == 'created_at'
        for spec in columns
    )


@sqlite_only
class TimezoneDataMigrationRunnerTests(TransactionTestCase):
    """TimezoneDataMigrationRunner 的预览、执行与幂等语义。"""

    def setUp(self):
        """建临时表并插入一条 naive datetime 旧数据。"""
        super().setUp()
        self.table_name = f'test_timezone_legacy_{uuid4().hex}'
        with connection.cursor() as cursor:
            cursor.execute(
                f'CREATE TABLE {connection.ops.quote_name(self.table_name)} '
                '(id integer primary key, occurred_at datetime not null)'
            )
            cursor.execute(
                f'INSERT INTO {connection.ops.quote_name(self.table_name)} (id, occurred_at) VALUES (1, %s)',
                ['2024-01-01 08:00:00'],
            )

    def tearDown(self):
        """删除临时表并结束事务。"""
        with connection.cursor() as cursor:
            cursor.execute(f'DROP TABLE {connection.ops.quote_name(self.table_name)}')
        super().tearDown()

    def test_apply_converts_once_and_records_an_idempotency_marker(self):
        """预览不改数据；执行只转换一次并留下幂等标记，重跑不再改动。"""
        from src.apps.core.persistence.timezone_migration import (
            DateTimeColumnSpec,
            TimezoneDataMigrationRunner,
        )

        migration_key = f'test-use-tz-{uuid4().hex}'
        runner = TimezoneDataMigrationRunner(
            using='default',
            source_timezone=ZoneInfo('Asia/Shanghai'),
            migration_key=migration_key,
        )
        spec = DateTimeColumnSpec(self.table_name, 'id', 'occurred_at')

        preview = runner.run((spec,), apply=False)
        assert preview.rows_converted == 1
        assert preview.applied is False

        report = runner.run((spec,), apply=True)
        assert report.rows_converted == 1
        assert report.applied is True

        with connection.cursor() as cursor:
            cursor.execute(
                f'SELECT occurred_at FROM {connection.ops.quote_name(self.table_name)} WHERE id = 1'
            )
            (stored_value,) = cursor.fetchone()
        assert datetime.fromisoformat(str(stored_value)) == datetime(2024, 1, 1, 0, 0)

        repeated = runner.run((spec,), apply=True)
        assert repeated.already_applied is True
        assert repeated.rows_converted == 0
