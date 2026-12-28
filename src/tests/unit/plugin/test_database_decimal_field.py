"""插件数据库 ``decimal`` 字段类型支持的测试。

锁定 GPU 时长 / 配额值以 ``decimal`` 存储，使 ORM 过滤走数值语义
而非字典序字符串比较（``'10.0' < '9.5'`` 是原调度器正确性缺陷）。
"""
from __future__ import annotations

from decimal import Decimal

import pytest
from django.db import connection, models
from django.db.models import F
from django.test import TransactionTestCase

from src.apps.plugin.core import database as plugin_db
from src.apps.plugin.core.database import (
    DECIMAL_DEFAULT_DECIMAL_PLACES,
    DECIMAL_DEFAULT_MAX_DIGITS,
    FIELD_TYPES,
    _create_dynamic_model,
    _field_from_definition,
    ensure_model_table,
)


def test_decimal_field_registered_in_FIELD_TYPES():
    """decimal 类型已注册到字段类型表并映射为 DecimalField。"""
    assert 'decimal' in FIELD_TYPES
    assert FIELD_TYPES['decimal'] is models.DecimalField


def test_decimal_field_with_max_digits_decimal_places_creates_correct_django_field():
    """显式精度声明生成正确 max_digits/decimal_places 的字段。"""
    field = _field_from_definition(
        'value',
        {'type': 'decimal', 'max_digits': 18, 'decimal_places': 6},
    )
    assert isinstance(field, models.DecimalField)
    assert field.max_digits == 18
    assert field.decimal_places == 6


def test_decimal_field_defaults_max_digits_and_decimal_places_when_missing():
    """未声明精度时使用默认 max_digits 与 decimal_places。"""
    field = _field_from_definition('value', {'type': 'decimal'})
    assert isinstance(field, models.DecimalField)
    assert field.max_digits == DECIMAL_DEFAULT_MAX_DIGITS
    assert field.decimal_places == DECIMAL_DEFAULT_DECIMAL_PLACES


def test_decimal_field_respects_null_flag():
    """null 声明透传到 Django 字段的 null 属性。"""
    field = _field_from_definition(
        'value',
        {'type': 'decimal', 'max_digits': 18, 'decimal_places': 6, 'null': True},
    )
    assert isinstance(field, models.DecimalField)
    assert field.null is True


def test_string_field_with_empty_default_allows_blank_values():
    """空字符串默认值的字符串字段允许空值通过校验。"""
    field = _field_from_definition(
        'error_code',
        {'type': 'str', 'max_length': 64, 'default': ''},
    )

    assert isinstance(field, models.CharField)
    assert field.blank is True
    assert field.clean('', None) == ''


_TEST_PLUGIN_ID = 'tests_decimal'
_TEST_MODEL_NAME = 'DecimalSample'
_TEST_MODEL_DEFINITION = {
    'name': _TEST_MODEL_NAME,
    'table': 'decimal_sample',
    'fields': {
        'value': {
            'type': 'decimal',
            'max_digits': 18,
            'decimal_places': 6,
            'default': '0',
        },
        'optional_value': {
            'type': 'decimal',
            'max_digits': 18,
            'decimal_places': 6,
            'null': True,
        },
    },
    'indexes': [],
    'constraints': [],
    'unique_together': [],
}


class DecimalFieldIntegrationTests(TransactionTestCase):
    """针对动态构建插件模型的端到端 ORM 测试。"""

    @classmethod
    def setUpClass(cls):
        """动态建表并注册测试模型。"""
        super().setUpClass()
        cls.model_class = _create_dynamic_model(_TEST_PLUGIN_ID, _TEST_MODEL_DEFINITION)
        ensure_model_table(cls.model_class)

    @classmethod
    def tearDownClass(cls):
        """删除动态表并从注册表移除模型。"""
        table_name = cls.model_class._meta.db_table
        try:
            with connection.schema_editor() as schema_editor:
                original_managed = cls.model_class._meta.managed
                try:
                    cls.model_class._meta.managed = True
                    schema_editor.delete_model(cls.model_class)
                finally:
                    cls.model_class._meta.managed = original_managed
        except Exception:
            pass
        plugin_db.PluginModelRegistry._models.pop(
            (_TEST_PLUGIN_ID, _TEST_MODEL_NAME), None
        )
        super().tearDownClass()

    def setUp(self):
        """清空测试表数据。"""
        super().setUp()
        self.model_class.objects.all().delete()

    def test_decimal_field_gte_query_numeric_semantics(self):
        """gte 过滤按数值语义比较，10.0 命中而 9.5 不命中 9.6。"""
        small = self.model_class.objects.create(value=Decimal('9.5'))
        large = self.model_class.objects.create(value=Decimal('10.0'))

        qs = self.model_class.objects.filter(value__gte=Decimal('9.6')).values_list('id', flat=True)
        ids = list(qs)

        assert large.id in ids, (
            f'10.0 must satisfy value__gte 9.6 (numeric). Got ids={ids}. '
            f'If this fails, value is still being compared as a string.'
        )
        assert small.id not in ids, (
            f'9.5 must NOT satisfy value__gte 9.6 (numeric). Got ids={ids}. '
            f'If this fails, lexicographic string comparison is active again.'
        )

    def test_decimal_field_ordering_numeric(self):
        """order_by 按数值排序而非字典序。"""
        self.model_class.objects.create(value=Decimal('10.0'))
        self.model_class.objects.create(value=Decimal('9.5'))
        self.model_class.objects.create(value=Decimal('100.25'))

        values = list(self.model_class.objects.order_by('value').values_list('value', flat=True))

        assert values == [Decimal('9.500000'), Decimal('10.000000'), Decimal('100.250000')], (
            f'order_by must be numeric. Got {values}'
        )

    def test_decimal_field_null_allowed_when_declared(self):
        """声明 null 的字段可存 None 并原样读回。"""
        instance = self.model_class.objects.create(value=Decimal('1'), optional_value=None)
        instance.refresh_from_db()
        assert instance.optional_value is None

    def test_decimal_field_arithmetic_via_F_expression(self):
        """F 表达式 arithmetic 在 decimal 字段上按数值计算。"""
        instance = self.model_class.objects.create(value=Decimal('10.000000'))
        self.model_class.objects.filter(pk=instance.pk).update(value=F('value') - Decimal('1.5'))
        instance.refresh_from_db()
        assert instance.value == Decimal('8.500000')


_SAMPLE_PLUGIN_PROJECT_DEFINITION = {
    'name': 'Project',
    'table': 'project_decimal_check',
    'fields': {
        'id': {'type': 'uuid', 'primary_key': True},
        'name': {'type': 'str', 'max_length': 200, 'default': ''},
        'budget_source_user_id': {'type': 'int', 'index': True},
        'pool_total_gpu_hours': {
            'type': 'decimal',
            'max_digits': 18,
            'decimal_places': 6,
            'default': '0',
        },
    },
    'indexes': [],
    'constraints': [],
    'unique_together': [],
}


class SamplePluginProjectDecimalFilterTests(TransactionTestCase):
    """防回归：sample-plugin Project 的 pool_* 过滤必须走数值语义。

    复现调度器缺陷：GPU 时长按字符串比较会让 ``'10.0' < '9.5'`` 成立。
    """

    @classmethod
    def setUpClass(cls):
        """动态建表并注册 Project 测试模型。"""
        super().setUpClass()
        cls.model_class = _create_dynamic_model(
            'tests_sample_plugin_decimal',
            _SAMPLE_PLUGIN_PROJECT_DEFINITION,
        )
        ensure_model_table(cls.model_class)

    @classmethod
    def tearDownClass(cls):
        """删除动态表并从注册表移除模型。"""
        try:
            with connection.schema_editor() as schema_editor:
                original_managed = cls.model_class._meta.managed
                try:
                    cls.model_class._meta.managed = True
                    schema_editor.delete_model(cls.model_class)
                finally:
                    cls.model_class._meta.managed = original_managed
        except Exception:
            pass
        plugin_db.PluginModelRegistry._models.pop(
            ('tests_sample_plugin_decimal', 'Project'), None
        )
        super().tearDownClass()

    def setUp(self):
        """清空测试表数据。"""
        super().setUp()
        self.model_class.objects.all().delete()

    def test_pool_remaining_numeric_filter_correct(self):
        """pool_total_gpu_hours 的 gte 过滤按数值语义正确命中。"""
        import uuid as _uuid

        project_ten = self.model_class.objects.create(
            id=_uuid.uuid4(),
            name='ten-hours',
            budget_source_user_id=1,
            pool_total_gpu_hours=Decimal('10.0'),
        )
        project_one = self.model_class.objects.create(
            id=_uuid.uuid4(),
            name='one-hour',
            budget_source_user_id=1,
            pool_total_gpu_hours=Decimal('1.0'),
        )

        ids_gte_9_5 = set(
            self.model_class.objects.filter(
                pool_total_gpu_hours__gte=Decimal('9.5')
            ).values_list('id', flat=True)
        )
        assert project_ten.id in ids_gte_9_5, (
            f'Project with 10.0 must match pool_total_gpu_hours__gte 9.5; got {ids_gte_9_5}'
        )
        assert project_one.id not in ids_gte_9_5

        ids_gte_10_5 = set(
            self.model_class.objects.filter(
                pool_total_gpu_hours__gte=Decimal('10.5')
            ).values_list('id', flat=True)
        )
        assert project_ten.id not in ids_gte_10_5
        assert project_one.id not in ids_gte_10_5
