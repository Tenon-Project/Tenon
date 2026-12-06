"""Tests for `decimal` field-type support in apps/plugin/core/database.

Locks in storing GPU-hour / quota values as `decimal` so ORM
filters use numeric semantics, not lexicographic string comparison
(`'10.0' < '9.5'` was the original scheduler-correctness bug).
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
    assert 'decimal' in FIELD_TYPES
    assert FIELD_TYPES['decimal'] is models.DecimalField


def test_decimal_field_with_max_digits_decimal_places_creates_correct_django_field():
    field = _field_from_definition(
        'value',
        {'type': 'decimal', 'max_digits': 18, 'decimal_places': 6},
    )
    assert isinstance(field, models.DecimalField)
    assert field.max_digits == 18
    assert field.decimal_places == 6


def test_decimal_field_defaults_max_digits_and_decimal_places_when_missing():
    field = _field_from_definition('value', {'type': 'decimal'})
    assert isinstance(field, models.DecimalField)
    assert field.max_digits == DECIMAL_DEFAULT_MAX_DIGITS
    assert field.decimal_places == DECIMAL_DEFAULT_DECIMAL_PLACES


def test_decimal_field_respects_null_flag():
    field = _field_from_definition(
        'value',
        {'type': 'decimal', 'max_digits': 18, 'decimal_places': 6, 'null': True},
    )
    assert isinstance(field, models.DecimalField)
    assert field.null is True


def test_string_field_with_empty_default_allows_blank_values():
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
    """End-to-end ORM tests against a dynamically-built plugin model."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.model_class = _create_dynamic_model(_TEST_PLUGIN_ID, _TEST_MODEL_DEFINITION)
        ensure_model_table(cls.model_class)

    @classmethod
    def tearDownClass(cls):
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
        super().setUp()
        self.model_class.objects.all().delete()

    def test_decimal_field_gte_query_numeric_semantics(self):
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
        self.model_class.objects.create(value=Decimal('10.0'))
        self.model_class.objects.create(value=Decimal('9.5'))
        self.model_class.objects.create(value=Decimal('100.25'))

        values = list(self.model_class.objects.order_by('value').values_list('value', flat=True))

        assert values == [Decimal('9.500000'), Decimal('10.000000'), Decimal('100.250000')], (
            f'order_by must be numeric. Got {values}'
        )

    def test_decimal_field_null_allowed_when_declared(self):
        instance = self.model_class.objects.create(value=Decimal('1'), optional_value=None)
        instance.refresh_from_db()
        assert instance.optional_value is None

    def test_decimal_field_arithmetic_via_F_expression(self):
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
    """Anti-regression: sample-plugin Project pool_* filters must use numeric semantics.

    Reproduces the scheduler bug Oracle identified: comparing GPU hours as
    strings makes ``'10.0' < '9.5'`` true.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.model_class = _create_dynamic_model(
            'tests_sample_plugin_decimal',
            _SAMPLE_PLUGIN_PROJECT_DEFINITION,
        )
        ensure_model_table(cls.model_class)

    @classmethod
    def tearDownClass(cls):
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
        super().setUp()
        self.model_class.objects.all().delete()

    def test_pool_remaining_numeric_filter_correct(self):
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
