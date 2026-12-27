"""保留字面量数据库默认值支持安全回滚到旧版插件写入方。"""
import os
import uuid

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django
import pytest

django.setup()

from django.apps import apps
from django.db import connection
from src.apps.plugin.core.database import (
    PluginDatabaseError, _field_from_definition, _create_dynamic_model, ensure_model_table,
)


@pytest.mark.parametrize("definition", [
    {"type": "bool", "default": False, "retain_db_default": "true"},
    {"type": "bool", "default": "false", "retain_db_default": True},
    {"type": "str", "default": "", "retain_db_default": True, "unique": True},
    {"type": "json", "default": '{"not":"empty"}', "retain_db_default": True},
    {"type": "datetime", "retain_db_default": True},
])
def test_retained_default_rejects_nonliteral_or_unsafe_fields(definition):
    """验证非字面量默认值或不安全字段（如 unique）声明保留默认值时被拒绝。"""
    with pytest.raises(PluginDatabaseError):
        _field_from_definition("flag", definition)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("preexisting", [(), ("flag",), ("flag", "label", "payload")])
def test_old_writer_can_omit_new_retained_default_fields(preexisting):
    """验证旧版写入方省略新增保留默认值字段时，数据库默认值仍正确落库。"""
    plugin_id = f"dbdefault-{uuid.uuid4().hex[:8]}"
    fields = {
        "name": {"type": "str", "max_length": 32},
    }
    retained_fields = {
        "flag": {"type": "bool", "default": False, "retain_db_default": True},
        "label": {"type": "str", "default": "", "retain_db_default": True},
        "payload": {"type": "json", "default": "{}", "retain_db_default": True},
    }
    old_fields = {**fields, **{name: {key: value for key, value in retained_fields[name].items()
                                      if key != "retain_db_default"} for name in preexisting}}
    model = _create_dynamic_model(plugin_id, {"name": "Probe", "table": "probe", "fields": old_fields})
    table = connection.ops.quote_name(model._meta.db_table)
    try:
        ensure_model_table(model)
        model.objects.create(name="before")
        new_fields = {**fields, **retained_fields}
        apps.all_models[model._meta.app_label].pop(model._meta.model_name, None)
        apps.clear_cache()
        new_model = _create_dynamic_model(plugin_id, {"name": "Probe", "table": "probe", "fields": new_fields})
        ensure_model_table(new_model)
        ensure_model_table(new_model)
        with connection.cursor() as cursor:
            cursor.execute(f"INSERT INTO {table} (name) VALUES (%s)", ["old_writer"])
        assert new_model.objects.count() == 2
        for row in new_model.objects.all():
            assert row.flag is False and row.label == "" and row.payload == {}
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f"DROP TABLE IF EXISTS {table}")
        apps.all_models[model._meta.app_label].pop(model._meta.model_name, None)
        apps.clear_cache()
