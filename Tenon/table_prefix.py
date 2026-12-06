import os
import re
import sys
from typing import Iterable

PREFIX_PATTERN = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,19}$')
_table_prefix = ''
_installed = False
_original_modelbase_new = None
_base_table_names: dict[int, tuple[object, str]] = {}
_base_schema_names: dict[int, tuple[object, str]] = {}


def normalize_table_prefix(prefix) -> str:
    prefix = str(prefix or '').strip()
    if not prefix:
        return ''
    if not PREFIX_PATTERN.match(prefix):
        raise ValueError('表前缀只能包含字母、数字、下划线，且必须以字母或下划线开头，长度不能超过20个字符')
    return prefix


def is_valid_table_prefix(prefix) -> tuple[bool, str]:
    try:
        normalize_table_prefix(prefix)
        return True, ''
    except ValueError as exc:
        return False, str(exc)


def get_table_prefix() -> str:
    return _table_prefix


def prefixed_name(name: str, prefix: str | None = None) -> str:
    prefix = _table_prefix if prefix is None else normalize_table_prefix(prefix)
    if not prefix or not name:
        return name
    return f'{prefix}{name}'


def _prefix_enabled() -> bool:
    if not _table_prefix:
        return False
    if os.environ.get('DISABLE_DB_TABLE_PREFIX'):
        return False
    # makemigrations must serialize stable, prefix-free model metadata.
    return len(sys.argv) <= 1 or sys.argv[1] != 'makemigrations'


def _iter_named_schema_objects(model) -> Iterable:
    yield from model._meta.indexes
    yield from model._meta.constraints


def apply_prefix_to_model(model):
    opts = model._meta
    if not opts or opts.abstract or opts.proxy or not opts.managed:
        return model

    option_key = id(opts)
    table_entry = _base_table_names.get(option_key)
    if table_entry is None or table_entry[0] is not opts:
        base_table = opts.db_table
        _base_table_names[option_key] = (opts, base_table)
    else:
        base_table = table_entry[1]
    opts.db_table = prefixed_name(base_table) if _prefix_enabled() else base_table

    for schema_object in _iter_named_schema_objects(model):
        name = schema_object.name
        if not name:
            continue
        schema_key = id(schema_object)
        schema_entry = _base_schema_names.get(schema_key)
        if schema_entry is None or schema_entry[0] is not schema_object:
            base_name = name
            _base_schema_names[schema_key] = (schema_object, base_name)
        else:
            base_name = schema_entry[1]
        schema_object.name = prefixed_name(base_name) if _prefix_enabled() else base_name

    return model


def apply_table_prefix_to_loaded_models():
    try:
        from django.apps import apps
        for model in apps.get_models(include_auto_created=True):
            apply_prefix_to_model(model)
    except Exception:
        pass

    try:
        from django.db.migrations.recorder import MigrationRecorder
        apply_prefix_to_model(MigrationRecorder.Migration)
    except Exception:
        pass


def set_table_prefix(prefix):
    global _table_prefix
    _table_prefix = normalize_table_prefix(prefix)
    apply_table_prefix_to_loaded_models()


def install_table_prefix_support(prefix=''):
    global _installed, _original_modelbase_new

    set_table_prefix(prefix)
    if _installed:
        return

    from django.db.models.base import ModelBase

    _original_modelbase_new = ModelBase.__new__

    def prefixed_modelbase_new(cls, name, bases, attrs, **kwargs):
        model = _original_modelbase_new(cls, name, bases, attrs, **kwargs)
        return apply_prefix_to_model(model)

    ModelBase.__new__ = staticmethod(prefixed_modelbase_new)
    _installed = True

    apply_table_prefix_to_loaded_models()
