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
    """校验并规范化数据库表前缀。

    Args:
        prefix: 待校验的原始表前缀值。

    Returns:
        规范化后的前缀字符串；为空时返回 ``""``。

    Raises:
        ValueError: 当前缀不满足字符集或长度约束时抛出。
    """
    prefix = str(prefix or '').strip()
    if not prefix:
        return ''
    if not PREFIX_PATTERN.match(prefix):
        raise ValueError('表前缀只能包含字母、数字、下划线，且必须以字母或下划线开头，长度不能超过20个字符')
    return prefix


def is_valid_table_prefix(prefix) -> tuple[bool, str]:
    """在不抛出异常的情况下检查表前缀是否合法。

    Args:
        prefix: 候选表前缀值。

    Returns:
        二元组 ``(is_valid, error_message)``。
    """
    try:
        normalize_table_prefix(prefix)
        return True, ''
    except ValueError as exc:
        return False, str(exc)


def get_table_prefix() -> str:
    """返回当前配置的全局数据库表前缀。

    Returns:
        当前生效的表前缀字符串。
    """
    return _table_prefix


def prefixed_name(name: str, prefix: str | None = None) -> str:
    """为数据库对象名称拼接全局或指定的表前缀。

    Args:
        name: 基础表名、索引名或约束名。
        prefix: 可选覆盖前缀；为 ``None`` 时使用全局前缀。

    Returns:
        拼接前缀后的名称；任一值为空时原样返回 ``name``。
    """
    prefix = _table_prefix if prefix is None else normalize_table_prefix(prefix)
    if not prefix or not name:
        return name
    return f'{prefix}{name}'


def _prefix_enabled() -> bool:
    """判断当前进程是否应启用表前缀改写。

    Returns:
        已配置前缀、未通过环境变量禁用且当前不是 ``makemigrations`` 时返回 ``True``。
    """
    if not _table_prefix:
        return False
    if os.environ.get('DISABLE_DB_TABLE_PREFIX'):
        return False
    # makemigrations 必须序列化稳定且不带前缀的模型元数据。
    return len(sys.argv) <= 1 or sys.argv[1] != 'makemigrations'


def _iter_named_schema_objects(model) -> Iterable:
    """遍历 Django 模型上声明的索引与约束对象。

    Args:
        model: 待检查 ``_meta`` 架构对象的 Django 模型类。

    Yields:
        来自 ``model._meta`` 的索引与约束对象。
    """
    yield from model._meta.indexes
    yield from model._meta.constraints


def apply_prefix_to_model(model):
    """对模型的表名、索引与约束应用或还原表前缀。

    Args:
        model: 待就地更新的 Django 模型类。

    Returns:
        更新后的同一个 ``model`` 类；抽象、代理或未托管模型原样返回。
    """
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
    """对所有已加载的 Django 模型及迁移记录表应用当前表前缀。"""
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
    """更新全局表前缀并刷新所有已加载的 Django 模型。

    Args:
        prefix: 待校验并生效的新表前缀。
    """
    global _table_prefix
    _table_prefix = normalize_table_prefix(prefix)
    apply_table_prefix_to_loaded_models()


def install_table_prefix_support(prefix=''):
    """安装 ``ModelBase.__new__`` 钩子，以便为后续定义的模型自动加前缀。

    Args:
        prefix: 初始生效的表前缀。
    """
    global _installed, _original_modelbase_new

    set_table_prefix(prefix)
    if _installed:
        return

    from django.db.models.base import ModelBase

    _original_modelbase_new = ModelBase.__new__

    def prefixed_modelbase_new(cls, name, bases, attrs, **kwargs):
        """调用 Django 原始元类创建模型并立即应用表前缀。

        Args:
            cls: 接收新类定义的元类。
            name: 模型类名。
            bases: 基类元组。
            attrs: 类命名空间字典。
            **kwargs: 透传给 ``ModelBase.__new__`` 的额外关键字参数。

        Returns:
            已应用表前缀的新建 Django 模型类。
        """
        model = _original_modelbase_new(cls, name, bases, attrs, **kwargs)
        return apply_prefix_to_model(model)

    ModelBase.__new__ = staticmethod(prefixed_modelbase_new)
    _installed = True

    apply_table_prefix_to_loaded_models()
