"""插件动态数据库模型层：声明归一化、动态建模、幂等 schema 同步与模型注册表。"""

import json
import re
import time
import uuid
from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
from typing import Any

from django.apps import apps as django_apps
from django.conf import settings
from django.db import connection
from django.db.backends.base.schema import BaseDatabaseSchemaEditor
from django.db.models import Q
from django.db import models
from django.db.utils import IntegrityError, OperationalError, ProgrammingError
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from Tenon.table_prefix import prefixed_name
from src.util.logger import Log


IDENTIFIER_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
PLUGIN_ID_RE = re.compile(r'^[A-Za-z0-9_-]+$')
DECIMAL_DEFAULT_MAX_DIGITS = 16
DECIMAL_DEFAULT_DECIMAL_PLACES = 6
# 字符串占位前缀在列宽紧张时截断，为 rowid 文本（最长为 int64 的 19 位
# 十进制）让出空间；最终列宽由调用方整体右截断保证。
_PLACEHOLDER_ROWID_TEXT_RESERVE = 20
_PLACEHOLDER_DEFAULT_MAX_LENGTH = 128
# SQLite 日期上限 9999-12-31 距 2000-01-01 共 2921939 天 / 252455616000 秒；
# 日期类占位值按 rowid 对窗口取模收敛，避免 rowid 超出时 datetime()/date()
# 返回 NULL 导致 NOT NULL 收敛失败。
_PLACEHOLDER_DATE_DAY_SPAN = 2921939
_PLACEHOLDER_DATE_SECOND_SPAN = 252455616000


class PluginDatabaseError(ValueError):
    """插件数据库声明或同步失败的基础异常。"""
    pass


class PluginDatabaseTimeoutError(PluginDatabaseError):
    """插件自动迁移超出时限抛出。"""
    pass


class PluginDateTimeField(models.DateTimeField):
    """插件声明式 datetime 字段的统一时区边界。

    插件 API 的无偏移 ISO 字符串和 ``datetime`` 对象一律按项目默认时区
    解释，避免 Django 在保存阶段才发出 naive datetime RuntimeWarning。
    """

    @staticmethod
    def _normalize_naive_value(value):
        """把无时区的时间值按项目默认时区补齐为 aware datetime。"""
        if not settings.USE_TZ or value is None:
            return value
        if isinstance(value, str):
            parsed = parse_datetime(value)
            if parsed is None:
                return value
            value = parsed
        if isinstance(value, datetime) and timezone.is_naive(value):
            return timezone.make_aware(value, timezone.get_default_timezone())
        return value

    def to_python(self, value):
        """解析入站值前先补齐时区，避免 naive datetime 警告。"""
        return super().to_python(self._normalize_naive_value(value))

    def get_prep_value(self, value):
        """写库前先把 naive 值转换为 aware datetime。"""
        return super().get_prep_value(self._normalize_naive_value(value))


def _plugin_setting_int(key: str, default: int, minimum: int, maximum: int) -> int:
    """读取插件数据库相关整数设置，并限制在安全范围内。"""
    try:
        from src.apps.setting.models import Settings

        row = Settings.objects.filter(key=key).first()
        value = int(row.value) if row is not None else default
    except Exception:
        value = default
    return max(minimum, min(maximum, value))


def _raise_if_deadline_exceeded(deadline: float | None, operation: str) -> None:
    """在插件自动迁移阶段检查超时。"""
    if deadline is not None and time.monotonic() > deadline:
        raise PluginDatabaseTimeoutError(f"插件数据库自动迁移超时: {operation}")


def _apply_schema_timeout(schema_editor, timeout_seconds: int | None) -> None:
    """为支持的数据库连接配置单条 schema 语句超时。"""
    if not timeout_seconds or connection.vendor != "postgresql":
        return
    timeout_ms = max(1, int(timeout_seconds * 1000))
    with schema_editor.connection.cursor() as cursor:
        cursor.execute("SET LOCAL statement_timeout = %s", [timeout_ms])


def _schema_sync_lock_key(table_name: str) -> int:
    """为动态插件表生成跨进程稳定的 PostgreSQL advisory-lock 键。"""
    digest = sha256(f"tenon:plugin-schema:{table_name}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], byteorder="big", signed=True)


def _acquire_schema_sync_lock(schema_editor, table_name: str) -> None:
    """串行化跨进程动态表同步；非 PostgreSQL 后端无需额外锁。"""
    if connection.vendor != "postgresql":
        return
    with schema_editor.connection.cursor() as cursor:
        # schema_editor 在 PostgreSQL 上位于 DDL 事务中，事务级锁会一直
        # 持有到本次表同步提交，避免多个进程同时 CREATE TABLE/类型。
        cursor.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            [_schema_sync_lock_key(table_name)],
        )


def _validate_plugin_id(plugin_id: str) -> str:
    """校验插件 ID 合法性并归一化为标识符形式（连字符转下划线）。

    Raises:
        PluginDatabaseError: 插件 ID 为空或含非法字符时抛出。
    """
    plugin_id = str(plugin_id or '').strip()
    if not plugin_id or not PLUGIN_ID_RE.match(plugin_id):
        raise PluginDatabaseError(f'无效的插件ID: {plugin_id}')
    return plugin_id.replace('-', '_')


def _validate_identifier(name: str, field_name: str = '标识符') -> str:
    """校验标识符合法性，非法时抛出插件数据库异常。

    Raises:
        PluginDatabaseError: 名称为空或不符合标识符规则时抛出。
    """
    name = str(name or '').strip()
    if not IDENTIFIER_RE.match(name):
        raise PluginDatabaseError(f'无效的{field_name}: {name}')
    return name


def normalize_plugin_table_name(plugin_id: str, name: str) -> str:
    """生成带全局表前缀的最终插件表名。"""
    return prefixed_name(base_plugin_table_name(plugin_id, name))


def base_plugin_table_name(plugin_id: str, name: str) -> str:
    """生成插件前缀形式的逻辑表名（不含全局前缀）。"""
    plugin_key = _validate_plugin_id(plugin_id)
    name = _validate_identifier(name, '表名')
    prefix = f'plugin_{plugin_key}_'
    return name if name.startswith(prefix) else f'{prefix}{name}'


FIELD_TYPES = {
    'auto': models.AutoField,
    'int': models.IntegerField,
    'integer': models.IntegerField,
    'bigint': models.BigIntegerField,
    'float': models.FloatField,
    'bool': models.BooleanField,
    'boolean': models.BooleanField,
    'str': models.CharField,
    'string': models.CharField,
    'char': models.CharField,
    'text': models.TextField,
    'datetime': PluginDateTimeField,
    'date': models.DateField,
    'json': models.JSONField,
    'uuid': models.UUIDField,
    'slug': models.SlugField,
    # 定点小数：用于资源预算、GPU 小时、配额等需要精确十进制运算的字段。
    # 必须声明 max_digits（总位数）和 decimal_places（小数位数），否则按默认值构建。
    'decimal': models.DecimalField,
}

ON_DELETE_MAP = {
    'CASCADE': models.CASCADE,
    'SET_NULL': models.SET_NULL,
    'PROTECT': models.PROTECT,
    'DO_NOTHING': models.DO_NOTHING,
    'SET_DEFAULT': models.SET_DEFAULT,
}


def _plugin_model_class_name(plugin_id: str, model_name: str) -> str:
    """由插件 ID 与模型名拼出动态模型类名。"""
    plugin_key = ''.join(part.capitalize() for part in _validate_plugin_id(plugin_id).split('_'))
    model_key = ''.join(part.capitalize() for part in re.split(r'[_\-\s]+', model_name) if part)
    return f'Plugin{plugin_key}{model_key}'


def normalize_database_models(definitions: Any) -> list[dict[str, Any]]:
    """归一化并校验插件的数据库模型声明列表。

    Raises:
        PluginDatabaseError: 声明类型、命名、字段类型或列复用非法时抛出。
    """
    if definitions in (None, ''):
        return []
    if not isinstance(definitions, list):
        raise PluginDatabaseError('database_models 必须是列表')
    normalized = []
    seen = set()
    for definition in definitions:
        if not isinstance(definition, dict):
            raise PluginDatabaseError(f'无效的数据库模型定义: {definition}')
        name = _validate_identifier(definition.get('name'), '模型名')
        if name in seen:
            raise PluginDatabaseError(f'重复的数据库模型名: {name}')
        seen.add(name)
        table = _validate_identifier(definition.get('table') or name.lower(), '表名')
        fields = definition.get('fields') or {}
        if not isinstance(fields, dict):
            raise PluginDatabaseError(f'数据库模型 {name} fields 必须是对象')
        normalized_fields = {}
        declared_columns: dict[str, str] = {}
        for field_name, field_definition in fields.items():
            field_name = _validate_identifier(field_name, '字段名')
            if isinstance(field_definition, str):
                field_definition = {'type': field_definition}
            if not isinstance(field_definition, dict):
                raise PluginDatabaseError(f'数据库模型 {name}.{field_name} 字段定义无效')
            field_type = str(field_definition.get('type') or 'str').strip().lower()
            if field_type not in FIELD_TYPES:
                raise PluginDatabaseError(f'数据库模型 {name}.{field_name} 不支持字段类型: {field_type}')
            normalized_definition = {
                **field_definition,
                'type': field_type,
            }
            if 'renamed_from' in normalized_definition:
                old_field = _validate_identifier(
                    normalized_definition.get('renamed_from'),
                    f'数据库模型 {name}.{field_name} renamed_from',
                )
                if old_field == field_name:
                    raise PluginDatabaseError(
                        f'数据库模型 {name} 字段 {field_name} renamed_from 不得指向自身'
                    )
                normalized_definition['renamed_from'] = old_field
            if 'db_column' in normalized_definition:
                normalized_definition['db_column'] = _validate_identifier(
                    normalized_definition.get('db_column'),
                    f'数据库模型 {name}.{field_name} db_column',
                )
            column_name = str(normalized_definition.get('db_column') or field_name)
            previous_owner = declared_columns.get(column_name)
            if previous_owner is not None:
                raise PluginDatabaseError(
                    f'数据库模型 {name} 字段 {previous_owner} 与 {field_name} 复用了列 {column_name}'
                )
            declared_columns[column_name] = field_name
            normalized_fields[field_name] = normalized_definition
        indexes = definition.get('indexes') or []
        if not isinstance(indexes, list):
            raise PluginDatabaseError(f'数据库模型 {name} indexes 必须是列表')
        constraints = definition.get('constraints') or []
        if not isinstance(constraints, list):
            raise PluginDatabaseError(f'数据库模型 {name} constraints 必须是列表')
        unique_together = definition.get('unique_together') or []
        if unique_together and isinstance(unique_together, list) and all(isinstance(item, str) for item in unique_together):
            unique_together = [unique_together]
        if unique_together and not isinstance(unique_together, list):
            raise PluginDatabaseError(f'数据库模型 {name} unique_together 必须是列表')
        foreign_keys = definition.get('foreign_keys') or {}
        if not isinstance(foreign_keys, dict):
            raise PluginDatabaseError(f'数据库模型 {name} foreign_keys 必须是对象')
        for foreign_key_name in foreign_keys:
            normalized_fk_name = _validate_identifier(foreign_key_name, '外键字段名')
            column_name = f'{normalized_fk_name}_id'
            previous_owner = declared_columns.get(column_name)
            if previous_owner is not None:
                raise PluginDatabaseError(
                    f'数据库模型 {name} 字段 {previous_owner} 与 {normalized_fk_name} 复用了列 {column_name}'
                )
            declared_columns[column_name] = normalized_fk_name
        if not _model_has_primary_key(normalized_fields) and 'id' in declared_columns:
            raise PluginDatabaseError(f'数据库模型 {name} 字段不得复用隐式主键列 id')
        entry = {
            'name': name,
            'table': table,
            'fields': normalized_fields,
            'foreign_keys': foreign_keys,
            'indexes': indexes,
            'constraints': constraints,
            'unique_together': unique_together,
        }
        renamed_from = _normalize_renamed_from(definition.get('renamed_from'), name)
        if renamed_from is not None:
            entry['renamed_from'] = renamed_from
        normalized.append(entry)
    return normalized


def _normalize_renamed_from(value: Any, model_name: str) -> dict[str, str] | None:
    """校验模型级重命名声明。

    Args:
        value: 模型声明中的 ``renamed_from``，缺失时为 ``None``。
        model_name: 当前模型名，用于错误信息。

    Returns:
        含 ``name`` 与 ``table`` 的规范化声明；未声明时返回 ``None``。
    """
    if value in (None, ''):
        return None
    if not isinstance(value, dict):
        raise PluginDatabaseError(f'数据库模型 {model_name} renamed_from 必须是对象')
    unknown = set(value) - {'name', 'table'}
    if unknown:
        raise PluginDatabaseError(
            f'数据库模型 {model_name} renamed_from 包含未知字段: {", ".join(sorted(unknown))}'
        )
    old_name = _validate_identifier(value.get('name'), f'{model_name} renamed_from.name')
    old_table = _validate_identifier(
        value.get('table') or old_name.lower(),
        f'{model_name} renamed_from.table',
    )
    if old_name == model_name:
        raise PluginDatabaseError(f'数据库模型 {model_name} renamed_from 不得指向自身')
    return {'name': old_name, 'table': old_table}


def _declared_int(definition: dict[str, Any], key: str, default: int) -> int:
    """读取字段声明中的整数值，缺失时才回退默认值。

    不能用 ``or`` 兜底：``decimal_places: 0`` 是合法声明，``0 or 6`` 会把它
    静默改成 6，导致实际 schema 与声明不一致。
    """
    value = definition.get(key)
    if value is None:
        return default
    return int(value)


def _field_from_definition(field_name: str, definition: dict[str, Any]):
    """根据插件字段声明构建 Django 模型字段实例，并校验声明合法性。"""
    field_type = definition['type']
    field_class = FIELD_TYPES[field_type]
    empty_string_default = (
        field_class in (models.CharField, models.TextField, models.SlugField)
        and definition.get('default') == ''
    )
    kwargs = {
        'null': bool(definition.get('null', False)),
        'blank': bool(
            definition.get(
                'blank',
                definition.get('null', False) or empty_string_default,
            )
        ),
        'db_index': bool(definition.get('index', definition.get('db_index', False))),
    }
    if definition.get('db_column'):
        kwargs['db_column'] = _validate_identifier(
            definition.get('db_column'),
            f'字段 {field_name} db_column',
        )
    if field_class is models.CharField:
        kwargs['max_length'] = _declared_int(definition, 'max_length', 255)
    if field_class is models.SlugField:
        kwargs['max_length'] = _declared_int(definition, 'max_length', 50)
    if field_class is models.DecimalField:
        kwargs['max_digits'] = _declared_int(definition, 'max_digits', DECIMAL_DEFAULT_MAX_DIGITS)
        kwargs['decimal_places'] = _declared_int(
            definition, 'decimal_places', DECIMAL_DEFAULT_DECIMAL_PLACES,
        )
    if definition.get('primary_key'):
        kwargs['primary_key'] = True
        if field_class is models.UUIDField and 'default' not in definition:
            kwargs['default'] = uuid.uuid4
    if 'default' in definition:
        default_value = definition.get('default')
        if field_class is models.JSONField and isinstance(default_value, str):
            try:
                default_value = json.loads(default_value)
            except json.JSONDecodeError:
                pass
        kwargs['default'] = default_value
    # 显式保留的数据库默认值用于兼容尚未认识新增列的旧插件镜像的插入路径。
    retain = definition.get('retain_db_default', False)
    if type(retain) is not bool:
        raise PluginDatabaseError('retain_db_default must be boolean')
    if retain:
        valid = (
            (field_class is models.BooleanField and type(kwargs.get('default')) is bool)
            or (field_class is models.CharField and type(kwargs.get('default')) is str)
            or (field_class is models.JSONField and kwargs.get('default') == {})
        )
        if not valid or kwargs.get('primary_key') or definition.get('unique'):
            raise PluginDatabaseError('retain_db_default requires literal boolean, string or empty JSON object on a non-unique field')
        kwargs['db_default'] = kwargs['default']
    if definition.get('unique') and not definition.get('primary_key'):
        kwargs['unique'] = True
    if definition.get('auto_now_add') and issubclass(field_class, (models.DateField, models.DateTimeField)):
        kwargs['auto_now_add'] = True
    if definition.get('auto_now') and issubclass(field_class, (models.DateField, models.DateTimeField)):
        kwargs['auto_now'] = True
    if definition.get('choices'):
        kwargs['choices'] = definition['choices']
    field = field_class(**kwargs)
    field.renamed_from = definition.get('renamed_from') or ''
    return field


def _choice_constant_name(field_name: str, choice_value: Any) -> str | None:
    """由字段名与选项值拼出可选常量名，无法构造时返回 None。"""
    field_key = re.sub(r'[^A-Za-z0-9_]+', '_', str(field_name or '').strip()).upper().strip('_')
    value_key = re.sub(r'[^A-Za-z0-9_]+', '_', str(choice_value or '').strip()).upper().strip('_')
    if not field_key or not value_key:
        return None
    return f'{field_key}_{value_key}'


def _model_has_primary_key(fields: dict[str, dict[str, Any]]) -> bool:
    """判断字段声明中是否已显式声明主键。"""
    return any(definition.get('primary_key') for definition in fields.values())


def _normalize_index_field(field: str) -> str:
    """校验索引字段名，允许降序前缀 '-'。"""
    field = str(field or '').strip()
    if not field:
        raise PluginDatabaseError('索引字段名不能为空')
    if field.startswith('-'):
        name = field[1:]
        if not IDENTIFIER_RE.match(name):
            raise PluginDatabaseError(f'无效的索引字段名: {field}')
        return field
    if not IDENTIFIER_RE.match(field):
        raise PluginDatabaseError(f'无效的索引字段名: {field}')
    return field


def _build_indexes(plugin_id: str, model_definition: dict[str, Any]) -> list:
    """按模型声明构建索引定义列表，并校验索引名与字段合法性。"""
    indexes = []
    table_name = base_plugin_table_name(plugin_id, model_definition['table'])
    for index, definition in enumerate(model_definition.get('indexes') or [], start=1):
        opclasses = ()
        if isinstance(definition, str):
            fields = [definition]
            name = f'{table_name}_{definition.lstrip("-")}_idx'
        elif isinstance(definition, list):
            fields = definition
            name = f'{table_name}_{"_".join(f.lstrip("-") for f in fields)}_idx'
        elif isinstance(definition, dict):
            fields = definition.get('fields') or []
            name = definition.get('name') or f'{table_name}_idx_{index}'
            opclasses = definition.get('opclasses', ())
        else:
            raise PluginDatabaseError(f'无效的索引定义: {definition}')
        fields = [_normalize_index_field(field) for field in fields]
        if not fields:
            raise PluginDatabaseError(f'索引 {name} 字段不能为空')
        if opclasses:
            allowed = {"uuid": "uuid_ops", "str": "varchar_pattern_ops", "text": "text_pattern_ops"}
            if not isinstance(opclasses, (list, tuple)) or len(opclasses) != len(fields):
                raise PluginDatabaseError(f'索引 {name} 操作符类数量无效')
            for field, opclass in zip(fields, opclasses):
                declared = (model_definition.get('fields') or {}).get(field.lstrip("-"), {})
                if type(opclass) is not str or allowed.get(declared.get("type")) != opclass:
                    raise PluginDatabaseError(f'索引 {name} 操作符类未授权或与字段类型不匹配')
        elif opclasses != () and opclasses != []:
            raise PluginDatabaseError(f'索引 {name} 操作符类无效')
        indexes.append(models.Index(fields=fields, opclasses=tuple(opclasses),
                                    name=prefixed_name(_validate_identifier(name, '索引名'))))
    return indexes


def _normalize_constraint_fields(fields: Any, field_names: set[str], constraint_name: str) -> list[str]:
    """归一化约束字段列表，并校验字段均存在于模型声明中。

    Raises:
        PluginDatabaseError: 字段类型非法、为空或引用不存在的字段时抛出。
    """
    if isinstance(fields, str):
        fields = [fields]
    if not isinstance(fields, list):
        raise PluginDatabaseError(f'约束 {constraint_name} fields 必须是列表')
    normalized = [_validate_identifier(field, '约束字段名') for field in fields]
    if not normalized:
        raise PluginDatabaseError(f'约束 {constraint_name} 字段不能为空')
    unknown = [field for field in normalized if field not in field_names]
    if unknown:
        raise PluginDatabaseError(f'约束 {constraint_name} 引用了不存在的字段: {", ".join(unknown)}')
    return normalized



def _parse_condition(condition_def: dict[str, Any]) -> Q:
    """将 YAML 声明式条件转换为 Django Q 对象。

    支持格式:
      state__in: [reserved, active]  →  Q(state__in=['reserved', 'active'])
      field__gt: 0                   →  Q(field__gt=0)
    """
    if not isinstance(condition_def, dict) or not condition_def:
        raise PluginDatabaseError(f'约束条件必须是字典: {condition_def}')
    q_kwargs = {}
    for lookup, value in condition_def.items():
        if isinstance(value, list):
            q_kwargs[lookup] = value
        else:
            q_kwargs[lookup] = value
    return Q(**q_kwargs)


def _build_constraints(plugin_id: str, model_definition: dict[str, Any]) -> list:
    """根据模型的 unique_together 与 constraints 声明构建唯一约束列表。"""
    constraints = []
    table_name = base_plugin_table_name(plugin_id, model_definition['table'])
    field_names = set(model_definition['fields'].keys())
    # foreign_keys 字段名也参与约束校验
    for fk_name in (model_definition.get('foreign_keys') or {}):
        field_names.add(fk_name)
    seen_names = set()

    def add_unique_constraint(fields: Any, name: str, condition=None):
        """按去重规则把唯一约束追加到约束列表（同名约束只保留首个）。"""
        name = prefixed_name(_validate_identifier(name, '约束名'))
        if name in seen_names:
            return
        normalized_fields = _normalize_constraint_fields(fields, field_names, name)
        constraint_kwargs = {'fields': normalized_fields, 'name': name}
        if condition is not None:
            constraint_kwargs['condition'] = condition
        constraints.append(models.UniqueConstraint(**constraint_kwargs))
        seen_names.add(name)

    for index, fields in enumerate(model_definition.get('unique_together') or [], start=1):
        add_unique_constraint(fields, f'{table_name}_uniq_{index}')

    for index, definition in enumerate(model_definition.get('constraints') or [], start=1):
        if isinstance(definition, dict):
            constraint_type = str(definition.get('type') or 'unique').strip().lower()
            if constraint_type != 'unique':
                raise PluginDatabaseError(f'不支持的约束类型: {constraint_type}')
            fields = definition.get('fields') or []
            name = definition.get('name') or f'{table_name}_constraint_{index}'
            condition_raw = definition.get('condition')
            condition = _parse_condition(condition_raw) if condition_raw else None
        elif isinstance(definition, list):
            fields = definition
            name = f'{table_name}_constraint_{index}'
            condition = None
        else:
            raise PluginDatabaseError(f'无效的约束定义: {definition}')
        add_unique_constraint(fields, name, condition=condition)

    return constraints


def _resolve_fk_target(plugin_id: str, to: str, model_class=None):
    """解析 ForeignKey 目标。支持 'self'、'ModelName'（同插件）和 'plugin.other_plugin.ModelName'。"""
    to = str(to or '').strip()
    if not to:
        raise PluginDatabaseError('ForeignKey to 不能为空')
    if to == 'self':
        if model_class is None:
            raise PluginDatabaseError("ForeignKey to='self' 需要传入当前模型类")
        return model_class
    if '.' in to:
        parts = to.split('.')
        if len(parts) == 3 and parts[0] == 'plugin':
            target_plugin = _validate_plugin_id(parts[1])
            target_model_name = parts[2]
            target_class = PluginModelRegistry.get(target_plugin, target_model_name)
            if not target_class:
                target_class = _django_registry_model(target_plugin, target_model_name)
            if not target_class:
                raise PluginDatabaseError(f'ForeignKey 目标插件模型未加载: {to}')
            return target_class
        raise PluginDatabaseError(f'ForeignKey to 格式无效: {to}，支持 plugin.xxx.ModelName')
    target_class = PluginModelRegistry.get(plugin_id, to)
    if not target_class:
        target_class = _django_registry_model(plugin_id, to)
    if not target_class:
        raise PluginDatabaseError(f'ForeignKey 目标模型未加载: {to}')
    return target_class


def _django_registry_model(plugin_id: str, model_name: str):
    """按类名从 Django app registry 反查动态模型。

    ``PluginModelRegistry`` 在插件加载失败路径（loader 的 except 分支）会被清空，
    但模型类仍留在 ``apps.all_models`` 里。此时若让 ForeignKey 退化成字符串，
    Django 会用 ``apps.get_model(app_label, name)`` 解析，而插件 app_label 允许
    含连字符时该查找必然失败，表现为 ``Related model 'X' cannot be resolved``。
    这里直接按类名取回真实类。

    Args:
        plugin_id: 插件 ID。
        model_name: 模型名。

    Returns:
        模型类；未找到时返回 None。
    """
    class_name = _plugin_model_class_name(plugin_id, model_name)
    app_label = _validate_plugin_id(plugin_id)
    return django_apps.all_models.get(app_label, {}).get(class_name.lower())


def _create_dynamic_model(plugin_id: str, model_definition: dict[str, Any]):
    """按声明动态创建 Django 模型类（含外键、索引、约束与选项常量）。"""
    class_name = _plugin_model_class_name(plugin_id, model_definition['name'])
    app_label = _validate_plugin_id(plugin_id)
    existing = django_apps.all_models.get(app_label, {}).get(class_name.lower())
    if existing:
        return existing

    all_fields = dict(model_definition.get('fields', {}))

    attrs = {
        '__module__': f'plugins.{plugin_id}.models',
    }
    if not _model_has_primary_key(all_fields):
        attrs['id'] = models.AutoField(primary_key=True)
    for field_name, field_definition in all_fields.items():
        attrs[field_name] = _field_from_definition(field_name, field_definition)
        choices = field_definition.get('choices') or []
        if field_name == 'state' and choices:
            terminal_values = {'released', 'done', 'completed', 'aborted', 'cancelled', 'failed', 'killed'}
            active_states: list[Any] = []
            terminal_states: list[Any] = []
            for choice in choices:
                choice_value = choice[0] if isinstance(choice, (list, tuple)) and choice else choice
                if str(choice_value).strip().lower() in terminal_values:
                    terminal_states.append(choice_value)
                else:
                    active_states.append(choice_value)
            attrs.setdefault('ACTIVE_STATES', tuple(active_states))
            if terminal_states:
                attrs.setdefault('TERMINAL_STATES', tuple(terminal_states))
        for choice in choices:
            choice_value = choice[0] if isinstance(choice, (list, tuple)) and choice else choice
            constant_name = _choice_constant_name(field_name, choice_value)
            if constant_name and constant_name not in attrs:
                attrs[constant_name] = choice_value

    for field_name, fk_def in (model_definition.get('foreign_keys') or {}).items():
        to = fk_def.get('to', '')
        on_delete_str = str(fk_def.get('on_delete', 'CASCADE')).upper()
        on_delete = ON_DELETE_MAP.get(on_delete_str, models.CASCADE)
        related_name = fk_def.get('related_name')
        try:
            target_model = _resolve_fk_target(plugin_id, to)
        except PluginDatabaseError:
            target_model = to

        fk_kwargs = {
            'to': target_model,
            'on_delete': on_delete,
            'null': bool(fk_def.get('null', False)),
            'blank': bool(fk_def.get('blank', fk_def.get('null', False))),
            'db_index': bool(fk_def.get('db_index', True)),
        }
        if related_name:
            fk_kwargs['related_name'] = related_name
        if 'default' in fk_def:
            fk_kwargs['default'] = fk_def['default']
        attrs[field_name] = models.ForeignKey(**fk_kwargs)

    ordering = model_definition.get('ordering', [])
    meta_attrs = {
        'app_label': app_label,
        'db_table': normalize_plugin_table_name(plugin_id, model_definition['table']),
        'managed': False,
        'indexes': _build_indexes(plugin_id, model_definition),
        'constraints': _build_constraints(plugin_id, model_definition),
    }
    if ordering:
        meta_attrs['ordering'] = ordering
    attrs['Meta'] = type('Meta', (), meta_attrs)
    attrs['_plugin_owner_id'] = plugin_id
    attrs['_plugin_model_name'] = model_definition['name']
    attrs['_plugin_renamed_from'] = model_definition.get('renamed_from')
    model_class = type(class_name, (models.Model,), attrs)
    return model_class


def _table_exists(table_name: str) -> bool:
    """判断数据库中是否已存在指定表。"""
    if connection.vendor == 'postgresql':
        if table_name in connection.introspection.ignored_tables:
            return False
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT 1
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relname = %s AND c.relkind IN ('r', 'p', 'f')
                  AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog', 'pg_toast')
                  AND pg_catalog.pg_table_is_visible(c.oid)
            """, [table_name])
            return cursor.fetchone() is not None
    return table_name in connection.introspection.table_names()


def _rename_declared_model_table(model_class) -> None:
    """按声明的 ``renamed_from`` 把历史表就地改名为当前表。

    动态插件模型此前只能建表与加列，模型或表改名会被识别为“删旧建新”，
    历史数据因此丢失。这里在建表判断之前把旧表原地改名，保留全部行。
    旧表与新表同时存在时拒绝执行：无法判断哪张是权威数据，静默选择任一
    分支都会掩盖人工误操作。

    Args:
        model_class: 已注册的动态模型类。

    Raises:
        PluginDatabaseError: 新旧表同时存在，或改名语句失败。
    """
    try:
        renamed_from = model_class._plugin_renamed_from
    except AttributeError:
        renamed_from = None
    if not renamed_from:
        return
    old_table = normalize_plugin_table_name(
        model_class._plugin_owner_id, str(renamed_from['table']),
    )
    new_table = model_class._meta.db_table
    if old_table == new_table:
        return
    old_exists = _table_exists(old_table)
    new_exists = _table_exists(new_table)
    if not old_exists:
        return
    if new_exists:
        raise PluginDatabaseError(
            f'插件模型改名冲突: {old_table} 与 {new_table} 同时存在；请人工确认保留哪一张'
        )
    stale_indexes = _index_names_prefixed(old_table)
    with connection.cursor() as cursor:
        cursor.execute(
            f'ALTER TABLE {connection.ops.quote_name(old_table)} '
            f'RENAME TO {connection.ops.quote_name(new_table)}'
        )
        # ALTER TABLE RENAME 保留索引名，旧表前缀的索引会与后续按新表名生成的
        # 索引并存，形成重复索引并让 schema 同步误判。改名后立即丢弃，由
        # ensure_model_table 依照当前声明重建。
        for index_name in stale_indexes:
            cursor.execute(
                f'DROP INDEX IF EXISTS {connection.ops.quote_name(index_name)}'
            )
    Log.warning(f'插件模型表已改名: {old_table} -> {new_table}')


def _index_names_prefixed(table_name: str) -> list[str]:
    """返回带指定表名前缀的索引名，用于表改名后的陈旧索引清理。

    Args:
        table_name: 改名前的表名。

    Returns:
        以该表名为前缀的索引名列表。
    """
    if not _table_exists(table_name):
        return []
    with connection.cursor() as cursor:
        constraints = connection.introspection.get_constraints(cursor, table_name)
    return sorted(
        name for name, details in constraints.items()
        if name.startswith(table_name) and details.get('index')
    )


def _existing_columns(table_name: str) -> set[str]:
    """读取指定表现有的全部列名集合。"""
    with connection.cursor() as cursor:
        if connection.vendor == 'postgresql':
            cursor.execute("""
                SELECT attname FROM pg_catalog.pg_attribute
                WHERE attrelid = pg_catalog.to_regclass(%s)
                  AND attnum > 0 AND NOT attisdropped
            """, [connection.ops.quote_name(table_name)])
            return {row[0] for row in cursor.fetchall()}
        return {
            column.name
            for column in connection.introspection.get_table_description(cursor, table_name)
        }


def _is_duplicate_column_error(exc: Exception) -> bool:
    """判断数据库异常是否表示列已存在。

    动态插件模型支持在已有表上补列。插件加载中断、重复模型声明合并或
    数据库 introspection 结果滞后时，底层数据库可能返回 duplicate column。
    该场景应按幂等同步处理；其它 schema 错误仍必须暴露。
    """
    message = str(exc).lower()
    return (
        'duplicate column' in message
        or 'duplicate column name' in message
        or 'already exists' in message and 'column' in message
    )


def _constraint_is_present(
    constraints: dict[str, dict[str, Any]],
    constraint: models.BaseConstraint,
) -> bool:
    """判断动态模型约束是否已存在。

    PostgreSQL 将标识符截断至 63 个字符。插件表名前缀较长时，数据库中
    的约束名可能是 Django 声明名称的截断形式，不能只用名称判断。对于无
    条件唯一约束，字段顺序与唯一性足以稳定识别同一个约束；带条件的约束
    仍只按名称处理，避免把不同谓词的约束误判为同一个。
    """
    named = constraints.get(constraint.name)
    if not isinstance(constraint, models.UniqueConstraint):
        return named is not None
    if constraint.condition is not None:
        return named is not None

    expected_columns = tuple(constraint.fields)
    if named is not None:
        return (
            named.get('unique') is True
            and tuple(named.get('columns') or ()) == expected_columns
        )

    return any(
        details.get('unique') is True
        and tuple(details.get('columns') or ()) == expected_columns
        for details in constraints.values()
    )


def _sqlite_add_field(
    schema_editor: BaseDatabaseSchemaEditor,
    model_class: type[models.Model],
    field: models.Field,
    existing_columns: set[str],
) -> None:
    """使用仅包含当前已存在字段的临时模型安全补充 SQLite 列。"""
    if _prepare_sqlite_not_null_column(
        schema_editor,
        model_class,
        field,
        existing_columns,
    ):
        # 已由占位列 + 回填 + alter_field 完整落地声明的 NOT NULL（含唯一）
        # 形态，不能再走临时模型补列，否则会重复 ADD COLUMN。
        return
    temporary_attrs: dict[str, object] = {
        '__module__': model_class.__module__,
    }
    for model_field in model_class._meta.local_fields:
        if model_field.column not in existing_columns and (
            model_field.column != field.column or field.has_db_default()
        ):
            continue
        cloned_field = model_field.clone()
        if cloned_field.remote_field is not None:
            cloned_field.remote_field.related_name = '+'
        temporary_attrs[model_field.name] = cloned_field

    temporary_attrs['Meta'] = type('Meta', (), {
        'app_label': model_class._meta.app_label,
        'db_table': model_class._meta.db_table,
        'managed': False,
    })
    temporary_model = type(
        f'{model_class.__name__}SchemaSync{uuid.uuid4().hex}',
        (models.Model,),
        temporary_attrs,
    )
    try:
        # 对保留默认值的列，SQLite 重建表时必须使用不含新字段的旧表模型；
        # 否则其复制映射会选中尚不存在的列，而不是让数据库默认值完成填充。
        temporary_field = field if field.has_db_default() else temporary_model._meta.get_field(field.name)
        schema_editor.add_field(temporary_model, temporary_field)
    finally:
        registered_models = django_apps.all_models.get(model_class._meta.app_label)
        if registered_models is not None:
            registered_models.pop(temporary_model._meta.model_name, None)
        django_apps.clear_cache()


def _prepare_sqlite_not_null_column(
    schema_editor: BaseDatabaseSchemaEditor,
    model_class: type[models.Model],
    field: models.Field,
    existing_columns: set[str],
) -> bool:
    """为 SQLite 上「NOT NULL 且无有效默认值」的新增列预置数据。

    SQLite 的 ``ALTER TABLE ADD COLUMN`` 既不允许带 UNIQUE，也不允许在已有
    行上直接加 NOT NULL 列；Django 因此改用 ``_remake_table``（建新表 +
    ``INSERT ... SELECT``）。若新列声明为 NOT NULL、又没有可回填的默认值
    （插件幂等键 ``idempotency_key`` 的常见形态），重建时的 ``SELECT``
    无法为该列产出合法取值，整个插件加载会以
    ``NOT NULL constraint failed`` 失败。

    这里把该列按「可空」形态补进去，再为既有行按字段类型回填确定性取值，
    最后 ``alter_field`` 收敛到声明的 NOT NULL（含唯一）形态。已存在数据
    的行保留；唯一列会按 ``rowid`` 派生互不相同的占位值，插件后续写入仍按
    幂等键契约生成显式键值。

    无法为该字段类型构造合法占位值时不拦截，交由原路径报出明确错误。

    Returns:
        bool: 本次是否已完整落地该列（调用方无需再走临时模型补列）。
    """
    if connection.vendor != 'sqlite':
        return False
    # 本函数可能在字段尚未绑定到模型时被调用（此时 ``name``/``column`` 均为
    # None），因此统一以 ``db_column`` 回退出数据库列名参与比对；
    # ``existing_columns`` 装的正是数据库列名。
    field_column = field.db_column or field.name
    if field_column is None or field_column in existing_columns:
        return False
    if field.many_to_many or field.primary_key or field.remote_field is not None:
        return False
    if field.null or field.has_default():
        return False
    # auto_now / auto_now_add 只存在于 DateField 家族，Django 会自行维护取值，
    # 不应走占位回填；用 isinstance 判定避免访问不存在的属性。
    if isinstance(field, (models.DateField, models.TimeField)) and (
        field.auto_now or field.auto_now_add
    ):
        return False
    if not _field_supports_placeholder_backfill(field):
        return False

    placeholder_column = field.clone()
    placeholder_column.null = True
    placeholder_column.unique = False
    placeholder_column.db_index = False

    placeholder_attrs: dict[str, object] = {
        '__module__': model_class.__module__,
        field_column: placeholder_column,
        'Meta': type('Meta', (), {
            'app_label': model_class._meta.app_label,
            'db_table': model_class._meta.db_table,
            'managed': False,
        }),
    }
    placeholder_model = type(
        f'{model_class.__name__}Placeholder{uuid.uuid4().hex}',
        (models.Model,),
        placeholder_attrs,
    )
    try:
        schema_editor.add_field(placeholder_model, placeholder_model._meta.get_field(field_column))
    finally:
        registered_models = django_apps.all_models.get(model_class._meta.app_label)
        if registered_models is not None:
            registered_models.pop(placeholder_model._meta.model_name, None)
        django_apps.clear_cache()

    _backfill_placeholder_column_values(model_class, field)
    schema_editor.alter_field(model_class, placeholder_column, field)
    return True


def _field_supports_placeholder_backfill(field: models.Field) -> bool:
    """判断该字段类型能否构造出合法的占位值。

    布尔字段只有两个合法值，多行必然违反唯一约束；其余声明式字段类型都
    能按自身语义派生出互不相同的占位值（见
    :func:`_backfill_placeholder_column_values`）。无法支持时返回 False，
    让原路径报出明确错误，而不是写入类型非法的数据。

    只列出 ``FIELD_TYPES`` 可产出的字段类型：``SmallIntegerField`` /
    ``AutoField`` 没有声明式入口，不在此冗余列举。
    """
    if isinstance(field, models.BooleanField):
        return False
    return isinstance(
        field,
        (
            models.CharField,
            models.TextField,
            models.SlugField,
            models.IntegerField,
            models.BigIntegerField,
            models.FloatField,
            models.DecimalField,
            models.DateTimeField,
            models.DateField,
            models.UUIDField,
            models.JSONField,
        ),
    )


def _placeholder_prefix(model_class: type[models.Model], field: models.Field) -> str:
    """构造字符串占位值的前缀，用于标识「这是历史数据补列产生的占位键」。

    列宽足够时保留完整前缀（便于排查数据来源）；列宽紧张时按
    ``max_length`` 截断，把空间让给 ``rowid`` 序号。最终的列宽保证由调用方
    的 ``substr(prefix || rowid, -max_length)`` 右截断承担，此处截断只为
    保留可读前缀，不是宽度约束。
    """
    field_column = field.db_column or field.name
    raw_prefix = (
        f'legacy:{model_class._meta.app_label}:'
        f'{model_class._meta.model_name}:{field_column}:'
    )
    max_length = field.max_length if field.max_length else _PLACEHOLDER_DEFAULT_MAX_LENGTH
    return raw_prefix[:max(1, max_length - _PLACEHOLDER_ROWID_TEXT_RESERVE)]


def _backfill_placeholder_column_values(
    model_class: type[models.Model],
    field: models.Field,
) -> None:
    """为既有行按字段类型回填确定性的合法占位值。

    统一以 SQLite 的 ``rowid`` 作为序号来源：无论声明的主键是自增整数还是
    UUID，``rowid`` 都是稳定的整数，因此字符串前缀、日期偏移、小数与 JSON
    序号的推导不依赖主键类型。

    各类取值都按字段声明的边界（``max_length`` / ``max_digits`` / SQLite 日期
    上限）收敛，保证不会写出类型非法或超出列宽的值。
    """
    table_name = model_class._meta.db_table
    # 字段列名统一按 db_column 回退取值：本函数可能在字段尚未绑定时被调用。
    field_column = field.db_column or field.name
    quoted_table = connection.ops.quote_name(table_name)
    quoted_column = connection.ops.quote_name(field_column)
    quoted_rowid = connection.ops.quote_name('rowid')
    row_text = f'CAST({quoted_rowid} AS TEXT)'

    if isinstance(field, (models.CharField, models.TextField, models.SlugField)):
        # 前缀 + rowid 文本整体按 max_length 右截断：既保留可读前缀，又确保
        # 不超出列宽（跨 PostgreSQL/MySQL 迁移时不会因超宽而失败）。
        prefix = _placeholder_prefix(model_class, field)
        quoted_prefix = "'" + prefix.replace("'", "''") + "'"
        max_length = field.max_length if field.max_length else _PLACEHOLDER_DEFAULT_MAX_LENGTH
        value_expression = (
            f"substr({quoted_prefix} || {row_text}, -{int(max_length)})"
        )
    elif isinstance(field, models.DecimalField):
        # 用 rowid 序号构造小数。三处约束：
        # 1) 必须走浮点除法，整数除法会截断成 0 导致多行同值、唯一约束失败；
        # 2) 整数部分按 ``max_digits - decimal_places`` 拆分，保证取值不超出
        #    声明位宽（否则 Django 读回抛 decimal.InvalidOperation）；
        # 3) 整数位与小数位分别取 rowid 的不同数量级，使映射在
        #    ``rowid < 10^max_digits`` 内可逆——该上界即列能表示的不同取值
        #    总数。行数超过该上界时无法构造互异占位值，补列会以明确的
        #    PluginDatabaseError 失败，而非静默写出重复键。
        integer_units = 10 ** max(0, field.max_digits - field.decimal_places)
        fraction_units = 10 ** field.decimal_places
        value_expression = (
            f'CAST((({quoted_rowid} % {integer_units}) * {fraction_units} '
            f'+ (({quoted_rowid} / {integer_units}) % {fraction_units})) AS NUMERIC) '
            f'/ {fraction_units}.0'
        )
    elif isinstance(field, models.DateTimeField):
        # 以 2000-01-01 为原点按 rowid 秒数递增。SQLite 日期上限 9999-12-31
        # 距原点约 2.52e11 秒，rowid 超出即返回 NULL，因此取模收敛到该窗口内；
        # 窗口容量 2.52e11 远高于 SQLite 单表实际行数，模内取值仍互不相同。
        value_expression = (
            f"datetime('2000-01-01', '+' || "
            f"CAST(({quoted_rowid} % {_PLACEHOLDER_DATE_SECOND_SPAN}) AS TEXT) || ' seconds')"
        )
    elif isinstance(field, models.DateField):
        # 日期只能按天步进；同样按天数窗口取模，避免 rowid 超出时返回 NULL。
        value_expression = (
            f"date('2000-01-01', '+' || "
            f"CAST(({quoted_rowid} % {_PLACEHOLDER_DATE_DAY_SPAN}) AS TEXT) || ' days')"
        )
    elif isinstance(field, models.UUIDField):
        # 由 rowid 派生确定性 UUID（版本 4 + variant 位）：可复现，且不受
        # random() 极小概率撞上既有行 UUID 的影响。``printf('%x')`` 才能把
        # 整数转成数值十六进制（``hex()`` 转的是其文本表示）。
        value_expression = (
            "'00000000-0000-4000-8000-' || "
            f"substr(printf('%016x', {quoted_rowid}), -12)"
        )
    elif isinstance(field, models.JSONField):
        value_expression = f"'{{\"legacy_pk\": ' || {row_text} || '}}'"
    else:
        # 数值类型：直接用 rowid，类型合法且天然唯一。
        value_expression = quoted_rowid

    with connection.cursor() as cursor:
        cursor.execute(
            f'UPDATE {quoted_table} SET {quoted_column} = {value_expression} '
            f'WHERE {quoted_column} IS NULL'
        )


@contextmanager
def _scoped_foreign_key_check(table_name: str):
    """把 SQLite schema_editor 退出时的外键校验限定到单表。

    Django 的 SQLite schema editor 在 ``__exit__`` 调
    ``connection.check_constraints()`` 做**全库** ``PRAGMA foreign_key_check``；
    动态模型表数量多的插件首载每张表都付一次全库校验（实测 130ms+/次，
    上百张表时累计 15s+）。本上下文把当前线程连接的
    ``check_constraints`` 暂时替换为只校验 ``table_name`` 的版本
    （SQLite 原生支持 ``PRAGMA foreign_key_check(<table>)``）。连接对象是
    线程隔离的，per-instance 替换线程安全。
    """
    original_check = connection.check_constraints

    def _scoped_check(table_names=None):
        """单表外键校验替代实现：表尚不存在时跳过，否则委托原校验逻辑。"""
        # 首次建表时该表还不存在，``PRAGMA foreign_key_check(<table>)`` 会抛
        # ``no such table``；这种场景没有可校验的外键，直接跳过。
        if not _table_exists(table_name):
            return
        original_check([table_name])

    connection.check_constraints = _scoped_check
    try:
        yield
    finally:
        connection.check_constraints = original_check


def _declared_column_rename(field) -> str:
    """读取字段声明的 renamed_from 历史列名；未声明时返回空串。"""
    try:
        return field.renamed_from
    except AttributeError:
        return ''


def _rename_declared_columns(model_class) -> None:
    """按字段级 ``renamed_from`` 把历史列就地改名。

    与表改名同理：字段改名过去表现为“加新列”，旧列成为不再写入的孤儿列，
    历史值留在旧列里对读取不可见。这里在建表/加列之前完成原地改名。

    Args:
        model_class: 已注册的动态模型类。

    Raises:
        PluginDatabaseError: 新旧列同时存在，或改名语句失败。
    """
    if not any(_declared_column_rename(field) for field in model_class._meta.local_fields):
        return
    table_name = model_class._meta.db_table
    if not _table_exists(table_name):
        return
    existing = _existing_columns(table_name)
    for field in model_class._meta.local_fields:
        renamed_from = _declared_column_rename(field)
        if not renamed_from:
            continue
        new_column = field.column
        if renamed_from == new_column:
            continue
        if renamed_from not in existing:
            continue
        if new_column in existing:
            raise PluginDatabaseError(
                f'插件字段改名冲突: {table_name}.{renamed_from} 与 {new_column} 同时存在；'
                f'请人工确认保留哪一列'
            )
        with connection.cursor() as cursor:
            cursor.execute(
                f'ALTER TABLE {connection.ops.quote_name(table_name)} '
                f'RENAME COLUMN {connection.ops.quote_name(renamed_from)} '
                f'TO {connection.ops.quote_name(new_column)}'
            )
        Log.warning(f'插件字段已改名: {table_name}.{renamed_from} -> {new_column}')
        existing.discard(renamed_from)
        existing.add(new_column)


def ensure_model_table(model_class, timeout_seconds: int | None = None):
    """确保插件动态模型表存在，并幂等补齐缺失字段、索引与约束。"""
    table_name = model_class._meta.db_table
    deadline = time.monotonic() + timeout_seconds if timeout_seconds else None
    try:
        _rename_declared_model_table(model_class)
        _rename_declared_columns(model_class)
        with _scoped_foreign_key_check(table_name), connection.schema_editor() as schema_editor:
            _apply_schema_timeout(schema_editor, timeout_seconds)
            _acquire_schema_sync_lock(schema_editor, table_name)
            _raise_if_deadline_exceeded(deadline, f"准备同步 {table_name}")
            if not _table_exists(table_name):
                original_managed = model_class._meta.managed
                try:
                    model_class._meta.managed = True
                    _raise_if_deadline_exceeded(deadline, f"创建表 {table_name}")
                    schema_editor.create_model(model_class)
                finally:
                    model_class._meta.managed = original_managed
                return
            columns = _existing_columns(table_name)
            processed_columns: set[str] = set()
            for field in model_class._meta.local_fields:
                _raise_if_deadline_exceeded(deadline, f"同步字段 {table_name}.{field.column}")
                if field.column in columns or field.column in processed_columns:
                    continue
                try:
                    if connection.vendor == 'sqlite':
                        _sqlite_add_field(schema_editor, model_class, field, columns)
                    else:
                        schema_editor.add_field(model_class, field)
                except (OperationalError, ProgrammingError) as exc:
                    if not _is_duplicate_column_error(exc):
                        raise
                    columns = _existing_columns(table_name)
                    if field.column not in columns:
                        raise
                columns.add(field.column)
                processed_columns.add(field.column)
            # 为已建成的预发布列恢复显式默认值。必须在补齐缺失列之后执行，
            # 避免 SQLite 重建表时选中尚不存在的列。Django 会引用字面量。
            retained = {field.column: field for field in model_class._meta.local_fields
                        if field.has_db_default() and field.column in columns}
            if retained:
                with connection.cursor() as cursor:
                    descriptions = connection.introspection.get_table_description(cursor, table_name)
                for description in descriptions:
                    field = retained.get(description.name)
                    if field is None:
                        continue
                    try:
                        default = description.default
                    except AttributeError:
                        default = None
                    if default is None:
                        old_field = field.clone()
                        old_field.set_attributes_from_name(field.name)
                        old_field.db_default = models.NOT_PROVIDED
                        schema_editor.alter_field(model_class, old_field, field)
            if not model_class._meta.indexes and not model_class._meta.constraints:
                return
            with schema_editor.connection.cursor() as cursor:
                constraints = connection.introspection.get_constraints(cursor, table_name)
            for index in model_class._meta.indexes:
                _raise_if_deadline_exceeded(deadline, f"同步索引 {table_name}.{index.name}")
                if index.name not in constraints:
                    schema_editor.add_index(model_class, index)
            for constraint in model_class._meta.constraints:
                _raise_if_deadline_exceeded(deadline, f"同步约束 {table_name}.{constraint.name}")
                if not _constraint_is_present(constraints, constraint):
                    if constraint.name in constraints:
                        schema_editor.remove_constraint(model_class, constraint)
                    schema_editor.add_constraint(model_class, constraint)
    except PluginDatabaseTimeoutError:
        raise
    except (OperationalError, ProgrammingError, IntegrityError) as exc:
        raise PluginDatabaseError(f'同步插件模型表失败: {exc}') from exc


class PluginModelRegistry:
    """插件动态模型注册表：按插件与模型名缓存已创建的模型类与声明指纹。"""

    _models: dict[tuple[str, str], type] = {}
    _api_v2_schema_fingerprints: dict[str, str] = {}

    @classmethod
    def register(cls, plugin_id: str, model_name: str, model_class: type):
        """注册插件动态模型类。"""
        cls._models[(_validate_plugin_id(plugin_id), model_name)] = model_class

    @classmethod
    def get(cls, plugin_id: str, model_name: str):
        """按插件 ID 和模型名获取已注册的动态模型类。"""
        return cls._models.get((_validate_plugin_id(plugin_id), model_name))

    @classmethod
    def iter_plugin_models(cls, plugin_id: str) -> tuple[type, ...]:
        """列出指定插件当前进程内已注册的动态模型类。"""
        clean_plugin_id = _validate_plugin_id(plugin_id)
        return tuple(
            model_class
            for (registered_plugin_id, _model_name), model_class in cls._models.items()
            if registered_plugin_id == clean_plugin_id
        )

    @classmethod
    def unregister_plugin(cls, plugin_id: str) -> None:
        """移除指定插件在当前进程内的动态模型注册。

        只清内部映射与指纹，**不动 Django app registry**：动态模型的字符串外键
        （``foreign_keys: {'x': {'to': 'GpuDevice'}}``）依赖 ``apps.all_models``
        解析目标类，同 app 内摘掉任一模型都会让其它模型的 ``resolve_related_fields``
        抛 ``Related model 'X' cannot be resolved``。重载时 ``_create_dynamic_model``
        会复用 registry 中已存在的同名类，正是为了保持这种解析一致性。

        Args:
            plugin_id: 插件 ID。
        """
        clean_plugin_id = _validate_plugin_id(plugin_id)
        for key in tuple(cls._models.keys()):
            if key[0] == clean_plugin_id:
                cls._models.pop(key, None)
        cls._api_v2_schema_fingerprints.pop(clean_plugin_id, None)


def _fingerprint_value(value: Any) -> Any:
    """把声明值转成带类型标签的稳定表示。

    ``default=str`` 会把整数 ``1``、字符串 ``"1"`` 和 ``Decimal("1")`` 折叠成
    同一字符串，从而掩盖真实的默认值变更。这里显式标注类型，只对无法
    直接 JSON 化的容器/标量做规范化。
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_fingerprint_value(item) for item in value]
    if isinstance(value, dict):
        return {
            str(key): _fingerprint_value(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    # 其余类型（Decimal、datetime 等）保留类型名，避免跨类型折叠。
    return {"__type__": type(value).__name__, "value": str(value)}


def _canonicalise_model_definition(model: dict[str, Any]) -> dict[str, Any]:
    """规范化单个模型声明，使语义相同的声明得到相同指纹。

    除模型名外，``indexes`` / ``constraints`` / ``unique_together`` 是列表；
    它们的元素**顺序**不代表 schema 差异（建表语义由集合决定），因此排序后
    再参与指纹计算。字段默认值按类型标注序列化。
    """
    canonical = {str(key): _fingerprint_value(value) for key, value in model.items()}
    for list_key in ("indexes", "constraints", "unique_together"):
        entries = canonical.get(list_key)
        if isinstance(entries, list):
            canonical[list_key] = sorted(
                entries,
                key=lambda item: json.dumps(item, ensure_ascii=False, sort_keys=True),
            )
    fields = canonical.get("fields")
    if isinstance(fields, dict):
        canonical["fields"] = {
            name: (
                {
                    **definition,
                    "default": _fingerprint_value(definition.get("default")),
                }
                if isinstance(definition, dict) and "default" in definition
                else definition
            )
            for name, definition in sorted(fields.items())
        }
    return canonical


def _api_v2_schema_fingerprint(normalized: list[dict[str, Any]]) -> str:
    """对模型声明计算与声明顺序无关的稳定指纹。

    同一份模型集合可能经不同装配路径产出不同顺序（YAML 合并、Hook 注册
    或直接读取 ``model_definitions``），顺序变化不代表 schema 变化。模型按
    名称排序、列表型约束按内容排序后序列化，避免同构声明被误判为
    “schema 已变化”；字段内容与默认值类型的变化仍会改变指纹。
    """
    canonical = [
        _canonicalise_model_definition(model)
        for model in sorted(normalized, key=lambda item: str(item.get("name") or ""))
    ]
    encoded = json.dumps(canonical, ensure_ascii=False, sort_keys=True)
    return sha256(encoded.encode("utf-8")).hexdigest()


def register_api_v2_models(plugin_id: str, definitions: Any) -> tuple[type, ...]:
    """在插件启用路径物化 API v2 的私有模型，绝不向 SDK 暴露 ORM 对象。

    该函数只由 loader 调用。仓储请求仅可读取 ``PluginModelRegistry`` 中已
    注册的模型，因而不会在 HTTP、WebSocket 或 worker 调用中触发建表。

    模型声明指纹与进程内已注册状态一致时直接复用已注册的模型类，跳过
    重复的动态类创建与全表 schema 同步：``ensure_model_table`` 每次进入
    都会付一轮 SQLite ``PRAGMA foreign_key_check`` 全库校验（实测 130ms+
    ），插件重载路径高频重复调用会形成 N×表 的写放大热点。声明指纹变化
    仍按原契约拒绝（要求受控升级路径）。
    """
    clean_plugin_id = _validate_plugin_id(plugin_id)
    normalized = normalize_database_models(definitions)
    fingerprint = _api_v2_schema_fingerprint(normalized)
    previous = PluginModelRegistry._api_v2_schema_fingerprints.get(clean_plugin_id)
    if previous == fingerprint and normalized:
        existing = tuple(
            PluginModelRegistry.get(clean_plugin_id, str(definition["name"]))
            for definition in normalized
        )
        if all(existing):
            return existing
    if previous is not None and previous != fingerprint:
        raise PluginDatabaseError("API v2 插件模型声明已变化；请在受控升级路径重新加载进程")

    timeout_seconds = _plugin_setting_int("plugin.database_migration_timeout_seconds", 30, 1, 600)
    registered: list[type] = []
    for definition in normalized:
        model_class = _create_dynamic_model(clean_plugin_id, definition)
        ensure_model_table(model_class, timeout_seconds=timeout_seconds)
        PluginModelRegistry.register(clean_plugin_id, definition["name"], model_class)
        registered.append(model_class)
    PluginModelRegistry._api_v2_schema_fingerprints[clean_plugin_id] = fingerprint
    return tuple(registered)
