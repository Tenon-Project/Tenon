import copy
import json
import re
import threading
from urllib.parse import urlsplit
from typing import Any, Dict, Iterable, List

from django.db import transaction
from django.utils import timezone

from src.apps.plugin.permissions import get_manifest_permission_names, permission_matches
from src.util.logger import Log


PLUGIN_SETTING_PREFIX = 'plugin.'
PLUGIN_PERMISSION_PREFIX = 'plugin.'
PLUGIN_AUDIT_MODULE_PREFIX = '插件:'
ALLOWED_SETTING_TYPES = {'str', 'int', 'float', 'bool', 'list', 'dict', 'secret'}
SETTING_COMPONENTS = {'text', 'number', 'switch', 'select', 'textarea', 'password', 'hidden'}
_IDENTIFIER_RE = re.compile(r'^[a-zA-Z0-9_-]+$')
_SETTING_NAME_RE = re.compile(r'^[a-zA-Z0-9_]+$')
_PERMISSION_PART_RE = re.compile(r'^[a-zA-Z0-9_]+$')
_PLUGIN_CALLABLE_RE = re.compile(r'^[A-Za-z0-9_.-]+$')
_MISSING = object()


class PluginDefinitionError(ValueError):
    pass


# 进程级 manifest 同步缓存：plugin_id → 最近一次全量同步的 manifest 规范化指纹。
# write_audit / loader 重载等路径高频重复调用 sync_manifest_definitions，而它
# 每次都全量读写定义表（实测 30s 内数百次 UPDATE）；manifest 内容未变时同步
# 是幂等空转，直接跳过。显式失效点：插件卸载/禁用与 invalidate_manifest_sync_cache。
_MANIFEST_SYNC_CACHE: Dict[str, str] = {}
_MANIFEST_SYNC_EPOCHS: Dict[str, object] = {}
_MANIFEST_SYNC_CACHE_LOCK = threading.RLock()


def _manifest_sync_fingerprint(manifest: Dict[str, Any]) -> str:
    """计算 manifest 的规范化 JSON 指纹（键排序，兼容非 JSON 标量）。

    effective manifest 会嵌运行时绑定的函数对象（api_routes/plugin_hooks
    等字段的 ``handler``），其 repr 含每次加载都不同的内存地址；指纹计算
    必须把这些值折叠为占位符，否则同一插件的两次加载永远指纹不同，进程
    级同步缓存形同虚设。
    """

    def _stable(value: Any) -> Any:
        if callable(value):
            return '<callable>'
        if isinstance(value, dict):
            return {str(key): _stable(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [_stable(item) for item in value]
        return value

    return json.dumps(_stable(manifest), ensure_ascii=False, sort_keys=True, default=str)


def invalidate_manifest_sync_cache(plugin_id: str) -> None:
    """清除插件的定义同步缓存，强制下一次 sync_manifest_definitions 全量执行。

    供插件禁用、卸载或定义表被外部治理操作修改后调用。
    """
    owner = str(plugin_id)
    with _MANIFEST_SYNC_CACHE_LOCK:
        for key in tuple(_MANIFEST_SYNC_CACHE):
            if key == owner or key.startswith(owner + ':'):
                _MANIFEST_SYNC_CACHE.pop(key, None)
        _MANIFEST_SYNC_EPOCHS.pop(owner, None)


def _has_permission(permissions: Iterable[str], permission: str) -> bool:
    return permission_matches(list(permissions or []), permission)


def _ensure_definition_permission(permissions: Iterable[str], permission: str):
    if not _has_permission(permissions, permission):
        raise PluginDefinitionError(f"声明该插件定义需要 {permission} 权限")


def _resolve_call_permissions(plugin_id: str, permissions: Iterable[str] = None) -> List[str]:
    try:
        from src.apps.plugin.core.sandbox import _plugin_context
        ctx = _plugin_context.get()
    except Exception:
        ctx = None
    if ctx is not None:
        current_plugin_id = ctx.get('plugin_id')
        if current_plugin_id != plugin_id:
            raise PluginDefinitionError("插件不能替其他插件注册或修改定义项")
        return list(ctx.get('permissions') or [])
    return list(permissions or [])


def _validate_plugin_id(plugin_id: str):
    if not plugin_id or not _IDENTIFIER_RE.match(plugin_id):
        raise PluginDefinitionError(f"无效的插件ID: {plugin_id}")


def _namespace_prefix(plugin_id: str) -> str:
    _validate_plugin_id(plugin_id)
    return f"{PLUGIN_SETTING_PREFIX}{plugin_id}."


def normalize_setting_key(plugin_id: str, key: str) -> str:
    _validate_plugin_id(plugin_id)
    if not isinstance(key, str) or not key.strip():
        raise PluginDefinitionError("设置项 key 不能为空")
    key = key.strip()
    prefix = _namespace_prefix(plugin_id)
    if key.startswith(PLUGIN_SETTING_PREFIX):
        if not key.startswith(prefix):
            raise PluginDefinitionError(f"插件设置项必须位于 {prefix} 命名空间")
        full_key = key
    else:
        full_key = f"{prefix}{key}"
    parts = full_key.split(".")
    if len(parts) != 3:
        raise PluginDefinitionError(f"插件设置项必须为 plugin.{plugin_id}.name 格式")
    if not _SETTING_NAME_RE.match(parts[2]):
        raise PluginDefinitionError(f"无效的插件设置项名: {parts[2]}")
    return full_key


def normalize_permission_name(plugin_id: str, permission: str) -> str:
    _validate_plugin_id(plugin_id)
    if not isinstance(permission, str) or not permission.strip():
        raise PluginDefinitionError("权限名不能为空")
    permission = permission.strip()
    prefix = f"{PLUGIN_PERMISSION_PREFIX}{plugin_id}."
    if permission.startswith(PLUGIN_PERMISSION_PREFIX):
        if not permission.startswith(prefix):
            raise PluginDefinitionError(f"插件权限必须位于 {prefix} 命名空间")
        full_permission = permission
    else:
        full_permission = f"{prefix}{permission}"
    parts = full_permission.split(".")
    if len(parts) < 3:
        raise PluginDefinitionError(f"插件权限必须为 plugin.{plugin_id}.action 格式")
    for part in parts[2:]:
        if not _PERMISSION_PART_RE.match(part):
            raise PluginDefinitionError(f"无效的插件权限片段: {part}")
    return full_permission


def normalize_audit_module(plugin_id: str, module: str = '') -> str:
    _validate_plugin_id(plugin_id)
    default_module = f"{PLUGIN_AUDIT_MODULE_PREFIX}{plugin_id}"
    if not module:
        return default_module
    module = str(module).strip()
    if not module:
        return default_module
    if module.startswith(PLUGIN_AUDIT_MODULE_PREFIX):
        if module != default_module and not module.startswith(f"{default_module}/"):
            raise PluginDefinitionError(f"插件审计模块必须位于 {default_module} 命名空间")
        return module
    return f"{default_module}/{module}"


def _json_clone(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, ensure_ascii=False))
    except (TypeError, ValueError):
        raise PluginDefinitionError("默认值和 UI 元数据必须是 JSON 可序列化数据")


def _coerce_value(value: Any, data_type: str) -> Any:
    if data_type == 'secret':
        return str(value or '')
    if data_type == 'bool':
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() in ('true', '1', 'yes', 'on')
        return bool(value)
    if data_type == 'int':
        return int(value)
    if data_type == 'float':
        return float(value)
    if data_type == 'list':
        if isinstance(value, list):
            return value
        if isinstance(value, str):
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return parsed
        raise PluginDefinitionError("list 类型设置默认值必须是列表或 JSON 列表字符串")
    if data_type == 'dict':
        if isinstance(value, dict):
            return value
        if isinstance(value, str):
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        raise PluginDefinitionError("dict 类型设置默认值必须是对象或 JSON 对象字符串")
    return str(value)


def default_for_setting_type(data_type: str) -> Any:
    if data_type == 'bool':
        return False
    if data_type == 'int':
        return 0
    if data_type == 'float':
        return 0.0
    if data_type == 'list':
        return []
    if data_type == 'dict':
        return {}
    return ''


def serialize_setting_value(value: Any, data_type: str) -> str:
    value = _coerce_value(value, data_type)
    if data_type in ('list', 'dict'):
        return json.dumps(value, ensure_ascii=False)
    if data_type == 'bool':
        return 'true' if value else 'false'
    return str(value)


def deserialize_setting_value(value: str, data_type: str) -> Any:
    if data_type == 'bool':
        return str(value).lower() in ('true', '1', 'yes', 'on')
    if data_type == 'int':
        return int(value)
    if data_type == 'float':
        return float(value)
    if data_type in ('list', 'dict'):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            parsed = [] if data_type == 'list' else {}
        if data_type == 'list' and isinstance(parsed, list):
            return parsed
        if data_type == 'dict' and isinstance(parsed, dict):
            return parsed
        return [] if data_type == 'list' else {}
    return value


def _normalize_options_source(plugin_id: str, source: Any) -> Dict[str, Any] | None:
    if source in (None, ''):
        return None
    if not isinstance(source, dict):
        raise PluginDefinitionError("设置 UI options_source 必须是对象")
    source_type = str(source.get('type') or source.get('source') or 'plugin_api').strip()
    if source_type != 'plugin_api':
        raise PluginDefinitionError(f"不支持的设置选项来源: {source_type}")
    target_plugin_id = str(
        source.get('plugin_id') or source.get('plugin') or plugin_id
    ).strip()
    _validate_plugin_id(target_plugin_id)
    api_name = str(source.get('api') or source.get('api_name') or '').strip()
    if not api_name or not _PLUGIN_CALLABLE_RE.match(api_name):
        raise PluginDefinitionError(f"无效的设置选项插件 API: {api_name}")
    args = source.get('args') or []
    kwargs = source.get('kwargs') or {}
    if not isinstance(args, list):
        raise PluginDefinitionError("设置选项来源 args 必须是列表")
    if not isinstance(kwargs, dict):
        raise PluginDefinitionError("设置选项来源 kwargs 必须是对象")
    normalized = _json_clone(source)
    normalized.update({
        'type': 'plugin_api',
        'plugin_id': target_plugin_id,
        'api': api_name,
        'args': args,
        'kwargs': kwargs,
        'value_field': str(source.get('value_field') or 'id').strip() or 'id',
        'title_field': str(source.get('title_field') or source.get('label_field') or 'name').strip() or 'name',
    })
    if source.get('label_template'):
        normalized['label_template'] = str(source.get('label_template'))
    return normalized


def _validate_ui(ui: Dict[str, Any], plugin_id: str = '') -> Dict[str, Any]:
    ui = _json_clone(ui or {})
    component = ui.get('component')
    if component and component not in SETTING_COMPONENTS:
        raise PluginDefinitionError(f"不支持的设置组件: {component}")
    options = ui.get('options', [])
    if options is not None and not isinstance(options, list):
        raise PluginDefinitionError("设置 UI options 必须是列表")
    options_source = _normalize_options_source(plugin_id, ui.get('options_source'))
    if options_source:
        ui['options_source'] = options_source
    return ui


def normalize_setting_definition(plugin_id: str, definition: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(definition, dict):
        raise PluginDefinitionError(f"无效的设置定义: {definition}")
    key = normalize_setting_key(plugin_id, definition.get('key', ''))
    data_type = definition.get('type') or definition.get('data_type') or 'str'
    if data_type not in ALLOWED_SETTING_TYPES:
        raise PluginDefinitionError(f"不支持的设置类型: {data_type}")
    raw_default = definition.get('default', definition.get('default_value', _MISSING))
    if raw_default is _MISSING:
        raw_default = default_for_setting_type(data_type)
    default_value = _coerce_value(raw_default, data_type)
    ui = _validate_ui(definition.get('ui') or {}, plugin_id)
    if data_type == 'secret':
        if default_value != '':
            raise PluginDefinitionError(f"设置项 {key} 的 secret 默认值必须为空")
        if ui.get('component') != 'password':
            raise PluginDefinitionError(f"设置项 {key} 的 secret 必须使用 password 组件")
    order = int(definition.get('order', ui.get('order', 0)) or 0)
    label = (definition.get('label') or ui.get('label') or key.rsplit('.', 1)[-1]).strip()
    if not label:
        raise PluginDefinitionError(f"设置项 {key} 缺少 label")
    if 'label' not in ui:
        ui['label'] = label
    if 'hint' not in ui and definition.get('description'):
        ui['hint'] = definition.get('description')
    if 'order' not in ui:
        ui['order'] = order
    if 'required' not in ui and 'required' in definition:
        ui['required'] = bool(definition['required'])
    verify = definition.get('verify') or ''
    if verify:
        try:
            re.compile(verify)
        except re.error as e:
            raise PluginDefinitionError(f"设置项 {key} 验证规则无效: {e}")
    return {
        'key': key,
        'label': label[:100],
        'description': str(definition.get('description') or '')[:500],
        'default_value': _json_clone(default_value),
        'data_type': data_type,
        'verify': verify,
        'use_verify': bool(definition.get('use_verify', bool(verify))),
        'ui': ui,
        'order': order,
    }


_ALLOWED_PLUGIN_PERM_RISKS = {"read", "write", "admin", "danger"}


def _infer_plugin_permission_risk(permission: str) -> str:
    tail = permission.rsplit(".", 1)[-1].lower()
    if tail in {"read", "view", "observe", "list", "get"}:
        return "read"
    if tail in {"delete", "iterate", "force_release"}:
        return "danger"
    if tail in {"admin", "manage"}:
        return "admin"
    if tail in {"write", "edit", "create", "update", "submit", "cancel", "run", "suggest", "install"}:
        return "write"
    return "write"


def _normalize_i18n_field(value: Any, fallback: str) -> tuple[str, dict[str, str]]:
    if isinstance(value, dict):
        i18n_map = {str(k).strip(): str(v).strip() for k, v in value.items() if str(k).strip() and str(v or "").strip()}
        primary = i18n_map.get("zh-CN") or i18n_map.get("en") or next(iter(i18n_map.values()), fallback)
        return primary, i18n_map
    text = str(value or "").strip() or fallback
    return text, {"zh-CN": text} if text else {}


def normalize_permission_definition(plugin_id: str, definition: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(definition, dict):
        raise PluginDefinitionError(f"无效的权限定义: {definition}")
    raw_perm = definition.get('node') or definition.get('permission') or definition.get('name') or ''
    if "*" in str(raw_perm):
        raise PluginDefinitionError("插件权限定义项不得包含通配符 '*'")
    permission = normalize_permission_name(plugin_id, raw_perm)
    default_short = permission.rsplit('.', 1)[-1]
    raw_label = definition.get('label') if definition.get('label') is not None else definition.get('translate')
    translate, label_i18n = _normalize_i18n_field(raw_label, default_short)
    raw_desc = definition.get('description')
    description, description_i18n = _normalize_i18n_field(raw_desc, translate)
    if not translate or not description:
        raise PluginDefinitionError(f"权限 {permission} 缺少 label/translate 或 description")
    raw_risk = str(definition.get('risk_level') or '').strip().lower()
    risk_level = raw_risk if raw_risk in _ALLOWED_PLUGIN_PERM_RISKS else _infer_plugin_permission_risk(permission)
    local_path = permission[len(f"{PLUGIN_PERMISSION_PREFIX}{plugin_id}."):]
    default_category = local_path.split(".", 1)[0] if "." in local_path else ""
    category = str(definition.get('category') or default_category).strip()[:120]
    raw_scopes = definition.get('scopes')
    allowed_scopes = {"global", "node_group", "node"}
    if isinstance(raw_scopes, (list, tuple)):
        scopes = [str(s).strip() for s in raw_scopes if str(s).strip() in allowed_scopes]
    else:
        scopes = []
    if not scopes:
        scopes = ["global"]
    raw_roles = definition.get('default_resource_roles')
    default_resource_roles = (
        [str(r).strip() for r in raw_roles if str(r).strip()]
        if isinstance(raw_roles, (list, tuple))
        else []
    )
    return {
        'permission': permission,
        'translate': translate[:120],
        'description': description[:300],
        'label_i18n': label_i18n,
        'description_i18n': description_i18n,
        'risk_level': risk_level,
        'category': category,
        'scopes': list(dict.fromkeys(scopes)),
        'default_resource_roles': list(dict.fromkeys(default_resource_roles)),
    }


def normalize_audit_action_definition(plugin_id: str, definition: Dict[str, Any]) -> Dict[str, str]:
    if not isinstance(definition, dict):
        raise PluginDefinitionError(f"无效的审计项定义: {definition}")
    action = (definition.get('action') or definition.get('name') or '').strip()
    if not action:
        raise PluginDefinitionError("审计项 action 不能为空")
    module = normalize_audit_module(plugin_id, definition.get('module') or '')
    return {
        'action': action[:120],
        'module': module[:120],
        'description': str(definition.get('description') or '')[:500],
    }


def validate_manifest_definitions(plugin_id: str, permissions: List[str], manifest: Dict[str, Any]) -> None:
    if manifest.get('settings'):
        _ensure_definition_permission(permissions, 'setting.define')
        for item in manifest.get('settings') or []:
            normalize_setting_definition(plugin_id, item)
    permission_items = _manifest_permission_items(manifest)
    if permission_items:
        _ensure_definition_permission(permissions, 'permission.define')
        seen_permissions = {}
        for item in permission_items:
            normalized = normalize_permission_definition(plugin_id, item)
            existing = seen_permissions.get(normalized['permission'])
            if existing and existing != normalized['translate']:
                raise PluginDefinitionError(f"权限 {normalized['permission']} 重复定义且 translate 不一致")
            seen_permissions[normalized['permission']] = normalized['translate']
    if manifest.get('audit_actions'):
        _ensure_definition_permission(permissions, 'audit.define')
        for item in manifest.get('audit_actions') or []:
            normalize_audit_action_definition(plugin_id, item)


def _ensure_plugin_model(plugin_id: str):
    from src.apps.plugin.models import Plugin
    plugin = Plugin.objects.only('name').filter(name=plugin_id).first()
    if not plugin:
        raise PluginDefinitionError(f"插件 {plugin_id} 未登记，无法注册定义项")
    return plugin


def _assert_global_permission_available(plugin, permission: str, translate: str):
    from src.apps.permission_manager.models import PermissionCode

    existing = PermissionCode.objects.filter(code=permission).first()
    if existing:
        owned = plugin.permission_definitions.filter(permission=permission).exists()
        plugin_prefix = f"{PLUGIN_PERMISSION_PREFIX}{plugin.name}."
        if not owned and not permission.startswith(plugin_prefix):
            raise PluginDefinitionError(f"权限 {permission} 已存在，不能由插件覆盖")


def _assert_setting_available(plugin, definition: Dict[str, Any]):
    from src.apps.setting.models import Settings
    from src.apps.plugin.models import PluginSettingDefinition
    key = definition['key']
    existing = PluginSettingDefinition.objects.filter(key=key).exclude(plugin=plugin).first()
    if existing:
        raise PluginDefinitionError(f"设置项 {key} 已由其他插件注册")
    legacy_secret_value = (
        definition['data_type'] == 'secret'
        and key.startswith(f"plugin.{plugin.name}.")
    )
    if (
        Settings.objects.filter(key=key).exists()
        and not plugin.setting_definitions.filter(key=key).exists()
        and not legacy_secret_value
    ):
        raise PluginDefinitionError(f"设置项 {key} 已存在，不能由插件覆盖")


def _write_if_changed(instance, fields: Dict[str, Any]) -> bool:
    """字段全等时跳过 UPDATE（幂等同步的核心：重复注册零写入）。

    返回是否发生了写入；``fields`` 的键是模型具体字段名（``instance.__dict__``）。
    """
    state = instance.__dict__
    if not instance._state.adding and all(
        state.get(name, _MISSING) == value for name, value in fields.items()
    ):
        return False
    for field_name, field_value in fields.items():
        state[field_name] = field_value
    with transaction.atomic():
        instance.save()
    return True


def register_plugin_setting(plugin_id: str, definition: Dict[str, Any], permissions: Iterable[str] = None):
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'setting.define')
    plugin = _ensure_plugin_model(plugin_id)
    item = normalize_setting_definition(plugin_id, definition)
    return _store_setting(plugin, item)


@transaction.atomic
def _store_setting(plugin, item):
    _assert_setting_available(plugin, item)

    from src.apps.plugin.models import PluginSettingDefinition
    from src.apps.setting.models import Settings

    setting_def = PluginSettingDefinition.objects.filter(
        plugin=plugin,
        key=item['key'],
    ).first()
    if setting_def is None:
        setting_def = PluginSettingDefinition(plugin=plugin, key=item['key'])
    _write_if_changed(setting_def, {**item, 'active': True})
    value_str = serialize_setting_value(item['default_value'], item['data_type'])
    setting_row, _ = Settings.objects.get_or_create(
        key=item['key'],
        defaults={
            'value': value_str,
            'verify': item['verify'],
            'use_verify': item['use_verify'],
            'lastModifiedTime': timezone.now(),
        },
    )
    if item['data_type'] == 'secret':
        _migrate_plaintext_secret_setting(plugin, setting_def, setting_row)
    return setting_def


def _secret_setting_reference(plugin, setting_key: str, value: str, user=None) -> str:
    """由宿主把设置表单提交的敏感值封存，插件仅能取得该引用。"""
    from src.apps.plugin.core.port_adapters import SecretPortAdapter
    from src.apps.plugin.ports.secrets import SecretWriteRequest

    field_name = setting_key.rsplit('.', 1)[-1]
    reference = SecretPortAdapter().store(SecretWriteRequest(
        plugin_id=plugin.name,
        namespace='settings',
        key=field_name,
        value=value,
        actor_id=(user.id if user is not None else None),
    ))
    return str(reference.secret_ref)


def _migrate_plaintext_secret_setting(plugin, definition, setting_row) -> None:
    """在宿主层原子迁移旧的敏感设置值，避免明文再次进入插件运行时。"""
    raw_value = str(setting_row.value or '')
    if not raw_value or raw_value.startswith('plugin-secret://'):
        return
    setting_row.value = _secret_setting_reference(plugin, definition.key, raw_value)
    setting_row.lastModifiedTime = timezone.now()
    setting_row.save(update_fields=['value', 'lastModifiedTime'])


def _clear_secret_setting(plugin, setting_key: str, secret_ref: str, user=None) -> None:
    parsed = urlsplit(str(secret_ref or ''))
    pieces = tuple(piece for piece in parsed.path.split('/') if piece)
    expected_field = setting_key.rsplit('.', 1)[-1]
    if (
        parsed.scheme != 'plugin-secret'
        or parsed.netloc != plugin.name
        or pieces != ('settings', expected_field)
        or parsed.query
        or parsed.fragment
    ):
        raise PluginDefinitionError(f"设置项 {setting_key} 的 Secret 引用无效")
    from src.apps.plugin.core.port_adapters import SecretPortAdapter
    from src.apps.plugin.ports.secrets import SecretDeleteRequest

    SecretPortAdapter().delete(SecretDeleteRequest(
        plugin_id=plugin.name,
        namespace='settings',
        key=expected_field,
        actor_id=(user.id if user is not None else None),
    ))


@transaction.atomic
def register_plugin_permission(plugin_id: str, definition: Dict[str, Any], permissions: Iterable[str] = None):
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'permission.define')
    plugin = _ensure_plugin_model(plugin_id)
    item = normalize_permission_definition(plugin_id, definition)
    return _store_permission(plugin, item)


def _store_permission(plugin, item):
    _assert_global_permission_available(plugin, item['permission'], item['translate'])

    from src.apps.permission_manager.models import PermissionCode
    from src.apps.plugin.models import PluginPermissionDefinition

    perm_def = PluginPermissionDefinition.objects.filter(
        plugin=plugin,
        permission=item['permission'],
    ).first()
    if perm_def is None:
        perm_def = PluginPermissionDefinition(plugin=plugin, permission=item['permission'])
    _write_if_changed(perm_def, {**item, 'active': True})
    permission_code = PermissionCode.objects.filter(code=item['permission']).first()
    if permission_code is None:
        permission_code = PermissionCode(code=item['permission'])
    _write_if_changed(permission_code, _permission_code_fields(plugin, item))
    return perm_def


def _permission_code_fields(plugin, item):
    category_id = f"plugin.{plugin.name}.{item['category']}" if item['category'] else f"plugin.{plugin.name}"
    return {
        'module_id': plugin.name,
        'category_id': category_id[:120],
        'label_key': item['translate'],
        'description_key': item['description'],
        'label_i18n': item['label_i18n'],
        'description_i18n': item['description_i18n'],
        'risk_level': item['risk_level'],
        'scopes': item['scopes'],
        'default_resource_roles': item['default_resource_roles'],
        'active': True,
    }


@transaction.atomic
def register_plugin_audit_action(plugin_id: str, definition: Dict[str, Any], permissions: Iterable[str] = None):
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'audit.define')
    plugin = _ensure_plugin_model(plugin_id)
    item = normalize_audit_action_definition(plugin_id, definition)
    return _store_audit_action(plugin, item)


def _store_audit_action(plugin, item):

    from src.apps.plugin.models import PluginAuditActionDefinition

    audit_def = PluginAuditActionDefinition.objects.filter(
        plugin=plugin,
        action=item['action'],
        module=item['module'],
    ).first()
    if audit_def is None:
        audit_def = PluginAuditActionDefinition(plugin=plugin, action=item['action'], module=item['module'])
    _write_if_changed(audit_def, {**item, 'active': True})
    return audit_def


def _manifest_permission_items(manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    return (
        list(manifest.get('permission_nodes') or [])
        + list(manifest.get('permission_items') or [])
        + list(manifest.get('permissions_defined') or [])
    )


def _sync_settings(plugin, items, permissions):
    from src.apps.plugin.models import PluginSettingDefinition
    from src.apps.setting.models import Settings

    if not items:
        return set()
    _ensure_definition_permission(_resolve_call_permissions(plugin.name, permissions), 'setting.define')
    normalized = [normalize_setting_definition(plugin.name, item) for item in items]
    keys = {item['key'] for item in normalized}
    existing = {}
    for row in PluginSettingDefinition.objects.filter(key__in=keys):
        if row.plugin_id != plugin.pk:
            raise PluginDefinitionError(f"设置项 {row.key} 已由其他插件注册")
        existing[row.key] = row
    values = Settings.objects.filter(key__in=keys).only('key', 'value').in_bulk(field_name='key')
    changed = set()
    for item in normalized:
        key = item['key']
        definition = existing.get(key)
        if key in changed or definition is None or key not in values:
            _store_setting(plugin, item)
            changed.add(key)
            continue
        _write_if_changed(definition, {**item, 'active': True})
        if item['data_type'] == 'secret':
            _migrate_plaintext_secret_setting(plugin, definition, values[key])
    return keys


def _sync_permissions(plugin, items, permissions):
    from src.apps.permission_manager.models import PermissionCode

    normalized = [normalize_permission_definition(plugin.name, item) for item in items]
    names = {item['permission'] for item in normalized}
    if not names:
        return names
    _ensure_definition_permission(_resolve_call_permissions(plugin.name, permissions), 'permission.define')
    definitions = {
        row['permission']: row for row in plugin.permission_definitions.filter(
            permission__in=names, active=True,
        ).values('permission', 'translate', 'description', 'label_i18n', 'description_i18n',
                 'risk_level', 'category', 'scopes', 'default_resource_roles')
    }
    codes = {
        row['code']: row for row in PermissionCode.objects.filter(code__in=names).values(
            'code', 'module_id', 'category_id', 'label_key', 'description_key', 'label_i18n',
            'description_i18n', 'risk_level', 'scopes', 'default_resource_roles', 'active',
        )
    }
    changed = set()
    for item in normalized:
        name = item['permission']
        expected_code = {'code': name, **_permission_code_fields(plugin, item)}
        if name in changed or definitions.get(name) != item or codes.get(name) != expected_code:
            _store_permission(plugin, item)
            changed.add(name)
    return names


def _sync_audits(plugin, items, permissions, deactivate_missing):
    if items:
        _ensure_definition_permission(_resolve_call_permissions(plugin.name, permissions), 'audit.define')
    existing = {(row.action, row.module): row for row in plugin.audit_action_definitions.all()}
    seen = set()
    for raw in items:
        item = normalize_audit_action_definition(plugin.name, raw)
        key = item['action'], item['module']
        row = existing.get(key)
        if row is None:
            row = _store_audit_action(plugin, item)
            existing[key] = row
        else:
            _write_if_changed(row, {**item, 'active': True})
        seen.add(row.pk)
    if deactivate_missing:
        for row in existing.values():
            if row.pk not in seen and row.active:
                row.active = False
                row.save(update_fields=['active', 'updated_at'])


@transaction.atomic
def sync_manifest_definitions(plugin_id: str, manifest: Dict[str, Any], deactivate_missing: bool = True):
    """把 manifest 的权限/审计/设置定义同步到数据库。

    Parameters
    ----------
    deactivate_missing:
        是否把 manifest 未声明、但数据库中存在的定义置为 inactive。只有
        「合并 Hook 声明后的 effective manifest」才是声明的权威全集，可以
        收缩；磁盘 YAML 快照不包含 Python Hook 注册的审计/权限项，若以它
        为准收缩会把 Hook 注册的定义翻转 inactive，与随后 effective 形态
        的同步互相振荡（每轮加载百余次无意义 UPDATE）。磁盘快照形态的
        调用方必须传 ``False``，只做新增/更新。
    """
    fingerprint = _manifest_sync_fingerprint(manifest)
    cache_key = f"{plugin_id}:{'full' if deactivate_missing else 'upsert'}"
    with _MANIFEST_SYNC_CACHE_LOCK:
        if _MANIFEST_SYNC_CACHE.get(cache_key) == fingerprint:
            return
        invalidate_manifest_sync_cache(plugin_id)
        epoch = object()
        _MANIFEST_SYNC_EPOCHS[plugin_id] = epoch
    permissions = get_manifest_permission_names(manifest)
    plugin = _ensure_plugin_model(plugin_id)

    if _has_permission(permissions, 'setting.define'):
        seen_settings = _sync_settings(plugin, manifest.get('settings') or [], permissions)
        if deactivate_missing:
            plugin.setting_definitions.filter(active=True).exclude(key__in=seen_settings).update(active=False)

    if _has_permission(permissions, 'permission.define'):
        seen_permissions = _sync_permissions(plugin, _manifest_permission_items(manifest), permissions)
        if deactivate_missing:
            plugin.permission_definitions.filter(active=True).exclude(permission__in=seen_permissions).update(active=False)
            cleanup_inactive_permission_items(plugin_id)

    from .default_role_grants import apply_default_role_grants

    # 默认授权是插件声明的能力默认值：启动加载与启用都要补齐缺失节点。
    apply_default_role_grants(plugin_id, manifest.get('default_role_grants'))

    if _has_permission(permissions, 'audit.define'):
        _sync_audits(plugin, manifest.get('audit_actions') or [], permissions, deactivate_missing)

    def remember_sync() -> None:
        """仅缓存本次已提交且未失效的定义同步。"""
        with _MANIFEST_SYNC_CACHE_LOCK:
            if _MANIFEST_SYNC_EPOCHS.get(plugin_id) is epoch:
                _MANIFEST_SYNC_CACHE[cache_key] = fingerprint
            else:
                invalidate_manifest_sync_cache(plugin_id)

    transaction.on_commit(remember_sync)


@transaction.atomic
def cleanup_inactive_permission_items(plugin_id: str) -> None:
    """停用清单已移除的权限，并在同一事务内推进权限目录代次。"""
    from src.apps.auth.service import bump_global_permission_version_in_tx, invalidate_all
    from src.apps.permission_manager.models import PermissionCode
    from src.apps.plugin.models import PluginPermissionDefinition

    inactive_defs = PluginPermissionDefinition.objects.filter(plugin__name=plugin_id, active=False)
    updated = PermissionCode.objects.filter(
        code__in=inactive_defs.values("permission"), active=True,
    ).update(active=False)
    if updated:
        bump_global_permission_version_in_tx()
        transaction.on_commit(invalidate_all)


def _format_option_label(template: str, item: Dict[str, Any]) -> str:
    try:
        return template.format(**item)
    except Exception:
        return ''


def _option_from_mapping(item: Dict[str, Any], source: Dict[str, Any]) -> Dict[str, Any] | None:
    value_field = source.get('value_field') or 'id'
    title_field = source.get('title_field') or 'name'
    value = item.get(value_field)
    if value is None:
        value = item.get('value')
    if value is None:
        return None
    label_template = source.get('label_template')
    title = _format_option_label(label_template, item) if label_template else ''
    if not title:
        title = item.get(title_field) or item.get('title') or item.get('label') or value
    option = {
        'title': str(title),
        'label': str(title),
        'value': value,
    }
    for key in ('disabled', 'configured', 'enabled', 'icon', 'description'):
        if key in item:
            option[key] = item.get(key)
    if item.get('enabled') is False or item.get('configured') is False:
        option.setdefault('disabled', True)
    return option


def _normalize_option(item: Any, source: Dict[str, Any]) -> Dict[str, Any] | None:
    if isinstance(item, dict):
        return _option_from_mapping(item, source)
    if item is None:
        return None
    title = str(item)
    return {'title': title, 'label': title, 'value': item}


def _extract_options_payload(payload: Any) -> List[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        data = payload.get('data')
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ('items', 'options', 'providers', 'results'):
                if isinstance(data.get(key), list):
                    return data.get(key)
        for key in ('items', 'options', 'providers', 'results'):
            if isinstance(payload.get(key), list):
                return payload.get(key)
    return []


def resolve_setting_options_source(definition) -> List[Dict[str, Any]]:
    source = (definition.ui or {}).get('options_source')
    if not source:
        return []
    try:
        from src.apps.plugin.core.registry import PluginRegistry

        target_plugin_id = source.get('plugin_id') or definition.plugin.name
        api_name = source.get('api')
        result = PluginRegistry().call_plugin_api(
            'system',
            target_plugin_id,
            api_name,
            *(source.get('args') or []),
            **(source.get('kwargs') or {}),
        )
        options = []
        seen = set()
        for item in _extract_options_payload(result):
            option = _normalize_option(item, source)
            if not option:
                continue
            marker = json.dumps(option.get('value'), ensure_ascii=False, sort_keys=True, default=str)
            if marker in seen:
                continue
            seen.add(marker)
            options.append(option)
        return options
    except Exception as e:
        Log.warning(f"[PluginDefinitions] 插件设置 {definition.key} 解析动态选项失败: {e}")
        return []


@transaction.atomic
def delete_plugin_definitions(plugin_id: str):
    from src.apps.auth.service import invalidate_all as invalidate_all_permission_cache
    from src.apps.setting.models import Settings
    from src.apps.permission_manager.models import (
        GroupPermissionNode,
        PermissionCode,
        UserPermissionNode,
    )
    from src.apps.plugin.models import (
        PluginAuditActionDefinition,
        PluginPermissionDefinition,
        PluginSettingDefinition,
    )

    setting_keys = list(PluginSettingDefinition.objects.filter(plugin__name=plugin_id).values_list('key', flat=True))
    Settings.objects.filter(key__in=setting_keys).delete()

    permission_names = list(
        PluginPermissionDefinition.objects.filter(plugin__name=plugin_id)
        .values_list('permission', flat=True)
    )
    plugin_prefix = f"{PLUGIN_PERMISSION_PREFIX}{plugin_id}."
    GroupPermissionNode.objects.filter(node__startswith=plugin_prefix).delete()
    UserPermissionNode.objects.filter(node__startswith=plugin_prefix).delete()
    PermissionCode.objects.filter(code__in=permission_names).delete()
    transaction.on_commit(invalidate_all_permission_cache)

    PluginSettingDefinition.objects.filter(plugin__name=plugin_id).delete()
    PluginAuditActionDefinition.objects.filter(plugin__name=plugin_id).delete()
    PluginPermissionDefinition.objects.filter(plugin__name=plugin_id).delete()


def get_plugin_settings_schema() -> Dict[str, Dict[str, Any]]:
    from src.apps.plugin.models import PluginSettingDefinition
    from src.apps.setting.models import Settings

    definitions = PluginSettingDefinition.objects.filter(
        active=True,
        plugin__status='enabled',
    ).select_related('plugin').order_by('plugin__name', 'order', 'key')
    result: Dict[str, Dict[str, Any]] = {}
    for definition in definitions:
        section_name, field_name = definition.key.rsplit('.', 1)
        settings_row = Settings.objects.filter(key=definition.key).first()
        if settings_row:
            raw_value = settings_row.value
        else:
            raw_value = serialize_setting_value(definition.default_value, definition.data_type)
        is_secret = definition.data_type == 'secret'
        value = '' if is_secret else deserialize_setting_value(raw_value, definition.data_type)
        ui = copy.deepcopy(definition.ui or {})
        if ui.get('hidden') or ui.get('component') == 'hidden':
            continue
        section = result.setdefault(section_name, {})
        ui.setdefault('label', definition.label)
        if definition.description:
            ui.setdefault('hint', definition.description)
        ui.setdefault('order', definition.order)
        if ui.get('options_source'):
            dynamic_options = resolve_setting_options_source(definition)
            if dynamic_options:
                ui['options'] = dynamic_options
        section[field_name] = {
            'value': value,
            'default_value': copy.deepcopy(definition.default_value),
            'data_type': definition.data_type,
            'verify': definition.verify,
            'use_verify': definition.use_verify,
            'ui': ui,
            'plugin_id': definition.plugin.name,
            'plugin_name': definition.plugin.manifest.get('name', definition.plugin.name) if definition.plugin.manifest else definition.plugin.name,
            'secret_configured': bool(raw_value) if is_secret else False,
        }
    return result


def get_plugin_settings_values() -> Dict[str, Dict[str, Any]]:
    schema = get_plugin_settings_schema()
    return {
        section: {
            field: meta.get('value')
            for field, meta in fields.items()
        }
        for section, fields in schema.items()
    }


def _validate_setting_update(key: str, value: Any, definition) -> str:
    value_str = serialize_setting_value(value, definition.data_type)
    if definition.use_verify and definition.verify and not re.match(definition.verify, value_str):
        raise PluginDefinitionError(f"配置项 {key} 不符合验证规则")
    return value_str


def _definition_is_available(definition) -> bool:
    plugin = definition.plugin
    if plugin is None:
        return False
    return plugin.status in ('enabled', 'disabled')


def _validate_plugin_setting_sources(
    data: Dict[str, Any],
    *,
    user=None,
    require_enabled: bool,
) -> None:
    from src.apps.plugin.models import PluginSettingDefinition
    from src.apps.setting.models import Settings
    from src.apps.plugin.core.registry import PluginRegistry

    for section_key, section_data in (data or {}).items():
        if (
            not isinstance(section_data, dict)
            or not section_key.startswith(PLUGIN_SETTING_PREFIX)
        ):
            continue
        query = PluginSettingDefinition.objects.filter(
            key__startswith=f"{section_key}.",
            active=True,
        ).select_related("plugin")
        if require_enabled:
            query = query.filter(plugin__status="enabled")
        definitions = tuple(query)
        by_field = {
            definition.key.rsplit(".", 1)[-1]: definition
            for definition in definitions
        }
        sources: dict[str, dict[str, Any]] = {}
        for field_key in section_data:
            definition = by_field.get(str(field_key))
            if definition is None:
                continue
            source = (definition.ui or {}).get("validation_source")
            if not isinstance(source, dict):
                continue
            target_plugin_id = str(
                source.get("plugin_id") or definition.plugin.name
            ).strip()
            api_name = str(source.get("api") or "").strip()
            if not target_plugin_id or not api_name:
                raise PluginDefinitionError(
                    f"配置项 {definition.key} validation_source 无效"
                )
            sources[f"{target_plugin_id}\0{api_name}"] = {
                "plugin_id": target_plugin_id,
                "api": api_name,
            }
        if not sources:
            continue
        rows = {
            row.key: row
            for row in Settings.objects.filter(
                key__in=[definition.key for definition in definitions]
            )
        }
        candidate: dict[str, Any] = {}
        for field_key, definition in by_field.items():
            row = rows.get(definition.key)
            raw_value = (
                row.value
                if row is not None
                else serialize_setting_value(
                    definition.default_value,
                    definition.data_type,
                )
            )
            candidate[field_key] = deserialize_setting_value(
                raw_value,
                definition.data_type,
            )
        candidate.update(section_data)
        request = {
            "values": candidate,
            "changed_keys": sorted(str(key) for key in section_data),
            "actor_user_id": (
                int(user.pk)
                if user is not None and user.pk is not None
                else None
            ),
        }
        for source in sources.values():
            try:
                result = PluginRegistry().call_plugin_api(
                    "system",
                    source["plugin_id"],
                    source["api"],
                    request,
                )
            except Exception as error:
                raise PluginDefinitionError(str(error)) from error
            if result != {"valid": True}:
                raise PluginDefinitionError(
                    f"插件 {source['plugin_id']} 配置验证响应无效"
                )


def update_plugin_settings(
    data: Dict[str, Any],
    user=None,
    require_enabled: bool = True,
) -> List[str]:
    validate_plugin_setting_updates(
        data,
        user=user,
        require_enabled=require_enabled,
    )
    return _update_plugin_settings_atomic(
        data,
        user=user,
        require_enabled=require_enabled,
    )


def validate_plugin_setting_updates(
    data: Dict[str, Any],
    *,
    user=None,
    require_enabled: bool = True,
) -> None:
    _validate_plugin_setting_sources(
        data,
        user=user,
        require_enabled=require_enabled,
    )


@transaction.atomic
def _update_plugin_settings_atomic(
    data: Dict[str, Any],
    user=None,
    require_enabled: bool = True,
) -> List[str]:
    from src.apps.plugin.models import PluginSettingDefinition
    from src.apps.setting.models import Settings

    changed = []
    for section_key, section_data in (data or {}).items():
        if not isinstance(section_data, dict) or not section_key.startswith(PLUGIN_SETTING_PREFIX):
            continue
        for field_key, value in section_data.items():
            full_key = f"{section_key}.{field_key}"
            definition_query = PluginSettingDefinition.objects.filter(
                key=full_key,
                active=True,
            )
            if require_enabled:
                definition_query = definition_query.filter(plugin__status='enabled')
            definition = definition_query.select_related('plugin').first()
            if not definition:
                continue
            if not _definition_is_available(definition):
                raise PluginDefinitionError(f"配置项 {full_key} 所属插件不可用")
            row, _ = Settings.objects.get_or_create(
                key=full_key,
                defaults={
                    'value': serialize_setting_value(definition.default_value, definition.data_type),
                    'verify': definition.verify,
                    'use_verify': definition.use_verify,
                    'lastModifiedTime': timezone.now(),
                },
            )
            if definition.data_type == 'secret':
                if value is None:
                    if str(row.value or '').startswith('plugin-secret://'):
                        _clear_secret_setting(definition.plugin, definition.key, row.value, user)
                    value_str = ''
                else:
                    supplied = str(value or '')
                    if not supplied and str(row.value or '').startswith('plugin-secret://'):
                        continue
                    value_str = _secret_setting_reference(
                        definition.plugin,
                        definition.key,
                        supplied,
                        user,
                    ) if supplied else ''
            else:
                value_str = _validate_setting_update(full_key, value, definition)
            if row.value != value_str or row.verify != definition.verify or row.use_verify != definition.use_verify:
                row.value = value_str
                row.verify = definition.verify
                row.use_verify = definition.use_verify
                row.lastModifiedTime = timezone.now()
                if user is not None:
                    row.lastModifiedUser = user
                row.save()
                changed.append(full_key)
    return changed


def read_plugin_setting(plugin_id: str, key: str, default=None, permissions: Iterable[str] = None):
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'setting.read')
    from src.apps.setting.models import Settings

    normalized_key = normalize_setting_key(plugin_id, key)
    from src.apps.plugin.models import PluginSettingDefinition
    definition = PluginSettingDefinition.objects.filter(
        plugin__name=plugin_id,
        key=normalized_key,
        active=True,
    ).select_related('plugin').first()
    if not definition or not _definition_is_available(definition):
        return default
    row = Settings.objects.filter(key=normalized_key).first()
    if not row:
        return default
    return deserialize_setting_value(row.value, definition.data_type)


def set_plugin_setting(plugin_id: str, key: str, value: Any, permissions: Iterable[str] = None) -> bool:
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'setting.write')
    normalized_key = normalize_setting_key(plugin_id, key)
    from src.apps.plugin.models import PluginSettingDefinition
    definition = PluginSettingDefinition.objects.filter(
        plugin__name=plugin_id,
        key=normalized_key,
        active=True,
    ).select_related('plugin').first()
    if not definition:
        raise PluginDefinitionError(f"插件设置项未注册: {normalized_key}")
    if not _definition_is_available(definition):
        raise PluginDefinitionError(f"插件设置项不可用: {normalized_key}")
    section, field = normalized_key.rsplit('.', 1)
    return bool(update_plugin_settings({section: {field: value}}, require_enabled=False))


@transaction.atomic
def initialize_plugin_setting_if_empty(
    plugin_id: str,
    key: str,
    value: Any,
    permissions: Iterable[str] = None,
) -> Any:
    """原子初始化一个尚未设置的插件配置，并返回最终值。

    ``settings.get(); settings.set()`` 不能用于签名密钥等首次初始化场景：
    两个并发请求会分别生成值，后一个写入会让先前签出的内容无法验证。
    这里以 ``value=''`` 作为尚未初始化的唯一哨兵，并通过条件 UPDATE
    线性化竞争者。已有非空值永远不会被本方法覆盖。
    """
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'setting.write')
    normalized_key = normalize_setting_key(plugin_id, key)

    from src.apps.plugin.models import PluginSettingDefinition
    from src.apps.setting.models import Settings

    definition = PluginSettingDefinition.objects.filter(
        plugin__name=plugin_id,
        key=normalized_key,
        active=True,
    ).select_related('plugin').first()
    if not definition:
        raise PluginDefinitionError(f"插件设置项未注册: {normalized_key}")
    if not _definition_is_available(definition):
        raise PluginDefinitionError(f"插件设置项不可用: {normalized_key}")
    if definition.data_type != 'str':
        raise PluginDefinitionError(
            f"仅字符串设置支持原子空值初始化: {normalized_key}"
        )

    value_str = _validate_setting_update(normalized_key, value, definition)
    if not value_str:
        raise PluginDefinitionError("原子初始化值不能为空")
    row, created = Settings.objects.get_or_create(
        key=normalized_key,
        defaults={
            'value': value_str,
            'verify': definition.verify,
            'use_verify': definition.use_verify,
            'lastModifiedTime': timezone.now(),
        },
    )
    if created:
        return deserialize_setting_value(value_str, definition.data_type)

    # SQL 条件更新保证只有一个竞争者能把空哨兵替换为候选值；落败者
    # 必须重新读取赢家的值，不能返回自己的随机候选值。
    updated = Settings.objects.filter(pk=row.pk, value='').update(
        value=value_str,
        verify=definition.verify,
        use_verify=definition.use_verify,
        lastModifiedTime=timezone.now(),
    )
    if updated == 1:
        return deserialize_setting_value(value_str, definition.data_type)
    final_value = Settings.objects.values_list('value', flat=True).get(pk=row.pk)
    if not final_value:
        raise PluginDefinitionError(f"插件设置项初始化竞争未收敛: {normalized_key}")
    return deserialize_setting_value(final_value, definition.data_type)


def is_registered_audit_action(plugin_id: str, action: str, module: str) -> bool:
    from src.apps.plugin.models import PluginAuditActionDefinition

    normalized_module = normalize_audit_module(plugin_id, module)
    return PluginAuditActionDefinition.objects.filter(
        plugin__name=plugin_id,
        plugin__status__in=['enabled', 'disabled'],
        action=action,
        module=normalized_module,
        active=True,
    ).exists()


def _repair_loaded_plugin_audit_action(plugin_id: str, action: str, module: str) -> bool:
    from src.apps.plugin.core.loader import PluginLoader

    loaded = PluginLoader().get_loaded_plugin(plugin_id)
    if not loaded:
        return False
    manifest = loaded.get("manifest")
    if not isinstance(manifest, dict):
        return False
    try:
        # 自修复语义要求真同步：定义可能在运行中被置为 inactive，
        # 不能吃进程级 manifest 缓存，否则注册状态无法恢复。
        invalidate_manifest_sync_cache(plugin_id)
        sync_manifest_definitions(plugin_id, manifest)
    except Exception as exc:
        Log.error(f"[PluginDefinitions] 插件 {plugin_id} 审计定义自修复失败（拒绝写入，调用方会收到未注册错误）: {exc}")
        return False
    return is_registered_audit_action(plugin_id, action, module)


def write_plugin_audit(plugin_id: str, user, action: str, module: str = '', content: str = '',
                       permissions: Iterable[str] = None):
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'audit.write')
    from src.apps.core.audit.publisher import default_audit_publisher

    normalized_module = normalize_audit_module(plugin_id, module)
    if (
        not is_registered_audit_action(plugin_id, action, normalized_module)
        and not _repair_loaded_plugin_audit_action(plugin_id, action, normalized_module)
    ):
        raise PluginDefinitionError(f"插件 {plugin_id} 未注册审计项: {normalized_module}/{action}")
    default_audit_publisher.write_audit(user, action, normalized_module, content)


def ensure_manifest_definitions_registered(plugin_id: str, manifest: Dict[str, Any]):
    try:
        sync_manifest_definitions(plugin_id, manifest)
    except Exception as e:
        Log.error(f"[PluginDefinitions] 插件 {plugin_id} 同步定义项失败: {e}")
        raise
