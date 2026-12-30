"""插件定义注册与配置管理：manifest 声明的设置、权限、审计项的规范化、注册、同步与读写。"""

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
    """插件定义注册或配置校验失败时抛出的异常。"""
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
        """递归折叠不可稳定序列化的值（如函数对象）为占位符。"""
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
    """判断权限集合中是否包含指定权限（支持通配符匹配）。"""
    return permission_matches(list(permissions or []), permission)


def _ensure_definition_permission(permissions: Iterable[str], permission: str):
    """校验声明定义项所需的权限，缺失时抛出异常。

    Args:
        permissions: 调用方当前持有的权限集合。
        permission: 定义注册所需权限码（如 ``setting.define``）。

    Raises:
        PluginDefinitionError: 缺少所需权限。
    """
    if not _has_permission(permissions, permission):
        raise PluginDefinitionError(f"声明该插件定义需要 {permission} 权限")


def _resolve_call_permissions(plugin_id: str, permissions: Iterable[str] = None) -> List[str]:
    """解析本次调用实际生效的权限集合。

    处于插件沙箱上下文时强制使用上下文权限并校验插件归属，防止插件替
    其他插件注册或修改定义项；否则使用显式传入的权限。

    Args:
        plugin_id: 目标插件 ID。
        permissions: 沙箱上下文之外显式传入的权限集合。

    Returns:
        本次调用生效的权限列表。

    Raises:
        PluginDefinitionError: 在插件沙箱上下文中操作了其他插件的定义。
    """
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
    """校验插件 ID 是否为合法标识符。

    Raises:
        PluginDefinitionError: plugin_id 为空或包含非法字符。
    """
    if not plugin_id or not _IDENTIFIER_RE.match(plugin_id):
        raise PluginDefinitionError(f"无效的插件ID: {plugin_id}")


def _namespace_prefix(plugin_id: str) -> str:
    """返回插件设置项命名空间前缀 ``plugin.<plugin_id>.``。

    Raises:
        PluginDefinitionError: plugin_id 非法。
    """
    _validate_plugin_id(plugin_id)
    return f"{PLUGIN_SETTING_PREFIX}{plugin_id}."


def normalize_setting_key(plugin_id: str, key: str) -> str:
    """规范化插件设置项 key 为 ``plugin.<plugin_id>.<name>`` 形式。

    Args:
        plugin_id: 插件 ID。
        key: 设置项 key，可省略命名空间前缀。

    Returns:
        完整命名空间后的设置项 key。

    Raises:
        PluginDefinitionError: plugin_id 非法、key 为空、命名空间不符或 key 名非法。
    """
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
    """规范化插件权限名为 ``plugin.<plugin_id>.<action>`` 形式。

    Args:
        plugin_id: 插件 ID。
        permission: 权限名，可省略命名空间前缀。

    Returns:
        完整命名空间后的权限名。

    Raises:
        PluginDefinitionError: plugin_id 非法、权限名为空、命名空间不符或片段非法。
    """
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
    """规范化插件审计模块名到 ``插件:<plugin_id>`` 命名空间下。

    Args:
        plugin_id: 插件 ID。
        module: 审计子模块名，为空时使用默认模块。

    Returns:
        规范化后的审计模块名。

    Raises:
        PluginDefinitionError: module 位于其他插件的命名空间。
    """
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
    """通过 JSON 往返深拷贝值，并校验其 JSON 可序列化。

    Raises:
        PluginDefinitionError: 值无法 JSON 序列化。
    """
    try:
        return json.loads(json.dumps(value, ensure_ascii=False))
    except (TypeError, ValueError):
        raise PluginDefinitionError("默认值和 UI 元数据必须是 JSON 可序列化数据")


def _coerce_value(value: Any, data_type: str) -> Any:
    """按设置数据类型把原始值强制转换为对应 Python 类型。

    Args:
        value: 原始值。
        data_type: 设置数据类型（str/int/float/bool/list/dict/secret）。

    Returns:
        转换后的值。

    Raises:
        PluginDefinitionError: list/dict 类型的值无法解析为对应结构。
    """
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
    """返回指定设置数据类型的零值默认值。"""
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
    """把设置值序列化为数据库存储用的字符串形式。"""
    value = _coerce_value(value, data_type)
    if data_type in ('list', 'dict'):
        return json.dumps(value, ensure_ascii=False)
    if data_type == 'bool':
        return 'true' if value else 'false'
    return str(value)


def deserialize_setting_value(value: str, data_type: str) -> Any:
    """把数据库存储的字符串反序列化为设置值，解析失败回落零值。"""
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
    """规范化设置项动态选项来源声明，仅支持 plugin_api 类型。

    Args:
        plugin_id: 当前插件 ID，作为默认目标插件。
        source: options_source 原始声明，None 或空串表示无动态来源。

    Returns:
        规范化后的 options_source 字典；无来源时返回 None。

    Raises:
        PluginDefinitionError: 来源类型不支持、字段非法或 plugin_id 非法。
    """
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
    """校验并规范化设置项 UI 元数据（组件类型、选项列表与选项来源）。

    Raises:
        PluginDefinitionError: 组件或选项格式不支持。
    """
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
    """校验并规范化单条设置定义，补全默认值、label 与 UI 元数据。

    Args:
        plugin_id: 插件 ID。
        definition: manifest 中的原始设置定义。

    Returns:
        可直接入库的规范化设置定义字典。

    Raises:
        PluginDefinitionError: 定义非法、类型不支持、secret 约束不满足或验证规则无效。
    """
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
    """根据权限名末段推断插件权限的默认风险等级。"""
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
    """规范化多语言字段为（主文案，语言映射）二元组。

    字典形式按 zh-CN、en 优先取主文案；字符串形式仅含中文映射。

    Returns:
        主文案文本与语言代码到文案的映射。
    """
    if isinstance(value, dict):
        i18n_map = {str(k).strip(): str(v).strip() for k, v in value.items() if str(k).strip() and str(v or "").strip()}
        primary = i18n_map.get("zh-CN") or i18n_map.get("en") or next(iter(i18n_map.values()), fallback)
        return primary, i18n_map
    text = str(value or "").strip() or fallback
    return text, {"zh-CN": text} if text else {}


def normalize_permission_definition(plugin_id: str, definition: Dict[str, Any]) -> Dict[str, Any]:
    """校验并规范化单条权限定义，推断风险等级与作用域。

    Args:
        plugin_id: 插件 ID。
        definition: manifest 中的原始权限定义。

    Returns:
        可直接入库的规范化权限定义字典。

    Raises:
        PluginDefinitionError: 定义非法、含通配符或缺少 label/description。
    """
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
    """校验并规范化单条审计动作定义。

    Raises:
        PluginDefinitionError: 定义非法或 action 为空。
    """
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
    """校验 manifest 中的设置/权限/审计定义声明是否合法且权限充分。

    Args:
        plugin_id: 插件 ID。
        permissions: 插件声明的权限集合。
        manifest: manifest 字典。

    Raises:
        PluginDefinitionError: 缺少定义权限或任一定义项非法。
    """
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
    """确认插件已在数据库登记，返回 Plugin 实例。

    Raises:
        PluginDefinitionError: 插件未登记，无法注册定义项。
    """
    from src.apps.plugin.models import Plugin
    plugin = Plugin.objects.only('name').filter(name=plugin_id).first()
    if not plugin:
        raise PluginDefinitionError(f"插件 {plugin_id} 未登记，无法注册定义项")
    return plugin


def _assert_global_permission_available(plugin, permission: str, translate: str):
    """校验权限码未被其他模块占用，防止插件覆盖全局权限。

    Raises:
        PluginDefinitionError: 权限已存在且不属于本插件命名空间。
    """
    from src.apps.permission_manager.models import PermissionCode

    existing = PermissionCode.objects.filter(code=permission).first()
    if existing:
        owned = plugin.permission_definitions.filter(permission=permission).exists()
        plugin_prefix = f"{PLUGIN_PERMISSION_PREFIX}{plugin.name}."
        if not owned and not permission.startswith(plugin_prefix):
            raise PluginDefinitionError(f"权限 {permission} 已存在，不能由插件覆盖")


def _assert_setting_available(plugin, definition: Dict[str, Any]):
    """校验设置项未被其他插件或系统设置占用。

    Raises:
        PluginDefinitionError: 设置项已存在且不可覆盖。
    """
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
    """注册单条插件设置定义并落库（含默认值写入 Settings）。

    Args:
        plugin_id: 插件 ID。
        definition: 原始设置定义。
        permissions: 调用方权限集合；处于插件沙箱上下文时自动忽略。

    Returns:
        落库后的 PluginSettingDefinition 实例。

    Raises:
        PluginDefinitionError: 权限不足、插件未登记或定义非法。
    """
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'setting.define')
    plugin = _ensure_plugin_model(plugin_id)
    item = normalize_setting_definition(plugin_id, definition)
    return _store_setting(plugin, item)


@transaction.atomic
def _store_setting(plugin, item):
    """事务内写入设置定义与对应 Settings 行；secret 类型触发敏感值迁移。"""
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
    """校验 Secret 引用归属后删除对应密钥。

    Raises:
        PluginDefinitionError: Secret 引用的 scheme、插件或字段不匹配。
    """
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
    """注册单条插件权限定义并同步 PermissionCode。

    Raises:
        PluginDefinitionError: 权限不足、插件未登记、定义非法或权限码被占用。
    """
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'permission.define')
    plugin = _ensure_plugin_model(plugin_id)
    item = normalize_permission_definition(plugin_id, definition)
    return _store_permission(plugin, item)


def _store_permission(plugin, item):
    """事务内写入权限定义与全局权限码。"""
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
    """由插件与权限定义构造 PermissionCode 的字段字典。"""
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
    """注册单条插件审计动作定义。

    Raises:
        PluginDefinitionError: 权限不足、插件未登记或定义非法。
    """
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'audit.define')
    plugin = _ensure_plugin_model(plugin_id)
    item = normalize_audit_action_definition(plugin_id, definition)
    return _store_audit_action(plugin, item)


def _store_audit_action(plugin, item):
    """事务内写入或更新插件审计动作定义。"""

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
    """汇总 manifest 中三种字段名下的权限定义项。"""
    return (
        list(manifest.get('permission_nodes') or [])
        + list(manifest.get('permission_items') or [])
        + list(manifest.get('permissions_defined') or [])
    )


def _sync_settings(plugin, items, permissions):
    """把 manifest 声明的设置定义增量同步到数据库，返回已同步的 key 集合。

    Raises:
        PluginDefinitionError: 设置项被其他插件占用或缺少定义权限。
    """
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
    """把 manifest 声明的权限定义增量同步到数据库，返回权限名集合。

    Raises:
        PluginDefinitionError: 缺少权限定义权限或权限码被占用。
    """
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
    """同步审计动作定义；deactivate_missing 为真时停用清单中缺失的旧定义。

    Raises:
        PluginDefinitionError: 缺少审计定义权限。
    """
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

    Args:
        deactivate_missing: 是否把 manifest 未声明、但数据库中存在的定义置为 inactive。只有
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
    """用选项数据渲染标签模板，渲染失败返回空串。"""
    try:
        return template.format(**item)
    except Exception:
        return ''


def _option_from_mapping(item: Dict[str, Any], source: Dict[str, Any]) -> Dict[str, Any] | None:
    """从字典形式的选项数据构造前端选项；缺少取值字段时返回 None。"""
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
    """把任意形式的选项条目规范化为前端选项字典。"""
    if isinstance(item, dict):
        return _option_from_mapping(item, source)
    if item is None:
        return None
    title = str(item)
    return {'title': title, 'label': title, 'value': item}


def _extract_options_payload(payload: Any) -> List[Any]:
    """从插件 API 返回值中提取选项列表，兼容多种包装结构。"""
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
    """调用声明的插件 API 解析设置项动态选项，失败时告警并返回空列表。"""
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
    """删除插件的全部定义项及其关联的设置、权限码与授权节点。"""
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
    """汇总所有启用插件的设置定义 schema，供前端设置页渲染。

    Returns:
        以命名空间为段、字段为键的设置 schema 字典；secret 值不回传明文。
    """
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
    """返回所有启用插件设置的当前值（secret 为空串）。"""
    schema = get_plugin_settings_schema()
    return {
        section: {
            field: meta.get('value')
            for field, meta in fields.items()
        }
        for section, fields in schema.items()
    }


def _validate_setting_update(key: str, value: Any, definition) -> str:
    """序列化设置新值并执行验证规则。

    Raises:
        PluginDefinitionError: 新值不符合验证规则。
    """
    value_str = serialize_setting_value(value, definition.data_type)
    if definition.use_verify and definition.verify and not re.match(definition.verify, value_str):
        raise PluginDefinitionError(f"配置项 {key} 不符合验证规则")
    return value_str


def _definition_is_available(definition) -> bool:
    """判断设置定义所属插件是否处于可用状态（已启用或已禁用）。"""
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
    """对带 validation_source 的设置区段调用插件 API 做跨插件校验。

    以当前配置与提交值合并出的候选值调用声明的校验 API，
    响应非 ``{"valid": True}`` 时拒绝保存。

    Raises:
        PluginDefinitionError: validation_source 非法、校验 API 调用失败或校验不通过。
    """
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
    """校验并更新插件设置，返回实际变更的 key 列表。

    Raises:
        PluginDefinitionError: 校验不通过或配置项所属插件不可用。
    """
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
    """仅执行插件设置更新的跨插件校验，不落库。"""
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
    """事务内逐项写入插件设置；secret 类型封存为引用，值为 None 表示清除。

    Returns:
        实际发生变更的设置 key 列表。

    Raises:
        PluginDefinitionError: 配置项所属插件不可用。
    """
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
    """读取单个插件设置值；未注册或不可用时返回默认值。

    Raises:
        PluginDefinitionError: 缺少 setting.read 权限。
    """
    permissions = _resolve_call_permissions(plugin_id, permissions)
    _ensure_definition_permission(permissions, 'setting.read')
    from src.apps.setting.models import Settings

    normalized_key = normalize_setting_key(plugin_id, key)
    from src.apps.plugin.models import PluginSettingDefinition
    from django.db.models import Subquery
    definition = PluginSettingDefinition.objects.filter(
        plugin__name=plugin_id,
        plugin__status__in=('enabled', 'disabled'),
        key=normalized_key,
        active=True,
    ).annotate(
        setting_value=Subquery(Settings.objects.filter(key=normalized_key).values('value')[:1]),
    ).values_list('data_type', 'setting_value').first()
    if definition is None or definition[1] is None:
        return default
    return deserialize_setting_value(definition[1], definition[0])


def set_plugin_setting(plugin_id: str, key: str, value: Any, permissions: Iterable[str] = None) -> bool:
    """写入单个插件设置值。

    Returns:
        是否实际发生了变更。

    Raises:
        PluginDefinitionError: 权限不足、设置项未注册或不可用。
    """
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
    """判断插件是否已注册指定审计动作。"""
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
    """定义缺失时强制重新同步已加载插件的 manifest，自修复审计注册。

    Returns:
        修复后审计项是否已注册。
    """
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
    """写入插件审计日志；未注册的审计项先尝试自修复，仍缺失则拒绝写入。

    Raises:
        PluginDefinitionError: 缺少 audit.write 权限或审计项未注册。
    """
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
    """同步 manifest 定义项到数据库，失败时记录日志并向上抛出。

    Raises:
        Exception: 定义同步失败时的原始异常。
    """
    try:
        sync_manifest_definitions(plugin_id, manifest)
    except Exception as e:
        Log.error(f"[PluginDefinitions] 插件 {plugin_id} 同步定义项失败: {e}")
        raise
