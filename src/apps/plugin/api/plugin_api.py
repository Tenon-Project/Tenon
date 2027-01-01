"""插件系统 HTTP API：插件生命周期管理、开发工具、插件路由分发与宿主能力代理。"""
from src.plugin_sdk.optional_member import has_optional_member, read_optional_member
import re
from functools import lru_cache
from weakref import WeakKeyDictionary

import hashlib
import json
from email.utils import formatdate

from src.apps.plugin.core.manager import (
    plugin_manager, SandboxNotConfirmedError, PermissionNotApprovedError,
    PluginAgreementRequiredError, PluginDependencyEnableConfirmationRequiredError,
    PluginDependencyError,
    normalize_plugin_delete_cleanup_options,
)
from src.apps.plugin.core.loader import normalize_plugin_agreements
from src.apps.plugin.api import responses as plugin_responses
from src.apps.plugin.permissions import (
    get_manifest_approval_ids, get_permissions_requiring_approval, get_permission_warning,
    RISK_LABELS, get_permission_requirement_details,
)
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import (
    PERM_MANAGE_PLUGINS, PERM_VIEW_ALL_NODE, PERM_EDIT_NODE, PERM_EDIT_NODE_GROUP,
    PERM_CLUSTER_FILE_SEND, PERM_CHANGE_SETTINGS, PERM_COMMAND_EXECUTE, PERM_COMMAND_READ,
    PERM_DEVELOP_PLUGINS,
)
from src.apps.core.authz.service import default_authorization_service as authz
from src.util.api_i18n import get_request_locale
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_GROUP_DELETED, MSG_GROUP_NOT_FOUND, MSG_JSON_PARSE_FAILED, MSG_NODE_ALARM_UPDATED, MSG_PARAMS_INCOMPLETE, MSG_PERMISSION_DENIED, MSG_PLUGIN_AGREEMENTS_ACCEPTED, MSG_PLUGIN_AGREEMENT_ACCEPT_FAILED, MSG_PLUGIN_AGREEMENT_IDS_INVALID, MSG_PLUGIN_AGREEMENT_REQUIRED, MSG_PLUGIN_APPROVED_PERMS_INVALID, MSG_PLUGIN_CONFIG_INVALID, MSG_PLUGIN_CONFIG_MUST_BE_OBJECT, MSG_PLUGIN_DELETE_FAILED, MSG_PLUGIN_DEP_MISSING, MSG_PLUGIN_DISABLED, MSG_PLUGIN_DISABLE_FAILED, MSG_PLUGIN_ENABLED, MSG_PLUGIN_ENABLE_FAILED, MSG_PLUGIN_GIT_INSTALLED, MSG_PLUGIN_GIT_UPDATE_CHECK_FAILED, MSG_PLUGIN_GIT_UPGRADED, MSG_PLUGIN_GIT_UPGRADE_FAILED, MSG_PLUGIN_GIT_URL_REQUIRED, MSG_PLUGIN_GIT_INSTALL_STARTED, MSG_PLUGIN_GIT_UPGRADE_STARTED, MSG_PLUGIN_GIT_TASK_RUNNING, MSG_PLUGIN_GIT_TASK_NOT_FOUND, MSG_PLUGIN_INSTALLED, MSG_PLUGIN_INSTALL_FAILED, MSG_PLUGIN_NOT_FOUND, MSG_PLUGIN_OPERATION_FAILED, MSG_PLUGIN_PACKAGE_INSTALLED, MSG_PLUGIN_PACKAGE_INSTALL_FAILED, MSG_PLUGIN_PACKAGE_NAME_REQUIRED, MSG_PLUGIN_PACKAGE_REQUIRED, MSG_PLUGIN_PACKAGE_UNINSTALLED, MSG_PLUGIN_PACKAGE_UNINSTALL_FAILED, MSG_PLUGIN_PERMISSIONS_SAVED, MSG_PLUGIN_PERMS_APPROVAL_REQUIRED, MSG_PLUGIN_PLUGIN_ID_REQUIRED, MSG_PLUGIN_PURGE_CONFIRM_REQUIRED, MSG_PLUGIN_PURGE_FAILED, MSG_PLUGIN_PURGE_STARTED, MSG_PLUGIN_PURGE_TASK_NOT_FOUND, MSG_PLUGIN_RELOADED, MSG_PLUGIN_RELOAD_FAILED, MSG_PLUGIN_ROUTE_NOT_FOUND, MSG_PLUGIN_SANDBOX_ENABLE_CONFIRM, MSG_PLUGIN_SANDBOX_INSTALL_CONFIRM, MSG_PLUGIN_SANDBOX_RELOAD_CONFIRM, MSG_PLUGIN_SANDBOX_UPGRADE_CONFIRM, MSG_PLUGIN_UNAVAILABLE, MSG_PLUGIN_UNINSTALL_CONFIRM_REQUIRED, MSG_PLUGIN_UNINSTALL_STARTED, MSG_PLUGIN_UNINSTALL_TASK_NOT_FOUND, MSG_PLUGIN_UNLOADED, MSG_PLUGIN_UNLOAD_FAILED, MSG_PLUGIN_UPLOADED, MSG_PLUGIN_UPLOAD_FAILED, MSG_PROCESS_KILL_SIGNAL_SENT, MSG_REQUEST_INVALID, MSG_REQUEST_METHOD_INVALID
from src.util.logger import Log
from src.util.secret_masking import mask_sensitive_fields
from src.util.Request import RequestLoadQuery
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, parse_positive_int
from src.util.requestUtils import get_user_id_from_request, get_username_from_request
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.plugin.services import devtools_service
from src.apps.plugin.services.log_service import read_plugin_logs
from src.apps.plugin.services.slot_registry import SlotRegistry


def _manifest_agreements(manifest: dict):
    """归一化清单中的插件协议列表，解析失败时原样返回。"""
    try:
        return normalize_plugin_agreements((manifest or {}).get('agreements', []))
    except Exception:
        return (manifest or {}).get('agreements', [])


_PLUGIN_LIST_SUMMARY_FIELDS = (
    'id',
    'name',
    'version',
    'author',
    'description',
    'group',
    'icon',
    'status',
    'desired_status',
    'runtime_status',
    'loaded',
    'is_builtin',
    'error_message',
    'runtime_error_message',
    'last_error_message',
    'installed_at',
    'sandbox_disabled',
    'sandbox_confirmed',
    'install_source',
    'config_entry',
    'dependencies',
    'lifecycle',
)


def _plugin_list_summary(plugin: dict, req) -> dict:
    """提取插件列表页所需的概要字段，并按权限过滤配置入口。"""
    summary = {
        field: plugin[field]
        for field in _PLUGIN_LIST_SUMMARY_FIELDS
        if field in plugin
    }
    # 系统设置通过该摘要发现自定义配置导航入口；
    # 权限门槛与配置入口列表及单个配置 API 保持一致，
    # 同时不隐藏普通的插件管理元数据。
    if 'config_entry' in summary:
        entry = summary['config_entry']
        if not isinstance(entry, dict) or not entry or _require_user_permission(
            req, entry.get('required_permission') or PERM_CHANGE_SETTINGS,
        ):
            summary.pop('config_entry')
    return summary


def _json_parse_failed():
    """构造 JSON 解析失败的统一错误响应。"""
    return plugin_responses.json_parse_failed()


def _required_param_missing(param: str = '参数'):
    """构造缺少必填参数的统一错误响应。"""
    return plugin_responses.required_param_missing(param)


def _plugin_permission_error(exc: Exception):
    """将插件权限异常映射为权限拒绝响应。"""
    return plugin_responses.permission_denied(str(exc))


def _plugin_runtime_error(exc: Exception):
    """将插件运行时异常映射为统一错误响应。"""
    return plugin_responses.runtime_error(exc)


def _plugin_error_response(plugin_id: str, operation: str, exc: Exception, status: int = 500, **extra):
    """构造插件操作失败的统一错误响应。"""
    return plugin_responses.operation_error(plugin_id, operation, exc, status, **extra)


def _is_stream_access_denied(exc: Exception) -> bool:
    """判断异常是否为宿主实时流订阅门禁拒绝（StreamAccessDenied）。

    沙箱执行路径会把插件内抛出的宿主异常包装为 PluginExecutionError
    并以 ``__cause__`` 保留原始异常；沙箱关闭时原始异常直接上抛。
    两种形态都要识别，用于把权限拒绝映射为 403。
    """
    from src.apps.plugin.core.sandbox import PluginExecutionError
    from src.apps.plugin.ports.realtime import StreamAccessDenied

    if isinstance(exc, StreamAccessDenied):
        return True
    if isinstance(exc, PluginExecutionError):
        cause = exc.__cause__
        if isinstance(cause, StreamAccessDenied):
            return True
        return exc.error_type == StreamAccessDenied.__name__
    return False


def _plugin_execution_backpressure(exc: Exception) -> tuple[int, int] | None:
    """识别插件同步执行器的背压信号，返回需要使用的 HTTP 状态与重试间隔。

    - 并发槽位在排队窗口内始终不可得：429，客户端应退避重试；
    - 单次执行超时：503，本次请求无法在时限内完成，稍后重试可恢复。

    这两种情况都属于容量约束而非服务端缺陷，必须与 500 区分，否则
    客户端和压测探针会把正常的背压降级误判为内部错误。
    """
    from src.apps.plugin.core.sandbox import (
        PLUGIN_SYNC_CAPACITY_ERROR_TYPE,
        PLUGIN_SYNC_CAPACITY_RETRY_AFTER,
        PluginExecutionError,
    )

    if not isinstance(exc, PluginExecutionError):
        return None
    if exc.error_type == PLUGIN_SYNC_CAPACITY_ERROR_TYPE:
        return 429, int(exc.retry_after or PLUGIN_SYNC_CAPACITY_RETRY_AFTER)
    if exc.error_type == "TimeoutError":
        return 503, int(exc.retry_after or PLUGIN_SYNC_CAPACITY_RETRY_AFTER)
    return None


def _devtools_error_response(exc: Exception, *, http_status: int = 400, details: dict | None = None):
    """把开发者工具异常转换为带错误码的统一失败响应。"""
    try:
        code = exc.code
    except AttributeError:
        code = type(exc).__name__.upper()
    try:
        retryable = bool(exc.retryable)
    except AttributeError:
        retryable = False
    payload = {
        "code": code,
        "message": str(exc),
        "retryable": retryable,
        "retry_after": None,
        "trace_id": "",
        "field_errors": {},
        "details": details or {},
        "docs_url": "",
    }
    return api_fail(message=str(exc), code=code, http_status=http_status, data={"error": payload})


_CACHE_MISSING = object()
_REQUEST_USERS: WeakKeyDictionary = WeakKeyDictionary()
_REQUEST_PERMISSION_CACHES: WeakKeyDictionary = WeakKeyDictionary()


def _permission_cache_key(permission: str | list):
    """把权限标识归一化为可哈希的缓存键。"""
    if isinstance(permission, (list, tuple, set, frozenset)):
        return tuple(str(item) for item in permission)
    return str(permission)


def _permission_approval_audit_content(
    plugin_id: str,
    previous_permissions: list[str],
    approved_permissions: list[str],
) -> str:
    """生成插件权限审批变更的审计摘要文本。"""
    previous = set(previous_permissions)
    approved = set(approved_permissions)

    def preview(values: set[str], *, limit: int = 12) -> str:
        """生成权限集合的可读预览片段，超出条数时追加计数。"""
        ordered = sorted(values)
        visible = [value[:160] for value in ordered[:limit]]
        result = ", ".join(visible) or "无"
        if len(ordered) > limit:
            result += f", ... (+{len(ordered) - limit})"
        return result

    approved_digest = hashlib.sha256(
        "\n".join(sorted(approved)).encode("utf-8")
    ).hexdigest()
    content = (
        f"插件: {plugin_id}, 审批权限总数: {len(approved)}, "
        f"新增({len(approved - previous)}): {preview(approved - previous)}, "
        f"撤销({len(previous - approved)}): {preview(previous - approved)}, "
        f"最终集合SHA256: {approved_digest}"
    )
    return content[:4096]


def _request_user(req):
    """从请求解析当前用户，并按请求对象缓存查询结果。"""
    user = _REQUEST_USERS.get(req, _CACHE_MISSING)
    if user is _CACHE_MISSING:
        user = get_user_by_id(get_user_id_from_request(req))
        _REQUEST_USERS[req] = user
    return user


def _build_plugin_actor_context(req) -> dict[str, object]:
    """从当前 HTTP 请求构造插件宿主操作上下文。

    Returns:
        包含用户身份、超级管理员标记、可访问节点组和可访问节点的上下文字典。
    """
    user = _request_user(req)
    user_id = get_user_id_from_request(req)
    username = get_username_from_request(req) or ""
    if not user:
        return {
            "user_id": user_id,
            "username": username,
            "is_superuser": False,
            "allowed_node_groups": [],
            "allowed_nodes": [],
        }
    from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository

    is_superuser = authz.is_superuser(user)
    visible_group_ids = GroupAccessRepository.visible_group_ids_for_user(user)
    visible_node_uuids = GroupAccessRepository.visible_node_uuids_for_user(user)
    return {
        "user_id": user.id,
        "username": username or user.userName,
        "is_superuser": is_superuser,
        "allowed_node_groups": sorted(int(item) for item in visible_group_ids),
        "allowed_nodes": sorted(str(item) for item in visible_node_uuids),
    }


def _user_has_permission(req, permission: str | list) -> bool:
    """判断当前请求用户是否拥有指定权限，结果按请求缓存。"""
    if permission == 'allowAny':
        return True
    if permission == 'authenticated':
        return _request_user(req) is not None
    cache = _REQUEST_PERMISSION_CACHES.get(req)
    if cache is None:
        cache = {}
        _REQUEST_PERMISSION_CACHES[req] = cache
    cache_key = _permission_cache_key(permission)
    if cache_key in cache:
        return cache[cache_key]
    user = _request_user(req)
    if not user:
        cache[cache_key] = False
        return False
    cache[cache_key] = bool(authz.check_user_permission(user, permission))
    return cache[cache_key]


def _permission_denied():
    """构造权限拒绝的统一错误响应。"""
    return plugin_responses.permission_denied()


def _require_user_permission(req, permission: str | list):
    """校验当前请求用户是否拥有指定权限，无权限时返回拒绝响应。"""
    if not _user_has_permission(req, permission):
        return _permission_denied()
    return None


def _host_slot_item_to_public_dict(item) -> dict:
    """把宿主插槽贡献项转为可公开的字典并补充组件访问地址。"""
    payload = item.to_public_dict()
    payload["component_path_url"] = (
        f"/api/plugins/{item.plugin_id}/static/{item.component_path}"
    )
    return payload


def get_host_slot_contributions(req, slot_id: str):
    """查询指定插槽的插件贡献列表，并按插件启用状态与用户权限过滤。"""
    try:
        contributions = SlotRegistry().list_contributions(slot_id)
    except KeyError:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_ROUTE_NOT_FOUND, fallback="Slot not found"),
            http_status=404,
        )

    visible = []
    for contribution in contributions:
        if not _plugin_is_enabled(contribution.plugin_id):
            continue
        if not all(
            _user_has_permission(req, permission)
            for permission in contribution.required_permissions
        ):
            continue
        payload = _host_slot_item_to_public_dict(contribution)
        if slot_id == "settings.workspace-runtime.environment-images":
            # 设置页贡献必须复用已精确注册的组件；
            # 绝不接受调用方传入的路径，也不得放宽其权限。
            components = plugin_manager.registry.get_all_frontend_components().get(contribution.plugin_id, ())
            registered = [component for component in components
                          if component.get("entry_file") == contribution.component_path
                          and component.get("component_type") == "page"]
            if len(registered) != 1:
                continue
            component = registered[0]
            permission = component.get("required_permission")
            if not isinstance(permission, str) or permission not in contribution.required_permissions or not _user_has_permission(req, permission):
                continue
            payload["frontend_dependencies"] = component.get("frontend_dependencies", [])
            payload["frontend_version"] = component.get("frontend_version", "")
        visible.append(payload)
    return api_success(data=visible)


DASHBOARD_LAYOUT_KEY_PREFIX = 'plugin.dashboard.layout.user.'
DASHBOARD_SIZE_SPANS = {
    'small': 1,
    'medium': 2,
    'large': 3,
    'wide': 4,
}
DASHBOARD_ALLOWED_SIZES = set(DASHBOARD_SIZE_SPANS.keys())


def _dashboard_layout_key(req) -> str:
    """生成当前用户的仪表盘布局存储键。"""
    user_id = get_user_id_from_request(req) or 'anonymous'
    return f"{DASHBOARD_LAYOUT_KEY_PREFIX}{user_id}"


def _module_user_visible(req, module: dict) -> bool:
    """判断仪表盘模块对当前请求用户是否可见。"""
    permission = module.get('required_permission') or (module.get('dashboard') or {}).get('required_permission')
    return not permission or _user_has_permission(req, permission)


def _sanitize_dashboard_size(size: str, allowed_sizes: list[str]) -> str:
    """把尺寸值校正为允许集合内的合法尺寸，非法时回退到首个允许值。"""
    allowed = [
        item
        for item in (allowed_sizes or [])
        if item in DASHBOARD_ALLOWED_SIZES
    ] or ['medium']
    if size in allowed:
        return size
    return allowed[0]


def _dashboard_module_summary(module: dict, index: int) -> dict:
    """补全仪表盘模块的展示字段（标题、图标、尺寸、排序等）。"""
    dashboard = module.get('dashboard') or {}
    allowed_sizes = [
        item
        for item in dashboard.get('allowed_sizes', [])
        if item in DASHBOARD_ALLOWED_SIZES
    ] or ['small', 'medium', 'large', 'wide']
    default_size = _sanitize_dashboard_size(dashboard.get('default_size'), allowed_sizes)
    return {
        **module,
        'dashboard': {
            **dashboard,
            'title': dashboard.get('title') or module.get('title') or module.get('component_name'),
            'icon': dashboard.get('icon') or module.get('icon') or 'mdi-view-dashboard-outline',
            'default_size': default_size,
            'min_size': _sanitize_dashboard_size(dashboard.get('min_size'), allowed_sizes),
            'allowed_sizes': allowed_sizes,
            'order': int(dashboard.get('order') or module.get('menu_order') or index),
            'default_hidden': bool(dashboard.get('default_hidden', False)),
        },
    }


def _available_dashboard_modules(req) -> list[dict]:
    """收集当前用户可见的全部插件仪表盘模块摘要。"""
    modules = []
    for index, module in enumerate(plugin_manager.registry.get_dashboard_modules_for_enabled_plugins()):
        if _module_user_visible(req, module):
            modules.append(_dashboard_module_summary(module, index))
    return modules


def _read_dashboard_layout(req) -> dict:
    """读取当前用户已保存的仪表盘布局，缺失或损坏时返回空布局。"""
    from src.apps.setting.models import Settings

    row = Settings.objects.filter(key=_dashboard_layout_key(req)).first()
    if not row:
        return {'modules': []}
    try:
        parsed = json.loads(row.value or '{}')
    except Exception:
        return {'modules': []}
    return parsed if isinstance(parsed, dict) else {'modules': []}


def _save_dashboard_layout(req, layout: dict):
    """把当前用户的仪表盘布局持久化到系统设置。"""
    from src.apps.setting.models import Settings
    from django.utils import timezone

    user = get_user_by_id(get_user_id_from_request(req))
    if user is False:
        user = None
    Settings.objects.update_or_create(
        key=_dashboard_layout_key(req),
        defaults={
            'value': json.dumps(layout, ensure_ascii=False),
            'verify': '',
            'use_verify': False,
            'lastModifiedTime': timezone.now(),
            'lastModifiedUser': user,
        },
    )


def _normalize_dashboard_layout(req, modules: list[dict], saved_layout: dict | None = None) -> list[dict]:
    """合并模块定义与已保存布局，生成排序后的最终仪表盘布局。"""
    saved_items = {
        str(item.get('module_id')): item
        for item in (saved_layout or {}).get('modules', [])
        if isinstance(item, dict) and item.get('module_id')
    }
    module_ids = {module['module_id'] for module in modules}
    layout = []
    for index, module in enumerate(modules):
        dashboard = module.get('dashboard') or {}
        saved = saved_items.get(module['module_id'], {})
        allowed_sizes = dashboard.get('allowed_sizes') or ['small', 'medium', 'large', 'wide']
        size = _sanitize_dashboard_size(saved.get('size') or dashboard.get('default_size'), allowed_sizes)
        hidden = bool(saved.get('hidden', dashboard.get('default_hidden', False)))
        order = saved.get('order', dashboard.get('order', index))
        try:
            order = int(order)
        except Exception:
            order = index
        layout.append({
            'module_id': module['module_id'],
            'order': order,
            'size': size,
            'hidden': hidden,
            'span': DASHBOARD_SIZE_SPANS.get(size, 2),
        })
    layout.sort(key=lambda item: (item['order'], item['module_id']))
    return [
        item
        for item in layout
        if item['module_id'] in module_ids
    ]


def _dashboard_payload(req) -> dict:
    """组装仪表盘接口返回的模块、布局与尺寸选项数据。"""
    modules = _available_dashboard_modules(req)
    layout = _normalize_dashboard_layout(req, modules, _read_dashboard_layout(req))
    return {
        'modules': modules,
        'layout': layout,
        'sizes': [
            {'value': 'small', 'label': '小', 'span': 1},
            {'value': 'medium', 'label': '中', 'span': 2},
            {'value': 'large', 'label': '大', 'span': 3},
            {'value': 'wide', 'label': '宽', 'span': 4},
        ],
    }


@lru_cache(maxsize=2048)
def _compile_plugin_route(route_path: str):
    """把插件路由模板编译为正则表达式并按模板缓存。

    支持 int/str/slug/uuid/path 命名转换器。

    Raises:
        ValueError: 模板过长、参数过多、参数重复或 path 转换器不在末尾时抛出。
    """
    route_path = str(route_path or '').strip('/')
    if len(route_path) > 200:
        raise ValueError("插件路由模板过长")
    pattern = []
    index = 0
    # 注意：uuid 转换器包含 {8} 这类正则量词，会与 str.format('{name}')
    # 冲突；因此转换器命名分组模式改用 % 格式化拼接，
    # 保证模式中的花括号字面量原样保留。
    converters = {
        'int': r'(?P<%s>\d+)',
        'str': r'(?P<%s>[^/]+)',
        'slug': r'(?P<%s>[-a-zA-Z0-9_]+)',
        'uuid': r'(?P<%s>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})',
        'path': r'(?P<%s>.+)',
    }
    converter_count = 0
    names = set()
    for match in re.finditer(r'<(?:(int|str|slug|path|uuid):)?([A-Za-z_][A-Za-z0-9_]*)>', route_path):
        converter_count += 1
        if converter_count > 16:
            raise ValueError("插件路由模板参数过多")
        pattern.append(re.escape(route_path[index:match.start()]))
        converter = match.group(1) or 'str'
        name = match.group(2)
        if name in names:
            raise ValueError(f"插件路由模板参数重复: {name}")
        names.add(name)
        if converter == 'path' and match.end() != len(route_path):
            raise ValueError("path 转换器只能位于插件路由模板末尾")
        pattern.append(converters[converter] % name)
        index = match.end()
    pattern.append(re.escape(route_path[index:]))
    return re.compile('^' + ''.join(pattern) + '$')


def _match_plugin_route(registered_path: str, request_path: str):
    """用已注册路由模板匹配请求路径，命中时返回路径参数，未命中返回 None。"""
    registered_path = str(registered_path or '').strip('/')
    request_path = str(request_path or '').strip('/')
    if registered_path == request_path:
        return {}
    if '<' not in registered_path:
        return None
    try:
        match = _compile_plugin_route(registered_path).match(request_path)
    except ValueError:
        return None
    if not match:
        return None
    params = match.groupdict()
    for key, value in list(params.items()):
        token = f'<int:{key}>'
        if token in registered_path:
            params[key] = int(value)
    return params


def _permission_not_approved_response(exc: PermissionNotApprovedError):
    """把权限未审批异常映射为需要审批的统一错误响应。"""
    permissions = ', '.join(exc.unapproved)
    return api_fail(
        message=i18n_text(MSG_PLUGIN_PERMS_APPROVAL_REQUIRED, fallback=f"插件启用前需要审批必要权限: {permissions}", permissions=permissions),
        code='PLUGIN_PERMISSION_APPROVAL_REQUIRED',
        data={
            'plugin_id': exc.plugin_id,
            'unapproved_permissions': exc.unapproved,
            'permission_details': exc.permission_details,
            'permission_approvals': exc.permission_approvals,
        },
    )
def _agreement_required_response(exc: PluginAgreementRequiredError):
    """把插件协议未确认异常映射为需要同意协议的统一错误响应。"""
    agreement_names = ', '.join(item.get('id', '') for item in exc.agreements)
    return api_fail(
        message=i18n_text(MSG_PLUGIN_AGREEMENT_REQUIRED, fallback=f"启用前需要同意插件协议: {agreement_names}", agreements=agreement_names),
        code='PLUGIN_AGREEMENT_REQUIRED',
        data={
            'plugin_id': exc.plugin_id,
            'agreements': exc.agreements,
            'usage_guide': exc.usage_guide,
        },
    )
def _dependency_error_response(exc: PluginDependencyError):
    """把插件依赖缺失异常映射为依赖未启用的统一错误响应。"""
    message = exc.message or f"插件依赖未启用: {', '.join(exc.missing_or_disabled)}"
    dependencies = ', '.join(exc.missing_or_disabled)
    return api_fail(
        message=i18n_text(MSG_PLUGIN_DEP_MISSING, fallback=message, dependencies=dependencies, detail=message),
        code='PLUGIN_DEPENDENCY_MISSING',
        http_status=409,
        data={
            'plugin_id': exc.plugin_id,
            'missing_or_disabled_dependencies': exc.missing_or_disabled,
            'detail': message,
        },
    )
def _dependency_enable_confirmation_response(exc: PluginDependencyEnableConfirmationRequiredError):
    """把依赖需联动启用的异常映射为需要用户确认的统一错误响应。"""
    dependencies = ', '.join(item.get('id', '') for item in exc.dependencies)
    return api_fail(
        message=i18n_text(
            'api.plugin.dependencyEnableConfirmationRequired',
            fallback=f"当前插件依赖以下插件，是否需要一起启用: {dependencies}",
            dependencies=dependencies,
        ),
        code='PLUGIN_DEPENDENCY_ENABLE_CONFIRMATION_REQUIRED',
        data={
            'plugin_id': exc.plugin_id,
            'dependencies': exc.dependencies,
        },
    )
def _get_enabled_plugin(plugin_id: str):
    """请求只使用已完成注册的运行时。"""
    if not _plugin_is_enabled(plugin_id):
        return None, api_fail(message=i18n_text(MSG_PLUGIN_UNAVAILABLE, fallback="插件不可用"), http_status=404)
    plugin = plugin_manager.registry.get_plugin(plugin_id)
    if plugin is None or plugin_manager.runtime_transitioning(plugin_id):
        response = api_fail(message=i18n_text(MSG_PLUGIN_UNAVAILABLE, fallback="插件不可用"),
                            code="PLUGIN_RUNTIME_UNAVAILABLE", http_status=503)
        response["Retry-After"] = "5"
        return None, response
    return plugin, None


def _plugin_is_enabled(plugin_id: str) -> bool:
    """以数据库中的用户期望状态判断插件是否可访问静态元数据资源。

    运行时注册表只包含已成功加载的实例。插件恢复、热重载或进程冷启动期间，
    已启用插件可能暂时尚未注册；配置和前端静态资源仍应遵循数据库中的启用
    状态，而不是被误判为不可用。
    """
    from src.apps.plugin.models import Plugin

    return Plugin.objects.filter(name=plugin_id, status='enabled').exists()
def _get_authorized_plugin(req, plugin_id: str, permission: str | list):
    """校验权限后获取已启用插件实例；返回 (插件, 错误响应) 二元组。"""
    denied = _require_user_permission(req, permission)
    if denied:
        return None, denied
    return _get_enabled_plugin(plugin_id)
_STATIC_ALLOWED_EXTENSIONS = frozenset({
    '.html', '.htm', '.css', '.js', '.mjs', '.ts', '.json', '.map', '.vue', '.wasm',
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp',
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.txt', '.md', '.xml', '.csv',
})
_RAW_FRONTEND_SOURCE_EXTENSIONS = frozenset({'.vue', '.ts', '.tsx', '.jsx'})


def _production_strict_prebuilt_enabled() -> bool:
    """生产环境强制预编译：DEBUG=False 且未显式开启开发回退时禁止回退源码编译。"""
    import os
    from django.conf import settings

    if getattr(settings, 'DEBUG', False):
        return os.getenv('TENON_FORCE_PREBUILT_PLUGINS', '').strip().lower() in {'1', 'true', 'yes'}
    return True


def _attach_frontend_build_metadata(target: dict, db_plugin, plugin_id: str) -> None:
    """向插件列表/详情响应补充前端预编译状态、内容指纹与失败原因。"""
    from src.apps.plugin.core.static_access_cache import get_plugin_static_meta

    recorded = {}
    if db_plugin is not None and isinstance(db_plugin.install_source, dict):
        fb = db_plugin.install_source.get('frontend_build')
        if isinstance(fb, dict):
            recorded = fb
    meta = get_plugin_static_meta(plugin_id) if plugin_id else None
    has_prebuilt = bool(meta and meta.frontend_manifest is not None)
    build_hash = (meta.build_hash if meta else '') or str(recorded.get('build_hash') or '')
    status = str(recorded.get('status') or '')
    if not status:
        status = 'ready' if has_prebuilt else 'unknown'
    target['frontend_build_status'] = status
    target['frontend_build_hash'] = build_hash
    target['frontend_build_error'] = str(recorded.get('error') or '')
    target['frontend_has_prebuilt'] = has_prebuilt


def _safe_plugin_static_path(base_dir: str, requested_path: str) -> str | None:
    """解析插件静态资源路径，确保位于插件目录内且扩展名在白名单内。

    Returns:
        安全路径字符串；路径越界或扩展名不合法时返回 None。
    """
    import os
    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(os.path.join(base_real, requested_path))
    try:
        if os.path.commonpath([base_real, target_real]) != base_real:
            return None
    except ValueError:
        return None
    # 白名单扩展名校验，拒绝 .py/.sh 等可执行文件
    _, ext = os.path.splitext(target_real)
    if ext.lower() not in _STATIC_ALLOWED_EXTENSIONS:
        return None
    return target_real


@api_permission(PERM_MANAGE_PLUGINS)
def list_plugins(req):
    """列出全部插件的概要信息，并补充数据库中的安装与沙箱字段。"""
    refresh = str(req.GET.get('refresh', '')).lower() in ('1', 'true', 'yes')
    plugins = plugin_manager.get_all_plugin_info(refresh=refresh, summary=True)
    try:
        from src.apps.plugin.models import Plugin as PluginModel
        plugin_ids = [p.get('id') for p in plugins if p.get('id')]
        db_plugins = {
            plugin.name: plugin
            for plugin in PluginModel.objects.filter(name__in=plugin_ids)
        }
        for p in plugins:
            db_plugin = db_plugins.get(p.get('id'))
            if db_plugin:
                p['installed_at'] = db_plugin.created_at.isoformat() if db_plugin.created_at else ''
                p['install_source'] = db_plugin.install_source
                p['sandbox_disabled'] = db_plugin.sandbox_disabled
                p['sandbox_confirmed'] = db_plugin.sandbox_confirmed
                p['is_builtin'] = bool(db_plugin.is_builtin or plugin_manager.is_builtin_plugin(db_plugin.directory_name or p.get('id', '')))
                p['icon'] = db_plugin.icon or p.get('icon', {})
                _attach_frontend_build_metadata(p, db_plugin, p.get('id', ''))
            else:
                p['status'] = 'unknown'
                p['error_message'] = ''
                p['last_error_message'] = ''
                p['installed_at'] = ''
                p['sandbox_disabled'] = p.get('sandbox_disabled', False)
                p['sandbox_confirmed'] = False
                p['is_builtin'] = plugin_manager.is_builtin_plugin(p.get('id', ''))
    except Exception as exc:
        Log.warning(f"[PluginApi] 补充插件列表数据库字段失败: {exc}")
    return api_success(data=[_plugin_list_summary(plugin, req) for plugin in plugins])
@api_permission(PERM_MANAGE_PLUGINS)
def get_plugin_detail(req, plugin_id):
    """查询单个插件的详情信息，并补充数据库字段。"""
    info = plugin_manager.get_plugin_detail_info(plugin_id)
    try:
        from src.apps.plugin.models import Plugin as PluginModel
        db_plugin = PluginModel.objects.filter(name=plugin_id).first()
        if info and db_plugin:
            info['installed_at'] = db_plugin.created_at.isoformat() if db_plugin.created_at else ''
            info['permissions'] = db_plugin.permissions
            info['approved_permissions'] = db_plugin.approved_permissions
            info['permission_requirements'] = get_permission_requirement_details(db_plugin.manifest or {'permissions': db_plugin.permissions})
            info['agreements'] = _manifest_agreements(db_plugin.manifest)
            info['accepted_agreements'] = db_plugin.accepted_agreements
            info['usage_guide'] = (db_plugin.manifest.get('usage_guide') or db_plugin.manifest.get('usage')) if db_plugin.manifest else None
            info['install_source'] = db_plugin.install_source
            _attach_frontend_build_metadata(info, db_plugin, plugin_id)
            info['sandbox_disabled'] = db_plugin.sandbox_disabled
            info['sandbox_confirmed'] = db_plugin.sandbox_confirmed
            info['is_builtin'] = bool(db_plugin.is_builtin or plugin_manager.is_builtin_plugin(db_plugin.directory_name or plugin_id))
            info['icon'] = db_plugin.icon or info.get('icon', {})
    except Exception as exc:
        Log.warning(f"[PluginApi] 补充插件 {plugin_id} 详情数据库字段失败: {exc}")
    if not info:
        return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"), http_status=404)
    return api_success(data=info)
@api_permission(PERM_MANAGE_PLUGINS)
def get_plugin_logs(req, plugin_id):
    """查询指定插件的运行日志，支持按级别过滤与条数限制。"""
    from src.apps.plugin.models import Plugin as PluginModel

    if not PluginModel.objects.filter(name=plugin_id).exists():
        return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"), http_status=404)
    params = RequestLoadQuery(req)
    limit = parse_positive_int(params.get('limit'), 200, maximum=500)
    level = str(params.get('level') or '').strip().upper()
    if level:
        return api_success(data=read_plugin_logs(plugin_id, limit=limit, level=level))
    return api_success(data=read_plugin_logs(plugin_id, limit=limit))


@api_permission(PERM_MANAGE_PLUGINS)
def list_plugin_dumps(req, plugin_id):
    """列出指定插件的崩溃 Dump 摘要。"""
    from src.apps.plugin.core.crash_dump import list_plugin_dumps as _list_plugin_dumps
    from src.apps.plugin.models import Plugin as PluginModel

    if not PluginModel.objects.filter(name=plugin_id).exists():
        return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"), http_status=404)
    params = RequestLoadQuery(req)
    limit = parse_positive_int(params.get('limit'), 50, maximum=200)
    return api_success(data=_list_plugin_dumps(plugin_id, limit=limit))


@api_permission(PERM_MANAGE_PLUGINS)
def get_plugin_dump_detail(req, plugin_id, dump_id):
    """查询指定崩溃 Dump 的详情，download 参数为真时直接下载 JSON。"""
    from django.http import HttpResponse
    from src.apps.plugin.core.crash_dump import (
        get_plugin_dump as _get_plugin_dump,
        validate_safe_dump_id,
    )
    from src.apps.plugin.models import Plugin as PluginModel

    if not PluginModel.objects.filter(name=plugin_id).exists():
        return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"), http_status=404)
    safe_dump_id = validate_safe_dump_id(dump_id)
    if not safe_dump_id:
        return api_fail(message="无效的 Dump ID", http_status=400)
    dump_data = _get_plugin_dump(plugin_id, safe_dump_id)
    if dump_data is None:
        return api_fail(message="崩溃 Dump 不存在", http_status=404)

    params = RequestLoadQuery(req)
    raw_download = params.get('download')
    download = raw_download is True or str(raw_download or '').strip().lower() in ('1', 'true', 'yes')
    if download:
        body = json.dumps(dump_data, ensure_ascii=False, indent=2)
        response = HttpResponse(body, content_type='application/json; charset=utf-8')
        response['Content-Disposition'] = f'attachment; filename="{plugin_id}-{safe_dump_id}.json"'
        return response
    return api_success(data=dump_data)


@api_permission(PERM_MANAGE_PLUGINS)
def delete_plugin_dump(req, plugin_id, dump_id):
    """删除指定插件的单个崩溃 Dump 并记录审计。"""
    from src.apps.plugin.core.crash_dump import (
        delete_plugin_dump as _delete_plugin_dump,
        validate_safe_dump_id,
    )
    from src.apps.plugin.models import Plugin as PluginModel

    if not PluginModel.objects.filter(name=plugin_id).exists():
        return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"), http_status=404)
    safe_dump_id = validate_safe_dump_id(dump_id)
    if not safe_dump_id:
        return api_fail(message="无效的 Dump ID", http_status=400)
    if not _delete_plugin_dump(plugin_id, safe_dump_id):
        return api_fail(message="崩溃 Dump 不存在", http_status=404)
    user_id = get_user_id_from_request(req)
    if user_id:
        default_audit_publisher.write_audit(user_id, "删除插件崩溃 Dump", "插件管理", f"插件: {plugin_id}; dump_id={safe_dump_id}")
    return api_success(data={"deleted": True, "dump_id": safe_dump_id})


@api_permission(PERM_MANAGE_PLUGINS)
def clear_plugin_dumps(req, plugin_id):
    """清空指定插件的全部崩溃 Dump 并记录审计。"""
    from src.apps.plugin.core.crash_dump import clear_plugin_dumps as _clear_plugin_dumps
    from src.apps.plugin.models import Plugin as PluginModel

    if not PluginModel.objects.filter(name=plugin_id).exists():
        return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"), http_status=404)
    deleted_count = _clear_plugin_dumps(plugin_id)
    user_id = get_user_id_from_request(req)
    if user_id:
        default_audit_publisher.write_audit(user_id, "清空插件崩溃 Dump", "插件管理", f"插件: {plugin_id}; deleted={deleted_count}")
    return api_success(data={"deleted_count": deleted_count})


def _audit_devtools(req, action: str, plugin_id: str = "", content: str = ""):
    """为插件开发者工具操作写入审计日志。"""
    user_id = get_user_id_from_request(req)
    if user_id:
        suffix = f"插件: {plugin_id}; {content}" if plugin_id else content
        default_audit_publisher.write_audit(user_id, action, "插件开发者工具", suffix)


def _publish_devtools_event(event_name: str, req, plugin_id: str = "", payload: dict | None = None):
    """发布插件开发者工具事件并写入开发者 Trace 记录。"""
    try:
        event_payload = {
            "plugin_id": plugin_id,
            "actor_id": get_user_id_from_request(req),
            **(payload or {}),
        }
        plugin_manager.event_bus.publish_sync(event_name, mask_sensitive_fields(event_payload), source_plugin="system")
    except Exception as exc:
        Log.warning(f"[PluginApi] 发布插件开发者工具事件失败 event={event_name}: {exc}")
    if plugin_id:
        try:
            devtools_service.record_trace_event(
                plugin_id,
                actor_id=get_user_id_from_request(req),
                event_type=event_name,
                data=payload or {},
                level="info",
                source="host.devtools",
            )
        except Exception as exc:
            Log.warning(f"[PluginApi] 写入插件开发者工具 Trace 事件失败 event={event_name}: {exc}")


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def get_devtools_catalog(req):
    """返回插件开发者工具目录。"""
    _audit_devtools(req, "查看插件开发者工具目录")
    _publish_devtools_event("plugin.devtools.catalog.viewed", req)
    return api_success(data=devtools_service.devtools_catalog())


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def validate_devtools(req):
    """提交插件开发配置校验任务。"""
    try:
        payload = req.validated_data
        data = devtools_service.enqueue_devtools_job(
            "validate",
            payload,
            actor_id=get_user_id_from_request(req),
            idempotency_key=payload.get("idempotency_key") or "",
        )
        _audit_devtools(req, "校验插件开发配置", payload.get("plugin_id", ""))
        _publish_devtools_event(
            "plugin.devtools.validation.queued",
            req,
            payload.get("plugin_id", ""),
            {"job_id": (data.get("job") or {}).get("job_id"), "reused": data.get("reused", False)},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def test_devtools(req):
    """提交插件测试入口执行任务。"""
    try:
        payload = req.validated_data
        data = devtools_service.enqueue_devtools_job(
            "test",
            payload,
            actor_id=get_user_id_from_request(req),
            idempotency_key=payload.get("idempotency_key") or "",
        )
        _audit_devtools(req, "运行插件测试入口", payload.get("plugin_id", ""), f"target={payload.get('target', 'all')}")
        _publish_devtools_event(
            "plugin.devtools.test.requested",
            req,
            payload.get("plugin_id", ""),
            {"target": payload.get("target", "all"), "job_id": (data.get("job") or {}).get("job_id"), "queued": True},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def analyze_devtools(req):
    """提交插件包体积与性能预算分析任务。"""
    try:
        payload = req.validated_data
        data = devtools_service.enqueue_devtools_job(
            "analyze",
            payload,
            actor_id=get_user_id_from_request(req),
            idempotency_key=payload.get("idempotency_key") or "",
        )
        _audit_devtools(req, "分析插件包体积和性能预算", payload.get("plugin_id", ""))
        _publish_devtools_event(
            "plugin.devtools.analyze.queued",
            req,
            payload.get("plugin_id", ""),
            {"job_id": (data.get("job") or {}).get("job_id")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def profile_devtools(req):
    """提交插件性能画像采集任务。"""
    try:
        payload = req.validated_data
        data = devtools_service.enqueue_devtools_job(
            "profile",
            payload,
            actor_id=get_user_id_from_request(req),
            idempotency_key=payload.get("idempotency_key") or "",
        )
        _audit_devtools(req, "采集插件性能画像", payload.get("plugin_id", ""))
        _publish_devtools_event(
            "plugin.devtools.profile.queued",
            req,
            payload.get("plugin_id", ""),
            {"job_id": (data.get("job") or {}).get("job_id")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def get_devtools_job(req, job_id):
    """查询插件开发任务的执行状态与结果。"""
    try:
        data = devtools_service.get_devtools_job(
            str(job_id),
            actor_id=get_user_id_from_request(req),
            include_all=_user_has_permission(req, PERM_MANAGE_PLUGINS),
        )
        job = data.get("job") or {}
        _audit_devtools(req, "查看插件开发任务", job.get("plugin_id", ""), f"job_id={job.get('job_id', '')}")
        _publish_devtools_event(
            "plugin.devtools.job.viewed",
            req,
            job.get("plugin_id", ""),
            {"job_id": job.get("job_id", ""), "status": job.get("status")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def create_trace_session(req, plugin_id):
    """为指定插件创建 Trace 采集会话。"""
    try:
        payload = req.validated_data
        data = devtools_service.create_trace_session(
            plugin_id,
            get_user_id_from_request(req),
            scopes=payload.get("scopes") or [],
            redaction_level=payload.get("redaction_level") or "strict",
            ttl_seconds=payload.get("ttl_seconds") or 900,
            idempotency_key=payload.get("idempotency_key") or "",
        )
        _audit_devtools(req, "创建插件 Trace 会话", plugin_id, f"trace_id={data['trace_session']['session_id']}")
        _publish_devtools_event(
            "plugin.devtools.trace.created",
            req,
            plugin_id,
            {"trace_id": data["trace_session"]["session_id"], "reused": data.get("reused", False)},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def close_trace_session(req, plugin_id, session_id):
    """关闭指定插件的 Trace 采集会话。"""
    try:
        data = devtools_service.close_trace_session(plugin_id, get_user_id_from_request(req), str(session_id))
        trace_id = data["trace_session"]["session_id"]
        _audit_devtools(req, "关闭插件 Trace 会话", plugin_id, f"trace_id={trace_id}")
        _publish_devtools_event("plugin.devtools.trace.closed", req, plugin_id, {"trace_id": trace_id})
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def get_trace_events(req, plugin_id):
    """查询指定插件的 Trace 事件列表及会话信息。"""
    try:
        params = RequestLoadQuery(req)
        data = devtools_service.list_trace_events(
            plugin_id,
            get_user_id_from_request(req),
            session_id=params.get("session_id", ""),
            limit=params.get("limit", 200),
        )
        data["sessions"] = devtools_service.list_trace_sessions(plugin_id, get_user_id_from_request(req))
        _audit_devtools(req, "查看插件 Trace", plugin_id, f"session_id={params.get('session_id', '')}")
        _publish_devtools_event(
            "plugin.devtools.trace.viewed",
            req,
            plugin_id,
            {"session_id": params.get("session_id", ""), "limit": data.get("limit")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def get_devtools_diagnostics(req, plugin_id):
    """查询插件开发诊断信息。"""
    try:
        data = devtools_service.plugin_diagnostics(plugin_id)
        _audit_devtools(req, "查看插件开发诊断", plugin_id)
        _publish_devtools_event("plugin.devtools.diagnostics.viewed", req, plugin_id)
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def get_devtools_model_rows(req, plugin_id, model_name):
    """分页查询插件模型的数据行。"""
    try:
        params = req.validated_data
        data = devtools_service.list_model_rows(
            plugin_id,
            model_name,
            page=params.get("page", 1),
            page_size=params.get("pageSize", 25),
        )
        _audit_devtools(req, "查看插件模型数据", plugin_id, f"model={model_name}")
        _publish_devtools_event(
            "plugin.devtools.model.viewed",
            req,
            plugin_id,
            {"model": model_name, "page": data.get("pagination", {}).get("page")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except devtools_service.PluginDevtoolsPermissionError as exc:
        return _devtools_error_response(exc, http_status=403)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def get_devtools_audit(req, plugin_id):
    """分页查询插件的审计记录。"""
    try:
        params = RequestLoadQuery(req)
        data = devtools_service.list_audit_records(
            plugin_id,
            page=params.get("page", 1),
            page_size=params.get("pageSize", 25),
        )
        _audit_devtools(req, "查看插件审计数据", plugin_id)
        _publish_devtools_event(
            "plugin.devtools.audit.viewed",
            req,
            plugin_id,
            {"page": data.get("pagination", {}).get("page"), "total": data.get("pagination", {}).get("total")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def probe_plugin_hook(req, plugin_id):
    """探测插件 Hook 的执行结果，写入型探测需要显式确认。"""
    try:
        payload = req.validated_data
        if payload.get("confirm"):
            denied = _require_user_permission(req, PERM_MANAGE_PLUGINS)
            if denied:
                return denied
        data = devtools_service.probe_plugin_hook(
            plugin_id,
            hook_name=payload.get("hook_name") or "",
            payload=payload.get("payload") or {},
            confirm=bool(payload.get("confirm")),
        )
        _audit_devtools(req, "探测插件 Hook", plugin_id, f"hook={payload.get('hook_name')}; confirm={bool(payload.get('confirm'))}")
        _publish_devtools_event(
            "plugin.devtools.hook_probe.executed",
            req,
            plugin_id,
            {"hook_name": payload.get("hook_name") or "", "dry_run": data.get("dry_run")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def probe_node_action(req, plugin_id):
    """探测插件节点 Action 的执行结果，写入型探测需要显式确认。"""
    try:
        payload = req.validated_data
        if payload.get("confirm"):
            denied = _require_user_permission(req, PERM_MANAGE_PLUGINS)
            if denied:
                return denied
        data = devtools_service.probe_node_action(
            plugin_id,
            action_name=payload.get("action_name") or "",
            payload=payload.get("payload") or {},
            confirm=bool(payload.get("confirm")),
        )
        _audit_devtools(req, "探测插件节点 Action", plugin_id, f"action={payload.get('action_name')}; confirm={bool(payload.get('confirm'))}")
        _publish_devtools_event(
            "plugin.devtools.action_probe.executed",
            req,
            plugin_id,
            {"action_name": payload.get("action_name") or "", "dry_run": data.get("dry_run")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def probe_plugin_api(req, plugin_id, *, route_dispatcher=None):
    """探测插件 API 路由，写方法必须显式确认并具备插件管理权限。"""
    try:
        payload = req.validated_data
        method = str(payload.get("method") or "GET").upper()
        if method != "GET":
            if not payload.get("confirm"):
                return _devtools_error_response(
                    devtools_service.PluginDevtoolsError("写入型 api-probe 必须显式 confirm=true"),
                    http_status=400,
                )
            denied = _require_user_permission(req, PERM_MANAGE_PLUGINS)
            if denied:
                return denied
        route_path = str(payload.get("route_path") or "").strip().lstrip("/")
        probe_req = devtools_service.ProbeRequest(
            source=req,
            method=method,
            validated_data=payload.get("payload") or {},
            validated_query_params=payload.get("query") or {},
        )
        _audit_devtools(req, "探测插件 API", plugin_id, f"method={method}; route={route_path}")
        _publish_devtools_event(
            "plugin.devtools.api_probe.executed",
            req,
            plugin_id,
            {"method": method, "route_path": route_path},
        )
        if route_dispatcher is not None:
            return route_dispatcher(probe_req, plugin_id=plugin_id, route_path=route_path, method=method)
        return plugin_route_handler(probe_req, plugin_id=plugin_id, route_path=route_path)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def probe_plugin_stream(req, plugin_id):
    """探测插件实时流的当前订阅状态。"""
    try:
        payload = req.validated_data
        data = devtools_service.stream_probe(plugin_id, stream_id=payload.get("stream_id") or "")
        _audit_devtools(req, "探测插件实时流", plugin_id)
        _publish_devtools_event(
            "plugin.devtools.stream_probe.executed",
            req,
            plugin_id,
            {"stream_id": payload.get("stream_id") or "", "active_count": len(data.get("streams") or [])},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def probe_plugin_storage(req, plugin_id):
    """探测插件对象存储的对象概况。"""
    try:
        payload = req.validated_data
        data = devtools_service.storage_probe(plugin_id, prefix=payload.get("prefix") or "")
        _audit_devtools(req, "探测插件对象存储", plugin_id)
        _publish_devtools_event(
            "plugin.devtools.storage_probe.executed",
            req,
            plugin_id,
            {"prefix": payload.get("prefix") or "", "object_count": (data.get("storage") or {}).get("object_count")},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


def get_user_preferences(req, plugin_id):
    """读取当前用户在指定插件下的偏好设置。"""
    try:
        params = RequestLoadQuery(req)
        data = {
            "preferences": devtools_service.list_user_preferences(
                plugin_id,
                get_user_id_from_request(req),
                namespace=params.get("namespace", ""),
                key=params.get("key", ""),
            )
        }
        _audit_devtools(req, "读取插件用户偏好", plugin_id)
        _publish_devtools_event(
            "plugin.user_preference.read",
            req,
            plugin_id,
            {"namespace": params.get("namespace", ""), "key": params.get("key", ""), "count": len(data["preferences"])},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except devtools_service.PluginDevtoolsPermissionError as exc:
        return _devtools_error_response(exc, http_status=403)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


def put_user_preferences(req, plugin_id):
    """写入当前用户在指定插件下的偏好设置。"""
    try:
        payload = req.validated_data
        data = devtools_service.upsert_user_preferences(
            plugin_id,
            get_user_id_from_request(req),
            payload.get("preferences") or [],
        )
        _audit_devtools(req, "写入插件用户偏好", plugin_id, f"count={len(payload.get('preferences') or [])}")
        _publish_devtools_event(
            "plugin.user_preference.written",
            req,
            plugin_id,
            {"count": len(data.get("preferences") or [])},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except devtools_service.PluginPreferenceConflictError as exc:
        return _devtools_error_response(exc, http_status=409)
    except devtools_service.PluginDevtoolsPermissionError as exc:
        return _devtools_error_response(exc, http_status=403)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


def delete_user_preferences(req, plugin_id):
    """删除当前用户在指定插件下的偏好设置。"""
    try:
        payload = req.validated_data
        data = devtools_service.delete_user_preferences(
            plugin_id,
            get_user_id_from_request(req),
            payload.get("preferences") or [],
        )
        _audit_devtools(req, "删除插件用户偏好", plugin_id, f"count={len(payload.get('preferences') or [])}")
        _publish_devtools_event(
            "plugin.user_preference.deleted",
            req,
            plugin_id,
            {"count": len(data.get("preferences") or [])},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except devtools_service.PluginDevtoolsPermissionError as exc:
        return _devtools_error_response(exc, http_status=403)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def get_plugin_source_map(req, plugin_id):
    """查询插件 Source Map 索引。"""
    try:
        data = devtools_service.source_map_index(plugin_id)
        _audit_devtools(req, "查看插件 Source Map 索引", plugin_id)
        _publish_devtools_event("plugin.devtools.sourcemap.viewed", req, plugin_id)
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)


@api_permission([PERM_DEVELOP_PLUGINS, PERM_MANAGE_PLUGINS])
def symbolicate_plugin_stacktrace(req, plugin_id):
    """用 Source Map 反解插件堆栈。"""
    try:
        data = devtools_service.symbolicate_stacktrace(plugin_id, req.validated_data)
        _audit_devtools(req, "反解插件堆栈", plugin_id, f"trace_id={data.get('trace_id', '')}")
        _publish_devtools_event(
            "plugin.devtools.symbolicate.completed",
            req,
            plugin_id,
            {"trace_id": data.get("trace_id", ""), "frame_count": len(data.get("frames") or [])},
        )
        return api_success(data=data)
    except LookupError as exc:
        return _devtools_error_response(exc, http_status=404)
    except Exception as exc:
        return _devtools_error_response(exc, http_status=400)
@api_permission(PERM_MANAGE_PLUGINS)
def enable_plugin(req, plugin_id):
    """启用指定插件，支持沙箱禁用确认、依赖联动启用与异步执行。"""
    try:
        req_json = req.validated_data
    except Exception:
        req_json = {}
    confirm_sandbox = req_json['confirm_sandbox_disable'] if req_json.get('confirm_sandbox_disable') is not None else False
    enable_dependencies = req_json['enable_dependencies'] if req_json.get('enable_dependencies') is not None else False
    user_id = get_user_id_from_request(req)
    if read_optional_member(req, lambda member: member.headers, {}).get("Prefer") == "respond-async":
        from src.apps.plugin.services.enable_tasks import submit
        return submit(user_id, plugin_id, confirm_sandbox, enable_dependencies, _enable)
    return _enable(user_id, plugin_id, confirm_sandbox, enable_dependencies)


@api_permission(PERM_MANAGE_PLUGINS)
def enable_result(req, plugin_id, task_id):
    """查询插件启用异步任务的执行结果。"""
    from src.apps.plugin.services.enable_tasks import result
    return result(get_user_id_from_request(req), plugin_id, task_id)


def _enable(user_id, plugin_id, confirm_sandbox, enable_dependencies):
    """执行插件启用流程，并把各类确认与依赖异常映射为对应响应。"""
    try:
        plugin_manager.enable_plugin(
            plugin_id,
            confirm_sandbox_disable=confirm_sandbox,
            enable_dependencies=enable_dependencies,
        )
        default_audit_publisher.write_audit(user_id, "启用插件", "插件管理", f"插件: {plugin_id}")
        return api_success(message=i18n_text(MSG_PLUGIN_ENABLED, fallback="插件已启用"))
    except SandboxNotConfirmedError as e:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_SANDBOX_ENABLE_CONFIRM, fallback="该插件禁用了沙箱保护，存在安全风险。确认要启用吗？"),
            code='PLUGIN_SANDBOX_CONFIRMATION_REQUIRED',
            data={
                'plugin_id': e.plugin_id,
                'sandbox_disabled': True,
                'warning': '禁用沙箱保护的插件将可以访问系统所有资源，包括文件系统、网络和系统命令。请确保您信任该插件的来源。',
            },
        )
    except PermissionNotApprovedError as e:
        return _permission_not_approved_response(e)
    except PluginAgreementRequiredError as e:
        return _agreement_required_response(e)
    except PluginDependencyEnableConfirmationRequiredError as e:
        return _dependency_enable_confirmation_response(e)
    except PluginDependencyError as e:
        return _dependency_error_response(e)
    except Exception as e:
        Log.error(f"[PluginApi] 启用插件 {plugin_id} 失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_ENABLE_FAILED, fallback=f"启用失败: {str(e)}", detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def disable_plugin(req, plugin_id):
    """禁用指定插件并记录审计。"""
    try:
        plugin_manager.disable_plugin(plugin_id)
        user_id = get_user_id_from_request(req)
        default_audit_publisher.write_audit(user_id, "禁用插件", "插件管理", f"插件: {plugin_id}")
        return api_success(message=i18n_text(MSG_PLUGIN_DISABLED, fallback="插件已禁用"))
    except PluginDependencyError as e:
        return _dependency_error_response(e)
    except Exception as e:
        Log.error(f"[PluginApi] 禁用插件 {plugin_id} 失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_DISABLE_FAILED, fallback=f"禁用失败: {str(e)}", detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def reload_plugin(req, plugin_id):
    """重新加载指定插件，支持沙箱禁用确认。"""
    try:
        req_json = req.validated_data
    except Exception:
        req_json = {}
    confirm_sandbox = req_json['confirm_sandbox_disable'] if req_json.get('confirm_sandbox_disable') is not None else False
    try:
        plugin_manager.reload_plugin(plugin_id, confirm_sandbox_disable=confirm_sandbox)
        user_id = get_user_id_from_request(req)
        default_audit_publisher.write_audit(user_id, "重载插件", "插件管理", f"插件: {plugin_id}")
        return api_success(message=i18n_text(MSG_PLUGIN_RELOADED, fallback="插件已重新加载"))
    except SandboxNotConfirmedError as e:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_SANDBOX_RELOAD_CONFIRM, fallback="该插件禁用了沙箱保护，存在安全风险。确认要重载吗？"),
            code='PLUGIN_SANDBOX_CONFIRMATION_REQUIRED',
            data={
                'plugin_id': e.plugin_id,
                'sandbox_disabled': True,
                'warning': '禁用沙箱保护的插件将可以访问系统所有资源，包括文件系统、网络和系统命令。请确保您信任该插件的来源。',
            },
        )
    except PermissionNotApprovedError as e:
        return _permission_not_approved_response(e)
    except PluginAgreementRequiredError as e:
        return _agreement_required_response(e)
    except PluginDependencyError as e:
        return _dependency_error_response(e)
    except Exception as e:
        Log.error(f"[PluginApi] 重载插件 {plugin_id} 失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_RELOAD_FAILED, fallback=f"重载失败: {str(e)}", detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def unload_plugin(req, plugin_id):
    """卸载指定插件的运行时并记录审计。"""
    try:
        plugin_manager.unload_plugin(plugin_id)
        user_id = get_user_id_from_request(req)
        default_audit_publisher.write_audit(user_id, "卸载插件", "插件管理", f"插件: {plugin_id}")
        return api_success(message=i18n_text(MSG_PLUGIN_UNLOADED, fallback="插件已卸载"))
    except Exception as e:
        Log.error(f"[PluginApi] 卸载插件 {plugin_id} 失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_UNLOAD_FAILED, fallback=f"卸载失败: {str(e)}", detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def install_plugin(req):
    """从源码目录安装插件，处理沙箱确认、权限审批与协议确认。"""
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    plugin_id = req_json['plugin_id'] or req_json.get('directory_name')
    if not plugin_id:
        return api_fail(message=i18n_text(MSG_PLUGIN_PLUGIN_ID_REQUIRED, fallback="缺少 plugin_id 或 directory_name"))
    confirm_sandbox = req_json['confirm_sandbox_disable'] if req_json.get('confirm_sandbox_disable') is not None else False
    try:
        result = plugin_manager.install_plugin(plugin_id, confirm_sandbox_disable=confirm_sandbox)
    except SandboxNotConfirmedError as e:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_SANDBOX_INSTALL_CONFIRM, fallback="该插件禁用了沙箱保护，存在安全风险。确认要安装吗？"),
            code='PLUGIN_SANDBOX_CONFIRMATION_REQUIRED',
            data={
                'plugin_id': e.plugin_id,
                'sandbox_disabled': True,
                'warning': '禁用沙箱保护的插件将可以访问系统所有资源，包括文件系统、网络和系统命令。请确保您信任该插件的来源。',
            },
        )
    except PermissionNotApprovedError as e:
        return _permission_not_approved_response(e)
    except PluginAgreementRequiredError as e:
        return _agreement_required_response(e)
    except PluginDependencyError as e:
        return _dependency_error_response(e)
    except Exception as e:
        Log.error(f"[PluginApi] 安装插件 {plugin_id} 失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_INSTALL_FAILED, fallback=f"安装失败: {str(e)}", detail=str(e)))
    uid = get_user_id_from_request(req)
    from src.apps.plugin.models import Plugin as PluginModel
    PluginModel.objects.filter(name=plugin_id).update(installed_by_id=uid)
    default_audit_publisher.write_audit(uid, "安装插件", "插件管理", f"插件: {plugin_id} (目录安装)")
    manifest = result.get('manifest') or {}
    return api_success(data={
        'id': result.get('plugin_id', plugin_id),
        'name': manifest.get('name', result.get('plugin_id', plugin_id)),
        'version': manifest.get('version', ''),
        'status': result.get('status', 'disabled'),
    }, message=i18n_text(MSG_PLUGIN_INSTALLED, fallback="插件安装成功"))
@api_permission(PERM_MANAGE_PLUGINS)
def upload_plugin(req):
    """上传插件安装包并安装，处理沙箱确认与各类前置校验。"""
    try:
        uploaded_file = req.FILES.get('file')
        if not uploaded_file:
            return api_fail(message=i18n_text(MSG_PLUGIN_PACKAGE_REQUIRED, fallback="未上传文件"))
        req_json = req.validated_data
        confirm_sandbox = str(req_json.get('confirm_sandbox_disable', 'false')).lower() == 'true'
        try:
            result = plugin_manager.install_from_upload(uploaded_file, confirm_sandbox_disable=confirm_sandbox)
        except PermissionNotApprovedError as e:
            return _permission_not_approved_response(e)
        except PluginAgreementRequiredError as e:
            return _agreement_required_response(e)
        except PluginDependencyError as e:
            return _dependency_error_response(e)
        except Exception as e:
            Log.error(f"[PluginApi] 上传安装插件失败: {e}")
            return api_fail(message=i18n_text(MSG_PLUGIN_INSTALL_FAILED, fallback=f"安装失败: {str(e)}", detail=str(e)))
        if result.get('status') == 'sandbox_not_confirmed':
            manifest = result['manifest']
            return api_fail(
                message=i18n_text(MSG_PLUGIN_SANDBOX_INSTALL_CONFIRM, fallback="该插件禁用了沙箱保护，存在安全风险。确认要安装吗？"),
                code='PLUGIN_SANDBOX_CONFIRMATION_REQUIRED',
                data={
                    'plugin_id': manifest.get('id'),
                    'sandbox_disabled': True,
                    'warning': '禁用沙箱保护的插件将可以访问系统所有资源，包括文件系统、网络和系统命令。请确保您信任该插件的来源。',
                    'manifest': manifest,
                },
            )
        user_id = get_user_id_from_request(req)
        default_audit_publisher.write_audit(user_id, "上传安装插件", "插件管理", f"插件: {result['plugin_id']} (文件: {uploaded_file.name})")
        return api_success(data={
            'plugin_id': result['plugin_id'],
            'name': result['manifest'].get('name'),
            'version': result['manifest'].get('version'),
        }, message=i18n_text(MSG_PLUGIN_UPLOADED, fallback="插件安装成功"))
    except Exception as e:
        Log.error(f"[PluginApi] 上传安装插件异常: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_UPLOAD_FAILED, fallback=f"上传失败: {str(e)}", detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def install_git_plugin(req):
    """提交 Git 安装后台任务（请求路径不再同步执行 git clone）。"""
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    git_url = req_json['git_url']
    if not git_url:
        return api_fail(message=i18n_text(MSG_PLUGIN_GIT_URL_REQUIRED, fallback="缺少 git_url 参数"))
    branch = req_json['branch']
    confirm_sandbox = req_json['confirm_sandbox_disable'] if req_json.get('confirm_sandbox_disable') is not None else False
    try:
        task = plugin_manager.start_git_task(
            kind='install',
            git_url=git_url,
            branch=branch,
            confirm_sandbox_disable=confirm_sandbox,
            operator_id=get_user_id_from_request(req),
        )
    except ValueError as e:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_INSTALL_FAILED, fallback=str(e), detail=str(e)),
            code='PLUGIN_GIT_TASK_REJECTED',
            http_status=400,
        )
    except Exception as e:
        Log.error(f"[PluginApi] Git 安装任务提交失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_INSTALL_FAILED, fallback=f"安装失败: {str(e)}", detail=str(e)))
    return api_success(
        data=task,
        message=i18n_text(MSG_PLUGIN_GIT_INSTALL_STARTED, fallback="插件安装任务已提交，正在后台执行"),
        http_status=202,
    )


@api_permission(PERM_MANAGE_PLUGINS)
def check_git_update(req, plugin_id):
    """提交 Git 更新检查后台任务（避免请求路径同步 git clone）。"""
    try:
        source = plugin_manager.get_git_source(plugin_id)
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_GIT_UPDATE_CHECK_FAILED, fallback=str(e), detail=str(e)), http_status=400)
    try:
        task = plugin_manager.start_git_task(
            kind='check_update',
            git_url=source['url'],
            branch=source.get('branch') or None,
            plugin_id=plugin_id,
        )
    except ValueError as e:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_GIT_UPDATE_CHECK_FAILED, fallback=str(e), detail=str(e)),
            code='PLUGIN_GIT_TASK_REJECTED',
        )
    except Exception as e:
        Log.error(f"[PluginApi] 提交插件 {plugin_id} Git 更新检查任务失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_GIT_UPDATE_CHECK_FAILED, fallback=str(e), detail=str(e)))
    return api_success(data=task, http_status=202)


@api_permission(PERM_MANAGE_PLUGINS)
def upgrade_git_plugin(req, plugin_id):
    """提交 Git 升级后台任务（请求路径不再同步执行 git clone）。"""
    try:
        req_json = req.validated_data
    except Exception:
        req_json = {}
    confirm_sandbox = req_json['confirm_sandbox_disable'] if req_json.get('confirm_sandbox_disable') is not None else False
    approved_permissions = req_json.get('approved_permissions')
    if approved_permissions is not None and not isinstance(approved_permissions, list):
        return api_fail(message=i18n_text(MSG_PLUGIN_APPROVED_PERMS_INVALID, fallback="approved_permissions 必须是数组"), http_status=400)
    try:
        source = plugin_manager.get_git_source(plugin_id)
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_GIT_UPGRADE_FAILED, fallback=str(e), detail=str(e)), http_status=400)
    try:
        task = plugin_manager.start_git_task(
            kind='upgrade',
            git_url=source['url'],
            branch=source.get('branch') or None,
            plugin_id=plugin_id,
            confirm_sandbox_disable=confirm_sandbox,
            approved_permissions=approved_permissions,
            operator_id=get_user_id_from_request(req),
        )
    except ValueError as e:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_GIT_UPGRADE_FAILED, fallback=str(e), detail=str(e)),
            code='PLUGIN_GIT_TASK_REJECTED',
            http_status=400,
        )
    except Exception as e:
        Log.error(f"[PluginApi] 提交升级插件 {plugin_id} 任务失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_GIT_UPGRADE_FAILED, fallback=str(e), detail=str(e)))
    return api_success(
        data=task,
        message=i18n_text(MSG_PLUGIN_GIT_UPGRADE_STARTED, fallback="插件升级任务已提交，正在后台执行"),
        http_status=202,
    )


@api_permission(PERM_MANAGE_PLUGINS)
def get_git_task(req, task_id):
    """查询 Git 安装/升级/更新检查任务的状态与结论。

    任务完成后的响应与同步版本的响应契约保持一致（sandbox 确认、权限审批、
    协议确认、依赖缺失、成功数据），前端只需按原逻辑继续处理。
    """
    record = plugin_manager.get_git_task(str(task_id))
    if not record:
        return api_fail(
            message=i18n_text(MSG_PLUGIN_GIT_TASK_NOT_FOUND, fallback="插件 Git 任务不存在或已过期"),
            code='PLUGIN_GIT_TASK_NOT_FOUND',
            http_status=404,
        )

    status = str(record.get('status') or 'running')
    if status == 'running':
        return api_success(data={
            'task_id': record.get('task_id'),
            'kind': record.get('kind'),
            'plugin_id': record.get('plugin_id'),
            'status': 'running',
        }, message=i18n_text(MSG_PLUGIN_GIT_TASK_RUNNING, fallback="任务执行中"))

    if status == 'failed':
        error_code = str(record.get('error_code') or 'PLUGIN_GIT_TASK_FAILED')
        error_data = record.get('error_data') if isinstance(record.get('error_data'), dict) else {}
        error_data = {**error_data, 'status': 'failed', 'task_id': record.get('task_id')}
        fallback_message = str(record.get('error_message') or "插件 Git 任务失败")
        return api_fail(
            message=i18n_text(f'api.plugin.gitTask.{error_code}', fallback=fallback_message, detail=fallback_message),
            code=error_code,
            data=error_data,
            http_status=409 if error_code == 'PLUGIN_DEPENDENCY_MISSING' else 200,
        )

    result = record.get('result') if isinstance(record.get('result'), dict) else {}
    kind = str(record.get('kind') or '')
    resolved_plugin_id = str(result.get('plugin_id') or record.get('plugin_id') or '')

    if result.get('status') == 'sandbox_not_confirmed':
        manifest = result.get('manifest') or {}
        message_key = MSG_PLUGIN_SANDBOX_UPGRADE_CONFIRM if kind == 'upgrade' else MSG_PLUGIN_SANDBOX_INSTALL_CONFIRM
        payload = {
            'plugin_id': manifest.get('id') or resolved_plugin_id,
            'sandbox_disabled': True,
            'status': 'succeeded',
            'task_id': record.get('task_id'),
            'warning': '禁用沙箱保护的插件将可以访问系统所有资源，包括文件系统、网络和系统命令。请确保您信任该插件的来源。',
        }
        if kind != 'upgrade':
            payload['manifest'] = manifest
        return api_fail(
            message=i18n_text(message_key, fallback="该插件禁用了沙箱保护，存在安全风险。确认要继续吗？"),
            code='PLUGIN_SANDBOX_CONFIRMATION_REQUIRED',
            data=payload,
        )

    if kind == 'check_update':
        return api_success(data={**result, 'status': 'succeeded', 'task_id': record.get('task_id')})

    manifest = result.get('manifest') or {}
    message_key = MSG_PLUGIN_GIT_UPGRADED if kind == 'upgrade' else MSG_PLUGIN_GIT_INSTALLED
    return api_success(data={
        'plugin_id': resolved_plugin_id,
        'name': manifest.get('name'),
        'version': manifest.get('version'),
        'source': result.get('source'),
        'status': 'succeeded',
        'task_id': record.get('task_id'),
    }, message=i18n_text(message_key, fallback="插件操作成功"))
@api_permission(PERM_MANAGE_PLUGINS)
def delete_plugin(req, plugin_id):
    """删除指定插件，要求显式确认并支持清理范围选项。"""
    try:
        data = req.validated_data
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    confirm_plugin_id = data.get('plugin_id') or ''
    if data.get('confirm') is not True or (confirm_plugin_id and confirm_plugin_id != plugin_id):
        return api_fail(
            message=i18n_text(MSG_PLUGIN_UNINSTALL_CONFIRM_REQUIRED, fallback="卸载插件属于破坏性操作，请确认后重试"),
            http_status=409,
            data={
                'confirm_required': True,
                'plugin_id': plugin_id,
            },
        )
    try:
        cleanup_options = normalize_plugin_delete_cleanup_options(data.get('cleanup_options'))
        result = plugin_manager.delete_plugin(plugin_id, cleanup_options=cleanup_options)
        user_id = get_user_id_from_request(req)
        enabled_cleanup = ', '.join(
            key for key, enabled in cleanup_options.items()
            if enabled
        ) or 'none'
        default_audit_publisher.write_audit(
            user_id,
            "删除插件",
            "插件管理",
            f"插件: {plugin_id} (异步删除，{result.get('total_nodes', 0)} 个节点，清理范围: {enabled_cleanup})",
        )
        return api_success(data=result, message=i18n_text(MSG_PLUGIN_UNINSTALL_STARTED, fallback="插件已开始删除，正在通知所有在线节点清理运行时..."))
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_OPERATION_FAILED, fallback=str(e), detail=str(e)))
    except PluginDependencyError as e:
        return _dependency_error_response(e)
    except Exception as e:
        Log.error(f"[PluginApi] 删除插件 {plugin_id} 失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_DELETE_FAILED, fallback=f"删除失败: {str(e)}", detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def get_uninstall_progress(req, plugin_id):
    """查询插件删除任务的执行进度。"""
    progress = plugin_manager.get_uninstall_progress(plugin_id)
    if not progress:
        return api_fail(message=i18n_text(MSG_PLUGIN_UNINSTALL_TASK_NOT_FOUND, fallback="未找到删除任务"))
    return api_success(data=progress)
@api_permission(PERM_MANAGE_PLUGINS)
def purge_plugin_data(req, plugin_id):
    """清除内置插件运行数据：源码目录与插件身份保留，仅按开关清数据。"""
    try:
        data = req.validated_data
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    confirm_plugin_id = data.get('plugin_id') or ''
    if data.get('confirm') is not True or (confirm_plugin_id and confirm_plugin_id != plugin_id):
        return api_fail(
            message=i18n_text(MSG_PLUGIN_PURGE_CONFIRM_REQUIRED, fallback="清除插件数据属于破坏性操作，请确认后重试"),
            http_status=409,
            data={
                'confirm_required': True,
                'plugin_id': plugin_id,
            },
        )
    try:
        cleanup_options = normalize_plugin_delete_cleanup_options(data.get('cleanup_options'))
        result = plugin_manager.purge_plugin_data(plugin_id, cleanup_options=cleanup_options)
        user_id = get_user_id_from_request(req)
        enabled_cleanup = ', '.join(
            key for key, enabled in cleanup_options.items()
            if enabled
        ) or 'none'
        default_audit_publisher.write_audit(
            user_id,
            "清除插件数据",
            "插件管理",
            f"插件: {plugin_id} (内置插件，源码目录保留；清理范围: {enabled_cleanup})",
        )
        return api_success(data=result, message=i18n_text(MSG_PLUGIN_PURGE_STARTED, fallback="插件数据清理已开始，源码目录与插件身份将保留"))
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_OPERATION_FAILED, fallback=str(e), detail=str(e)))
    except Exception as e:
        Log.error(f"[PluginApi] 清除插件数据 {plugin_id} 失败: {e}")
        return api_fail(message=i18n_text(MSG_PLUGIN_PURGE_FAILED, fallback=f"清除失败: {str(e)}", detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def get_purge_progress(req, plugin_id):
    """查询插件数据清理任务的执行进度。"""
    progress = plugin_manager.get_purge_progress(plugin_id)
    if not progress:
        return api_fail(message=i18n_text(MSG_PLUGIN_PURGE_TASK_NOT_FOUND, fallback="未找到数据清理任务"))
    return api_success(data=progress)
@api_permission([PERM_MANAGE_PLUGINS, PERM_DEVELOP_PLUGINS])
def get_available_events(req):
    """返回事件总线注册的全部插件事件。"""
    event_bus = plugin_manager.event_bus
    events = event_bus.get_all_events()
    return api_success(data=events)


def _login_method_items(result):
    """从 Hook 返回值中提取登录方式条目列表。"""
    if isinstance(result, dict):
        if result.get('status') in (0, -1):
            return []
        result = result.get('data', result.get('methods', []))
    if isinstance(result, dict):
        result = result.get('methods', [])
    if not isinstance(result, list):
        return []
    return result


def _normalize_login_method(plugin_id: str, method: dict, index: int):
    """归一化单个登录方式条目，非法或缺少必要字段时返回 None。"""
    if not isinstance(method, dict):
        return None

    method_id = str(method.get('id') or '').strip() or f"{plugin_id}:{index}"
    method_type = str(method.get('type') or 'plugin').strip() or 'plugin'
    action = str(method.get('action') or 'redirect').strip() or 'redirect'
    url = str(method.get('url') or method.get('authorize_url') or '').strip()
    if action == 'redirect':
        if not url:
            return None
        if not (url.startswith('/') or url.startswith('http://') or url.startswith('https://')):
            return None

    try:
        order = int(method.get('order', index))
    except (TypeError, ValueError):
        order = index

    payload = method.get('data') if isinstance(method.get('data'), dict) else {}
    provider = str(method.get('provider') or payload.get('provider') or '').strip()
    enabled = bool(method.get('enabled', True))
    configured = bool(method.get('configured', True))
    raw_available = method.get('available')
    available = (bool(raw_available) if raw_available is not None else True) and enabled and configured
    return {
        'id': method_id[:120],
        'plugin_id': plugin_id,
        'type': method_type[:64],
        'provider': provider[:64],
        'name': str(method.get('name') or method_id).strip()[:120],
        'description': str(method.get('description') or '').strip()[:240],
        'icon': str(method.get('icon') or 'mdi-login-variant').strip()[:80],
        'action': action[:32],
        'url': url,
        'order': order,
        'enabled': enabled,
        'available': available,
        # 只回传可用性结论，内部配置详情（missing_config、configured 等）不对外暴露
    }


def get_login_methods(req):
    """聚合各插件提供的登录方式，按排序输出并单独标记不可用项。"""
    locale = get_request_locale(req)
    payload = {
        'locale': locale,
        'lang': req.query_params.get('lang') or req.query_params.get('locale') or locale,
        'next': str(req.query_params.get('next') or '').strip(),
        'include_unavailable': True,
    }
    methods = []
    unavailable = []
    hooks = plugin_manager.registry.get_all_plugin_hooks()
    for plugin_id, plugin_hooks in hooks.items():
        if 'login_methods' not in plugin_hooks:
            continue
        try:
            result = plugin_manager.registry.trigger_plugin_hook(
                'system',
                plugin_id,
                'login_methods',
                payload,
            )
        except Exception as e:
            Log.debug(f"[PluginApi] 获取插件登录方式失败: {plugin_id} {e}")
            continue
        for index, item in enumerate(_login_method_items(result)):
            normalized = _normalize_login_method(plugin_id, item, len(methods) + index)
            if not normalized:
                continue
            methods.append(normalized)
            if not normalized.get('available'):
                unavailable.append(normalized)
    methods.sort(key=lambda item: (item.get('order', 100), item.get('name', ''), item.get('id', '')))
    unavailable.sort(key=lambda item: (item.get('order', 100), item.get('name', ''), item.get('id', '')))
    return api_success(data=methods, meta={'unavailable': unavailable})


def _enrich_component_build_hash(component: dict) -> dict:
    """为前端组件/配置入口补充权威的预编译内容指纹，确保无版本号变更时也能识别更新。"""
    from src.apps.plugin.core.static_access_cache import get_plugin_static_meta

    pid = str(component.get('plugin_id') or '').strip()
    if not pid:
        return component
    meta = get_plugin_static_meta(pid)
    if not meta.build_hash:
        return component
    return {
        **component,
        'frontend_build_hash': meta.build_hash,
        'frontend_version': meta.build_hash[:16],
        'frontend_has_prebuilt': True,
        'api_compat_version': meta.api_compat_version,
    }


def get_frontend_components(req):
    """按位置或菜单返回插件前端组件，并过滤无权限项。"""
    placement = str(req.GET.get('placement') or '').strip()
    if placement in ('app_bar', 'global', 'audit_tab', 'page', 'widget', 'dashboard', 'tab', 'menu_item', 'config'):
        components = plugin_manager.registry.get_frontend_components_by_type(placement)
    else:
        components = plugin_manager.registry.get_frontend_components_for_menu()
    visible = []
    for component in components:
        req_perm = component.get('required_permission') if isinstance(component, dict) else None
        if req_perm and _require_user_permission(req, req_perm):
            continue
        visible.append(_enrich_component_build_hash(component) if isinstance(component, dict) else component)
    return api_success(data=visible)
def get_config_entries(req):
    """返回启用插件的配置入口，并过滤无权限项。"""
    entries = []
    for entry in plugin_manager.registry.get_config_entries_for_enabled_plugins():
        denied = _require_user_permission(req, entry.get('required_permission') or PERM_CHANGE_SETTINGS)
        if denied:
            continue
        entries.append(_enrich_component_build_hash(entry) if isinstance(entry, dict) else entry)
    return api_success(data=entries)
def get_plugin_frontend(req, plugin_id):
    """返回指定插件注册的全部前端组件。"""
    if not _plugin_is_enabled(plugin_id):
        return api_fail(message=i18n_text(MSG_PLUGIN_UNAVAILABLE, fallback="插件不可用"))
    info = plugin_manager.get_plugin_info(plugin_id)
    if not info:
        return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"))
    all_components = plugin_manager.registry.get_all_frontend_components()
    plugin_components = [
        _enrich_component_build_hash({
            **component,
            'plugin_id': component.get('plugin_id') or plugin_id,
            'plugin_name': component.get('plugin_name') or info.get('name') or plugin_id,
        })
        for component in all_components.get(plugin_id, [])
    ]
    return api_success(data=plugin_components)


def get_plugin_frontend_manifest(req, plugin_id):
    """返回插件经过完整性校验的预编译前端产物清单；生产环境禁止缺失产物回退源码。"""
    from src.apps.plugin.core.static_access_cache import (
        check_user_plugin_static_permission,
        get_plugin_static_meta,
    )
    from src.apps.plugin.models import Plugin as PluginModel

    if req.context.principal.is_anonymous:
        return api_fail(message=i18n_text(MSG_PLUGIN_UNAVAILABLE, fallback="未登录"), http_status=401)
    meta = get_plugin_static_meta(plugin_id)
    if not meta.enabled:
        return api_fail(message=i18n_text(MSG_PLUGIN_UNAVAILABLE, fallback="插件不可用"), http_status=404)
    if not check_user_plugin_static_permission(req.context.principal.user_id, meta):
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback="权限不足"), http_status=403)

    strict = _production_strict_prebuilt_enabled()
    if meta.frontend_manifest is None:
        db_plugin = PluginModel.objects.filter(name=plugin_id).only('install_source').first()
        recorded = (db_plugin.install_source or {}).get('frontend_build', {}) if db_plugin and isinstance(db_plugin.install_source, dict) else {}
        err = str(recorded.get('error') or '插件前端尚未预编译或构建产物校验失败')
        if strict:
            return api_fail(
                message=err,
                code='PLUGIN_FRONTEND_NOT_BUILT',
                http_status=503,
                data={
                    'plugin_id': plugin_id,
                    'production_strict': True,
                    'build_status': str(recorded.get('status') or 'missing'),
                    'error': err,
                },
            )
        return api_success(data={
            'plugin_id': plugin_id,
            'prebuilt': False,
            'production_strict': False,
            'build_status': str(recorded.get('status') or 'missing'),
            'error': err,
        })

    return api_success(data={
        **meta.frontend_manifest,
        'prebuilt': True,
        'production_strict': strict,
        'version': meta.version,
        'api_compat_version': meta.api_compat_version,
    })


def get_plugin_runtime_state(req):
    """返回当前所有已启用插件的构建指纹与用户权限版本，供前端复核更新与撤权。"""
    from src.apps.plugin.services.runtime_events import build_runtime_state_snapshot

    if req.context.principal.is_anonymous:
        return api_fail(message="未登录", http_status=401)
    return api_success(data=build_runtime_state_snapshot(req.context.principal.user_id))


def issue_plugin_runtime_events_ticket(req):
    """签发插件运行时更新与撤权 SSE 流的一次性短期票据。"""
    from src.apps.plugin.services.runtime_events import (
        PLUGIN_RUNTIME_STREAM_PATH,
        PLUGIN_RUNTIME_STREAM_PURPOSE,
    )
    from src.util.ticketUtils import issue_ws_ticket

    if req.context.principal.is_anonymous or not req.context.principal.user_id:
        return api_fail(message="未登录", http_status=401)
    jwt_payload = req.jwt_payload
    ticket = issue_ws_ticket(
        payload={
            "user_id": req.context.principal.user_id,
            "username": req.context.principal.username,
            "access_exp": jwt_payload.exp,
            "auth_session_id": jwt_payload.session_id,
        },
        path=PLUGIN_RUNTIME_STREAM_PATH,
        purpose=PLUGIN_RUNTIME_STREAM_PURPOSE,
    )
    return api_success(data={
        'ticket': ticket,
        'stream_path': PLUGIN_RUNTIME_STREAM_PATH,
    })


def get_dashboard_modules(req):
    """返回当前用户可用的仪表盘模块与布局。"""
    return api_success(data=_dashboard_payload(req))


def get_dashboard_layout(req):
    """返回当前用户的仪表盘布局。"""
    return api_success(data=_dashboard_payload(req))


def save_dashboard_layout(req):
    """保存当前用户的仪表盘布局，校验模块合法性后落库。"""
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))

    raw_modules = req_json['modules']
    if not isinstance(raw_modules, list):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="modules 必须是数组"), http_status=400)

    modules = _available_dashboard_modules(req)
    available = {module['module_id']: module for module in modules}
    sanitized = []
    seen = set()
    for index, item in enumerate(raw_modules):
        if not isinstance(item, dict):
            continue
        module_id = str(item.get('module_id') or '').strip()
        if not module_id or module_id in seen or module_id not in available:
            continue
        seen.add(module_id)
        module = available[module_id]
        dashboard = module.get('dashboard') or {}
        size = _sanitize_dashboard_size(item.get('size'), dashboard.get('allowed_sizes') or [])
        try:
            order = int(item.get('order', index))
        except Exception:
            order = index
        sanitized.append({
            'module_id': module_id,
            'order': order,
            'size': size,
            'hidden': bool(item.get('hidden', False)),
        })

    for module in modules:
        module_id = module['module_id']
        if module_id in seen:
            continue
        dashboard = module.get('dashboard') or {}
        sanitized.append({
            'module_id': module_id,
            'order': int(dashboard.get('order') or len(sanitized)),
            'size': _sanitize_dashboard_size(dashboard.get('default_size'), dashboard.get('allowed_sizes') or []),
            'hidden': bool(dashboard.get('default_hidden', False)),
        })

    saved = {'modules': sanitized}
    _save_dashboard_layout(req, saved)
    return api_success(data=_dashboard_payload(req))
def _plugin_settings_payload(plugin_id: str):
    """组装插件配置接口的返回数据，敏感字段递归掩码。"""
    from src.apps.plugin.core.definitions import (
        get_plugin_settings_schema,
        get_plugin_settings_values,
    )
    from src.util.secret_masking import mask_sensitive_fields_recursive

    section = f'plugin.{plugin_id}'
    raw_values = get_plugin_settings_values().get(section, {})
    return {
        'section': section,
        'schema': get_plugin_settings_schema().get(section, {}),
        # 配置里可能含嵌套 dict/list 中的 token、secret 等凭据，回传前统一递归掩码
        'values': mask_sensitive_fields_recursive(raw_values),
    }
def get_plugin_config(req, plugin_id):
    """查询指定插件的配置与 schema，敏感字段掩码后返回。"""
    if not _plugin_is_enabled(plugin_id):
        return api_fail(message=i18n_text(MSG_PLUGIN_UNAVAILABLE, fallback="插件不可用"), http_status=404)
    entry = plugin_manager.registry.get_config_entry(plugin_id)
    if entry:
        denied = _require_user_permission(req, entry.get('required_permission') or PERM_CHANGE_SETTINGS)
    else:
        denied = _require_user_permission(req, PERM_CHANGE_SETTINGS)
    if denied:
        return denied
    payload = _plugin_settings_payload(plugin_id)
    payload['entry'] = entry
    payload['has_custom_page'] = bool(entry)
    return api_success(data=payload)
def update_plugin_config(req, plugin_id):
    """更新指定插件的配置，校验 schema 并记录审计与变更事件。"""
    if not _plugin_is_enabled(plugin_id):
        return api_fail(message=i18n_text(MSG_PLUGIN_UNAVAILABLE, fallback="插件不可用"), http_status=404)
    entry = plugin_manager.registry.get_config_entry(plugin_id)
    if entry:
        denied = _require_user_permission(req, entry.get('required_permission') or PERM_CHANGE_SETTINGS)
    else:
        denied = _require_user_permission(req, PERM_CHANGE_SETTINGS)
    if denied:
        return denied
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    section = f'plugin.{plugin_id}'
    raw_values = req_json['values'] if req_json.get('values') is not None else req_json
    if not isinstance(raw_values, dict):
        return api_fail(message=i18n_text(MSG_PLUGIN_CONFIG_MUST_BE_OBJECT, fallback="配置数据必须是对象"), http_status=400)
    if section in raw_values:
        update_data = {section: raw_values.get(section) or {}}
    else:
        update_data = {section: raw_values}
    try:
        from src.apps.plugin.core.definitions import PluginDefinitionError, update_plugin_settings
        changed = update_plugin_settings(update_data, user=get_user_by_id(get_user_id_from_request(req)))
    except PluginDefinitionError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_CONFIG_INVALID, fallback=str(e), detail=str(e)), http_status=400)
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_CONFIG_INVALID, fallback=str(e), detail=str(e)), http_status=400)
    user_id = get_user_id_from_request(req)
    if changed and user_id:
        default_audit_publisher.write_audit(user_id, "修改插件配置", "插件管理", f"插件: {plugin_id}; 变更: {', '.join(changed)}")
    if changed:
        try:
            plugin_manager.event_bus.publish_sync('system.setting_changed', {
                'plugin_id': plugin_id,
                'section': section,
                'changed': changed,
            })
        except Exception as e:
            Log.error(f"[PluginApi] 发布插件配置变更事件失败: {e}")
    payload = _plugin_settings_payload(plugin_id)
    payload['entry'] = entry
    payload['changed'] = changed
    return api_success(data=payload)
def get_plugin_static(req, plugin_id, file_path):
    """提供插件前端静态资源文件（带轻量化受控缓存、权限撤销检查与生产预编译门禁）。"""
    import os
    from django.http import FileResponse, HttpResponseForbidden, HttpResponseNotFound, HttpResponseNotModified
    from src.apps.plugin.core.static_access_cache import (
        check_user_plugin_static_permission,
        get_plugin_static_meta,
    )
    from src.util.ticketUtils import consume_download_ticket

    used_ticket = False
    if req.context.principal.is_anonymous:
        ticket = req.GET.get("download_ticket", "")
        if not consume_download_ticket(ticket):
            return HttpResponseNotFound()
        used_ticket = True

    meta = get_plugin_static_meta(plugin_id)
    if not meta.enabled or not meta.plugin_dir:
        return HttpResponseNotFound()

    if not used_ticket and not check_user_plugin_static_permission(req.context.principal.user_id, meta):
        return HttpResponseForbidden()

    frontend_dir = os.path.join(meta.plugin_dir, 'frontend')
    if file_path.startswith('frontend/') or file_path.startswith('frontend\\'):
        file_path = file_path[len('frontend/'):]
    normalized_rel = file_path.replace('\\', '/').lstrip('/')

    # 生产环境强制预编译：禁止请求未编译的 .vue / .ts 源码文件，杜绝回退源码编译。
    is_dist_asset = normalized_rel.startswith('dist/')
    _, raw_ext = os.path.splitext(normalized_rel)
    if _production_strict_prebuilt_enabled() and not is_dist_asset and raw_ext.lower() in _RAW_FRONTEND_SOURCE_EXTENSIONS:
        return HttpResponseNotFound()

    safe_path = _safe_plugin_static_path(frontend_dir, normalized_rel)
    if not safe_path or not os.path.isfile(safe_path):
        return HttpResponseNotFound()

    # 对于位于 dist/ 且在已验证 manifest 文件索引中的内容指纹产物，采用强 sha256 ETag 与受控私有缓存。
    manifest_files = (meta.frontend_manifest or {}).get('files') if isinstance(meta.frontend_manifest, dict) else None
    dist_rel = normalized_rel[len('dist/'):] if is_dist_asset else ''
    hashed_meta = manifest_files.get(dist_rel) if isinstance(manifest_files, dict) and dist_rel else None
    if is_dist_asset:
        if not isinstance(hashed_meta, dict) or not hashed_meta.get("sha256"):
            return HttpResponseNotFound()
        requested = req.GET.get("h")
        if requested and requested != meta.build_hash[:12]:
            return HttpResponseNotFound()

    try:
        stat = os.stat(safe_path)
    except OSError:
        return HttpResponseNotFound()

    if isinstance(hashed_meta, dict) and hashed_meta.get('sha256'):
        etag = f'"{hashed_meta["sha256"]}"'
        cache_control = 'private, max-age=300, must-revalidate'
    else:
        etag = f'"{stat.st_mtime_ns:x}-{stat.st_size:x}"'
        cache_control = 'no-cache'

    last_modified = formatdate(stat.st_mtime, usegmt=True)
    if_none_match = str(req.META.get('HTTP_IF_NONE_MATCH') or '').strip()
    if if_none_match and (if_none_match == etag or if_none_match == f'W/{etag}' or if_none_match == '*'):
        not_modified = HttpResponseNotModified()
        not_modified['Cache-Control'] = cache_control
        not_modified['ETag'] = etag
        not_modified['Last-Modified'] = last_modified
        return not_modified

    file_handle = open(safe_path, 'rb')
    try:
        response = FileResponse(file_handle)
        response['Cache-Control'] = cache_control
        response['ETag'] = etag
        response['Last-Modified'] = last_modified
        if raw_ext.lower() == '.wasm':
            response['Content-Type'] = 'application/wasm'
        return response
    except Exception:
        file_handle.close()
        raise
@api_permission([PERM_MANAGE_PLUGINS, PERM_DEVELOP_PLUGINS])
def get_permissions_info(req):
    """返回插件权限项定义列表。"""
    from src.apps.plugin.permissions import PLUGIN_PERMISSIONS
    return api_success(data=PLUGIN_PERMISSIONS)
@api_permission(PERM_MANAGE_PLUGINS)
def install_package(req, plugin_id):
    """为指定插件安装依赖包。"""
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    package_name = req_json['package']
    if not package_name:
        return api_fail(message=i18n_text(MSG_PLUGIN_PACKAGE_NAME_REQUIRED, fallback="缺少 package 参数"))
    try:
        result = plugin_manager.install_package(plugin_id, package_name)
        if result['success']:
            user_id = get_user_id_from_request(req)
            default_audit_publisher.write_audit(user_id, "安装插件依赖包", "插件管理", f"插件: {plugin_id}, 包: {package_name}")
            return api_success(message=i18n_text(MSG_PLUGIN_PACKAGE_INSTALLED, fallback=f"包 {package_name} 安装成功", package=package_name))
        return api_fail(message=i18n_text(MSG_PLUGIN_PACKAGE_INSTALL_FAILED, fallback=f"包安装失败: {result['message']}", detail=result['message']))
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_OPERATION_FAILED, fallback=str(e), detail=str(e)))
    except PermissionError as e:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback=str(e), detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def uninstall_package(req, plugin_id):
    """卸载指定插件的依赖包。"""
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    package_name = req_json['package']
    if not package_name:
        return api_fail(message=i18n_text(MSG_PLUGIN_PACKAGE_NAME_REQUIRED, fallback="缺少 package 参数"))
    try:
        result = plugin_manager.uninstall_package(plugin_id, package_name)
        if result['success']:
            return api_success(message=i18n_text(MSG_PLUGIN_PACKAGE_UNINSTALLED, fallback=f"包 {package_name} 卸载成功", package=package_name))
        return api_fail(message=i18n_text(MSG_PLUGIN_PACKAGE_UNINSTALL_FAILED, fallback=f"包卸载失败: {result['message']}", detail=result['message']))
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_OPERATION_FAILED, fallback=str(e), detail=str(e)))
    except PermissionError as e:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback=str(e), detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def list_packages(req, plugin_id):
    """列出指定插件已安装的依赖包。"""
    try:
        packages = plugin_manager.list_packages(plugin_id)
        return api_success(data=packages)
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_OPERATION_FAILED, fallback=str(e), detail=str(e)))
@api_permission(PERM_MANAGE_PLUGINS)
def accept_agreements(req, plugin_id):
    """确认并记录用户对指定插件协议的同意。"""
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    agreement_ids = req_json['agreement_ids'] if req_json.get('agreement_ids') is not None else []
    if not isinstance(agreement_ids, list):
        return api_fail(message=i18n_text(MSG_PLUGIN_AGREEMENT_IDS_INVALID, fallback="agreement_ids 必须是数组"), http_status=400)
    try:
        result = plugin_manager.accept_agreements(plugin_id, agreement_ids)
        user_id = get_user_id_from_request(req)
        default_audit_publisher.write_audit(user_id, "同意插件协议", "插件管理", f"插件: {plugin_id}, 协议: {', '.join(agreement_ids)}")
        return api_success(data=result, message=i18n_text(MSG_PLUGIN_AGREEMENTS_ACCEPTED, fallback="插件协议已同意"))
    except ValueError as e:
        return api_fail(message=i18n_text(MSG_PLUGIN_AGREEMENT_ACCEPT_FAILED, fallback=str(e), detail=str(e)), http_status=400)


@api_permission(PERM_MANAGE_PLUGINS)
def get_permission_risks(req):
    """返回插件权限的风险分级与告警信息。"""
    from src.apps.plugin.permissions import PERMISSION_RISKS
    risk_info = {}
    for risk_level, perms in PERMISSION_RISKS.items():
        risk_info[risk_level] = {
            'label': RISK_LABELS.get(risk_level, risk_level),
            'permissions': {p: get_permission_warning(p) for p in perms if get_permission_warning(p)},
        }
    return api_success(data=risk_info)
@api_permission(PERM_MANAGE_PLUGINS)
def approve_permissions(req, plugin_id):
    """审批指定插件的权限集合，校验清单声明与必要权限后落库。"""
    try:
        req_json = req.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    approved = req_json['approved_permissions'] if req_json.get('approved_permissions') is not None else []
    require_required = bool(req_json.get('require_required', False) or req_json.get('enable_flow', False))
    if not isinstance(approved, list):
        return api_fail(message=i18n_text(MSG_PLUGIN_APPROVED_PERMS_INVALID, fallback="approved_permissions 必须是数组"), http_status=400)
    from src.apps.plugin.models import Plugin as PluginModel
    approved_permissions = list(dict.fromkeys(
        permission
        for permission in approved
        if isinstance(permission, str)
    ))
    from django.db import transaction as db_transaction
    previous_approved_permissions: list[str] = []
    with db_transaction.atomic():
        db_plugin = PluginModel.objects.select_for_update().filter(name=plugin_id).first()
        if not db_plugin:
            return api_fail(message=i18n_text(MSG_PLUGIN_NOT_FOUND, fallback="插件未找到"))
        previous_approved_permissions = list(db_plugin.approved_permissions or [])
        manifest = db_plugin.manifest or {'permissions': db_plugin.permissions or []}
        declared_permissions = set(get_manifest_approval_ids(manifest))
        required_approval = {
            item['permission']
            for item in get_permissions_requiring_approval(manifest)
        }
        invalid = [permission for permission in approved_permissions if permission not in declared_permissions]
        if invalid:
            return api_fail(
                message=i18n_text(
                    MSG_PLUGIN_APPROVED_PERMS_INVALID,
                    fallback=f"包含清单未声明的权限: {', '.join(invalid)}",
                ),
                code='PLUGIN_PERMISSION_NOT_DECLARED',
                http_status=400,
                data={'plugin_id': plugin_id, 'invalid_permissions': invalid},
            )
        approved_permissions = [permission for permission in approved_permissions if permission in declared_permissions]
        missing_required = sorted(required_approval - set(approved_permissions))
        if missing_required and (require_required or db_plugin.status == 'enabled'):
            return api_fail(
                message=i18n_text(MSG_PLUGIN_PERMS_APPROVAL_REQUIRED, fallback=f"启用插件必须审批全部必要权限: {', '.join(missing_required)}", permissions=', '.join(missing_required)),
                code='PLUGIN_REQUIRED_PERMISSION_LOCKED',
                http_status=400,
                data={
                    'plugin_id': plugin_id,
                    'unapproved_permissions': missing_required,
                    'approved_permissions': approved_permissions,
                    'required_approval': sorted(required_approval),
                    'permission_details': get_permission_requirement_details(manifest, missing_required),
                },
            )
        db_plugin.approved_permissions = approved_permissions
        db_plugin.save(update_fields=['approved_permissions', 'updated_at'])
    plugin_manager.sync_runtime_permissions(plugin_id)
    user_id = get_user_id_from_request(req)
    default_audit_publisher.write_audit(
        user_id,
        "审批插件权限",
        "插件管理",
        _permission_approval_audit_content(
            plugin_id,
            previous_approved_permissions,
            db_plugin.approved_permissions,
        ),
    )
    return api_success(
        data={'approved_permissions': db_plugin.approved_permissions, 'ignored_permissions': invalid},
        message=i18n_text(MSG_PLUGIN_PERMISSIONS_SAVED, fallback="权限已审批"),
    )
def plugin_node_usage(req, plugin_id):
    """代理插件查询节点实时用量。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_VIEW_ALL_NODE)
    if error:
        return error
    node_uuid = req.query_params.get('node_uuid')
    if not node_uuid:
        return _required_param_missing('node_uuid')
    try:
        usage = plugin.get_node_usage(node_uuid)
        return api_success(data=usage)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_node_events(req, plugin_id):
    """代理插件分页查询节点事件。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_VIEW_ALL_NODE)
    if error:
        return error
    params = RequestLoadQuery(req)
    node_uuid = params.get('node_uuid')
    if not node_uuid:
        return _required_param_missing('node_uuid')
    try:
        page = parse_positive_int(params.get('page'), 1)
        page_size = parse_positive_int(params.get('pageSize'), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
        events = plugin.get_node_events(node_uuid, page=page, page_size=page_size)
        return api_success(data=events)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_create_node_event(req, plugin_id):
    """代理插件在指定节点上创建事件。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE)
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    node_uuid = req_json['node_uuid']
    if not node_uuid:
        return _required_param_missing('node_uuid')
    try:
        event = plugin.create_node_event(
            node_uuid,
            req_json.get('type', ''),
            req_json.get('desc', ''),
            req_json.get('level', 'Info'),
            req_json.get('end_directly', False),
        )
        return api_success(data={'event_id': event.event_id})
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_node_alarm(req, plugin_id):
    """代理插件查询节点告警设置。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_VIEW_ALL_NODE)
    if error:
        return error
    node_uuid = req.query_params.get('node_uuid')
    if not node_uuid:
        return _required_param_missing('node_uuid')
    try:
        alarm = plugin.get_node_alarm(node_uuid)
        return api_success(data=alarm)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_set_node_alarm(req, plugin_id):
    """代理插件更新节点告警设置。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE)
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    node_uuid = req_json['node_uuid']
    if not node_uuid:
        return _required_param_missing('node_uuid')
    try:
        plugin.set_node_alarm(node_uuid, req_json.get('settings', {}))
        return api_success(message=i18n_text(MSG_NODE_ALARM_UPDATED, fallback="告警设置已更新"))
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_node_performance(req, plugin_id):
    """代理插件查询节点性能历史数据。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_VIEW_ALL_NODE)
    if error:
        return error
    params = RequestLoadQuery(req)
    node_uuid = params.get('node_uuid')
    start_time = params.get('start_time')
    end_time = params.get('end_time')
    if not node_uuid or not start_time or not end_time:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="缺少参数"))
    try:
        device = params.get('device', 'cpu')
        data = plugin.get_node_performance(node_uuid, start_time, end_time, device)
        return api_success(data=data)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_node_processes(req, plugin_id):
    """代理插件查询节点进程列表。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_VIEW_ALL_NODE)
    if error:
        return error
    node_uuid = req.query_params.get('node_uuid')
    if not node_uuid:
        return _required_param_missing('node_uuid')
    try:
        processes = plugin.get_node_processes(node_uuid)
        return api_success(data=processes)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_kill_process(req, plugin_id):
    """代理插件终止节点上的指定进程。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, 'node.process.kill')
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    node_uuid = req_json['node_uuid']
    pid = req_json['pid']
    if not node_uuid or pid is None:
        return _required_param_missing('node_uuid 或 pid')
    try:
        plugin.kill_node_process(node_uuid, pid, req_json.get('tree_mode', False))
        return api_success(message=i18n_text(MSG_PROCESS_KILL_SIGNAL_SENT, fallback="已发送终止信号"))
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_groups(req, plugin_id):
    """代理插件分页查询节点组。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE_GROUP)
    if error:
        return error
    try:
        params = RequestLoadQuery(req)
        page = parse_positive_int(params.get('page'), 1)
        page_size = parse_positive_int(params.get('pageSize'), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
        search = params.get('search')
        groups = plugin.get_groups(page=page, page_size=page_size, search=search)
        return api_success(data=groups)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_group_detail(req, plugin_id):
    """代理插件查询节点组详情。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE_GROUP)
    if error:
        return error
    params = RequestLoadQuery(req)
    group_id = params.get('group_id')
    if not group_id:
        return _required_param_missing('group_id')
    try:
        group = plugin.get_group(group_id)
        if not group:
            return api_fail(message=i18n_text(MSG_GROUP_NOT_FOUND, fallback="集群不存在"))
        return api_success(data={
            'group_id': group.id,
            'name': group.name,
            'description': group.description,
            'leader_id': group.leader_id,
        })
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_group_nodes(req, plugin_id):
    """代理插件查询节点组内的节点。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE_GROUP)
    if error:
        return error
    params = RequestLoadQuery(req)
    group_id = params.get('group_id')
    if not group_id:
        return _required_param_missing('group_id')
    try:
        nodes = plugin.get_group_nodes(group_id)
        return api_success(data=nodes)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_create_group(req, plugin_id):
    """代理插件创建节点组。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE_GROUP)
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    try:
        group = plugin.create_group(
            name=req_json['name'],
            description=req_json.get('description') or '',
            leader_id=req_json.get('leader_id'),
            node_uuids=req_json.get('node_uuids') or [],
            rules=req_json.get('rules') or [],
        )
        return api_success(data={'group_id': group.id})
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_update_group(req, plugin_id):
    """代理插件更新节点组。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE_GROUP)
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    group_id = req_json['group_id']
    if not group_id:
        return _required_param_missing('group_id')
    try:
        group = plugin.update_group(
            group_id,
            name=req_json.get('name') or '',
            description=req_json.get('description') or '',
            leader_id=req_json.get('leader_id'),
            node_uuids=req_json.get('node_uuids') or [],
            rules=req_json.get('rules') or [],
        )
        return api_success(data={'group_id': group.id})
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_delete_group(req, plugin_id):
    """代理插件删除节点组。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_EDIT_NODE_GROUP)
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    group_id = req_json['group_id']
    if not group_id:
        return _required_param_missing('group_id')
    try:
        plugin.delete_group(group_id)
        return api_success(message=i18n_text(MSG_GROUP_DELETED, fallback="集群已删除"))
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_execute_command(req, plugin_id):
    """代理插件向节点组下发命令执行任务。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_COMMAND_EXECUTE)
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    group_id = req_json['group_id']
    shell = req_json['shell']
    if not group_id or not shell:
        return _required_param_missing('group_id 或 shell')
    try:
        task_uuid = plugin.execute_command(
            group_id,
            shell,
            req_json.get('base_path', '/'),
            user_id=get_user_id_from_request(req),
        )
        return api_success(data={'task_uuid': task_uuid})
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_command_info(req, plugin_id):
    """代理插件查询命令任务信息。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_COMMAND_READ)
    if error:
        return error
    params = RequestLoadQuery(req)
    task_uuid = params.get('task_uuid')
    if not task_uuid:
        return _required_param_missing('task_uuid')
    try:
        info = plugin.get_command_info(task_uuid, actor_context=_build_plugin_actor_context(req))
        return api_success(data=info)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_command_results(req, plugin_id):
    """代理插件查询命令任务的节点执行结果。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_COMMAND_READ)
    if error:
        return error
    params = RequestLoadQuery(req)
    task_uuid = params.get('task_uuid')
    if not task_uuid:
        return _required_param_missing('task_uuid')
    try:
        results = plugin.get_command_node_results(task_uuid, actor_context=_build_plugin_actor_context(req))
        return api_success(data=results)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_command_output(req, plugin_id):
    """代理插件查询命令任务的输出内容。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_COMMAND_READ)
    if error:
        return error
    params = RequestLoadQuery(req)
    task_uuid = params.get('task_uuid')
    if not task_uuid:
        return _required_param_missing('task_uuid')
    try:
        max_lines = parse_positive_int(params.get('max_lines'), 1000, maximum=DEFAULT_MAX_PAGE_SIZE)
        output = plugin.get_command_result(task_uuid, max_lines=max_lines, actor_context=_build_plugin_actor_context(req))
        return api_success(data=output)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_create_distribution_task(req, plugin_id):
    """代理插件创建集群文件分发任务。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_CLUSTER_FILE_SEND)
    if error:
        return error
    try:
        req_json = req.validated_data
    except Exception:
        return _json_parse_failed()
    group_id = req_json['group_id']
    files = req_json['files']
    receive_directory = req_json['receive_directory']
    if not group_id or not files or not receive_directory:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"), http_status=400)
    try:
        task_uuid = plugin.create_distribution_task(
            group_id,
            files,
            receive_directory,
            user_id=get_user_id_from_request(req),
        )
        return api_success(data={'task_uuid': task_uuid})
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_distribution_tasks(req, plugin_id):
    """代理插件分页查询文件分发任务。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_CLUSTER_FILE_SEND)
    if error:
        return error
    try:
        params = RequestLoadQuery(req)
        page = parse_positive_int(params.get('page'), 1)
        page_size = parse_positive_int(params.get('pageSize'), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
        tasks = plugin.get_distribution_tasks(page=page, page_size=page_size)
        return api_success(data=tasks)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)
def plugin_distribution_task_detail(req, plugin_id):
    """代理插件查询文件分发任务详情。"""
    plugin, error = _get_authorized_plugin(req, plugin_id, PERM_CLUSTER_FILE_SEND)
    if error:
        return error
    params = RequestLoadQuery(req)
    task_uuid = params.get('task_uuid')
    if not task_uuid:
        return _required_param_missing('task_uuid')
    try:
        task = plugin.get_distribution_task(task_uuid)
        return api_success(data=task)
    except PermissionError as e:
        return _plugin_permission_error(e)
    except Exception as e:
        return _plugin_runtime_error(e)


def _ensure_plugin_api_routes_registered(plugin_id: str, route_path: str = ""):
    """读取加载器发布的路由，不在鉴权期间执行插件代码。"""
    if plugin_manager.runtime_transitioning(plugin_id):
        return []
    return plugin_manager.registry.get_all_api_routes().get(plugin_id, [])


def _mask_route_response(response):
    """对插件路由响应中的敏感字段脱敏，防止 client_secret 等凭据泄露到前端。"""
    if isinstance(response, dict):
        # api_success 格式: {'data': {...}, ...}
        if 'data' in response and isinstance(response['data'], dict):
            response['data'] = mask_sensitive_fields(response['data'])
        elif 'data' in response and isinstance(response['data'], list):
            response['data'] = [
                mask_sensitive_fields(item) if isinstance(item, dict) else item
                for item in response['data']
            ]
        else:
            response = mask_sensitive_fields(response)
    return response


def plugin_route_handler(req, plugin_id, route_path):
    """分发插件 API 路由请求，执行签名校验、权限校验与响应脱敏。"""
    from src.apps.plugin.core.manager import plugin_manager
    plugin, error = _get_enabled_plugin(plugin_id)
    if error:
        return error
    plugin_routes = _ensure_plugin_api_routes_registered(plugin_id, route_path)
    path_matched = False
    for route in plugin_routes:
        route_kwargs = _match_plugin_route(route['path'], route_path)
        if route_kwargs is not None:
            path_matched = True
            if req.method in route['methods']:
                authentication = route.get('authentication') or 'user'
                if authentication == 'signed_webhook':
                    max_body_bytes = route.get('max_body_bytes')
                    raw_body = req.body
                    if not isinstance(max_body_bytes, int) or len(raw_body) > max_body_bytes:
                        return api_fail(message="请求体过大", http_status=413)
                    verifier = route.get('webhook_verifier')
                    if not callable(verifier):
                        Log.error(f"[PluginApi] 插件 {plugin_id} 强签名 Webhook 路由缺少验证器: {route_path}")
                        return api_fail(message="Webhook 验证失败", http_status=403)
                    try:
                        verified = plugin_manager.registry.invoke_plugin_route_handler(
                            plugin_id,
                            verifier,
                            req,
                            **route_kwargs,
                        )
                    except Exception as exc:
                        Log.warning(
                            f"[PluginApi] 插件 {plugin_id} Webhook 验证失败: {route_path}: {type(exc).__name__}"
                        )
                        return api_fail(message="Webhook 验证失败", http_status=403)
                    if verified is not True:
                        Log.warning(f"[PluginApi] 插件 {plugin_id} Webhook 验证器拒绝请求: {route_path}")
                        return api_fail(message="Webhook 验证失败", http_status=403)
                else:
                    req_perm = route.get('required_permission') or PERM_MANAGE_PLUGINS
                    resource_scope = str(route.get('resource_scope') or '').strip()
                    if resource_scope in ('node', 'node_group'):
                        # 声明了 resource_scope 时跳过全局前置拦截，直接走宿主 ResourceAuthzService
                        # （支持仅在目标节点/集群上拥有资源级授权的用户访问，同时仍兼容全局权限继承）
                        from src.apps.core.authz.resource import default_resource_authz_service
                        from src.apps.user_manager.util.userUtils import get_user_by_id
                        from src.util.requestUtils import get_user_id_from_request

                        actor = get_user_by_id(get_user_id_from_request(req))
                        if actor is None or read_optional_member(actor, lambda member: member.disable, False):
                            return api_fail(message="未登录或用户已禁用", code="UNAUTHORIZED", http_status=401)
                        resource_param = str(route.get('resource_param') or '').strip() or (
                            'node_uuid' if resource_scope == 'node' else 'group_id'
                        )
                        res_val = route_kwargs.get(resource_param)
                        if res_val is None:
                            q_params = read_optional_member(req, lambda member: member.query_params, None) or read_optional_member(req, lambda member: member.GET, {})
                            res_val = q_params.get(resource_param) if has_optional_member(q_params, lambda member: member.get) else None
                        if res_val is None and has_optional_member(req, lambda member: member.data) and isinstance(req.data, dict):
                            res_val = req.data.get(resource_param)
                        if not res_val:
                            return api_fail(message=f"缺少目标资源参数: {resource_param}", http_status=400)
                        if resource_scope == 'node':
                            ok = default_resource_authz_service.can_node(actor, str(res_val), req_perm)
                        else:
                            ok = default_resource_authz_service.can_group(actor, str(res_val), req_perm)
                        if not ok:
                            return api_fail(message="当前无权限操作该资源", code="RESOURCE_PERMISSION_DENIED", http_status=403)
                    else:
                        denied = _require_user_permission(req, req_perm)
                        if denied:
                            return denied
                try:
                    result = plugin_manager.registry.invoke_plugin_route_handler(
                        plugin_id,
                        route['handler'],
                        req,
                        **route_kwargs,
                    )
                    # 插件路由的响应可能带出 client_secret 等凭据，出站前统一掩码
                    return _mask_route_response(result)
                except Exception as e:
                    from src.apps.core.authz.service import AuthorizationDenied
                    if isinstance(e, (AuthorizationDenied, PermissionError)) or isinstance(e.__cause__, (AuthorizationDenied, PermissionError)):
                        return _plugin_error_response(
                            plugin_id,
                            '资源权限不足',
                            e,
                            status=403,
                            route=route_path,
                            method=req.method,
                        )
                    # 宿主实时流订阅门禁拒绝（StreamAccessDenied，可能已被沙箱
                    # 包装为 PluginExecutionError 并保留原始 cause）属于授权
                    # 失败而非内部错误：映射为 403，避免把权限拒绝伪装成 500。
                    if _is_stream_access_denied(e):
                        return _plugin_error_response(
                            plugin_id,
                            '流订阅权限不足',
                            e,
                            status=403,
                            route=route_path,
                            method=req.method,
                        )
                    backpressure = _plugin_execution_backpressure(e)
                    if backpressure is not None:
                        overload_status, retry_after = backpressure
                        Log.warning(
                            f"[PluginApi] 插件 {plugin_id} API 路由 {route_path} 背压降级 "
                            f"status={overload_status} retry_after={retry_after}s"
                        )
                        return plugin_responses.plugin_overloaded(
                            plugin_id,
                            '插件接口繁忙',
                            e,
                            status=overload_status,
                            retry_after=retry_after,
                            route=route_path,
                            method=req.method,
                        )
                    Log.error(f"[PluginApi] 插件 {plugin_id} API 路由 {route_path} 执行失败: {e}")
                    return _plugin_error_response(
                        plugin_id,
                        '插件接口执行失败',
                        e,
                        status=500,
                        route=route_path,
                        method=req.method,
                    )
            continue
    if path_matched:
        return api_fail(message=i18n_text(MSG_REQUEST_METHOD_INVALID, fallback="方法不允许"), http_status=405)
    return api_fail(message=i18n_text(MSG_PLUGIN_ROUTE_NOT_FOUND, fallback="路由未找到"), http_status=404)
