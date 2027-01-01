import warnings

from django.http import HttpRequest
from rest_framework.request import Request as DRFRequest

from src.apps.audit.i18n import infer_i18n_key
from src.apps.audit.models import Audit, Access_Log, FileChange_Log, System_Log, User_Session_Log, Node_Session_Log
from src.apps.core.audit.snapshots import actor_snapshot as build_actor_snapshot
from src.apps.core.audit.snapshots import group_snapshot as build_group_snapshot
from src.apps.core.audit.snapshots import node_snapshot as build_node_snapshot
from src.apps.core.audit.snapshots import plugin_snapshot as build_plugin_snapshot
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.Request import getClientIp
from src.util.api_i18n import normalize_request_id
from src.util.log_context import get_request_context
from src.util.logger import Log

_DEPRECATION_MSG = (
    "auditTools.{name}() is deprecated. "
    "Use apps.core.audit.publisher.AuditPublisher.{name}() instead."
)


def _resolve_user(user: int | User) -> User:
    """将整数用户 ID 或 ``User`` 实例解析为 ``User`` 对象。

    Args:
        user: 用户主键或 ``User`` 模型实例。

    Returns:
        解析得到的 ``User`` 实例（ID 未找到时可能为 ``None``）。

    Raises:
        TypeError: ``user`` 既不是 ``int`` 也不是 ``User`` 实例时抛出。
    """
    if isinstance(user, int):
        return get_user_by_id(user)
    if isinstance(user, User):
        return user
    raise TypeError(f'不支持的数据格式：{type(user)}')


def _optional_request_id(request) -> str:
    """读取中间件注入的 ``request_id``，缺失时返回空字符串。

    ``request_id`` 由 ``RequestContextMiddleware`` 注入；管理命令、worker、
    内部任务和测试传入的纯 Django ``HttpRequest`` 没有该属性。由于审计属于
    旁路，缺少该属性不得导致调用失败，此处使用 ``try/except`` 而非 ``getattr``
    以保持仓库约定一致。

    Args:
        request: 可能携带 ``request_id`` 属性的请求对象。

    Returns:
        ``request.request_id`` 的字符串形式；不可用时返回空字符串。
    """
    try:
        return str(request.request_id or "")
    except AttributeError:
        return ""


def _resolve_request(value):
    """判断入参是否表现为 HTTP 请求对象。

    除 Django 和 DRF 请求对象外，也接受暴露 ``META`` 映射的鸭子类型对象，
    避免内部任务或测试替身调用审计旁路时出错。

    Args:
        value: 候选请求对象或 IP 字面量字符串。

    Returns:
        若识别为请求对象则返回该对象，否则返回 ``None``。
    """
    if isinstance(value, (HttpRequest, DRFRequest)):
        return value
    try:
        value.META
    except AttributeError:
        return None
    return value


def _request_context(request=None):
    """提取客户端 IP、User-Agent 与规范化的请求 ID 元数据。

    Args:
        request: 可选的 HTTP 请求对象；为 ``None`` 时回退至上下文请求元数据。

    Returns:
        包含 ``ip``、``user_agent`` 和 ``request_id`` 的字典。
    """
    if request is None:
        context = get_request_context()
        return {
            "ip": None,
            "user_agent": "",
            "request_id": "" if context.get("request_id") == "-" else context.get("request_id", ""),
        }

    return {
        "ip": getClientIp(request),
        "user_agent": (request.META.get("HTTP_USER_AGENT") or "")[:512],
        "request_id": normalize_request_id(
            # request_id 由 RequestContextMiddleware 注入；纯 Django HttpRequest
            # （管理命令、测试、内部调用）没有该属性，直接访问会抛出 AttributeError，
            # 再被 Log.catch 吞掉导致审计静默丢失。
            _optional_request_id(request)
            or request.META.get("HTTP_X_REQUEST_ID")
            or request.META.get("HTTP_X_CORRELATION_ID")
        ),
    }


def _coerce_i18n(value, key: str = "", params: dict | None = None, field: str = ""):
    """将纯文本或 i18n 描述字典规范化为 ``(text, key, params)`` 三元组。

    Args:
        value: 原始字符串或包含文本、键及参数字段的字典。
        key: 显式 i18n 键回退值。
        params: 可选的插值参数回退值。
        field: 未提供键时用于推断历史 i18n 键的字段类型。

    Returns:
        三元组 ``(text, resolved_key, resolved_params)``。
    """
    if isinstance(value, dict):
        next_key = value.get("key") or value.get("i18nKey") or value.get("messageKey") or key
        next_params = value.get("params") or value.get("i18nParams") or params or {}
        text = value.get("text") or value.get("fallback") or value.get("msg") or value.get("value") or ""
        return str(text), next_key or "", next_params
    text = "" if value is None else str(value)
    return text, key or infer_i18n_key(text, field), params or {}


def _snapshot(value, builder, explicit: dict | None = None) -> dict:
    """返回显式提供的快照字典，或基于目标对象构建快照。

    Args:
        value: 当 ``explicit`` 为 ``None`` 时传给 ``builder`` 的目标对象。
        builder: 接收 ``value`` 的快照构建函数。
        explicit: 可选的预构建快照字典。

    Returns:
        快照字典；若 ``value`` 为 ``None`` 则返回空字典。
    """
    if explicit is not None:
        return explicit
    if value is None:
        return {}
    return builder(value)


# 已废弃：请改用 AuditPublisher.write_access_log()。
# 迁移完成前仅保留用于向后兼容。
def write_access_log(
        user: int | User,
        ip: str | HttpRequest | DRFRequest,
        module: str | dict,
        content: str | dict = '',
        *,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
        actor_snapshot: dict | None = None,
) -> None:
    """发出废弃告警后转调 ``_impl_write_access_log``。

    Args:
        user: 操作用户 ID 或 ``User`` 实例。
        ip: 客户端 IP 字符串或 HTTP 请求对象。
        module: 访问的模块名称或 i18n 描述字典。
        content: 访问详情文本或 i18n 描述字典。
        module_key: 可选的 ``module`` 显式 i18n 键。
        module_params: 可选的 ``module`` i18n 参数。
        content_key: 可选的 ``content`` 显式 i18n 键。
        content_params: 可选的 ``content`` i18n 参数。
        actor_snapshot: 可选的预构建操作者快照字典。
    """
    warnings.warn(_DEPRECATION_MSG.format(name="write_access_log"), DeprecationWarning, stacklevel=2)
    _impl_write_access_log(
        user, ip, module, content,
        module_key=module_key, module_params=module_params,
        content_key=content_key, content_params=content_params,
        actor_snapshot=actor_snapshot,
    )


@Log.catch
def _impl_write_access_log(
        user: int | User,
        ip: str | HttpRequest | DRFRequest,
        module: str | dict,
        content: str | dict = '',
        *,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
        actor_snapshot: dict | None = None,
) -> None:
    """持久化一条用户访问日志记录。

    Args:
        user: 操作用户 ID 或 ``User`` 实例。
        ip: 客户端 IP 地址字符串或 HTTP 请求对象。
        module: 访问的模块名称或 i18n 描述字典。
        content: 访问详情文本或 i18n 描述字典。
        module_key: 可选的 ``module`` 显式 i18n 键。
        module_params: 可选的 ``module`` i18n 参数。
        content_key: 可选的 ``content`` 显式 i18n 键。
        content_params: 可选的 ``content`` i18n 参数。
        actor_snapshot: 可选的预构建操作者快照字典。

    Raises:
        TypeError: ``ip`` 既不是字符串也不是请求对象时抛出。
    """
    user = _resolve_user(user)
    request = _resolve_request(ip)
    if isinstance(ip, str):
        request_context = _request_context()
    elif request is not None:
        request_context = _request_context(request)
        ip = getClientIp(ip)
    else:
        raise TypeError(f'不支持的数据格式：{type(ip)}')

    module, module_key, module_params = _coerce_i18n(module, module_key, module_params, "module")
    content, content_key, content_params = _coerce_i18n(content, content_key, content_params, "content")
    from src.apps.audit.services.events import create_audit_row
    create_audit_row("access",
        user=user,
        ip=ip,
        module=module,
        module_key=module_key,
        module_params=module_params,
        content=content,
        content_key=content_key,
        content_params=content_params,
        actor_snapshot=_snapshot(user, build_actor_snapshot, actor_snapshot),
        user_agent=request_context["user_agent"],
        request_id=request_context["request_id"],
    )


# 已废弃：请改用 AuditPublisher.write_system_log()。
# 迁移完成前仅保留用于向后兼容。
def write_system_log(
        level: int,
        module: str | dict,
        content: str | dict,
        *,
        request: HttpRequest | DRFRequest | None = None,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
):
    """发出废弃告警后转调 ``_impl_write_system_log``。

    Args:
        level: 数字日志严重等级。
        module: 模块名称或 i18n 描述字典。
        content: 日志消息内容或 i18n 描述字典。
        request: 可选的用于追踪元数据的 HTTP 请求对象。
        module_key: 可选的 ``module`` 显式 i18n 键。
        module_params: 可选的 ``module`` i18n 参数。
        content_key: 可选的 ``content`` 显式 i18n 键。
        content_params: 可选的 ``content`` i18n 参数。
    """
    warnings.warn(_DEPRECATION_MSG.format(name="write_system_log"), DeprecationWarning, stacklevel=2)
    _impl_write_system_log(
        level, module, content,
        request=request,
        module_key=module_key, module_params=module_params,
        content_key=content_key, content_params=content_params,
    )


@Log.catch
def _impl_write_system_log(
        level: int,
        module: str | dict,
        content: str | dict,
        *,
        request: HttpRequest | DRFRequest | None = None,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
):
    """持久化一条系统日志记录。

    Args:
        level: 数字日志严重等级。
        module: 模块名称或 i18n 描述字典。
        content: 日志消息内容或 i18n 描述字典。
        request: 可选的用于追踪元数据的 HTTP 请求对象。
        module_key: 可选的 ``module`` 显式 i18n 键。
        module_params: 可选的 ``module`` i18n 参数。
        content_key: 可选的 ``content`` 显式 i18n 键。
        content_params: 可选的 ``content`` i18n 参数。
    """
    request_context = _request_context(request)
    module, module_key, module_params = _coerce_i18n(module, module_key, module_params, "module")
    content, content_key, content_params = _coerce_i18n(content, content_key, content_params, "content")
    from src.apps.audit.services.events import create_audit_row
    create_audit_row("system",
        level=level,
        module=module,
        module_key=module_key,
        module_params=module_params,
        content=content,
        content_key=content_key,
        content_params=content_params,
        request_id=request_context["request_id"],
    )


# 已废弃：请改用 AuditPublisher.write_audit()。
# 迁移完成前仅保留用于向后兼容。
def write_audit(
        user: int | User,
        action: str | dict,
        module: str | dict,
        content: str | dict,
        *,
        request: HttpRequest | DRFRequest | None = None,
        action_key: str = "",
        action_params: dict | None = None,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
        actor_snapshot: dict | None = None,
        node=None,
        node_snapshot: dict | None = None,
        group=None,
        group_snapshot: dict | None = None,
        plugin=None,
        plugin_snapshot: dict | None = None,
):
    """发出废弃告警后转调 ``_impl_write_audit``。

    Args:
        user: 操作用户 ID 或 ``User`` 实例。
        action: 动作标签或 i18n 描述字典。
        module: 模块标签或 i18n 描述字典。
        content: 操作详情文本或 i18n 描述字典。
        request: 可选的用于提取客户端与追踪元数据的 HTTP 请求对象。
        action_key: 可选的 ``action`` 显式 i18n 键。
        action_params: 可选的 ``action`` i18n 参数。
        module_key: 可选的 ``module`` 显式 i18n 键。
        module_params: 可选的 ``module`` i18n 参数。
        content_key: 可选的 ``content`` 显式 i18n 键。
        content_params: 可选的 ``content`` i18n 参数。
        actor_snapshot: 可选的预构建操作者快照字典。
        node: 可选的用于构建 ``node_snapshot`` 的目标节点对象。
        node_snapshot: 可选的预构建节点快照字典。
        group: 可选的用于构建 ``group_snapshot`` 的目标节点组对象。
        group_snapshot: 可选的预构建节点组快照字典。
        plugin: 可选的用于构建 ``plugin_snapshot`` 的目标插件对象。
        plugin_snapshot: 可选的预构建插件快照字典。
    """
    warnings.warn(_DEPRECATION_MSG.format(name="write_audit"), DeprecationWarning, stacklevel=2)
    _impl_write_audit(
        user, action, module, content,
        request=request,
        action_key=action_key, action_params=action_params,
        module_key=module_key, module_params=module_params,
        content_key=content_key, content_params=content_params,
        actor_snapshot=actor_snapshot,
        node=node, node_snapshot=node_snapshot,
        group=group, group_snapshot=group_snapshot,
        plugin=plugin, plugin_snapshot=plugin_snapshot,
    )


@Log.catch
def _impl_write_audit(
        user: int | User,
        action: str | dict,
        module: str | dict,
        content: str | dict,
        *,
        request: HttpRequest | DRFRequest | None = None,
        action_key: str = "",
        action_params: dict | None = None,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
        actor_snapshot: dict | None = None,
        node=None,
        node_snapshot: dict | None = None,
        group=None,
        group_snapshot: dict | None = None,
        plugin=None,
        plugin_snapshot: dict | None = None,
):
    """持久化一条带可选目标快照的操作审计日志记录。

    Args:
        user: 操作用户 ID 或 ``User`` 实例。
        action: 动作标签或 i18n 描述字典。
        module: 模块标签或 i18n 描述字典。
        content: 操作详情文本或 i18n 描述字典。
        request: 可选的用于提取客户端与追踪元数据的 HTTP 请求对象。
        action_key: 可选的 ``action`` 显式 i18n 键。
        action_params: 可选的 ``action`` i18n 参数。
        module_key: 可选的 ``module`` 显式 i18n 键。
        module_params: 可选的 ``module`` i18n 参数。
        content_key: 可选的 ``content`` 显式 i18n 键。
        content_params: 可选的 ``content`` i18n 参数。
        actor_snapshot: 可选的预构建操作者快照字典。
        node: 可选的用于构建 ``node_snapshot`` 的目标节点对象。
        node_snapshot: 可选的预构建节点快照字典。
        group: 可选的用于构建 ``group_snapshot`` 的目标节点组对象。
        group_snapshot: 可选的预构建节点组快照字典。
        plugin: 可选的用于构建 ``plugin_snapshot`` 的目标插件对象。
        plugin_snapshot: 可选的预构建插件快照字典。
    """
    user = _resolve_user(user)
    request_context = _request_context(request)
    action, action_key, action_params = _coerce_i18n(action, action_key, action_params, "action")
    module, module_key, module_params = _coerce_i18n(module, module_key, module_params, "module")
    content, content_key, content_params = _coerce_i18n(content, content_key, content_params, "content")
    from src.apps.audit.services.events import create_audit_row
    create_audit_row("operation",
        user=user,
        action=action,
        action_key=action_key,
        action_params=action_params,
        module=module,
        module_key=module_key,
        module_params=module_params,
        content=content,
        content_key=content_key,
        content_params=content_params,
        actor_snapshot=_snapshot(user, build_actor_snapshot, actor_snapshot),
        node_snapshot=_snapshot(node, build_node_snapshot, node_snapshot),
        group_snapshot=_snapshot(group, build_group_snapshot, group_snapshot),
        plugin_snapshot=_snapshot(plugin, build_plugin_snapshot, plugin_snapshot),
        ip=request_context["ip"],
        user_agent=request_context["user_agent"],
        request_id=request_context["request_id"],
    )


# 已废弃：请改用 AuditPublisher.write_file_change_log()。
# 迁移完成前仅保留用于向后兼容。
def write_file_change_log(
        user: int | User,
        action: str | dict,
        filepath: str,
        *,
        request: HttpRequest | DRFRequest | None = None,
        action_key: str = "",
        action_params: dict | None = None,
        actor_snapshot: dict | None = None,
):
    """发出废弃告警后转调 ``_impl_write_file_change_log``。

    Args:
        user: 操作用户 ID 或 ``User`` 实例。
        action: 文件操作标签或 i18n 描述字典。
        filepath: 受该操作影响的目标文件路径。
        request: 可选的用于提取客户端与追踪元数据的 HTTP 请求对象。
        action_key: 可选的 ``action`` 显式 i18n 键。
        action_params: 可选的 ``action`` i18n 参数。
        actor_snapshot: 可选的预构建操作者快照字典。
    """
    warnings.warn(_DEPRECATION_MSG.format(name="write_file_change_log"), DeprecationWarning, stacklevel=2)
    _impl_write_file_change_log(
        user, action, filepath,
        request=request,
        action_key=action_key, action_params=action_params,
        actor_snapshot=actor_snapshot,
    )


@Log.catch
def _impl_write_file_change_log(
        user: int | User,
        action: str | dict,
        filepath: str,
        *,
        request: HttpRequest | DRFRequest | None = None,
        action_key: str = "",
        action_params: dict | None = None,
        actor_snapshot: dict | None = None,
):
    """持久化一条文件变更审计记录。

    Args:
        user: 操作用户 ID 或 ``User`` 实例。
        action: 文件操作标签或 i18n 描述字典。
        filepath: 受该操作影响的目标文件路径。
        request: 可选的用于提取客户端与追踪元数据的 HTTP 请求对象。
        action_key: 可选的 ``action`` 显式 i18n 键。
        action_params: 可选的 ``action`` i18n 参数。
        actor_snapshot: 可选的预构建操作者快照字典。
    """
    user = _resolve_user(user)
    request_context = _request_context(request)
    action, action_key, action_params = _coerce_i18n(action, action_key, action_params, "action")
    from src.apps.audit.services.events import create_audit_row
    create_audit_row("file",
        user=user,
        action=action,
        action_key=action_key,
        action_params=action_params,
        filepath=filepath,
        actor_snapshot=_snapshot(user, build_actor_snapshot, actor_snapshot),
        ip=request_context["ip"],
        user_agent=request_context["user_agent"],
        request_id=request_context["request_id"],
    )


# 已废弃：请改用 AuditPublisher.write_user_session_log()。
# 迁移完成前仅保留用于向后兼容。
def write_user_session_log(user_id: int, action: int, ip: str | HttpRequest | DRFRequest):
    """发出废弃告警后转调 ``_impl_write_user_session_log``。

    Args:
        user_id: 用户主键 ID。
        action: 数字会话事件码。
        ip: 客户端 IP 地址字符串或 HTTP 请求对象。
    """
    warnings.warn(_DEPRECATION_MSG.format(name="write_user_session_log"), DeprecationWarning, stacklevel=2)
    _impl_write_user_session_log(user_id, action, ip)


@Log.catch
def _impl_write_user_session_log(user_id: int, action: int, ip: str | HttpRequest | DRFRequest):
    """持久化一条用户会话审计记录。

    Args:
        user_id: 用户主键 ID。
        action: 数字会话事件码。
        ip: 客户端 IP 地址字符串或 HTTP 请求对象。
    """
    request = _resolve_request(ip)
    request_context = _request_context(request)
    if request is not None:
        ip = getClientIp(request)
    user = get_user_by_id(user_id)
    from src.apps.audit.services.events import create_audit_row
    create_audit_row("user",
        user=user,
        action=action,
        ip=ip,
        actor_snapshot=build_actor_snapshot(user),
        user_agent=request_context["user_agent"],
        request_id=request_context["request_id"],
    )


# 已废弃：请改用 AuditPublisher.write_node_session_log()。
# 迁移完成前仅保留用于向后兼容。
def write_node_session_log(node_uuid, action: int, ip: str | HttpRequest | DRFRequest):
    """发出废弃告警后转调 ``_impl_write_node_session_log``。

    Args:
        node_uuid: 节点 UUID。
        action: 数字会话事件码。
        ip: 客户端 IP 地址字符串或 HTTP 请求对象。
    """
    warnings.warn(_DEPRECATION_MSG.format(name="write_node_session_log"), DeprecationWarning, stacklevel=2)
    return _impl_write_node_session_log(node_uuid, action, ip)


@Log.catch
def _impl_write_node_session_log(node_uuid, action: int, ip: str | HttpRequest | DRFRequest):
    """在节点存在时持久化一条节点会话审计记录。

    Args:
        node_uuid: 节点 UUID。
        action: 数字会话事件码。
        ip: 客户端 IP 地址字符串或 HTTP 请求对象。
    """
    request = _resolve_request(ip)
    request_context = _request_context(request)
    if request is not None:
        ip = getClientIp(request)
    from src.apps.node_manager.models import Node
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        Log.warning(f"跳过节点会话审计：节点不存在 uuid={node_uuid}")
        return None
    from src.apps.audit.services.events import create_audit_row
    create_audit_row("node",
        node=node,
        action=action,
        ip=ip,
        actor_snapshot={"principal_type": "node", "node_uuid": str(node.uuid)},
        node_snapshot=build_node_snapshot(node),
        user_agent=request_context["user_agent"],
        request_id=request_context["request_id"],
    )
