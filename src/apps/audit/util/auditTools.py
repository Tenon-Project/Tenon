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
    if isinstance(user, int):
        return get_user_by_id(user)
    if isinstance(user, User):
        return user
    raise TypeError(f'不支持的数据格式：{type(user)}')


def _optional_request_id(request) -> str:
    """读取中间件注入的 request_id；缺失时返回空串。

    ``request_id`` 由 ``RequestContextMiddleware`` 注入，纯 django ``HttpRequest``
    （管理命令、worker、内部任务、测试）没有该属性。审计是旁路，缺这个属性
    不能让它失败——用 try/except 而非 ``getattr``，与本仓其它属性兼容读取
    保持同一写法。
    """
    try:
        return str(request.request_id or "")
    except AttributeError:
        return ""


def _resolve_request(value):
    """把入参识别为请求对象；非请求返回 None。

    除 Django/DRF 请求外，也接受带 ``META`` 映射的等价对象：审计是旁路，
    不应因为调用方（内部任务、测试替身）传了鸭子类型请求就让主流程崩掉。
    """
    if isinstance(value, (HttpRequest, DRFRequest)):
        return value
    try:
        value.META
    except AttributeError:
        return None
    return value


def _request_context(request=None):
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
            # request_id 由 RequestContextMiddleware 注入；纯 django HttpRequest
            # （管理命令、测试、内部调用）没有该属性，直接访问会 AttributeError，
            # 再被 Log.catch 吞掉导致审计静默丢失。
            _optional_request_id(request)
            or request.META.get("HTTP_X_REQUEST_ID")
            or request.META.get("HTTP_X_CORRELATION_ID")
        ),
    }


def _coerce_i18n(value, key: str = "", params: dict | None = None, field: str = ""):
    if isinstance(value, dict):
        next_key = value.get("key") or value.get("i18nKey") or value.get("messageKey") or key
        next_params = value.get("params") or value.get("i18nParams") or params or {}
        text = value.get("text") or value.get("fallback") or value.get("msg") or value.get("value") or ""
        return str(text), next_key or "", next_params
    text = "" if value is None else str(value)
    return text, key or infer_i18n_key(text, field), params or {}


def _snapshot(value, builder, explicit: dict | None = None) -> dict:
    if explicit is not None:
        return explicit
    if value is None:
        return {}
    return builder(value)


# DEPRECATED: Use AuditPublisher.write_access_log() instead.
# 迁移完成后此函数将被移除，保留仅为向后兼容。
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
    """兼容出口：发出废弃告警后转调实现体。"""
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
    """
    :param user: 用户id
    :param ip: 用户IP地址
    :param module: 模块
    :return:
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
    Access_Log.objects.create(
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


# DEPRECATED: Use AuditPublisher.write_system_log() instead.
# 迁移完成后此函数将被移除，保留仅为向后兼容。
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
    """兼容出口：发出废弃告警后转调实现体。"""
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
    """
    :param level: 日志等级
    :param module: 模块
    :param content: 内容
    :return:
    """
    request_context = _request_context(request)
    module, module_key, module_params = _coerce_i18n(module, module_key, module_params, "module")
    content, content_key, content_params = _coerce_i18n(content, content_key, content_params, "content")
    System_Log.objects.create(
        level=level,
        module=module,
        module_key=module_key,
        module_params=module_params,
        content=content,
        content_key=content_key,
        content_params=content_params,
        request_id=request_context["request_id"],
    )


# DEPRECATED: Use AuditPublisher.write_audit() instead.
# 迁移完成后此函数将被移除，保留仅为向后兼容。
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
    """兼容出口：发出废弃告警后转调实现体。"""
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
    """
    :param user: 用户
    :param action: 动作
    :param module: 模块
    :param content: 内容
    """
    user = _resolve_user(user)
    request_context = _request_context(request)
    action, action_key, action_params = _coerce_i18n(action, action_key, action_params, "action")
    module, module_key, module_params = _coerce_i18n(module, module_key, module_params, "module")
    content, content_key, content_params = _coerce_i18n(content, content_key, content_params, "content")
    Audit.objects.create(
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


# DEPRECATED: Use AuditPublisher.write_file_change_log() instead.
# 迁移完成后此函数将被移除，保留仅为向后兼容。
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
    """兼容出口：发出废弃告警后转调实现体。"""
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
    """
    :param user: 用户
    :param action: 动作
    :param filepath: 目标
    """
    user = _resolve_user(user)
    request_context = _request_context(request)
    action, action_key, action_params = _coerce_i18n(action, action_key, action_params, "action")
    FileChange_Log.objects.create(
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


# DEPRECATED: Use AuditPublisher.write_user_session_log() instead.
# 迁移完成后此函数将被移除，保留仅为向后兼容。
def write_user_session_log(user_id: int, action: int, ip: str | HttpRequest | DRFRequest):
    """兼容出口：发出废弃告警后转调实现体。"""
    warnings.warn(_DEPRECATION_MSG.format(name="write_user_session_log"), DeprecationWarning, stacklevel=2)
    _impl_write_user_session_log(user_id, action, ip)


@Log.catch
def _impl_write_user_session_log(user_id: int, action: int, ip: str | HttpRequest | DRFRequest):
    """
    用户会话记录
    :param user_id: 用户ID
    :param action: 动作
    :param ip: IP地址
    """
    request = _resolve_request(ip)
    request_context = _request_context(request)
    if request is not None:
        ip = getClientIp(request)
    user = get_user_by_id(user_id)
    User_Session_Log.objects.create(
        user=user,
        action=action,
        ip=ip,
        actor_snapshot=build_actor_snapshot(user),
        user_agent=request_context["user_agent"],
        request_id=request_context["request_id"],
    )


# DEPRECATED: Use AuditPublisher.write_node_session_log() instead.
# 迁移完成后此函数将被移除，保留仅为向后兼容。
def write_node_session_log(node_uuid, action: int, ip: str | HttpRequest | DRFRequest):
    """兼容出口：发出废弃告警后转调实现体。"""
    warnings.warn(_DEPRECATION_MSG.format(name="write_node_session_log"), DeprecationWarning, stacklevel=2)
    return _impl_write_node_session_log(node_uuid, action, ip)


@Log.catch
def _impl_write_node_session_log(node_uuid, action: int, ip: str | HttpRequest | DRFRequest):
    """
    节点会话记录
    :param node_uuid: 节点
    :param action: 动作
    :param ip: IP地址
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
    Node_Session_Log.objects.create(
        node=node,
        action=action,
        ip=ip,
        actor_snapshot={"principal_type": "node", "node_uuid": str(node.uuid)},
        node_snapshot=build_node_snapshot(node),
        user_agent=request_context["user_agent"],
        request_id=request_context["request_id"],
    )
