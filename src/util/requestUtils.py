"""从请求对象上安全读取身份信息。

``jwt_payload`` / ``principal`` 由认证中间件注入，只有经过中间件链的请求才
带这两个属性；``META`` 则恒存在（Django 请求必有）。这些函数会被视图、
服务和内部任务共同调用——后者传进来的常常是未经认证中间件的裸
``HttpRequest``，所以属性访问必须能容忍缺失，否则会以 ``AttributeError``
把调用方带崩。
"""
from __future__ import annotations

from typing import Any

from src.util.logger import Log


def _optional_attr(target: Any, name: str) -> Any:
    """读取对象上的可选属性；缺失时返回 None。

    用 try/except 而非 ``getattr(obj, name, None)``：与仓内其它属性兼容读取
    保持同一写法；属性缺失与属性求值过程中抛 AttributeError 都按「没有」处理。
    """
    try:
        return getattr(target, name)
    except AttributeError:
        return None


def _bearer_token(request: Any) -> str:
    """取 Authorization 头中的 Bearer token；没有则返回空串。"""
    auth_header = (getattr(request, 'META', None) or {}).get('HTTP_AUTHORIZATION', '')
    if not auth_header.startswith('Bearer '):
        return ''
    return auth_header.split(' ', 1)[1].strip()


def get_user_id_from_request(request) -> int | None:
    """解析请求关联的用户 ID；无法确定时返回 None。"""
    payload = _optional_attr(request, 'jwt_payload')
    if payload is not None:
        return payload.user_id
    principal = _optional_attr(request, 'principal')
    if principal is not None:
        principal_user_id = _optional_attr(principal, 'user_id')
        if principal_user_id is not None:
            return principal_user_id
    token = _bearer_token(request)
    if token:
        try:
            from src.util.jwtUtils import verify_token
            tp = verify_token(token, token_type='access')
            return tp.user_id
        except Exception as exc:
            Log.warning(f"从请求 Authorization 解析用户 ID 失败: {exc}")
    return None


def get_username_from_request(request) -> str | None:
    """解析请求关联的用户名；无法确定时返回 None。"""
    payload = _optional_attr(request, 'jwt_payload')
    if payload is not None:
        return payload.username
    principal = _optional_attr(request, 'principal')
    if principal is not None:
        principal_username = _optional_attr(principal, 'username')
        if principal_username is not None:
            return principal_username
    token = _bearer_token(request)
    if token:
        try:
            from src.util.jwtUtils import verify_token
            tp = verify_token(token, token_type='access')
            return tp.username
        except Exception as exc:
            Log.warning(f"从请求 Authorization 解析用户名失败: {exc}")
    return None


def is_node_request(request) -> bool:
    """判断请求是否来自节点；缺少 payload 时按非节点处理。"""
    payload = _optional_attr(request, 'jwt_payload')
    if payload is None:
        return False
    return bool(_optional_attr(payload, 'is_node'))


def get_node_uuid_from_request(request) -> str | None:
    """解析请求关联的节点 UUID；无法确定时返回 None。"""
    payload = _optional_attr(request, 'jwt_payload')
    if payload is not None:
        return payload.node_uuid
    token = _bearer_token(request)
    if token:
        try:
            from src.util.jwtUtils import verify_token
            tp = verify_token(token, token_type='access')
            return tp.node_uuid
        except Exception as exc:
            Log.warning(f"从请求 Authorization 解析节点 UUID 失败: {exc}")
    return None
