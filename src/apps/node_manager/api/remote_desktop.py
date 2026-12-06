import hashlib

import hmac
import ipaddress
import json
import secrets
import socket
import time
import uuid
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, is_node_available_for_user, node_uuid_exists
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.cache_keys import CACHE_PREFIX_REMOTE_DESKTOP_SESSION, CACHE_PREFIX_REMOTE_DESKTOP_TOKEN
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_JSON_PARSE_FAILED, MSG_NODE_NOT_FOUND, MSG_NOT_LOGGED_IN, MSG_PARAMS_INCOMPLETE, MSG_REMOTE_DESKTOP_CLOSED, MSG_REMOTE_DESKTOP_CREATED, MSG_REMOTE_DESKTOP_DISPATCH_FAILED, MSG_REMOTE_DESKTOP_EXPIRED, MSG_REMOTE_DESKTOP_GATEWAY_AUTH_FAILED, MSG_REMOTE_DESKTOP_GATEWAY_MISSING, MSG_REMOTE_DESKTOP_GATEWAY_UNAVAILABLE, MSG_REMOTE_DESKTOP_NODE_OFFLINE, MSG_REMOTE_DESKTOP_PERM_DENIED, MSG_REMOTE_DESKTOP_RELAY_MISSING, MSG_REMOTE_DESKTOP_ROLE_MISMATCH, MSG_REMOTE_DESKTOP_TICKET_CREATED, MSG_REMOTE_DESKTOP_TICKET_INVALID, MSG_REMOTE_DESKTOP_VALID
from src.util.logger import Log
from src.util.permissions import PERM_NODE_REMOTE_DESKTOP
from src.util.requestUtils import get_user_id_from_request
SUPPORTED_PROTOCOLS = {"rdp": 3389, "vnc": 5900}
SESSION_CACHE_PREFIX = CACHE_PREFIX_REMOTE_DESKTOP_SESSION
TOKEN_CACHE_PREFIX = CACHE_PREFIX_REMOTE_DESKTOP_TOKEN
def _remote_desktop_config() -> dict:
    return settings.REMOTE_DESKTOP
def _session_ttl(requested_ttl=None) -> int:
    config = _remote_desktop_config()
    default_ttl = int(config.get("SESSION_TTL") or 600)
    max_ttl = int(config.get("SESSION_MAX_TTL") or 3600)
    try:
        ttl = int(requested_ttl) if requested_ttl is not None else default_ttl
    except (TypeError, ValueError):
        ttl = default_ttl
    return max(60, min(ttl, max_ttl))
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
def _session_key(session_id: str) -> str:
    return f"{SESSION_CACHE_PREFIX}:{session_id}"
def _token_key(token: str) -> str:
    return f"{TOKEN_CACHE_PREFIX}:{_token_hash(token)}"
def _build_gateway_url(gateway_url: str, session_id: str, protocol: str, token: str) -> str | None:
    if not gateway_url:
        return None
    parsed = urlparse(gateway_url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query.update({
        "session_id": session_id,
        "protocol": protocol,
        "token": token,
    })
    return urlunparse(parsed._replace(query=urlencode(query)))
def _build_url(base_url: str, path: str, params: dict | None = None) -> str | None:
    if not base_url:
        return None
    parsed = urlparse(base_url)
    base_path = parsed.path.rstrip("/")
    next_path = path if path.startswith("/") else f"/{path}"
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if params:
        query.update(params)
    return urlunparse(parsed._replace(path=f"{base_path}{next_path}", query=urlencode(query)))
def _is_absolute_url(url: str) -> bool:
    parsed = urlparse(url or "")
    return bool(parsed.scheme and parsed.netloc)
def _http_to_ws_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme == "https":
        return urlunparse(parsed._replace(scheme="wss"))
    if parsed.scheme == "http":
        return urlunparse(parsed._replace(scheme="ws"))
    return url
def _config_url(name: str, fallback: str = "") -> str:
    config = _remote_desktop_config()
    value = config.get(name) or fallback
    if value:
        return value
    gateway_url = config.get("GATEWAY_URL") or ""
    if not gateway_url:
        return ""
    match name:
        case "CLIENT_GATEWAY_URL":
            return _build_url(gateway_url, "/ws") or ""
        case "CLIENT_CONNECT_URL":
            return _build_url(gateway_url, "/connect") or ""
        case "NODE_RELAY_URL":
            return _build_url(gateway_url, "/node") or ""
        case _:
            return gateway_url
def _node_relay_url(request: HttpRequest | None = None, public_base: str = "") -> str:
    configured = _config_url("NODE_RELAY_URL")
    if configured and _is_absolute_url(configured):
        return configured
    path = configured or "/remote-desktop/node"
    if not path.startswith("/"):
        path = f"/{path}"
    if request:
        return _http_to_ws_url(request.build_absolute_uri(path))
    if public_base:
        return _http_to_ws_url(f"{public_base.rstrip('/')}{path}")
    return path
def _load_json(request: HttpRequest) -> dict | None:
    try:
        data = request.validated_data
    except Exception as e:
        Log.error(f"远程桌面请求体解析失败: {e}")
        return None
    if data in (None, ''):
        return {}
    return data if isinstance(data, dict) else None
def _get_request_token(request: HttpRequest, data: dict) -> str:
    auth_header = request.META.get("HTTP_AUTHORIZATION", "")
    if auth_header.startswith("RemoteDesktop "):
        return auth_header.split(" ", 1)[1].strip()
    if auth_header.startswith("Bearer ") and not request.context:
        return auth_header.split(" ", 1)[1].strip()
    return (data.get("token") or request.query_params.get("token") or "").strip()
def _check_gateway_secret(request: HttpRequest, data: dict) -> bool:
    expected = _remote_desktop_config().get("GATEWAY_VERIFY_SECRET")
    if not expected:
        Log.error("远程桌面网关认证密钥未配置，拒绝网关校验请求")
        return False
    actual = request.META.get("HTTP_X_REMOTE_DESKTOP_SECRET") or data.get("gateway_secret") or ""
    return hmac.compare_digest(str(expected), str(actual))
_BLOCKED_HOSTS = {
    "169.254.169.254", "fd00:ec2::254",
    "metadata.google.internal", "metadata.goog",
}


def _is_blocked_target_host(host: str) -> bool:
    """检查远程桌面目标地址是否为保留/元数据/link-local地址。"""
    if host in _BLOCKED_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(host)
        if addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            return True
        if isinstance(addr, ipaddress.IPv4Address):
            if addr in ipaddress.IPv4Network("169.254.0.0/16"):
                return True
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.ipv4_mapped and _is_blocked_target_host(str(addr.ipv4_mapped)):
                return True
    except ValueError:
        try:
            addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            # Panel 解析失败时不能假定节点侧解析也安全；节点所在网络可能
            # 对同一名称得到元数据或 link-local 地址。
            return True
        for item in addresses:
            sockaddr = item[4] if len(item) > 4 else ()
            resolved = sockaddr[0] if sockaddr else ""
            if resolved and _is_blocked_target_host(str(resolved)):
                return True
    return False


def _resolve_remote_desktop_target(host: str) -> str | None:
    """解析一次远程桌面目标，并把发送给节点的地址固定为该结果。

    远程桌面允许节点访问其内网，因此不能复用"仅公网" SSRF 策略；但
    loopback、link-local、保留/多播地址仍必须拒绝，且不能让节点再次解析
    攻击者控制的 DNS 名称。
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return None
        selected: list[str] = []
        for item in addresses:
            sockaddr = item[4] if len(item) > 4 else ()
            value = str(sockaddr[0]) if sockaddr else ''
            if not value or _is_blocked_target_host(value):
                return None
            if value not in selected:
                selected.append(value)
        return selected[0] if selected else None
    return None if _is_blocked_target_host(str(address)) else str(address)


def _validate_target_info(protocol: str, data: dict) -> tuple[str | None, int | None, str | None]:
    protocol = (protocol or "").lower()
    if protocol not in SUPPORTED_PROTOCOLS:
        return None, None, "远程桌面协议仅支持RDP或VNC"
    host = str(data.get("host") or data.get("target_host") or "127.0.0.1").strip()
    if not host or len(host) > 255 or any(ch.isspace() for ch in host) or "/" in host or "\\" in host:
        return None, None, "远程桌面目标地址格式不正确"
    resolved_host = _resolve_remote_desktop_target(host)
    if not resolved_host:
        return None, None, "远程桌面目标地址不允许访问保留或元数据地址"
    port = data["port"] or data.get("target_port") or SUPPORTED_PROTOCOLS[protocol]
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None, None, "远程桌面端口格式不正确"
    if port < 1 or port > 65535:
        return None, None, "远程桌面端口范围不正确"
    return resolved_host, port, None
def _validate_target(protocol: str, data: dict) -> tuple[str | None, int | None, HttpResponse | None]:
    host, port, msg = _validate_target_info(protocol, data)
    if msg:
        key_by_msg = {
            "远程桌面协议仅支持RDP或VNC": "api.node.remoteDesktopProtocolUnsupported",
            "远程桌面目标地址格式不正确": "api.node.remoteDesktopTargetInvalid",
            "远程桌面端口格式不正确": "api.node.remoteDesktopPortInvalid",
            "远程桌面端口范围不正确": "api.node.remoteDesktopPortInvalid",
        }
        return None, None, api_fail(message=i18n_text(key_by_msg.get(msg, "api.common.requestInvalid"), fallback=msg))
    return host, port, None
def _get_user_node(request: HttpRequest, node_uuid: str) -> tuple[Node | None, HttpResponse | None]:
    """解析目标节点并按节点级 ``node.remote_desktop`` 动作权限裁决。"""
    if not node_uuid or not node_uuid_exists(node_uuid):
        return None, api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"))
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return None, api_error(message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"), code="TOKEN_MISSING", http_status=403)
    node = get_node_by_uuid(node_uuid)
    if not is_node_available_for_user(user, node, permission_code=PERM_NODE_REMOTE_DESKTOP):
        return None, api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_PERM_DENIED, fallback="当前无远程桌面权限"), code="PERMISSION_DENIED", http_status=403)
    return node, None
def _get_request_user(request: HttpRequest):
    user_id = get_user_id_from_request(request)
    return get_user_by_id(user_id) if user_id else None
def _is_node_online(node: Node) -> bool:
    base_info = Node_BaseInfo.objects.filter(node=node).first()
    return bool(base_info and base_info.online)
def _remaining_timeout(session: dict) -> int:
    return max(1, int(session.get("expires_at", 0) - time.time()))
def _cache_session(session: dict, client_token: str, node_token: str, ttl: int):
    cache.set(_session_key(session["session_id"]), session, timeout=ttl)
    cache.set(_token_key(client_token), {"session_id": session["session_id"], "role": "client"}, timeout=ttl)
    cache.set(_token_key(node_token), {"session_id": session["session_id"], "role": "node"}, timeout=ttl)
def _delete_session(session: dict):
    cache.delete(_session_key(session["session_id"]))
    client_hash = session.get("client_token_hash")
    node_hash = session.get("node_token_hash")
    if client_hash:
        cache.delete(f"{TOKEN_CACHE_PREFIX}:{client_hash}")
    if node_hash:
        cache.delete(f"{TOKEN_CACHE_PREFIX}:{node_hash}")
def _public_session(session: dict, role: str | None = None) -> dict:
    data = {
        "session_id": session.get("session_id"),
        "protocol": session.get("protocol"),
        "node_uuid": session.get("node_uuid"),
        "node_name": session.get("node_name"),
        "user_id": session.get("user_id"),
        "username": session.get("username"),
        "target_host": session.get("target_host"),
        "target_port": session.get("target_port"),
        "gateway_url": session.get("gateway_url"),
        "relay_url": session.get("relay_url"),
        "client_gateway_url": session.get("client_gateway_url"),
        "client_connect_url": session.get("client_connect_url"),
        "node_relay_url": session.get("node_relay_url"),
        "verify_url": session.get("verify_url"),
        "created_at": session.get("created_at"),
        "expires_at": session.get("expires_at"),
    }
    if role:
        data["role"] = role
    return data
def _send_to_node(message: NodeChannelMessage) -> bool:
    try:
        default_node_command_bus.send_channel_message_sync(message)
        return True
    except Exception as e:
        Log.error(f"远程桌面会话下发失败: {e}")
        return False


def _send_to_control(message: NodeChannelMessage) -> bool:
    try:
        default_node_command_bus.send_control_message_sync(message)
        return True
    except Exception as e:
        Log.error(f"远程桌面控制端通知失败: {e}")
        return False
def create_session(request: HttpRequest, node_uuid: str) -> HttpResponse:
    """
    创建远程桌面短期授权会话。
    Django仅生成和校验票据，RDP/VNC流量必须由外部网关转发。
    """
    node, error = _get_user_node(request, node_uuid)
    if error:
        return error
    if not _is_node_online(node):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_NODE_OFFLINE, fallback="节点未在线，无法创建远程桌面会话"))
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    protocol = str(req_json.get("protocol") or "").lower()
    target_host, target_port, error = _validate_target(protocol, req_json)
    if error:
        return error
    config = _remote_desktop_config()
    gateway_url = config.get("GATEWAY_URL") or ""
    if not gateway_url:
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_GATEWAY_MISSING, fallback="远程桌面外部网关未配置"))
    if not config.get("GATEWAY_VERIFY_SECRET"):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_GATEWAY_AUTH_FAILED, fallback="远程桌面网关认证密钥未配置"), http_status=500)
    relay_url = _config_url("RELAY_URL", gateway_url)
    client_gateway_url = _config_url("CLIENT_GATEWAY_URL")
    client_connect_url = _config_url("CLIENT_CONNECT_URL")
    node_relay_url = _node_relay_url(request)
    if not _is_absolute_url(node_relay_url):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_RELAY_MISSING, fallback="远程桌面节点中继地址未配置"))
    ttl = _session_ttl(req_json.get("ttl") or req_json.get("expires_in"))
    now = int(time.time())
    session_id = str(uuid.uuid4())
    client_token = secrets.token_urlsafe(32)
    node_token = secrets.token_urlsafe(32)
    verify_url = request.build_absolute_uri("/api/nodes/remote-desktop/sessions/verify")
    user = _get_request_user(request)
    session = {
        "session_id": session_id,
        "protocol": protocol,
        "node_uuid": str(node.uuid),
        "node_name": node.name,
        "user_id": user.id if user else None,
        "username": user.userName if user else "",
        "target_host": target_host,
        "target_port": target_port,
        "gateway_url": gateway_url,
        "relay_url": relay_url,
        "client_gateway_url": client_gateway_url,
        "client_connect_url": client_connect_url,
        "node_relay_url": node_relay_url,
        "verify_url": verify_url,
        "client_token_hash": _token_hash(client_token),
        "node_token_hash": _token_hash(node_token),
        "created_at": now,
        "expires_at": now + ttl,
    }
    _cache_session(session, client_token, node_token, ttl)
    node_payload = {
        **_public_session(session, role="node"),
        "token": node_token,
        "expires_in": ttl,
    }
    if not _send_to_node(NodeChannelMessage(
        node_uuid=str(node.uuid),
        event_type="remote_desktop_prepare",
        payload=node_payload,
        request_id=session_id,
    )):
        _delete_session(session)
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_DISPATCH_FAILED, fallback="远程桌面会话下发失败"))
    _send_to_control(NodeChannelMessage(
        node_uuid=str(node.uuid),
        event_type="remote_desktop_session_created",
        payload=_public_session(session),
        request_id=session_id,
    ))
    default_audit_publisher.write_audit(
        user.id if user else get_user_id_from_request(request),
        "创建远程桌面会话",
        "节点远程桌面",
        f"节点: {node.name}({node.uuid}) 协议: {protocol.upper()} 目标: {target_host}:{target_port}",
    )
    return api_success(
        data={
            **_public_session(session, role="client"),
            "token": client_token,
            "token_type": "remote_desktop",
            "expires_in": ttl,
            "connect_url": _build_gateway_url(client_gateway_url, session_id, protocol, client_token),
        },
        message=i18n_text(MSG_REMOTE_DESKTOP_CREATED, fallback="远程桌面会话创建成功")
    )
def verify_session(request: HttpRequest) -> HttpResponse:
    """
    外部远程桌面网关调用此接口校验会话票据。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    expected_role = req_json["role"]
    if not _check_gateway_secret(request, req_json):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_GATEWAY_AUTH_FAILED, fallback="远程桌面网关认证失败"), http_status=403)
    token = _get_request_token(request, req_json)
    if not token:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    token_info = cache.get(_token_key(token))
    if not token_info:
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_EXPIRED, fallback="远程桌面会话不存在或已过期"), http_status=410)
    if expected_role and expected_role != token_info.get("role"):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_ROLE_MISMATCH, fallback="远程桌面会话角色不匹配"), http_status=403)
    session = cache.get(_session_key(token_info["session_id"]))
    if not session:
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_EXPIRED, fallback="远程桌面会话不存在或已过期"), http_status=410)
    if session.get("expires_at", 0) <= time.time():
        _delete_session(session)
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_EXPIRED, fallback="远程桌面会话已过期"), http_status=410)
    session["last_verified_at"] = int(time.time())
    cache.set(_session_key(session["session_id"]), session, timeout=_remaining_timeout(session))
    return api_success(
        data=_public_session(session, role=token_info.get("role")),
        message=i18n_text(MSG_REMOTE_DESKTOP_VALID, fallback="远程桌面会话有效")
    )
def create_connect_ticket(request: HttpRequest, node_uuid: str, session_id: str) -> HttpResponse:
    """
    控制端向外部远程桌面网关换取一次性Guacamole连接票据。
    Django仅校验用户权限和转发会话票据，不承载桌面流量。
    """
    node, error = _get_user_node(request, node_uuid)
    if error:
        return error
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    session = cache.get(_session_key(session_id))
    if not session or session.get("node_uuid") != str(node.uuid):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_EXPIRED, fallback="远程桌面会话不存在或已过期"), http_status=410)
    if session.get("expires_at", 0) <= time.time():
        _delete_session(session)
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_EXPIRED, fallback="远程桌面会话已过期"), http_status=410)
    client_connect_url = session.get("client_connect_url") or _config_url("CLIENT_CONNECT_URL")
    if not client_connect_url:
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_GATEWAY_MISSING, fallback="远程桌面外部网关未配置"))
    token = req_json["token"]
    if not token or _token_hash(str(token)) != session.get("client_token_hash"):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_TICKET_INVALID, fallback="远程桌面会话票据无效"), http_status=403)
    payload = {
        "token": token,
        "width": req_json.get("width"),
        "height": req_json.get("height"),
        "dpi": req_json.get("dpi"),
        "username": req_json.get("username"),
        "password": req_json.get("password"),
        "domain": req_json.get("domain"),
        "security": req_json.get("security"),
    }
    try:
        from urllib.request import Request, urlopen
        gateway_request = Request(
            client_connect_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(gateway_request, timeout=20) as response:
            response_body = response.read().decode("utf-8")
            gateway_payload = json.loads(response_body)
    except Exception as e:
        Log.error(f"远程桌面连接票据创建失败: {e}")
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_GATEWAY_UNAVAILABLE, fallback="远程桌面外部网关不可用"), http_status=504)
    if gateway_payload.get("status") != 1:
        gateway_message = gateway_payload.get("message") if isinstance(gateway_payload.get("message"), dict) else {}
        return api_fail(
            message=i18n_text(
                gateway_message.get("key") or gateway_payload.get("msgKey") or "api.node.remoteDesktopTicketFailed",
                fallback=gateway_payload.get("msg") or "远程桌面连接票据创建失败"
            ),
            http_status=409
        )
    data = gateway_payload.get("data") or {}
    return api_success(
        data={
            **data,
            "gateway_url": session.get("client_gateway_url") or _config_url("CLIENT_GATEWAY_URL"),
            "session_id": session_id,
        },
        message=i18n_text(MSG_REMOTE_DESKTOP_TICKET_CREATED, fallback="远程桌面连接票据创建成功")
    )
def close_session(request: HttpRequest, node_uuid: str, session_id: str) -> HttpResponse:
    node, error = _get_user_node(request, node_uuid)
    if error:
        return error
    session = cache.get(_session_key(session_id))
    if not session or session.get("node_uuid") != str(node.uuid):
        return api_fail(message=i18n_text(MSG_REMOTE_DESKTOP_EXPIRED, fallback="远程桌面会话不存在或已过期"))
    _delete_session(session)
    _send_to_node(NodeChannelMessage(
        node_uuid=str(node.uuid),
        event_type="remote_desktop_close",
        payload={
            "session_id": session_id,
            "protocol": session.get("protocol"),
            "reason": "user_close",
        },
        request_id=session_id,
    ))
    _send_to_control(NodeChannelMessage(
        node_uuid=str(node.uuid),
        event_type="remote_desktop_closed",
        payload={
            "session_id": session_id,
            "reason": "user_close",
        },
        request_id=session_id,
    ))
    default_audit_publisher.write_audit(
        get_user_id_from_request(request),
        "关闭远程桌面会话",
        "节点远程桌面",
        f"节点: {node.name}({node.uuid}) 会话: {session_id}",
    )
    return api_success(message=i18n_text(MSG_REMOTE_DESKTOP_CLOSED, fallback="远程桌面会话已关闭"))
