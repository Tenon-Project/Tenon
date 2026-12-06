from __future__ import annotations

import secrets
import time
import uuid

from asgiref.sync import sync_to_async

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.node_manager.api.remote_desktop import (
    _build_gateway_url,
    _cache_session,
    _delete_session,
    _is_node_online,
    _node_relay_url,
    _public_session,
    _remote_desktop_config,
    _session_ttl,
    _token_hash,
    _validate_target_info,
)
from src.apps.node_manager.protocol import REMOTE_DESKTOP_ERROR, REMOTE_DESKTOP_READY
from src.apps.setting.entity.Config import config
from src.util.logger import Log


async def remote_desktop_session_created(consumer, event):
    await consumer.send_action("remote_desktop:session_created", event.get("payload") or {})


async def remote_desktop_ready(consumer, event):
    await consumer.send_action(REMOTE_DESKTOP_READY, event.get("payload") or {})


async def remote_desktop_error(consumer, event):
    await consumer.send_action(REMOTE_DESKTOP_ERROR, event.get("payload") or {})


async def remote_desktop_closed(consumer, event):
    await consumer.send_action("remote_desktop:closed", event.get("payload") or {})


async def create_remote_desktop_session(consumer, payload):
    async def send_remote_desktop_error(msg: str, msg_key: str | None = None):
        await consumer.send_action(REMOTE_DESKTOP_ERROR, {
            "request_id": (payload or {}).get("request_id"),
            "ok": False,
            "message": {"key": msg_key} if msg_key else msg,
            "code": "ERROR",
        })

    if not await consumer.has_permission("node.remote_desktop"):
        return await send_remote_desktop_error("当前无远程桌面权限", "api.node.remoteDesktopPermissionDenied")
    node = consumer._node_control__node
    if not await sync_to_async(_is_node_online)(node):
        return await send_remote_desktop_error("节点未在线，无法创建远程桌面会话", "api.node.remoteDesktopNodeOffline")

    protocol = str((payload or {}).get("protocol") or "").lower()
    target_host, target_port, error_msg = _validate_target_info(protocol, payload or {})
    if error_msg:
        return await send_remote_desktop_error(error_msg)

    rd_config = _remote_desktop_config()
    gateway_url = rd_config.get("GATEWAY_URL") or ""
    if not gateway_url:
        return await send_remote_desktop_error("远程桌面外部网关未配置", "api.node.remoteDesktopGatewayMissing")
    if not rd_config.get("GATEWAY_VERIFY_SECRET"):
        return await send_remote_desktop_error("远程桌面网关认证密钥未配置", "api.node.remoteDesktopGatewayAuthFailed")
    relay_url = rd_config.get("RELAY_URL") or gateway_url
    client_gateway_url = rd_config.get("CLIENT_GATEWAY_URL") or f"{gateway_url.rstrip('/')}/ws"
    client_connect_url = rd_config.get("CLIENT_CONNECT_URL") or f"{gateway_url.rstrip('/')}/connect"
    base_url = config().base.website_url.unwrap() or ""
    node_relay_url = _node_relay_url(public_base=base_url)
    if not node_relay_url.startswith("ws://") and not node_relay_url.startswith("wss://"):
        return await send_remote_desktop_error("远程桌面节点中继地址未配置", "api.node.remoteDesktopRelayMissing")

    ttl = _session_ttl((payload or {}).get("ttl") or (payload or {}).get("expires_in"))
    now = int(time.time())
    session_id = str(uuid.uuid4())
    client_token = secrets.token_urlsafe(32)
    node_token = secrets.token_urlsafe(32)
    verify_path = "/api/nodes/remote-desktop/sessions/verify"
    verify_url = f"{base_url.rstrip('/')}{verify_path}" if base_url else verify_path
    session = {
        "session_id": session_id,
        "protocol": protocol,
        "node_uuid": str(node.uuid),
        "node_name": node.name,
        "user_id": consumer._node_control__user.id,
        "username": consumer._node_control__user.userName,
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
    await sync_to_async(_cache_session)(session, client_token, node_token, ttl)
    node_payload = {
        **_public_session(session, role="node"),
        "token": node_token,
        "expires_in": ttl,
    }
    try:
        await consumer.send_to_node("remote_desktop_prepare", payload=node_payload)
    except Exception as exc:
        Log.error(f"远程桌面会话下发失败: {exc}")
        await sync_to_async(_delete_session)(session)
        return await send_remote_desktop_error("远程桌面会话下发失败", "api.node.remoteDesktopDispatchFailed")
    await sync_to_async(default_audit_publisher.write_audit)(
        consumer._node_control__user.id,
        "创建远程桌面会话",
        "节点远程桌面",
        f"节点: {node.name}({node.uuid}) 协议: {protocol.upper()} 目标: {target_host}:{target_port}",
    )
    await consumer.send_action("remote_desktop:session_created", {
        **_public_session(session, role="client"),
        "token": client_token,
        "token_type": "remote_desktop",
        "expires_in": ttl,
        "connect_url": _build_gateway_url(client_gateway_url, session_id, protocol, client_token),
    })
