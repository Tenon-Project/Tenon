"""浏览器短期一次性 WebSocket 票据签发端点（对接 Go Gateway）。"""
from __future__ import annotations

import json
import os
import secrets
import time

from django.apps import apps
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.core.validation.network_rules import SSRFBlockedError, resolve_outbound_host
from src.apps.node_manager.services.terminal_credentials import (
    TerminalCredentialError,
    terminal_credential_service,
)
from src.apps.node_manager.utils.nodeUtil import (
    get_node_by_uuid,
    get_node_token_secret,
    is_node_available_for_user,
    node_uuid_exists,
)
from src.apps.user_manager.models import User
from src.util.Request import getClientIp
from src.util.cache_keys import CACHE_PREFIX_WS_BROWSER_TICKET, CACHE_TTL_WS_BROWSER_TICKET
from src.util.logger import Log
from src.util.messages import (
    MSG_NODE_NOT_FOUND,
    MSG_NODE_PERMISSION_DENIED,
    MSG_NOT_LOGGED_IN,
)
from src.util.permissions import PERM_TERMINAL, PERM_TERMINAL_PIVOT
from src.util.redis_client import get_redis_client
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text

_LOCAL_SSH_HOSTS = frozenset({"", "127.0.0.1", "localhost", "::1"})
_DEFAULT_TERMINAL_COLS = 80
_DEFAULT_TERMINAL_ROWS = 24


def _gateway_ws_base_url() -> str:
    return str(
        os.getenv("TENON_GATEWAY_WS_BASE_URL")
        or os.getenv("GATEWAY_WS_URL")
        or ""
    ).strip().rstrip("/")


def _build_ws_url(node_uuid: str, kind: str, ticket: str) -> str:
    base = _gateway_ws_base_url()
    path = f"/ws/node/{kind}/{node_uuid}/?ticket={ticket}"
    return f"{base}{path}" if base else path


def _parse_bool_setting(raw_value: object, default: bool) -> bool:
    if isinstance(raw_value, bool):
        return raw_value
    normalized = str(raw_value or "").strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _load_terminal_command_policy() -> dict[str, object]:
    get_config = apps.get_app_config("setting").get_config
    audit_cfg = get_config().terminal_audit
    policy: dict[str, object] = {
        "enable": bool(audit_cfg.enable),
        "disable_tab_key": bool(audit_cfg.disable_tab_key),
        "warn_command_list": str(audit_cfg.warn_command_list or ""),
        "danger_command_list": str(audit_cfg.danger_command_list or ""),
        "danger_command_mode": str(audit_cfg.danger_command_mode or "off"),
        "disable_command_list": str(audit_cfg.disable_command_list or ""),
    }
    try:
        from src.apps.setting.models import Settings

        rows = Settings.objects.filter(key__startswith="terminal_audit.").values_list("key", "value")
        for key, value in rows:
            field = key.split(".", 1)[1]
            if field in {"enable", "disable_tab_key"}:
                policy[field] = _parse_bool_setting(value, bool(policy[field]))
            elif field in {"warn_command_list", "danger_command_list", "danger_command_mode", "disable_command_list"}:
                policy[field] = str(value or "")
    except Exception:
        pass
    return policy


def _store_ws_ticket(ticket: str, payload: dict[str, object]) -> None:
    key = f"{CACHE_PREFIX_WS_BROWSER_TICKET}{ticket}"
    serialized = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    try:
        client = get_redis_client(key=key, write=True)
        client.set(key, serialized, ex=CACHE_TTL_WS_BROWSER_TICKET)
    except ImproperlyConfigured:
        # 单元测试使用 LocMemCache 时回退 cache.set
        cache.set(key, payload, timeout=CACHE_TTL_WS_BROWSER_TICKET)


def issue_browser_ws_ticket(request: HttpRequest, *, node_uuid: str):
    """签发浏览器直连 Go Gateway 的短期一次性 WS 票据（TTL=30s）。"""
    if getattr(request, "is_node", False):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="节点令牌无权访问此接口"),
            code="PERMISSION_DENIED",
            http_status=403,
        )

    user_id = get_user_id_from_request(request)
    if not user_id:
        return api_fail(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            code="TOKEN_MISSING",
            http_status=401,
        )
    user = User.objects.filter(id=user_id, disable=False).first()
    if user is None:
        return api_fail(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户无效或已禁用"),
            code="NOT_AUTHENTICATED",
            http_status=401,
        )

    if not node_uuid_exists(node_uuid):
        return api_fail(
            message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"),
            code="NODE_NOT_FOUND",
            http_status=404,
        )
    node = get_node_by_uuid(node_uuid)
    if not is_node_available_for_user(user, node):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点"),
            code="PERMISSION_DENIED",
            http_status=403,
        )

    data = dict(getattr(request, "validated_data", None) or {})
    kind = str(data.get("kind") or "").strip()
    if kind not in {"terminal", "live"}:
        return api_fail(message="kind 必须是 terminal 或 live", code="INVALID_KIND", http_status=400)

    normalized_node_uuid = str(node.uuid)
    issued_at = int(time.time())
    ticket_payload: dict[str, object] = {
        "kind": kind,
        "node_uuid": normalized_node_uuid,
        "user_id": int(user.id),
        "username": str(user.userName),
        "client_ip": getClientIp(request) or "",
        "issued_at": issued_at,
        "expires_in": CACHE_TTL_WS_BROWSER_TICKET,
        "expires_at": issued_at + CACHE_TTL_WS_BROWSER_TICKET,
        "allow_pivot": False,
        "disable_command_list": "",
    }

    if kind == "live":
        if not is_node_available_for_user(user, node, permission_code="node.view"):
            return api_fail(
                message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限查看该节点"),
                code="PERMISSION_DENIED",
                http_status=403,
            )
    else:
        if not is_node_available_for_user(user, node, permission_code=PERM_TERMINAL):
            return api_fail(
                message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无终端连接权限"),
                code="PERMISSION_DENIED",
                http_status=403,
            )

        raw_host = str(data.get("host") or "").strip()
        target_port = int(data.get("port") or 22)
        if raw_host not in _LOCAL_SSH_HOSTS:
            if not is_node_available_for_user(user, node, permission_code=PERM_TERMINAL_PIVOT):
                return api_fail(
                    message="当前无权限通过节点 SSH 到任意主机",
                    code="PERMISSION_DENIED",
                    http_status=403,
                )
            try:
                target_host = resolve_outbound_host(raw_host, target_port).address
            except SSRFBlockedError as exc:
                return api_fail(
                    message=f"SSH 目标被安全策略拦截: {exc}",
                    code="SSRF_BLOCKED",
                    http_status=403,
                )
        else:
            target_host = "127.0.0.1"

        try:
            password = terminal_credential_service.password_from_payload(data)
            encrypted_for_node = terminal_credential_service.encrypt_for_node(node, password)
        except TerminalCredentialError as exc:
            return api_fail(
                message=str(exc),
                code="TERMINAL_CREDENTIAL_ERROR",
                http_status=400,
            )

        command_policy = _load_terminal_command_policy()
        ticket_payload["allow_pivot"] = bool(raw_host not in _LOCAL_SSH_HOSTS)
        ticket_payload["disable_command_list"] = str(command_policy["disable_command_list"])
        ticket_payload["node_sign_key"] = get_node_token_secret(node) or ""
        ticket_payload["terminal"] = {
            "host": target_host,
            "port": target_port,
            "username": str(data.get("username") or ""),
            "password_encrypted": encrypted_for_node,
            "cols": int(data.get("cols") or _DEFAULT_TERMINAL_COLS),
            "rows": int(data.get("rows") or _DEFAULT_TERMINAL_ROWS),
            "command_policy": command_policy,
            "is_superuser": bool(authz.is_superuser(user)),
        }

    ticket = secrets.token_urlsafe(32)
    ticket_payload["ticket"] = ticket
    try:
        _store_ws_ticket(ticket, ticket_payload)
    except Exception as exc:
        Log.error(f"[NodeWsTicket] 写入 WS 票据到 Redis 失败: {exc}")
        return api_error(message="票据服务暂不可用", code="CACHE_ERROR", http_status=503)

    return api_success(
        data={
            "ticket": ticket,
            "ws_url": _build_ws_url(normalized_node_uuid, kind, ticket),
            "expires_in": CACHE_TTL_WS_BROWSER_TICKET,
        }
    )


__all__ = ["issue_browser_ws_ticket"]
