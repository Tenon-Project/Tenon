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
from src.util.permissions import PERM_TERMINAL
from src.util.redis_client import get_redis_client
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text

_DEFAULT_TERMINAL_COLS = 80
_DEFAULT_TERMINAL_ROWS = 24


def _gateway_ws_base_url() -> str:
    """从环境变量读取 Go Gateway 的 WS 基址；未配置时返回空串。"""
    return str(
        os.getenv("TENON_GATEWAY_WS_BASE_URL")
        or os.getenv("GATEWAY_WS_URL")
        or ""
    ).strip().rstrip("/")


def _build_ws_url(node_uuid: str, kind: str, ticket: str) -> str:
    """构造携带一次性票据的节点通道 WS 连接 URL。

    Args:
        node_uuid: 目标节点 UUID。
        kind: 通道类型（terminal / live）。
        ticket: 一次性票据。

    Returns:
        带 ticket 查询参数的 WS URL；未配置基址时返回相对路径。
    """
    base = _gateway_ws_base_url()
    path = f"/ws/node/{kind}/{node_uuid}/?ticket={ticket}"
    return f"{base}{path}" if base else path


def _parse_bool_setting(raw_value: object, default: bool) -> bool:
    """把配置值解析为布尔；无法识别时返回默认值。"""
    if isinstance(raw_value, bool):
        return raw_value
    normalized = str(raw_value or "").strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _load_terminal_command_policy() -> dict[str, object]:
    """读取终端命令策略，并用数据库 Settings 中的覆盖项修正。

    Returns:
        命令策略字典，含启用开关、Tab 键开关与警告/危险/禁用命令列表。
    """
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
    """把票据载荷序列化后写入 Redis，并设置短期 TTL。

    Args:
        ticket: 票据字符串。
        payload: 票据载荷字典。
    """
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

        command_policy = _load_terminal_command_policy()
        ticket_payload["disable_command_list"] = str(command_policy["disable_command_list"])
        ticket_payload["node_sign_key"] = get_node_token_secret(node) or ""
        ticket_payload["terminal"] = {
            "username": str(user.userName),
            "os_user": str(data.get("os_user") or "").strip(),
            "shell": str(data.get("shell") or "").strip(),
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
