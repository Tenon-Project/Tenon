"""插件开发者工具链服务层。

这里放可复用的业务逻辑，API 层只负责权限、serializer、审计和响应。
重型工作（构建、依赖安装、大目录扫描）必须由 worker/有界 executor 承担；
HTTP 入口只创建可恢复的请求结果或返回轻量诊断。
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import re
import traceback
import uuid
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml
from django.core.cache import cache
from django.db import connection, transaction
from django.utils import timezone

from src.apps.plugin.permissions import get_manifest_permission_names, permission_matches
from src.apps.plugin.core.database import normalize_plugin_table_name
from src.apps.plugin.core.definitions import normalize_audit_module
from src.apps.plugin.core.manager import plugin_manager
from src.apps.plugin.models import (
    Plugin,
    PluginBuildArtifact,
    PluginDevTraceSession,
    PluginDevtoolsJob,
    PluginInstallSnapshot,
    PluginLifecycleHistory,
    PluginLifecycleRun,
    PluginUserPreference,
)
from src.plugin_sdk.tools.manifest import load_manifest
from src.util.cache_keys import (
    CACHE_PREFIX_PLUGIN_DEVTOOLS_TRACE,
    CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MAX,
    CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MIN,
)
from src.util.secret_masking import mask_sensitive_fields


PREFERENCE_NAMESPACE_DEFAULT = "default"
PREFERENCE_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
PREFERENCE_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")
PREFERENCE_VALUE_MAX_BYTES = 32 * 1024
PREFERENCE_MAX_ITEMS_PER_USER_PLUGIN = 200
TRACE_TTL_MIN_SECONDS = 60
TRACE_TTL_MAX_SECONDS = 7200
TRACE_DEFAULT_TTL_SECONDS = 900
TRACE_EVENT_DEFAULT_LIMIT = 200
TRACE_EVENT_MAX_LIMIT = 1000
TRACE_EVENT_STREAM_MAXLEN = 1000
TRACE_MAX_ACTIVE_PER_USER_PLUGIN = 1
TRACE_MAX_ACTIVE_PER_PLUGIN = 3
DEVTOOLS_JOB_QUEUE = "plugin-devtools"
DEVTOOLS_JOB_TASK_TYPE = "plugin.devtools.run"
DEVTOOLS_JOB_TERMINAL_STATUSES = {"succeeded", "failed", "cancelled"}
FRONTEND_USAGE_SCAN_EXTENSIONS = {".vue", ".ts", ".tsx", ".js", ".jsx"}
FRONTEND_USAGE_SCAN_MAX_FILES = 200
FRONTEND_USAGE_SCAN_MAX_BYTES = 512 * 1024
BACKEND_HOOK_SCAN_MAX_FILES = 100
BACKEND_HOOK_SCAN_MAX_BYTES = 1024 * 1024

SENSITIVE_KEY_RE = re.compile(
    r"(authorization|bearer|jwt|access[_-]?token|refresh[_-]?token|server[_-]?token|"
    r"node[_-]?token|download[_-]?ticket|ws[_-]?ticket|api[_-]?key|secret|password|passwd|"
    r"client[_-]?secret|private[_-]?key)",
    re.IGNORECASE,
)
SENSITIVE_VALUE_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._~-]+|eyJ[A-Za-z0-9._~-]{20,}|-----BEGIN\s+[A-Z ]+PRIVATE KEY-----)",
    re.IGNORECASE,
)
STACK_FRAME_RE = re.compile(
    r"(?P<file>[^()\s]+?\.(?:js|mjs|ts|vue)):(?P<line>\d+):(?P<column>\d+)"
)


class PluginDevtoolsError(ValueError):
    code = "PLUGIN_DEVTOOLS_ERROR"
    retryable = False


class PluginPreferenceValidationError(PluginDevtoolsError):
    code = "PLUGIN_PREFERENCE_VALIDATION_ERROR"


class PluginPreferenceConflictError(PluginDevtoolsError):
    code = "PLUGIN_PREFERENCE_VERSION_CONFLICT"
    retryable = True


class PluginDevtoolsUnavailableError(PluginDevtoolsError):
    code = "PLUGIN_DEVTOOLS_UNAVAILABLE"
    retryable = True


class PluginDevtoolsPermissionError(PluginDevtoolsError, PermissionError):
    code = "PLUGIN_PERMISSION_DENIED"


@dataclass(frozen=True)
class ProbeRequest:
    """给 api-probe 复用 PluginRouteAPIView 调用链的轻量 request 代理。"""

    source: Any
    method: str
    validated_data: dict
    validated_query_params: dict

    @property
    def _request(self):
        return self.source._request

    @property
    def GET(self):
        return self.validated_query_params

    @property
    def query_params(self):
        return self.validated_query_params

    @property
    def data(self):
        return self.validated_data

    @property
    def context(self):
        return self.source.context

    @property
    def principal(self):
        return self.source.principal

    @property
    def user(self):
        return self.source.user


def get_plugin(plugin_id: str) -> Plugin:
    plugin_id = str(plugin_id or "").strip()
    if not plugin_id:
        raise PluginDevtoolsError("缺少 plugin_id")
    plugin = Plugin.objects.filter(name=plugin_id).first()
    if plugin is None:
        raise LookupError(f"插件不存在: {plugin_id}")
    return plugin


def _plugin_permission_names(plugin: Plugin) -> list[str]:
    names: list[str] = []
    for permission in get_manifest_permission_names(plugin.manifest or {}):
        if permission not in names:
            names.append(permission)
    for permission in plugin.permissions or []:
        permission = str(permission or "").strip()
        if permission and permission not in names:
            names.append(permission)
    return names


def require_plugin_declared_permission(plugin: Plugin, permission: str) -> None:
    if not permission_matches(_plugin_permission_names(plugin), permission):
        raise PluginDevtoolsPermissionError(f"插件未声明权限: {permission}")


def _json_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _contains_sensitive_value(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if SENSITIVE_KEY_RE.search(str(key)):
                return True
            if _contains_sensitive_value(item):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_contains_sensitive_value(item) for item in value)
    if isinstance(value, str):
        return bool(SENSITIVE_VALUE_RE.search(value))
    return False


def validate_preference_identity(namespace: str, key: str) -> tuple[str, str]:
    namespace = str(namespace or PREFERENCE_NAMESPACE_DEFAULT).strip() or PREFERENCE_NAMESPACE_DEFAULT
    key = str(key or "").strip()
    if not PREFERENCE_NAMESPACE_RE.fullmatch(namespace):
        raise PluginPreferenceValidationError("偏好 namespace 只能包含字母、数字、点、下划线和短横线，长度 1-120")
    if not PREFERENCE_KEY_RE.fullmatch(key):
        raise PluginPreferenceValidationError("偏好 key 只能包含字母、数字、点、下划线和短横线，长度 1-160")
    if SENSITIVE_KEY_RE.search(namespace) or SENSITIVE_KEY_RE.search(key):
        raise PluginPreferenceValidationError("偏好 key/namespace 看起来包含敏感字段，请改用 SecretRef")
    return namespace, key


def validate_preference_value(value: Any) -> None:
    size = _json_size(value)
    if size > PREFERENCE_VALUE_MAX_BYTES:
        raise PluginPreferenceValidationError(f"偏好值过大，最大 {PREFERENCE_VALUE_MAX_BYTES} bytes")
    if _contains_sensitive_value(value):
        raise PluginPreferenceValidationError("偏好值疑似包含 token/Secret/密码，请改用 SecretRef")


def serialize_preference(pref: PluginUserPreference) -> dict:
    return {
        "namespace": pref.namespace,
        "key": pref.key,
        "value": pref.value,
        "version": pref.version,
        "updated_at": pref.updated_at.isoformat() if pref.updated_at else None,
    }


def list_user_preferences(plugin_id: str, user_id: int, *, namespace: str = "", key: str = "") -> list[dict]:
    plugin = get_plugin(plugin_id)
    require_plugin_declared_permission(plugin, "plugin.preference.read")
    qs = PluginUserPreference.objects.filter(plugin=plugin, user_id=user_id).order_by("namespace", "key")
    if namespace:
        namespace, _dummy = validate_preference_identity(namespace, "probe")
        qs = qs.filter(namespace=namespace)
    if key:
        _ns, key = validate_preference_identity(namespace or PREFERENCE_NAMESPACE_DEFAULT, key)
        qs = qs.filter(key=key)
    return [serialize_preference(pref) for pref in qs]


@transaction.atomic
def upsert_user_preferences(plugin_id: str, user_id: int, items: list[dict]) -> dict:
    plugin = get_plugin(plugin_id)
    require_plugin_declared_permission(plugin, "plugin.preference.write")
    existing_count = PluginUserPreference.objects.filter(plugin=plugin, user_id=user_id).count()
    touched: list[dict] = []

    for raw in items:
        namespace, key = validate_preference_identity(raw.get("namespace"), raw.get("key"))
        value = raw.get("value")
        validate_preference_value(value)

        pref = (
            PluginUserPreference.objects.select_for_update()
            .filter(plugin=plugin, user_id=user_id, namespace=namespace, key=key)
            .first()
        )
        expected_version = raw.get("version")
        if pref is None:
            if existing_count >= PREFERENCE_MAX_ITEMS_PER_USER_PLUGIN:
                raise PluginPreferenceValidationError(f"每个用户在单插件下最多保存 {PREFERENCE_MAX_ITEMS_PER_USER_PLUGIN} 个偏好")
            pref = PluginUserPreference(plugin=plugin, user_id=user_id, namespace=namespace, key=key, value=value, version=1)
            pref.save()
            existing_count += 1
        else:
            if expected_version is not None and int(expected_version) != int(pref.version):
                raise PluginPreferenceConflictError(f"偏好 {namespace}.{key} 已被更新，请刷新后重试")
            pref.value = value
            pref.version += 1
            pref.save(update_fields=["value", "version", "updated_at"])
        touched.append(serialize_preference(pref))

    return {"preferences": touched}


@transaction.atomic
def delete_user_preferences(plugin_id: str, user_id: int, items: list[dict]) -> dict:
    plugin = get_plugin(plugin_id)
    require_plugin_declared_permission(plugin, "plugin.preference.write")
    deleted: list[dict] = []
    for raw in items:
        namespace, key = validate_preference_identity(raw.get("namespace"), raw.get("key"))
        count, _ = PluginUserPreference.objects.filter(
            plugin=plugin,
            user_id=user_id,
            namespace=namespace,
            key=key,
        ).delete()
        deleted.append({"namespace": namespace, "key": key, "deleted": bool(count)})
    return {"preferences": deleted}


def serialize_trace_session(session: PluginDevTraceSession) -> dict:
    return {
        "session_id": str(session.session_id),
        "plugin_id": session.plugin.name,
        "status": session.status,
        "scopes": session.scopes or [],
        "redaction_level": session.redaction_level,
        "expires_at": session.expires_at.isoformat() if session.expires_at else None,
        "closed_at": session.closed_at.isoformat() if session.closed_at else None,
        "created_at": session.created_at.isoformat() if session.created_at else None,
    }


def _trace_stream_key(plugin_id: str, session_id: str) -> str:
    return f"{CACHE_PREFIX_PLUGIN_DEVTOOLS_TRACE}{plugin_id}:{session_id}"


def _trace_ttl_seconds(session: PluginDevTraceSession) -> int:
    if not session.expires_at:
        return TRACE_DEFAULT_TTL_SECONDS
    seconds = int((session.expires_at - timezone.now()).total_seconds())
    return min(max(seconds, CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MIN), CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MAX)


def _expire_trace_session_if_needed(session: PluginDevTraceSession) -> PluginDevTraceSession:
    if session.status == "active" and session.expires_at and session.expires_at <= timezone.now():
        session.status = "expired"
        session.closed_at = timezone.now()
        session.save(update_fields=["status", "closed_at", "updated_at"])
    return session


def _expire_active_trace_sessions(plugin: Plugin) -> None:
    for session in PluginDevTraceSession.objects.filter(plugin=plugin, status="active", expires_at__lte=timezone.now()):
        _expire_trace_session_if_needed(session)


def _mark_trace_buffer_lost(session: PluginDevTraceSession) -> None:
    if session.status == "active":
        session.status = "buffer_lost"
        session.closed_at = timezone.now()
        session.save(update_fields=["status", "closed_at", "updated_at"])


def _redis_client():
    try:
        return cache._cache.get_client(write=True)
    except Exception:
        return None


def _redis_stream_supported(client) -> bool:
    if client is None:
        return False
    try:
        return callable(client.xadd) and callable(client.xrevrange) and callable(client.expire)
    except AttributeError:
        return False


def _normalize_trace_event(
    *,
    plugin_id: str,
    session_id: str,
    event_type: str,
    data: Any,
    level: str = "info",
    source: str = "host",
    actor_id: int | None = None,
) -> dict:
    level = str(level or "info").strip().lower()
    if level not in {"debug", "info", "warning", "error"}:
        level = "info"
    payload = {
        "event_id": f"{int(timezone.now().timestamp() * 1000)}-{uuid.uuid4().hex[:8]}",
        "plugin_id": plugin_id,
        "session_id": session_id,
        "event_type": str(event_type or "debug.event")[:160],
        "level": level,
        "source": str(source or "host")[:80],
        "actor_id": actor_id,
        "ts": timezone.now().isoformat(),
        "data": mask_sensitive_fields(data if isinstance(data, dict) else {"value": data}),
    }
    return mask_sensitive_fields(payload)


def _append_trace_event(session: PluginDevTraceSession, event: dict) -> tuple[dict, dict]:
    key = _trace_stream_key(session.plugin.name, str(session.session_id))
    ttl = _trace_ttl_seconds(session)
    client = _redis_client()
    if _redis_stream_supported(client):
        encoded = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        stream_id = client.xadd(key, {"event": encoded}, maxlen=TRACE_EVENT_STREAM_MAXLEN, approximate=True)
        client.expire(key, ttl)
        event = {**event, "event_id": stream_id.decode("utf-8") if isinstance(stream_id, bytes) else str(stream_id)}
        return event, {"backend": "redis_stream", "status": "ok", "ttl_seconds": ttl}

    events = cache.get(key)
    if not isinstance(events, list):
        events = []
    events.append(event)
    events = events[-TRACE_EVENT_STREAM_MAXLEN:]
    cache.set(key, events, timeout=ttl)
    return event, {"backend": "cache_list", "status": "ok", "ttl_seconds": ttl}


def _decode_redis_event(raw_event) -> dict | None:
    raw_id, raw_fields = raw_event
    event_id = raw_id.decode("utf-8") if isinstance(raw_id, bytes) else str(raw_id)
    fields = {}
    for key, value in dict(raw_fields or {}).items():
        key = key.decode("utf-8") if isinstance(key, bytes) else str(key)
        fields[key] = value.decode("utf-8") if isinstance(value, bytes) else value
    raw_payload = fields.get("event")
    if not raw_payload:
        return None
    try:
        payload = json.loads(raw_payload)
    except Exception:
        payload = {"raw": raw_payload}
    if isinstance(payload, dict):
        payload["event_id"] = payload.get("event_id") or event_id
        return payload
    return {"event_id": event_id, "data": payload}


def _read_trace_events(session: PluginDevTraceSession, limit: int) -> tuple[list[dict], dict]:
    key = _trace_stream_key(session.plugin.name, str(session.session_id))
    client = _redis_client()
    if _redis_stream_supported(client):
        raw_events = client.xrevrange(key, max="+", min="-", count=limit)
        events = [
            event
            for event in (_decode_redis_event(raw) for raw in raw_events)
            if event is not None
        ]
        events.reverse()
        return events, {
            "backend": "redis_stream",
            "status": "ok" if events else "empty",
            "ttl_seconds": _trace_ttl_seconds(session),
        }

    events = cache.get(key)
    if not isinstance(events, list):
        events = []
    return events[-limit:], {
        "backend": "cache_list",
        "status": "ok" if events else "empty",
        "ttl_seconds": _trace_ttl_seconds(session),
    }


def record_trace_event(
    plugin_id: str,
    *,
    session_id: str = "",
    actor_id: int | None = None,
    event_type: str = "debug.event",
    data: Any = None,
    level: str = "info",
    source: str = "host",
) -> dict:
    plugin = get_plugin(plugin_id)
    sessions = PluginDevTraceSession.objects.filter(
        plugin=plugin,
        status="active",
        expires_at__gt=timezone.now(),
    ).order_by("-created_at")
    if session_id:
        sessions = sessions.filter(session_id=session_id)
    if actor_id is not None:
        sessions = sessions.filter(actor_id=actor_id)

    recorded: list[dict] = []
    buffer = {"backend": "cache_list", "status": "empty"}
    for session in sessions[:20]:
        event = _normalize_trace_event(
            plugin_id=plugin.name,
            session_id=str(session.session_id),
            event_type=event_type,
            data=data or {},
            level=level,
            source=source,
            actor_id=actor_id,
        )
        try:
            event, buffer = _append_trace_event(session, event)
            recorded.append(event)
        except Exception:
            _mark_trace_buffer_lost(session)
            buffer = {"backend": "redis_stream", "status": "buffer_lost"}
    return {"recorded": len(recorded), "events": recorded, "buffer": buffer}


def create_trace_session(
    plugin_id: str,
    user_id: int,
    *,
    scopes: list[str] | None = None,
    redaction_level: str = "strict",
    ttl_seconds: int = TRACE_DEFAULT_TTL_SECONDS,
    idempotency_key: str = "",
) -> dict:
    plugin = get_plugin(plugin_id)
    ttl_seconds = min(max(int(ttl_seconds or TRACE_DEFAULT_TTL_SECONDS), TRACE_TTL_MIN_SECONDS), TRACE_TTL_MAX_SECONDS)
    redaction_level = redaction_level if redaction_level in {"standard", "strict"} else "strict"
    scopes = [str(scope).strip() for scope in (scopes or []) if str(scope).strip()]
    expires_at = timezone.now() + timedelta(seconds=ttl_seconds)

    if idempotency_key:
        existing = PluginDevTraceSession.objects.filter(
            plugin=plugin,
            actor_id=user_id,
            idempotency_key=idempotency_key,
        ).first()
        if existing:
            return {"trace_session": serialize_trace_session(existing), "reused": True}

    _expire_active_trace_sessions(plugin)
    active_for_user = (
        PluginDevTraceSession.objects.filter(plugin=plugin, actor_id=user_id, status="active")
        .order_by("-created_at")
        .first()
    )
    if active_for_user is not None:
        return {
            "trace_session": serialize_trace_session(active_for_user),
            "reused": True,
            "limit": "active_session_per_user_plugin",
        }

    active_count = PluginDevTraceSession.objects.filter(plugin=plugin, status="active").count()
    if active_count >= TRACE_MAX_ACTIVE_PER_PLUGIN:
        raise PluginDevtoolsUnavailableError("插件 active trace session 已达上限，请关闭旧会话后重试")

    session = PluginDevTraceSession.objects.create(
        plugin=plugin,
        actor_id=user_id,
        scopes=scopes,
        redaction_level=redaction_level,
        expires_at=expires_at,
        idempotency_key=str(idempotency_key or "")[:128],
    )
    return {"trace_session": serialize_trace_session(session), "reused": False}


def close_trace_session(plugin_id: str, user_id: int, session_id: str) -> dict:
    plugin = get_plugin(plugin_id)
    session = PluginDevTraceSession.objects.filter(plugin=plugin, actor_id=user_id, session_id=session_id).first()
    if session is None:
        raise LookupError("Trace session 不存在")
    session = _expire_trace_session_if_needed(session)
    if session.status == "active":
        session.status = "closed"
        session.closed_at = timezone.now()
        session.save(update_fields=["status", "closed_at", "updated_at"])
    return {"trace_session": serialize_trace_session(session)}


def list_trace_sessions(plugin_id: str, user_id: int) -> list[dict]:
    plugin = get_plugin(plugin_id)
    active_sessions = PluginDevTraceSession.objects.filter(plugin=plugin, actor_id=user_id, status="active")
    for session in active_sessions:
        _expire_trace_session_if_needed(session)
    return [
        serialize_trace_session(session)
        for session in PluginDevTraceSession.objects.filter(plugin=plugin, actor_id=user_id).order_by("-created_at")[:50]
    ]


def list_trace_events(plugin_id: str, user_id: int, *, session_id: str = "", limit: int = TRACE_EVENT_DEFAULT_LIMIT) -> dict:
    plugin = get_plugin(plugin_id)
    limit = min(max(int(limit or TRACE_EVENT_DEFAULT_LIMIT), 1), TRACE_EVENT_MAX_LIMIT)
    if session_id:
        session = PluginDevTraceSession.objects.filter(plugin=plugin, actor_id=user_id, session_id=session_id).first()
        if session is None:
            raise LookupError("Trace session 不存在")
        session = _expire_trace_session_if_needed(session)
        if session.status == "buffer_lost":
            return {
                "events": [],
                "limit": limit,
                "session_id": session_id,
                "buffer": {"backend": "redis_stream", "status": "buffer_lost"},
            }
        events, buffer = _read_trace_events(session, limit)
        return {
            "events": events,
            "limit": limit,
            "session_id": session_id,
            "buffer": buffer,
        }
    return {
        "events": [],
        "limit": limit,
        "session_id": session_id,
        "buffer": {"backend": "redis_stream", "status": "session_required"},
    }


def _manifest_capabilities(manifest: dict) -> dict:
    capabilities = manifest.get("capabilities") if isinstance(manifest, dict) else {}
    if isinstance(capabilities, list):
        return {str(item): ">=1" for item in capabilities}
    if isinstance(capabilities, dict):
        return {str(key): str(value) for key, value in capabilities.items()}
    return {}


def devtools_catalog() -> dict:
    return {
        "sdk_version": "2.0.0",
        "package_format": 2,
        "capabilities": {
            "realtime": ">=1",
            "preferences": ">=1",
            "storage": ">=1",
            "devtools": ">=1",
            "upload": ">=1",
            "download": ">=1",
            "tasks": ">=1",
            "notifications": ">=1",
            "forms": ">=1",
            "i18n": ">=1",
            "time": ">=1",
            "theme": ">=1",
            "a11y": ">=1",
            "performance": ">=1",
            "devtools_jobs": ">=1",
            "source_map": ">=1",
            "contract_test": ">=1",
        },
        "commands": [
            "plugin new",
            "plugin dev",
            "plugin doctor",
            "plugin typegen",
            "plugin test",
            "plugin test unit",
            "plugin test component",
            "plugin test contract",
            "plugin test e2e",
            "plugin test security",
            "plugin test a11y",
            "plugin debug",
            "plugin analyze",
            "plugin profile",
            "plugin package",
            "plugin install-local",
            "plugin release",
        ],
        "virtual_modules": ["@tenon/plugin-sdk", "@tenon/plugin-ui"],
        "aliases": {"@/": "当前插件 frontend 根目录"},
        "frontend_sdk": [
            "usePluginSDK",
            "usePluginHttp",
            "usePluginRealtime",
            "usePluginHost",
            "usePluginStorage",
            "usePluginCapabilities",
            "usePluginPermission",
            "usePluginFeature",
            "usePluginRouter",
            "usePluginNotification",
            "usePluginTask",
            "usePluginUpload",
            "usePluginDownload",
            "usePluginStream",
            "usePluginWebSocket",
            "usePluginSSE",
            "usePluginPolling",
            "usePluginPagedQuery",
            "usePluginInfiniteQuery",
            "usePluginLazyComponent",
            "usePluginLazyVisible",
            "usePluginState",
            "usePluginLocalState",
            "usePluginSessionState",
            "usePluginPersistentState",
            "usePluginUserPreference",
            "usePluginPreferences",
            "usePluginSettings",
            "usePluginSecretRef",
            "usePluginForm",
            "usePluginI18n",
            "usePluginTime",
            "usePluginTheme",
            "usePluginDebug",
        ],
        "frontend_ui": [
            "PluginPageShell",
            "PluginToolbar",
            "PluginEmptyState",
            "PluginLoadingState",
            "PluginErrorState",
            "PluginIcon",
            "PluginDataTable",
            "PluginPagination",
            "PluginInfiniteList",
            "PluginLazyMount",
            "PluginRetryState",
            "PluginStreamLogViewer",
            "PluginRealtimeStatus",
            "PluginFileUpload",
            "PluginFilePicker",
            "PluginObjectBrowser",
            "PluginSchemaForm",
            "PluginSecretRefField",
            "PluginJsonEditor",
            "PluginYamlEditor",
            "PluginTaskProgress",
            "PluginPreferencePanel",
            "PluginSettingsForm",
            "PluginColumnSettings",
            "PluginViewModeToggle",
            "PluginDashboardFrame",
            "PluginConfirmDialog",
            "NodeSelect",
            "NodeGroupSelect",
            "UserSelect",
            "TwoFactorVerifier",
        ],
        "jobs": {
            "queue": DEVTOOLS_JOB_QUEUE,
            "task_type": DEVTOOLS_JOB_TASK_TYPE,
            "status": ["queued", "running", "succeeded", "failed", "cancelled"],
            "query_endpoint": "/api/plugins/devtools/jobs/{job_id}",
        },
        "permissions": {
            "plugin.develop": "插件开发者工具读写诊断权限",
            "plugin.manage": "插件管理与敏感调试写操作权限",
            "plugin.preference.read": "读取当前用户本插件偏好",
            "plugin.preference.write": "写入当前用户本插件偏好",
        },
    }


def _inside_any_plugin_root(candidate: Path) -> bool:
    """判断解析后的目录是否位于任一插件根（内置根或外置根）之下。

    根目录来源必须与 ``resolve_plugin_dir`` 一致，都以
    ``plugin_manager.iter_plugin_roots()`` 为准。若这里另读 ``settings``，
    运行期替换插件根后两处会不同源，合法插件目录会被判为越界并静默丢弃。
    """
    for root_name, _is_builtin in plugin_manager.iter_plugin_roots():
        try:
            root = Path(str(root_name)).resolve()
            candidate.relative_to(root)
        except (OSError, ValueError):
            continue
        return True
    return False


def _safe_plugin_dir(plugin: Plugin) -> Path | None:
    """解析插件目录（双根：内置根优先），并校验其位于任一插件根之下。"""
    try:
        candidate_str, _is_builtin = plugin_manager.resolve_plugin_dir(
            str(plugin.directory_name or plugin.name)
        )
        if not candidate_str:
            return None
        candidate = Path(candidate_str).resolve()
        if not _inside_any_plugin_root(candidate):
            return None
    except Exception:
        return None
    if not candidate.is_dir():
        return None
    return candidate


def _effective_manifest(plugin: Plugin) -> dict:
    stored = dict(plugin.manifest) if isinstance(plugin.manifest, dict) else {}
    plugin_dir = _safe_plugin_dir(plugin)
    if plugin_dir is None:
        return stored
    manifest_path = plugin_dir / "plugin.yaml"
    try:
        resolved_manifest = manifest_path.resolve(strict=True)
        resolved_manifest.relative_to(plugin_dir)
        local = load_manifest(resolved_manifest)
    except (OSError, ValueError, yaml.YAMLError):
        return stored
    return {**local, **stored}


def _safe_frontend_dir(plugin: Plugin, manifest: dict) -> Path | None:
    plugin_dir = _safe_plugin_dir(plugin)
    if plugin_dir is None:
        return None
    frontend_manifest = manifest.get("frontend") if isinstance(manifest, dict) else {}
    if isinstance(frontend_manifest, dict):
        root_name = str(frontend_manifest.get("root") or "frontend").strip() or "frontend"
    else:
        root_name = "frontend"
    frontend_root = Path(root_name)
    if frontend_root.is_absolute() or ".." in frontend_root.parts:
        frontend_root = Path("frontend")
    try:
        frontend_dir = (plugin_dir / frontend_root).resolve()
        frontend_dir.relative_to(plugin_dir)
    except Exception:
        return None
    return frontend_dir if frontend_dir.is_dir() else None


def _kebab_case(name: str) -> str:
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", str(name or ""))
    value = re.sub(r"([A-Z])([A-Z][a-z])", r"\1-\2", value)
    return value.lower()


def _scan_frontend_runtime_usage(plugin: Plugin, manifest: dict, catalog: dict) -> dict:
    frontend_dir = _safe_frontend_dir(plugin, manifest)
    sdk_names = [str(item) for item in catalog.get("frontend_sdk") or []]
    ui_names = [str(item) for item in catalog.get("frontend_ui") or []]
    detected_sdk: set[str] = set()
    detected_ui: set[str] = set()
    scanned_files = 0
    scanned_bytes = 0
    truncated = False

    if frontend_dir is None:
        return {
            "frontend_sdk": [],
            "frontend_ui": [],
            "scanned_files": scanned_files,
            "scanned_bytes": scanned_bytes,
            "truncated": False,
            "source": "frontend_source_scan",
            "available": False,
        }

    ui_aliases = {name: {name, _kebab_case(name)} for name in ui_names}
    for path in sorted(frontend_dir.rglob("*")):
        if not path.is_file() or path.suffix not in FRONTEND_USAGE_SCAN_EXTENSIONS:
            continue
        if any(part in {"node_modules", "dist", "coverage", "__snapshots__"} for part in path.parts):
            continue
        if scanned_files >= FRONTEND_USAGE_SCAN_MAX_FILES or scanned_bytes >= FRONTEND_USAGE_SCAN_MAX_BYTES:
            truncated = True
            break
        try:
            size = path.stat().st_size
            if size > FRONTEND_USAGE_SCAN_MAX_BYTES:
                truncated = True
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        scanned_files += 1
        scanned_bytes += len(text.encode("utf-8"))
        for name in sdk_names:
            if name not in detected_sdk and re.search(rf"\b{re.escape(name)}\b", text):
                detected_sdk.add(name)
        lowered = text.lower()
        for name, aliases in ui_aliases.items():
            if name in detected_ui:
                continue
            if any(re.search(rf"\b{re.escape(alias)}\b", lowered if alias.islower() else text) for alias in aliases):
                detected_ui.add(name)

    return {
        "frontend_sdk": [name for name in sdk_names if name in detected_sdk],
        "frontend_ui": [name for name in ui_names if name in detected_ui],
        "scanned_files": scanned_files,
        "scanned_bytes": scanned_bytes,
        "truncated": truncated,
        "source": "frontend_source_scan",
        "available": True,
    }


def _literal_ast_value(node: ast.AST) -> Any:
    try:
        return ast.literal_eval(node)
    except Exception:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return ""


def _decorator_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _decorator_call_payload(
    decorator: ast.AST,
    bindings: dict[str, Any] | None = None,
) -> tuple[str, list[Any], dict[str, Any]]:
    if isinstance(decorator, ast.Call):
        name = _decorator_name(decorator.func)
        args = [_literal_ast_value(arg) for arg in decorator.args]
        kwargs: dict[str, Any] = {}
        for keyword in decorator.keywords:
            resolved = _resolve_decorator_reference(keyword.value, bindings)
            if keyword.arg is None:
                # ``**CONST`` / ``**CONST["key"]``：展开同文件字面量字典。
                if isinstance(resolved, dict):
                    kwargs.update(resolved)
                else:
                    value = _literal_ast_value(keyword.value)
                    if isinstance(value, dict):
                        kwargs.update(value)
                continue
            if resolved is not None:
                kwargs[keyword.arg] = resolved
                continue
            kwargs[keyword.arg] = _literal_ast_value(keyword.value)
        return name, args, kwargs
    return _decorator_name(decorator), [], {}


def _resolve_relative_module(path: Path, level: int, module: str) -> Path | None:
    """把 ``from .x import y`` 解析为同一插件 backend 内的目标文件。

    只解析 backend 根内的相对导入；越界、绝对导入或目标不存在时返回 None。
    """
    base = path.parent
    for _ in range(max(level - 1, 0)):
        base = base.parent
    target = base / module.replace(".", "/")
    for candidate in (target.with_suffix(".py"), target / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def _module_bindings(
    path: Path,
    cache: dict[Path, dict[str, Any]],
    visiting: set[Path] | None = None,
    tree: ast.AST | None = None,
) -> dict[str, Any]:
    """收集模块顶层字面量绑定，并沿同包相对导入合并被导入模块的绑定。

    ``@model(**XXX_BY_NAME["Name"])`` 这类声明常把字典定义在相邻
    ``model_definitions.py`` 里；诊断扫描必须在同包内解析这些名字，否则模型
    详情（字段与外键）会全部丢失。
    """
    key = path.resolve()
    if key in cache:
        return cache[key]
    active = visiting if visiting is not None else set()
    if key in active:
        return {}
    active.add(key)
    try:
        if tree is None:
            try:
                tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                cache[key] = {}
                return {}
        merged = dict(_file_name_bindings(tree))
        for node in tree.body:
            if not isinstance(node, ast.ImportFrom):
                continue
            if (node.level or 0) < 1 or not node.module:
                continue
            target = _resolve_relative_module(path, node.level, node.module)
            if target is None or target.resolve() in active:
                continue
            other = _module_bindings(target, cache, active)
            for alias in node.names:
                if alias.name in other:
                    merged.setdefault(alias.name, other[alias.name])
        cache[key] = merged
        return merged
    finally:
        active.discard(key)


def _by_name_comprehension(node: ast.AST) -> tuple[str, str] | None:
    """识别模块级 ``XXX = {item["name"]: item for item in LIST}`` 派生惯用法。

    返回 (列表常量名, 键字段名)；不匹配时返回 None。仅匹配单生成器、
    无过滤条件、键为列表元素字符串字段、值为元素本身的写法。
    """
    if not isinstance(node, ast.DictComp) or len(node.generators) != 1:
        return None
    generator = node.generators[0]
    if generator.ifs:
        return None
    if not isinstance(generator.target, ast.Name):
        return None
    if (
        not isinstance(node.value, ast.Name)
        or node.value.id != generator.target.id
        or not isinstance(node.key, ast.Subscript)
        or not isinstance(node.key.value, ast.Name)
        or node.key.value.id != generator.target.id
        or not isinstance(node.key.slice, ast.Constant)
        or not isinstance(node.key.slice.value, str)
        or not isinstance(generator.iter, ast.Name)
    ):
        return None
    return generator.iter.id, node.key.slice.value


def _file_name_bindings(tree: ast.AST) -> dict[str, Any]:
    """收集文件模块级字面量常量，用于装饰器参数引用解析。

    只解析同文件、同层级的字面量赋值及其 ``_BY_NAME`` 派生式；不做任何
    导入、执行或求值，跨文件引用保持无法解析（回退到原有行为）。
    """
    direct: dict[str, Any] = {}
    derived: list[tuple[str, str, str]] = []
    for top in tree.body:
        if (
            not isinstance(top, ast.Assign)
            or len(top.targets) != 1
            or not isinstance(top.targets[0], ast.Name)
        ):
            continue
        target_name = top.targets[0].id
        try:
            direct[target_name] = ast.literal_eval(top.value)
            continue
        except Exception:
            pass
        pattern = _by_name_comprehension(top.value)
        if pattern is not None:
            derived.append((target_name, pattern[0], pattern[1]))
    for target_name, list_name, key_field in derived:
        source = direct.get(list_name)
        if not isinstance(source, list):
            continue
        direct[target_name] = {
            str(item[key_field]): item
            for item in source
            if isinstance(item, dict) and key_field in item
        }
    return direct


def _resolve_decorator_reference(node: ast.AST, bindings: dict[str, Any] | None) -> Any:
    """把同文件模块级的 ``CONST`` 或 ``CONST["key"]`` 引用解析为字面量值。

    无法解析（跨文件、非常量键、绑定缺失）时返回 None，由调用方回退到
    原有字面量处理。
    """
    if bindings is None:
        return None
    target: ast.AST = node
    key: str | None = None
    if isinstance(node, ast.Subscript):
        if not isinstance(node.slice, ast.Constant) or not isinstance(node.slice.value, str):
            return None
        target, key = node.value, node.slice.value
    if not isinstance(target, ast.Name):
        return None
    value = bindings.get(target.id)
    if key is None:
        return value
    if isinstance(value, dict) and key in value:
        return value[key]
    return None


def _first_arg_or_kw(args: list[Any], kwargs: dict[str, Any], key: str, default: Any = "") -> Any:
    if args:
        return args[0]
    return kwargs.get(key, default)


def _compact_hook_entry(entry: dict) -> dict:
    return mask_sensitive_fields(_safe_jsonable(entry))


def _schema_from_callable_signature(node: ast.AST) -> dict:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {}
    args = node.args
    ignored = {"self", "cls", "request", "req", "ctx", "context", "args", "kwargs"}
    properties: dict[str, dict] = {}
    required: list[str] = []
    positional = list(args.posonlyargs) + list(args.args)
    defaults = list(args.defaults)
    required_count = max(len(positional) - len(defaults), 0)
    default_by_name = {
        arg.arg: default
        for arg, default in zip(positional[required_count:], defaults)
    }
    for index, arg in enumerate(positional):
        name = str(arg.arg or "")
        if not name or name in ignored:
            continue
        schema = {"type": "string"}
        annotation = arg.annotation
        annotation_name = _literal_ast_value(annotation) if annotation is not None else ""
        if annotation_name in {"int", "IntegerField"}:
            schema["type"] = "integer"
        elif annotation_name in {"float", "Decimal"}:
            schema["type"] = "number"
        elif annotation_name in {"bool", "BooleanField"}:
            schema["type"] = "boolean"
        elif annotation_name in {"dict", "Dict"}:
            schema["type"] = "object"
        elif annotation_name in {"list", "List"}:
            schema["type"] = "array"
        if name in default_by_name:
            default_value = _literal_ast_value(default_by_name[name])
            if default_value not in ("", None):
                schema["default"] = default_value
        elif index < required_count:
            required.append(name)
        properties[name] = schema
    for arg in args.kwonlyargs:
        name = str(arg.arg or "")
        if name and name not in ignored:
            properties[name] = {"type": "string"}
    if not properties:
        return {}
    schema = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


def _callable_contract_from_handler(handler: Any, entry_type: str, entry_name: str) -> dict:
    _ = handler, entry_type, entry_name
    # Hook 合同已在装饰阶段写入显式注册表，运行期不再探测 callable 属性。
    return {}


def _normalize_declared_fields(fields: Any) -> list[dict]:
    if not isinstance(fields, dict):
        return []
    result = []
    for name, meta in sorted(fields.items(), key=lambda item: str(item[0])):
        payload = dict(meta) if isinstance(meta, dict) else {"type": str(meta)}
        result.append({"name": str(name), **_safe_jsonable(payload)})
    return result


def _normalize_model_foreign_keys(foreign_keys: Any) -> list[dict]:
    if not isinstance(foreign_keys, dict):
        return []
    result = []
    for field_name, meta in sorted(foreign_keys.items(), key=lambda item: str(item[0])):
        payload = dict(meta) if isinstance(meta, dict) else {"to": str(meta)}
        result.append({"field": str(field_name), **_safe_jsonable(payload)})
    return result


def _scan_backend_hook_declarations(plugin: Plugin) -> dict:
    empty = {
        "api_routes": [],
        "websocket_routes": [],
        "audit_actions": [],
        "database_models": [],
        "node_actions": [],
        "events": [],
        "scheduler_jobs": [],
        "plugin_apis": [],
        "plugin_hooks": [],
        "frontend_components": [],
        "scanned_files": 0,
        "truncated": False,
    }
    plugin_dir = _safe_plugin_dir(plugin)
    if plugin_dir is None:
        return empty
    backend_dir = plugin_dir / "backend"
    if not backend_dir.is_dir():
        return empty

    result = {key: list(value) if isinstance(value, list) else value for key, value in empty.items()}
    scanned_bytes = 0
    bindings_cache: dict[Path, dict[str, Any]] = {}
    candidate_files = [
        path for path in backend_dir.rglob("*.py")
        if not any(
            part in {"__pycache__", "tests", "test", ".venv", "venv", "plugin_migrations"}
            for part in path.parts
        )
    ]
    # Hook 声明文件（hooks.py / hooks 包入口）优先扫描：大型插件的扫描预算
    # 有限，声明细节不能被非声明文件挤出预算。
    ordered_files = sorted(
        candidate_files,
        key=lambda path: (0 if path.name == "hooks.py" else 1, str(path)),
    )
    for path in ordered_files:
        if result["scanned_files"] >= BACKEND_HOOK_SCAN_MAX_FILES or scanned_bytes >= BACKEND_HOOK_SCAN_MAX_BYTES:
            result["truncated"] = True
            break
        try:
            size = path.stat().st_size
            if size > BACKEND_HOOK_SCAN_MAX_BYTES:
                result["truncated"] = True
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(text, filename=str(path))
        except Exception:
            continue
        result["scanned_files"] += 1
        scanned_bytes += size
        rel_path = str(path.relative_to(plugin_dir))
        bindings = _module_bindings(path, bindings_cache, tree=tree)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            handler_name = node.name
            for decorator in node.decorator_list:
                name, args, kwargs = _decorator_call_payload(decorator, bindings)
                common = {"handler_name": handler_name, "source": rel_path}
                if name == "route":
                    methods = kwargs.get("methods") or (args[1] if len(args) > 1 else ["GET"])
                    if not isinstance(methods, list):
                        methods = [methods]
                    result["api_routes"].append(_compact_hook_entry({
                        **common,
                        "path": str(_first_arg_or_kw(args, kwargs, "path", "")),
                        "methods": [str(method).upper() for method in methods if str(method or "").strip()],
                        "required_permission": kwargs.get("required_permission") or kwargs.get("permission") or "",
                        "request_schema": kwargs.get("request_schema") or kwargs.get("body_schema") or {},
                        "query_schema": kwargs.get("query_schema") or {},
                        "response_schema": kwargs.get("response_schema") or {},
                        "description": kwargs.get("description") or "",
                    }))
                elif name == "ws_route":
                    result["websocket_routes"].append(_compact_hook_entry({
                        **common,
                        "path": str(_first_arg_or_kw(args, kwargs, "path", "")),
                        "required_permission": kwargs.get("required_permission") or kwargs.get("permission") or "",
                    }))
                elif name == "event":
                    result["events"].append(_compact_hook_entry({
                        **common,
                        "name": str(_first_arg_or_kw(args, kwargs, "name", "")),
                        "description": kwargs.get("description") or "",
                        "payload_schema": kwargs.get("payload_schema") or _schema_from_callable_signature(node),
                    }))
                elif name == "plugin_api":
                    result["plugin_apis"].append(_compact_hook_entry({
                        **common,
                        "name": str(_first_arg_or_kw(args, kwargs, "name", "")),
                        "description": kwargs.get("description") or "",
                        "request_schema": kwargs.get("request_schema") or kwargs.get("arguments_schema") or _schema_from_callable_signature(node),
                        "response_schema": kwargs.get("response_schema") or kwargs.get("return_schema") or {},
                    }))
                elif name == "plugin_hook":
                    result["plugin_hooks"].append(_compact_hook_entry({
                        **common,
                        "name": str(_first_arg_or_kw(args, kwargs, "name", "")),
                        "description": kwargs.get("description") or "",
                        "payload_schema": kwargs.get("payload_schema") or kwargs.get("request_schema") or kwargs.get("arguments_schema") or _schema_from_callable_signature(node),
                        "response_schema": kwargs.get("response_schema") or kwargs.get("return_schema") or {},
                    }))
                elif name == "node_action":
                    result["node_actions"].append(_compact_hook_entry({
                        **common,
                        "name": str(_first_arg_or_kw(args, kwargs, "name", "")),
                        "needs_signature": bool(kwargs.get("needs_signature", args[1] if len(args) > 1 else False)),
                        "description": kwargs.get("description") or "",
                        "payload_schema": kwargs.get("payload_schema") or kwargs.get("request_schema") or _schema_from_callable_signature(node),
                        "response_schema": kwargs.get("response_schema") or {},
                    }))
                elif name == "audit_action":
                    result["audit_actions"].append(_compact_hook_entry({
                        **common,
                        "action": str(_first_arg_or_kw(args, kwargs, "action", "")),
                        "module": str(kwargs.get("module") or (args[1] if len(args) > 1 else "")),
                        "description": kwargs.get("description") or "",
                    }))
                elif name == "model":
                    fields = kwargs.get("fields") if isinstance(kwargs.get("fields"), dict) else {}
                    foreign_keys = kwargs.get("foreign_keys") if isinstance(kwargs.get("foreign_keys"), dict) else {}
                    model_name = _first_arg_or_kw(args, kwargs, "name", "")
                    result["database_models"].append(_compact_hook_entry({
                        **common,
                        "name": str(model_name or handler_name),
                        "table": kwargs.get("table") or "",
                        "field_count": len(fields),
                        "fields": sorted(str(field) for field in fields.keys())[:80],
                        "field_definitions": _normalize_declared_fields(fields),
                        "foreign_keys": _normalize_model_foreign_keys(foreign_keys),
                    }))
                elif name == "scheduler_job":
                    result["scheduler_jobs"].append(_compact_hook_entry({
                        **common,
                        "schedule": _first_arg_or_kw(args, kwargs, "schedule", ""),
                    }))
                elif name == "frontend_component":
                    component_type = str(_first_arg_or_kw(args, kwargs, "component_type", kwargs.get("type", "widget")) or "widget")
                    result["frontend_components"].append(_compact_hook_entry({
                        **common,
                        "name": kwargs.get("name") or handler_name,
                        "type": component_type,
                        "entry": kwargs.get("entry") or kwargs.get("entry_file") or "",
                        "route": kwargs.get("route") or kwargs.get("route_path") or "",
                        "required_permission": kwargs.get("required_permission") or kwargs.get("permission") or "",
                    }))
    return result


def _safe_jsonable(value: Any) -> Any:
    if callable(value):
        try:
            return value.__qualname__
        except AttributeError:
            try:
                return value.__name__
            except AttributeError:
                return str(value)
    if isinstance(value, dict):
        return {str(key): _safe_jsonable(item) for key, item in value.items() if key != "handler"}
    if isinstance(value, (list, tuple, set)):
        return [_safe_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, str) and len(value) > 600:
            return f"{value[:600]}..."
        return value
    return str(value)


CORE_RELATION_FIELD_TARGETS = {
    "user_id": {"to": "user_manager.User", "column": "id"},
    "owner_id": {"to": "user_manager.User", "column": "id"},
    "created_by_id": {"to": "user_manager.User", "column": "id"},
    "admin_user_id": {"to": "user_manager.User", "column": "id"},
    "approver_user_id": {"to": "user_manager.User", "column": "id"},
    "budget_source_user_id": {"to": "user_manager.User", "column": "id"},
    "role_id": {"to": "permission_manager.Permission_groups", "column": "id"},
    "group_id": {"to": "group.manager.NodeGroup", "column": "id"},
}


def _snake_identifier(value: str) -> str:
    """把模型、字段或表名转为用于关系匹配的 snake_case 标识。"""

    value = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", str(value or ""))
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    value = re.sub(r"[^A-Za-z0-9]+", "_", value)
    return value.strip("_").lower()


def _model_relation_aliases(model: dict) -> set[str]:
    """为一个插件模型生成可用于外键推断的别名集合。"""

    aliases: set[str] = set()
    name = str(model.get("name") or "")
    table = str(model.get("table") or "")
    for raw in (name, table):
        snake = _snake_identifier(raw)
        if not snake:
            continue
        aliases.add(snake)
        for prefix in ("ai_agent_", "agent_", "gpu_", "plugin_"):
            if snake.startswith(prefix) and len(snake) > len(prefix):
                aliases.add(snake.removeprefix(prefix))
        parts = snake.split("_")
        if parts:
            aliases.add(parts[-1])
        if len(parts) >= 2:
            aliases.add("_".join(parts[-2:]))
        if len(parts) >= 3:
            aliases.add("_".join(parts[-3:]))
    return {alias for alias in aliases if alias}


def _relation_target_from_field(field_name: str, model_by_alias: dict[str, dict]) -> dict:
    """按常见字段命名约定推断字段可能关联的目标模型。"""

    normalized = _snake_identifier(field_name)
    if normalized in CORE_RELATION_FIELD_TARGETS:
        return dict(CORE_RELATION_FIELD_TARGETS[normalized])
    if normalized.endswith("_user_id"):
        return dict(CORE_RELATION_FIELD_TARGETS["user_id"])
    if not normalized.endswith("_id"):
        return {}
    base = normalized.removesuffix("_id")
    target = model_by_alias.get(base)
    if target is None:
        return {}
    return {
        "to": target.get("name") or base,
        "table": target.get("table") or "",
        "column": "id",
    }


def _normalize_model_relation(
    field_name: str,
    payload: dict,
    model_by_alias: dict[str, dict],
    *,
    inferred: bool,
    source: str,
) -> dict:
    """把声明或推断出的关系转换为前端可展示的稳定结构。"""

    target_name = str(payload.get("to") or payload.get("model") or payload.get("target") or "")
    target_table = str(payload.get("table") or payload.get("target_table") or "")
    target_column = str(payload.get("column") or payload.get("target_field") or "id")
    if target_name:
        target_definition = model_by_alias.get(_snake_identifier(target_name))
        if target_definition is not None and not target_table:
            target_table = str(target_definition.get("table") or "")
    return _compact_hook_entry(
        {
            "field": field_name,
            "to": target_name,
            "table": target_table,
            "column": target_column,
            "on_delete": payload.get("on_delete") or "",
            "related_name": payload.get("related_name") or "",
            "null": bool(payload.get("null", False)),
            "declared": not inferred,
            "inferred": inferred,
            "source": source,
        }
    )


def _enrich_model_relations(models: list[dict]) -> list[dict]:
    """为诊断中的模型补充显式和推断的字段关系。"""

    model_by_alias: dict[str, dict] = {}
    for model in models:
        for alias in _model_relation_aliases(model):
            model_by_alias.setdefault(alias, model)

    enriched: list[dict] = []
    for model in models:
        next_model = dict(model)
        relations_by_field: dict[str, dict] = {}
        for relation in next_model.get("foreign_keys") or []:
            if not isinstance(relation, dict):
                continue
            field_name = str(relation.get("field") or relation.get("name") or "").strip()
            if not field_name:
                continue
            relations_by_field[field_name] = _normalize_model_relation(
                field_name,
                relation,
                model_by_alias,
                inferred=False,
                source=str(relation.get("source") or next_model.get("source") or "declared"),
            )
        for field in next_model.get("field_definitions") or []:
            if not isinstance(field, dict):
                continue
            field_name = str(field.get("name") or "").strip()
            if not field_name or field_name in relations_by_field:
                continue
            explicit = field.get("foreign_key") or field.get("references")
            if isinstance(explicit, str):
                explicit = {"to": explicit}
            if isinstance(explicit, dict):
                relations_by_field[field_name] = _normalize_model_relation(
                    field_name,
                    explicit,
                    model_by_alias,
                    inferred=False,
                    source=str(field.get("source") or next_model.get("source") or "field"),
                )
                continue
            inferred = _relation_target_from_field(field_name, model_by_alias)
            if inferred:
                relations_by_field[field_name] = _normalize_model_relation(
                    field_name,
                    inferred,
                    model_by_alias,
                    inferred=True,
                    source="inferred",
                )
        next_model["relations"] = list(relations_by_field.values())
        enriched.append(next_model)
    return enriched


def _manifest_list(manifest: dict, key: str) -> list:
    value = manifest.get(key) if isinstance(manifest, dict) else []
    return value if isinstance(value, list) else []


def _manifest_frontend_components(manifest: dict) -> list:
    value = manifest.get("frontend") if isinstance(manifest, dict) else []
    if isinstance(value, list):
        return value
    if isinstance(value, dict) and isinstance(value.get("components"), list):
        return value["components"]
    return []


def _entry_key(entry: dict, keys: tuple[str, ...]) -> str:
    for key in keys:
        value = entry.get(key)
        if value not in (None, ""):
            return f"{key}:{value}"
    return json.dumps(_safe_jsonable(entry), ensure_ascii=False, sort_keys=True)


def _merge_entries(keys: tuple[str, ...], *groups: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for group in groups:
        for raw in group or []:
            if not isinstance(raw, dict):
                raw = {"name": str(raw)}
            item = _compact_hook_entry(dict(raw))
            key = _entry_key(item, keys)
            if key not in merged:
                merged[key] = item
            else:
                merged[key] = {**merged[key], **{k: v for k, v in item.items() if v not in (None, "", [])}}
    return list(merged.values())


def _normalize_api_routes(routes: list[dict]) -> list[dict]:
    normalized = []
    for route in routes or []:
        if not isinstance(route, dict):
            continue
        methods = route.get("methods") or ["GET"]
        if not isinstance(methods, list):
            methods = [methods]
        normalized.append(_compact_hook_entry({
            "name": route.get("name") or route.get("id") or "",
            "path": route.get("path") or route.get("route") or "",
            "methods": [str(method).upper() for method in methods if str(method or "").strip()],
            "required_permission": route.get("required_permission") or route.get("permission") or "",
            "handler_name": route.get("handler_name") or route.get("handler") or "",
            "request_schema": route.get("request_schema") or route.get("body_schema") or {},
            "query_schema": route.get("query_schema") or route.get("query") or {},
            "response_schema": route.get("response_schema") or {},
            "description": route.get("description") or route.get("summary") or "",
            "source": route.get("source") or "",
        }))
    return normalized


def _normalize_websocket_routes(routes: list[dict]) -> list[dict]:
    normalized = []
    for route in routes or []:
        if not isinstance(route, dict):
            continue
        normalized.append(_compact_hook_entry({
            "path": route.get("path") or route.get("route") or "",
            "required_permission": route.get("required_permission") or route.get("permission") or "",
            "handler_name": route.get("handler_name") or route.get("consumer") or route.get("handler") or "",
        }))
    return normalized


def _db_event_definitions(plugin: Plugin) -> list[dict]:
    return [
        {
            "name": event.event_name,
            "description": event.description,
            "payload_schema": event.payload_schema,
            "source": "database",
        }
        for event in plugin.events.all().order_by("event_name")
    ]


def _db_event_handlers(plugin: Plugin) -> list[dict]:
    return [
        {
            "name": handler.event_name,
            "handler_name": handler.handler_path,
            "source": "database",
        }
        for handler in plugin.event_handlers.all().order_by("event_name")
    ]


def _db_node_actions(plugin: Plugin) -> list[dict]:
    return [
        {
            "name": action.action_name,
            "description": action.description,
            "needs_signature": action.needs_signature,
            "payload_schema": action.payload_schema,
            "source": "database",
        }
        for action in plugin.node_actions.all().order_by("action_name")
    ]


def _db_frontend_components(plugin: Plugin) -> list[dict]:
    return [
        {
            "name": component.component_name,
            "type": component.component_type,
            "entry": component.entry_file,
            "route": component.route_path,
            "menu_title": component.menu_title,
            "menu_icon": component.menu_icon,
            "menu_order": component.menu_order,
            "source": "database",
        }
        for component in plugin.frontend_components.all().order_by("component_name")
    ]


def _db_audit_actions(plugin: Plugin) -> list[dict]:
    return [
        {
            "action": action.action,
            "module": action.module,
            "description": action.description,
            "active": action.active,
            "source": "database",
        }
        for action in plugin.audit_action_definitions.all().order_by("module", "action")
    ]


def _runtime_plugin_apis(plugin_id: str) -> list[dict]:
    try:
        apis = plugin_manager.registry.get_all_plugin_apis().get(plugin_id, {})
    except Exception:
        apis = {}
    result = []
    for name, api in sorted(apis.items()):
        api = api or {}
        contracts = _callable_contract_from_handler(api.get("handler"), "plugin_api", name)
        result.append(_compact_hook_entry({"name": name, **contracts, **api, "source": "runtime"}))
    return result


def _runtime_plugin_hooks(plugin_id: str) -> list[dict]:
    try:
        hooks = plugin_manager.registry.get_all_plugin_hooks().get(plugin_id, {})
    except Exception:
        hooks = {}
    result = []
    for name, hook in sorted(hooks.items()):
        hook = hook or {}
        contracts = _callable_contract_from_handler(hook.get("handler"), "plugin_hook", name)
        result.append(_compact_hook_entry({"name": name, **contracts, **hook, "source": "runtime"}))
    return result


def _runtime_node_actions(plugin_id: str) -> list[dict]:
    try:
        actions = plugin_manager.registry.get_all_node_actions()
    except Exception:
        actions = {}
    prefix = f"plugin:{plugin_id}:"
    result = []
    for full_action, action in sorted(actions.items()):
        if not str(full_action).startswith(prefix):
            continue
        action = action or {}
        original_name = action.get("original_name") or str(full_action).removeprefix(prefix)
        contracts = _callable_contract_from_handler(action.get("handler"), "node_action", original_name)
        result.append(_compact_hook_entry({
            "name": original_name,
            "full_action": full_action,
            **contracts,
            "needs_signature": bool(action.get("needs_signature")),
            "handler_name": action.get("handler") or "",
            "source": "runtime",
        }))
    return result


def _runtime_frontend_components(plugin_id: str) -> list[dict]:
    try:
        components = plugin_manager.registry.get_all_frontend_components().get(plugin_id, [])
    except Exception:
        components = []
    return [
        _compact_hook_entry({
            "name": component.get("component_name") or component.get("name") or "",
            "type": component.get("component_type") or component.get("type") or "",
            "entry": component.get("entry_file") or component.get("entry") or "",
            "route": component.get("route_path") or component.get("route") or "",
            "required_permission": component.get("required_permission") or "",
            "source": "runtime",
        })
        for component in components
        if isinstance(component, dict)
    ]


def _manifest_events(manifest: dict) -> list[dict]:
    result = []
    for event in _manifest_list(manifest, "events"):
        if isinstance(event, dict):
            result.append({"name": event.get("name") or event.get("event") or "", **event, "source": "manifest"})
        else:
            result.append({"name": str(event), "source": "manifest"})
    return result


def _manifest_node_actions(manifest: dict) -> list[dict]:
    result = []
    for action in _manifest_list(manifest, "node_actions"):
        if isinstance(action, dict):
            result.append({"name": action.get("name") or action.get("action") or "", **action, "source": "manifest"})
        else:
            result.append({"name": str(action), "source": "manifest"})
    return result


def _manifest_database_models(manifest: dict) -> list[dict]:
    result = []
    for model in _manifest_list(manifest, "database_models"):
        if isinstance(model, dict):
            fields = model.get("fields") if isinstance(model.get("fields"), dict) else {}
            foreign_keys = model.get("foreign_keys") if isinstance(model.get("foreign_keys"), dict) else {}
            result.append({
                "name": model.get("name") or model.get("model") or "",
                "table": model.get("table") or "",
                "field_count": len(fields),
                "fields": sorted(str(field) for field in fields.keys())[:80],
                "field_definitions": _normalize_declared_fields(fields),
                "foreign_keys": _normalize_model_foreign_keys(foreign_keys),
                "source": "manifest",
            })
        else:
            result.append({"name": str(model), "source": "manifest"})
    return result


def _manifest_frontend_defs(manifest: dict) -> list[dict]:
    result = []
    for component in _manifest_frontend_components(manifest):
        if not isinstance(component, dict):
            continue
        result.append({
            "name": component.get("name") or component.get("component_name") or "",
            "type": component.get("type") or component.get("component_type") or "",
            "entry": component.get("entry") or component.get("entry_file") or "",
            "route": component.get("route") or component.get("route_path") or "",
            "required_permission": component.get("required_permission") or component.get("permission") or "",
            "source": "manifest",
        })
    return result


def _manifest_plugin_apis(manifest: dict) -> list[dict]:
    return [
        {"name": item.get("name") or item.get("api") or "", **item, "source": "manifest"}
        for item in _manifest_list(manifest, "plugin_apis")
        if isinstance(item, dict)
    ]


def _manifest_plugin_hooks(manifest: dict) -> list[dict]:
    return [
        {"name": item.get("name") or item.get("hook") or "", **item, "source": "manifest"}
        for item in _manifest_list(manifest, "plugin_hooks")
        if isinstance(item, dict)
    ]


def _manifest_audit_actions(manifest: dict) -> list[dict]:
    return [
        {"action": item.get("action") or item.get("name") or "", **item, "source": "manifest"}
        for item in _manifest_list(manifest, "audit_actions")
        if isinstance(item, dict)
    ]


def plugin_diagnostics(plugin_id: str) -> dict:
    plugin = get_plugin(plugin_id)
    manifest = _effective_manifest(plugin)
    catalog = devtools_catalog()
    context = None
    routes = []
    websocket_routes = []
    try:
        context = plugin_manager.registry.get_context(plugin_id)
    except Exception:
        context = None
    try:
        routes = plugin_manager.registry.get_all_api_routes().get(plugin_id, [])
    except Exception:
        routes = []
    try:
        websocket_routes = plugin_manager.registry.get_all_websocket_routes().get(plugin_id, [])
    except Exception:
        websocket_routes = []
    hook_scan = _scan_backend_hook_declarations(plugin)
    runtime_usage = _scan_frontend_runtime_usage(plugin, manifest, catalog)
    api_routes = _merge_entries(
        ("path",),
        _normalize_api_routes(routes),
        _normalize_api_routes(_manifest_list(manifest, "api_routes")),
        _normalize_api_routes(hook_scan["api_routes"]),
    )
    websocket_route_defs = _merge_entries(
        ("path",),
        _normalize_websocket_routes(websocket_routes),
        _normalize_websocket_routes(_manifest_list(manifest, "websocket_routes")),
        _normalize_websocket_routes(hook_scan["websocket_routes"]),
    )
    event_definitions = _merge_entries(
        ("name",),
        _db_event_definitions(plugin),
        _manifest_events(manifest),
        hook_scan["events"],
    )
    event_handler_definitions = _merge_entries(
        ("name", "handler_name"),
        _db_event_handlers(plugin),
        hook_scan["events"],
    )
    node_actions = _merge_entries(
        ("full_action", "name"),
        _db_node_actions(plugin),
        _manifest_node_actions(manifest),
        _runtime_node_actions(plugin_id),
        hook_scan["node_actions"],
    )
    database_models = _enrich_model_relations(
        _merge_entries(
            ("table", "name"),
            _manifest_database_models(manifest),
            hook_scan["database_models"],
        )
    )
    frontend_components = _merge_entries(
        ("name", "entry"),
        _db_frontend_components(plugin),
        _manifest_frontend_defs(manifest),
        _runtime_frontend_components(plugin_id),
        hook_scan["frontend_components"],
    )
    plugin_apis = _merge_entries(
        ("name",),
        _manifest_plugin_apis(manifest),
        _runtime_plugin_apis(plugin_id),
        hook_scan["plugin_apis"],
    )
    plugin_hooks = _merge_entries(
        ("name",),
        _manifest_plugin_hooks(manifest),
        _runtime_plugin_hooks(plugin_id),
        hook_scan["plugin_hooks"],
    )
    audit_actions = _merge_entries(
        ("action", "module"),
        _db_audit_actions(plugin),
        _manifest_audit_actions(manifest),
        hook_scan["audit_actions"],
    )

    latest_build = PluginBuildArtifact.objects.filter(plugin=plugin).order_by("-created_at").first()
    latest_snapshot = PluginInstallSnapshot.objects.filter(plugin=plugin).order_by("-created_at").first()
    latest_lifecycle = PluginLifecycleRun.objects.filter(plugin=plugin).order_by("-created_at").first()
    latest_lifecycle_history = PluginLifecycleHistory.objects.filter(plugin_name=plugin.name).order_by("-created_at").first()
    latest_devtools_job = PluginDevtoolsJob.objects.filter(plugin_name=plugin.name).order_by("-created_at").first()
    return {
        "plugin": {
            "id": plugin.name,
            "version": plugin.version,
            "status": plugin.status,
            "validation_status": plugin.validation_status,
            "validation_errors": plugin.validation_errors or [],
            "sandbox_disabled": plugin.sandbox_disabled,
            "sandbox_confirmed": plugin.sandbox_confirmed,
            "loaded": bool(context),
            "error_message": plugin.error_message,
        },
        "manifest": {
            "sdk_version": manifest.get("sdk_version"),
            "host_version": manifest.get("host_version"),
            "package_format": manifest.get("package_format", 1),
            "capabilities": _manifest_capabilities(manifest),
            "frontend_root": (manifest.get("frontend") or {}).get("root") if isinstance(manifest.get("frontend"), dict) else "frontend",
            "sourcemap": bool((manifest.get("frontend") or {}).get("sourcemap")) if isinstance(manifest.get("frontend"), dict) else False,
        },
        "registry": {
            "api_routes": api_routes,
            "websocket_routes": websocket_route_defs,
            "events": len(event_definitions),
            "event_handlers": len(event_handler_definitions),
            "event_definitions": event_definitions,
            "event_handler_definitions": event_handler_definitions,
            "plugin_apis": plugin_apis,
            "plugin_hooks": plugin_hooks,
            "node_actions": node_actions,
            "database_models": database_models,
            "audit_actions": audit_actions,
            "frontend_components": len(frontend_components),
            "frontend_component_definitions": frontend_components,
            "preferences": plugin.user_preferences.count(),
            "hook_scan": {
                "scanned_files": hook_scan["scanned_files"],
                "truncated": hook_scan["truncated"],
            },
        },
        "runtime_usage": {
            "frontend_sdk": runtime_usage["frontend_sdk"],
            "frontend_ui": runtime_usage["frontend_ui"],
            "scanned_files": runtime_usage["scanned_files"],
            "scanned_bytes": runtime_usage["scanned_bytes"],
            "truncated": runtime_usage["truncated"],
            "available": runtime_usage["available"],
            "source": runtime_usage["source"],
        },
        "artifacts": {
            "latest_build": {
                "package_hash": latest_build.package_hash,
                "signature_verified": latest_build.signature_verified,
                "created_at": latest_build.created_at.isoformat(),
            }
            if latest_build
            else None,
            "latest_snapshot": {
                "version": latest_snapshot.version,
                "package_hash": latest_snapshot.package_hash,
                "created_at": latest_snapshot.created_at.isoformat(),
            }
            if latest_snapshot
            else None,
            "latest_lifecycle": {
                "lifecycle": latest_lifecycle.lifecycle,
                "status": latest_lifecycle.status,
                "created_at": latest_lifecycle.created_at.isoformat(),
            }
            if latest_lifecycle
            else None,
            "latest_lifecycle_history": {
                "lifecycle": latest_lifecycle_history.lifecycle,
                "status": latest_lifecycle_history.status,
                "created_at": latest_lifecycle_history.created_at.isoformat(),
            }
            if latest_lifecycle_history
            else None,
            "latest_devtools_job": serialize_devtools_job(latest_devtools_job) if latest_devtools_job else None,
        },
    }


def _json_preview_value(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, bytes):
        return f"<bytes:{len(value)}>"
    return _safe_jsonable(value)


def _coerce_page_size(value: Any, default: int = 25, max_size: int = 100) -> int:
    try:
        page_size = int(value or default)
    except Exception:
        page_size = default
    return min(max(page_size, 1), max_size)


def _coerce_page(value: Any) -> int:
    try:
        page = int(value or 1)
    except Exception:
        page = 1
    return max(page, 1)


def _model_definition_map(plugin_id: str) -> dict[str, dict]:
    registry = plugin_diagnostics(plugin_id).get("registry") or {}
    models = registry.get("database_models") or []
    result: dict[str, dict] = {}
    for item in models:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        table = str(item.get("table") or "").strip()
        if name:
            result[name] = item
        if table:
            result[table] = item
    return result


def _resolve_plugin_model_definition(plugin_id: str, model_name: str) -> tuple[Plugin, dict, str]:
    plugin = get_plugin(plugin_id)
    model_name = str(model_name or "").strip()
    if not model_name:
        raise PluginDevtoolsError("缺少模型名称")
    definitions = _model_definition_map(plugin_id)
    definition = definitions.get(model_name)
    if definition is None:
        raise LookupError(f"插件模型不存在: {model_name}")
    raw_table = str(definition.get("table") or definition.get("name") or model_name).strip()
    table_name = normalize_plugin_table_name(plugin_id, raw_table)
    return plugin, definition, table_name


def _declared_field_map(definition: dict) -> dict[str, dict]:
    result: dict[str, dict] = {}
    for field in definition.get("field_definitions") or []:
        if not isinstance(field, dict):
            continue
        name = str(field.get("name") or "").strip()
        if name:
            result[name] = field
    for relation in definition.get("relations") or definition.get("foreign_keys") or []:
        if not isinstance(relation, dict):
            continue
        name = str(relation.get("field") or relation.get("name") or "").strip()
        if not name:
            continue
        result.setdefault(name, {"name": name})
        result[name]["foreign_key"] = {
            key: value
            for key, value in relation.items()
            if key not in {"field", "name"}
        }
    return result


def _declared_fields_with_relations(definition: dict) -> list[dict]:
    return list(_declared_field_map(definition).values())


def _constraint_metadata_by_column(constraints: dict) -> dict[str, dict]:
    by_column: dict[str, dict] = {}
    for constraint_name, constraint in (constraints or {}).items():
        if not isinstance(constraint, dict):
            continue
        columns = constraint.get("columns") or []
        if not isinstance(columns, (list, tuple)):
            continue
        for column_name in columns:
            column = str(column_name)
            meta = by_column.setdefault(
                column,
                {
                    "primary_key": False,
                    "unique": False,
                    "indexed": False,
                    "foreign_keys": [],
                    "constraints": [],
                },
            )
            meta["primary_key"] = bool(meta["primary_key"] or constraint.get("primary_key"))
            meta["unique"] = bool(meta["unique"] or constraint.get("unique"))
            meta["indexed"] = bool(meta["indexed"] or constraint.get("index"))
            meta["constraints"].append(str(constraint_name))
            foreign_key = constraint.get("foreign_key")
            if foreign_key:
                try:
                    target_table, target_column = foreign_key
                except Exception:
                    target_table, target_column = "", ""
                meta["foreign_keys"].append({
                    "table": str(target_table or ""),
                    "column": str(target_column or ""),
                    "source": "database",
                })
    return by_column


def _relations_from_database_constraints(constraints: dict) -> list[dict]:
    """从当前数据库 introspection 结果中提取真实外键关系。"""

    relations: dict[str, dict] = {}
    for constraint_name, constraint in (constraints or {}).items():
        if not isinstance(constraint, dict):
            continue
        foreign_key = constraint.get("foreign_key")
        if not foreign_key:
            continue
        columns = constraint.get("columns") or []
        if not isinstance(columns, (list, tuple)):
            continue
        try:
            target_table, target_column = foreign_key
        except Exception:
            target_table, target_column = "", ""
        for column_name in columns:
            field_name = str(column_name or "").strip()
            if not field_name:
                continue
            relations[field_name] = _compact_hook_entry(
                {
                    "field": field_name,
                    "to": "",
                    "table": str(target_table or ""),
                    "column": str(target_column or "id"),
                    "on_delete": "",
                    "related_name": "",
                    "declared": False,
                    "inferred": False,
                    "source": "database",
                    "constraint": str(constraint_name),
                }
            )
    return list(relations.values())


def _merge_model_relations(*groups: list[dict]) -> list[dict]:
    """按字段合并模型声明、推断关系和数据库真实约束。"""

    merged: dict[str, dict] = {}
    for group in groups:
        for relation in group or []:
            if not isinstance(relation, dict):
                continue
            field_name = str(relation.get("field") or relation.get("name") or "").strip()
            if not field_name:
                continue
            current = merged.get(field_name, {})
            next_relation = _compact_hook_entry({**current, **relation})
            if current.get("source") == "database":
                next_relation["source"] = "database"
            merged[field_name] = next_relation
    return list(merged.values())


def _pagination_payload(page: int, page_size: int, total: int) -> dict:
    max_page = max((total + page_size - 1) // page_size, 1)
    current = min(max(page, 1), max_page)
    return {
        "page": current,
        "page_size": page_size,
        "total": total,
        "max_page": max_page,
        "has_previous": current > 1,
        "has_next": current < max_page,
    }


def list_model_rows(plugin_id: str, model_name: str, *, page: int = 1, page_size: int = 25) -> dict:
    _plugin, definition, table_name = _resolve_plugin_model_definition(plugin_id, model_name)
    page = _coerce_page(page)
    page_size = _coerce_page_size(page_size)
    offset = (page - 1) * page_size
    tables = set(connection.introspection.table_names())
    if table_name not in tables:
        return {
            "model": definition,
            "table": table_name,
            "declared_fields": _declared_fields_with_relations(definition),
            "relations": definition.get("relations") or [],
            "columns": [],
            "rows": [],
            "pagination": _pagination_payload(page, page_size, 0),
            "available": False,
            "message": "模型表尚未创建或当前数据库不可访问",
        }

    quoted_table = connection.ops.quote_name(table_name)
    with connection.cursor() as cursor:
        description = connection.introspection.get_table_description(cursor, table_name)
        try:
            constraints = connection.introspection.get_constraints(cursor, table_name)
        except Exception:
            constraints = {}
        constraint_by_column = _constraint_metadata_by_column(constraints)
        database_relations = _relations_from_database_constraints(constraints)
        declared_fields = _declared_field_map(definition)
        columns = [
            {
                "name": column.name,
                "type_code": str(column.type_code),
                "null_ok": bool(column.null_ok),
                "display_size": column.display_size,
                "internal_size": column.internal_size,
                "declared": declared_fields.get(column.name, {}),
                **constraint_by_column.get(column.name, {}),
            }
            for column in description
        ]
        select_columns = [connection.ops.quote_name(column["name"]) for column in columns]
        cursor.execute(f"SELECT COUNT(*) FROM {quoted_table}")
        total = int(cursor.fetchone()[0] or 0)
        if select_columns:
            cursor.execute(
                f"SELECT {', '.join(select_columns)} FROM {quoted_table} LIMIT %s OFFSET %s",
                [page_size, offset],
            )
            rows = [
                {columns[index]["name"]: _json_preview_value(value) for index, value in enumerate(row)}
                for row in cursor.fetchall()
            ]
        else:
            rows = []
    return {
        "model": definition,
        "table": table_name,
        "declared_fields": _declared_fields_with_relations(definition),
        "relations": _merge_model_relations(definition.get("relations") or [], database_relations),
        "columns": columns,
        "rows": rows,
        "pagination": _pagination_payload(page, page_size, total),
        "available": True,
    }


def list_audit_records(plugin_id: str, *, page: int = 1, page_size: int = 25) -> dict:
    from src.apps.audit.models import Audit

    plugin = get_plugin(plugin_id)
    page = _coerce_page(page)
    page_size = _coerce_page_size(page_size)
    module_prefix = normalize_audit_module(plugin.name, "")
    qs = Audit.objects.filter(module__startswith=module_prefix).order_by("-time")
    total = qs.count()
    rows = []
    for record in qs[(page - 1) * page_size : page * page_size]:
        rows.append({
            "id": record.id,
            "time": record.time.isoformat() if record.time else None,
            "action": record.action,
            "action_id": record.action_id,
            "module": record.module,
            "module_id": record.module_id,
            "category": record.category,
            "severity": record.severity,
            "content": record.content,
            "request_id": record.request_id,
            "user_id": record.user_id,
        })
    return {
        "module_prefix": module_prefix,
        "definitions": (plugin_diagnostics(plugin_id).get("registry") or {}).get("audit_actions") or [],
        "rows": rows,
        "pagination": _pagination_payload(page, page_size, total),
    }


def probe_plugin_hook(plugin_id: str, *, hook_name: str, payload: dict | None = None, confirm: bool = False) -> dict:
    plugin = get_plugin(plugin_id)
    hook_name = str(hook_name or "").strip()
    if not hook_name:
        raise PluginDevtoolsError("缺少 Hook 名称")
    hooks = (plugin_diagnostics(plugin_id).get("registry") or {}).get("plugin_hooks") or []
    hook = next((item for item in hooks if item.get("name") == hook_name), None)
    if hook is None:
        raise LookupError(f"插件 Hook 不存在: {hook_name}")
    payload = payload or {}
    if not isinstance(payload, dict):
        raise PluginDevtoolsError("Hook payload 必须是对象")
    if not confirm:
        return {
            "dry_run": True,
            "hook": hook,
            "payload": mask_sensitive_fields(payload),
            "message": "未设置 confirm=true，未执行 Hook",
        }
    result = plugin_manager.registry.trigger_plugin_hook("system", plugin.name, hook_name, payload)
    return {
        "dry_run": False,
        "hook": hook,
        "result": mask_sensitive_fields(_safe_jsonable(result)),
    }


def _run_async_sync(awaitable):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)
    raise PluginDevtoolsUnavailableError("当前线程已有事件循环，无法同步执行节点 Action probe")


def probe_node_action(plugin_id: str, *, action_name: str, payload: dict | None = None, confirm: bool = False) -> dict:
    plugin = get_plugin(plugin_id)
    action_name = str(action_name or "").strip()
    if not action_name:
        raise PluginDevtoolsError("缺少节点 Action 名称")
    actions = (plugin_diagnostics(plugin_id).get("registry") or {}).get("node_actions") or []
    action = next(
        (
            item for item in actions
            if item.get("full_action") == action_name
            or item.get("name") == action_name
            or f"plugin:{plugin.name}:{item.get('name')}" == action_name
        ),
        None,
    )
    if action is None:
        raise LookupError(f"插件节点 Action 不存在: {action_name}")
    full_action = action.get("full_action") or f"plugin:{plugin.name}:{action.get('name')}"
    payload = payload or {}
    if not isinstance(payload, dict):
        raise PluginDevtoolsError("Action payload 必须是对象")
    if not confirm:
        return {
            "dry_run": True,
            "action": action,
            "full_action": full_action,
            "payload": mask_sensitive_fields(payload),
            "message": "未设置 confirm=true，未执行节点 Action",
        }
    result = _run_async_sync(plugin_manager.handle_plugin_action(full_action, payload))
    return {
        "dry_run": False,
        "action": action,
        "full_action": full_action,
        "result": mask_sensitive_fields(_safe_jsonable(result)),
    }


def validate_devtools_request(payload: dict) -> dict:
    plugin_id = str((payload or {}).get("plugin_id") or "").strip()
    if plugin_id:
        diagnostics = plugin_diagnostics(plugin_id)
        warnings = []
        manifest = get_plugin(plugin_id).manifest or {}
        if not manifest.get("sdk_version"):
            warnings.append({"code": "PLUGIN_SDK_VERSION_MISSING", "message": "manifest 未声明 sdk_version，建议迁移到 ^2.0"})
        if int(manifest.get("package_format") or 1) < 2:
            warnings.append({"code": "PLUGIN_PACKAGE_FORMAT_LEGACY", "message": "旧 package_format 可继续加载，但新包默认应使用 2"})
        return {"valid": not diagnostics["plugin"]["validation_errors"], "warnings": warnings, "diagnostics": diagnostics}
    return {"valid": True, "warnings": [], "catalog": devtools_catalog()}


def test_devtools_request(payload: dict) -> dict:
    target = str((payload or {}).get("target") or "all").strip() or "all"
    return {
        "completed": True,
        "target": target,
        "available_targets": ["unit", "component", "contract", "e2e", "security", "a11y"],
        "result": validate_devtools_request(payload),
    }


def analyze_devtools_request(payload: dict) -> dict:
    plugin_id = str((payload or {}).get("plugin_id") or "").strip()
    data = {"budgets": {"initial_js_gzip_kb": 250, "lazy_chunk_gzip_kb": 150, "active_streams_after_unmount": 0}}
    if plugin_id:
        data["diagnostics"] = plugin_diagnostics(plugin_id)
    return data


def profile_devtools_request(payload: dict) -> dict:
    plugin_id = str((payload or {}).get("plugin_id") or "").strip()
    return {
        "profile": {
            "mode": "snapshot",
            "checks": ["long_tasks", "request_waterfall", "stream_leaks", "timer_leaks", "listener_leaks"],
        },
        "diagnostics": plugin_diagnostics(plugin_id) if plugin_id else None,
    }


def serialize_devtools_job(job: PluginDevtoolsJob) -> dict:
    return {
        "job_id": str(job.id),
        "job_type": job.job_type,
        "status": job.status,
        "plugin_id": job.plugin_name,
        "actor_id": job.actor_id,
        "idempotency_key": job.idempotency_key,
        "worker_task_id": job.worker_task_id,
        "payload": mask_sensitive_fields(job.payload or {}),
        "result": mask_sensitive_fields(job.result or {}),
        "error_message": job.error_message,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
    }


def _devtools_job_dedupe_key(actor_id: int | None, job_type: str, plugin_id: str, idempotency_key: str) -> str:
    raw = f"{actor_id or 0}:{job_type}:{plugin_id}:{idempotency_key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _enqueue_devtools_worker_task(job_id: str) -> None:
    try:
        from src.apps.workers.task_queue import TaskQueue

        worker_task_id = TaskQueue.enqueue(
            queue=DEVTOOLS_JOB_QUEUE,
            task_type=DEVTOOLS_JOB_TASK_TYPE,
            payload={"job_id": str(job_id)},
            idempotency_key=f"plugin-devtools:{job_id}",
        )
        PluginDevtoolsJob.objects.filter(id=job_id).update(worker_task_id=worker_task_id, updated_at=timezone.now())
    except Exception as exc:
        PluginDevtoolsJob.objects.filter(id=job_id).update(
            status="failed",
            error_message=f"任务入队失败: {exc}"[:2000],
            finished_at=timezone.now(),
            updated_at=timezone.now(),
        )


@transaction.atomic
def enqueue_devtools_job(job_type: str, payload: dict, *, actor_id: int | None, idempotency_key: str = "") -> dict:
    job_type = str(job_type or "").strip()
    if job_type not in {"validate", "test", "analyze", "profile"}:
        raise PluginDevtoolsError(f"不支持的 devtools 任务类型: {job_type}")

    payload = dict(payload or {})
    plugin_id = str(payload.get("plugin_id") or "").strip()
    plugin = get_plugin(plugin_id) if plugin_id else None
    idempotency_key = str(idempotency_key or payload.get("idempotency_key") or "").strip()[:128]
    dedupe_key = _devtools_job_dedupe_key(actor_id, job_type, plugin_id, idempotency_key) if idempotency_key else None

    if dedupe_key:
        existing = PluginDevtoolsJob.objects.filter(dedupe_key=dedupe_key).order_by("-created_at").first()
        if existing is not None:
            return {"queued": existing.status in {"queued", "running"}, "reused": True, "job": serialize_devtools_job(existing)}

    job = PluginDevtoolsJob.objects.create(
        job_type=job_type,
        status="queued",
        plugin=plugin,
        plugin_name=plugin.name if plugin else plugin_id,
        actor_id=actor_id,
        idempotency_key=idempotency_key,
        dedupe_key=dedupe_key,
        payload=payload,
    )
    transaction.on_commit(lambda: _enqueue_devtools_worker_task(str(job.id)))
    return {"queued": True, "reused": False, "job": serialize_devtools_job(job)}


def get_devtools_job(job_id: str, *, actor_id: int | None, include_all: bool = False) -> dict:
    qs = PluginDevtoolsJob.objects.select_related("plugin", "actor")
    if not include_all:
        qs = qs.filter(actor_id=actor_id)
    job = qs.filter(id=job_id).first()
    if job is None:
        raise LookupError("Devtools job 不存在")
    return {"job": serialize_devtools_job(job)}


def _execute_devtools_job(job_type: str, payload: dict) -> dict:
    if job_type == "validate":
        return validate_devtools_request(payload)
    if job_type == "test":
        return test_devtools_request(payload)
    if job_type == "analyze":
        return analyze_devtools_request(payload)
    if job_type == "profile":
        return profile_devtools_request(payload)
    raise PluginDevtoolsError(f"不支持的 devtools 任务类型: {job_type}")


def run_devtools_job_worker(payload: dict) -> dict:
    job_id = str((payload or {}).get("job_id") or "").strip()
    if not job_id:
        raise PluginDevtoolsError("缺少 job_id")

    job = PluginDevtoolsJob.objects.filter(id=job_id).first()
    if job is None:
        raise LookupError(f"Devtools job 不存在: {job_id}")
    if job.status in DEVTOOLS_JOB_TERMINAL_STATUSES:
        return {"success": True, "job": serialize_devtools_job(job), "already_finished": True}

    PluginDevtoolsJob.objects.filter(id=job.id).update(status="running", started_at=timezone.now(), updated_at=timezone.now())
    job.refresh_from_db()
    try:
        result = _execute_devtools_job(job.job_type, job.payload or {})
        PluginDevtoolsJob.objects.filter(id=job.id).update(
            status="succeeded",
            result=result,
            error_message="",
            finished_at=timezone.now(),
            updated_at=timezone.now(),
        )
    except Exception as exc:
        PluginDevtoolsJob.objects.filter(id=job.id).update(
            status="failed",
            error_message=str(exc)[:2000],
            finished_at=timezone.now(),
            updated_at=timezone.now(),
        )
    job.refresh_from_db()
    return {"success": job.status == "succeeded", "job": serialize_devtools_job(job)}


def storage_probe(plugin_id: str, *, prefix: str = "") -> dict:
    plugin = get_plugin(plugin_id)
    try:
        from src.apps.plugin.core.port_adapters import StoragePortAdapter

        # 插件目录经管理器双根解析（内置根可能处于分组嵌套布局）。
        plugin_dir, _is_builtin = plugin_manager.resolve_plugin_dir(str(plugin.directory_name))
        port = StoragePortAdapter(plugin.name, plugin_dir)
        objects = port.list_objects(plugin.name, str(prefix or ""))
        object_count = len(objects) if isinstance(objects, (list, tuple)) else None
    except Exception:
        object_count = None
    return {
        "plugin_id": plugin.name,
        "storage": {
            "prefix": str(prefix or ""),
            "object_count": object_count,
            "returns_sensitive_values": False,
            "note": "storage-probe 只返回脱敏摘要，不返回对象内容、Secret、预签名 URL 或 ticket",
        },
    }


def stream_probe(plugin_id: str, *, stream_id: str = "") -> dict:
    plugin = get_plugin(plugin_id)
    from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter

    adapter = RealtimeStreamPortAdapter()
    active = []
    registry = adapter._registry
    prefix = f"plugin/{plugin.name}/"
    for key in registry:
        if key.startswith(prefix) and (not stream_id or key == stream_id):
            active.append({"stream_id": key, "owned_by_plugin": True})
    return {
        "plugin_id": plugin.name,
        "streams": active,
        "redacted": True,
    }


def source_map_index(plugin_id: str) -> dict:
    plugin = get_plugin(plugin_id)
    latest_build = PluginBuildArtifact.objects.filter(plugin=plugin).order_by("-created_at").first()
    source_map_payload = latest_build.source_map_index if latest_build else {}
    if not isinstance(source_map_payload, dict):
        source_map_payload = {}
    maps = source_map_payload.get("maps") or source_map_payload.get("entries") or []
    if not isinstance(maps, list):
        maps = []
    entries = [_compact_hook_entry(item if isinstance(item, dict) else {"file": str(item)}) for item in maps]
    available = latest_build is not None and bool(entries)
    return {
        "plugin_id": plugin.name,
        "build_id": str(latest_build.id) if latest_build else "",
        "package_hash": latest_build.package_hash if latest_build else "",
        "source_map_index": mask_sensitive_fields(source_map_payload),
        "entries": entries,
        "maps": entries,
        "available": available,
        "message": "" if available else "当前插件没有可用的 Source Map 索引；请先运行 package_format 2 构建或上传私有 Source Map。",
        "private_upload_supported": True,
        "dev_vscode_links": True,
    }


def _lookup_source_frame(source_map_index_payload: dict, file_path: str, line: int, column: int) -> dict | None:
    maps = source_map_index_payload.get("maps") if isinstance(source_map_index_payload, dict) else []
    if not isinstance(maps, list):
        return None
    normalized_file = str(file_path or "").split("?")[0]
    basename = Path(normalized_file).name
    for item in maps:
        if not isinstance(item, dict):
            continue
        generated = str(item.get("file") or item.get("map") or "")
        if generated and generated not in normalized_file and Path(generated).name != basename:
            continue
        sources = item.get("sources") or []
        if not sources:
            continue
        return {
            "file": str(sources[0]),
            "line": line,
            "column": column,
            "map": item.get("map"),
            "inferred": True,
        }
    return None


def symbolicate_stacktrace(plugin_id: str, payload: dict) -> dict:
    plugin = get_plugin(plugin_id)
    stack = str((payload or {}).get("stack") or "")
    trace_id = str((payload or {}).get("trace_id") or uuid.uuid4())
    latest_build = PluginBuildArtifact.objects.filter(plugin=plugin).order_by("-created_at").first()
    index_payload = latest_build.source_map_index if latest_build else {}
    frames = []
    for raw_line in stack.splitlines()[:100]:
        line = raw_line.strip()
        if not line:
            continue
        source = None
        match = STACK_FRAME_RE.search(line)
        if match:
            source = _lookup_source_frame(
                index_payload,
                match.group("file"),
                int(match.group("line")),
                int(match.group("column")),
            )
        frames.append({"raw": line, "symbolicated": line, "source": source})
    matched_frames = [frame for frame in frames if frame.get("source")]
    return {
        "trace_id": trace_id,
        "frames": frames,
        "matched_frames": len(matched_frames),
        "available": latest_build is not None,
        "message": ""
        if matched_frames
        else "未找到可反解的源码帧；请确认堆栈来自当前插件构建产物并已生成 Source Map。",
        "redacted": True,
    }


def source_index_for_exception(plugin_id: str, exc: Exception) -> dict:
    tb = traceback.extract_tb(exc.__traceback__)
    frames = []
    try:
        # 插件目录经管理器双根解析（内置根可能处于分组嵌套布局）。
        plugin_dir_str, _is_builtin = plugin_manager.resolve_plugin_dir(
            str(get_plugin(plugin_id).directory_name)
        )
        plugin_dir = Path(plugin_dir_str) if plugin_dir_str else None
    except Exception:
        plugin_dir = None
    for frame in tb:
        filename = Path(frame.filename)
        rel = str(filename)
        if plugin_dir:
            try:
                rel = str(filename.resolve().relative_to(plugin_dir.resolve()))
            except Exception:
                rel = filename.name
        frames.append({
            "file": rel,
            "function": frame.name,
            "line": frame.lineno,
            "code": frame.line,
            "digest": hashlib.sha256(f"{rel}:{frame.name}:{frame.lineno}".encode("utf-8")).hexdigest()[:16],
        })
    return {"plugin_id": plugin_id, "frames": frames}
