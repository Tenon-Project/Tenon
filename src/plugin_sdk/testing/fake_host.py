"""插件 Fake Host。

用于 unit/component/contract 测试，不启动真实宿主。
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import random
import uuid
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, TypeAlias

from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.container_images import ContainerImageSummary
from src.plugin_sdk.events import PluginEvent
from src.plugin_sdk.cache_namespace import CacheRead, CacheWrite
from src.plugin_sdk.data import (
    AtomicUpdate, CreateRecord, DataFilter, DataPredicate, DataQuery, PageDTO, RecordDTO, RecordKey,
    NamedQueryRequest, RelationPath, ScalarResultDTO, UpdateRecord, _RecordOperation,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginQuotaError,
    PluginValidationError,
)


JsonPrimitive: TypeAlias = str | int | float | bool | datetime | None
JsonValue: TypeAlias = JsonPrimitive | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]


def _json_request_value(value: object) -> str:
    """把请求数据中的非 JSON 原生值转成字符串；仅支持 ``datetime``。"""
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"FakeRequest.body 不支持 {type(value).__name__}")


@dataclass(frozen=True)
class FakeRequest:
    """测试用请求对象，模拟插件 API handler 常用字段。"""

    method: str
    path: str
    data: JsonValue = field(default_factory=dict)
    query_params: JsonObject = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    user_id: int = 1
    path_params: dict[str, str] = field(default_factory=dict)

    @property
    def body(self) -> bytes:
        """返回与 Django 请求一致的 UTF-8 JSON 字节串。"""

        import json

        if isinstance(self.data, bytes):
            return self.data
        if isinstance(self.data, str):
            return self.data.encode("utf-8")
        return json.dumps(
            self.data,
            ensure_ascii=False,
            default=_json_request_value,
        ).encode("utf-8")

    @property
    def GET(self) -> JsonObject:
        """返回查询参数，兼容类 Django 请求对象的读取习惯。"""

        return self.query_params


@dataclass(frozen=True)
class FakeHookCall:
    """测试用 Hook 调用 fixture，记录名称、参数和调用者。"""

    name: str
    payload: JsonObject = field(default_factory=dict)
    caller_plugin_id: str = ""
    user_id: int = 1


@dataclass(frozen=True)
class FakePluginApiCall:
    """测试用 plugin_api 调用 fixture，记录目标 API 和 payload。"""

    name: str
    payload: JsonObject = field(default_factory=dict)
    caller_plugin_id: str = ""
    user_id: int = 1


@dataclass
class _DeclaredV3Model:
    """Fake Host 中声明式 v3 数据模型的内存替身。"""

    fields: dict[str, str]
    operations: set[str]
    readable_fields: set[str]
    writable_fields: set[str]
    rows: list[dict[str, JsonValue]] = field(default_factory=list)
    idempotency: dict[str, int] = field(default_factory=dict)
    next_integer_id: int = 1
    filters: dict[str, frozenset[str]] = field(default_factory=dict)
    ordering: frozenset[str] = frozenset()
    scope_kind: str = "plugin"
    user_field: str = "user_id"
    project_field: str = "project_id"
    version_field: str = ""
    idempotency_field: str = ""
    relations: dict[str, "_DeclaredV3Relation"] = field(default_factory=dict)
    named_queries: dict[str, "_DeclaredV3NamedQuery"] = field(default_factory=dict)
    defaults: dict[str, JsonValue] = field(default_factory=dict)
    auto_now_add_fields: frozenset[str] = frozenset()
    auto_now_fields: frozenset[str] = frozenset()
    atomic_updates: dict[str, tuple[str, str]] = field(default_factory=dict)


@dataclass(frozen=True)
class _DeclaredV3Relation:
    """声明式 v3 模型关系的替身定义。"""

    target: str
    direction: str
    local_field: str
    remote_field: str
    cardinality: str
    max_page_size: int
    filters: Mapping[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class _DeclaredV3NamedQuery:
    """声明式 v3 命名查询的替身定义。"""

    name: str
    result: str
    filters: Mapping[str, frozenset[str]]
    aggregate: str = ""
    field: str = ""
    group_fields: tuple[str, ...] = ()
    max_groups: int = 0


@dataclass(frozen=True)
class _DeclaredV3CacheNamespace:
    """声明式 v3 缓存命名空间的替身定义。"""

    operations: frozenset[str]
    key_fields: tuple[tuple[str, str], ...]
    default_ttl_seconds: int
    max_ttl_seconds: int
    max_value_bytes: int
    enum_values: Mapping[str, frozenset[str]] = field(default_factory=dict)


@dataclass
class FakeHostGateway:
    """Fake Host 的能力网关替身：记录调用并按能力名分发 mock 实现。"""

    plugin_id: str = "test-plugin"
    # 真实网关从宿主适配器解析插件根目录；替身必须提供同名字段，否则
    # SdkPluginContext 构造会直接 AttributeError。
    plugin_dir: str = ""
    resources: dict[str, bytes] = field(default_factory=dict)
    permissions: set[str] = field(default_factory=set)
    capabilities: dict[str, str] = field(default_factory=lambda: {
        "realtime": "1",
        "preferences": "1",
        "storage": "1",
        "devtools": "1",
        "upload": "1",
        "download": "1",
        "tasks": "1",
        "notifications": "1",
        "object_storage": "1",
        "i18n": "1",
        "time": "1",
        "theme": "1",
        "a11y": "1",
        "lifecycle": "1",
        "gateway": "1",
    })
    current_user: dict[str, Any] = field(default_factory=lambda: {"id": 1, "username": "tester", "permissions": []})
    settings: dict[str, Any] = field(default_factory=dict)
    preferences: dict[tuple[int, str, str], Any] = field(default_factory=dict)
    streams: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    secrets: dict[tuple[str, str], str] = field(default_factory=dict)
    tasks: dict[str, dict[str, Any]] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    event_subscriptions: dict[str, list[Any]] = field(default_factory=dict)
    audit_records: list[dict[str, Any]] = field(default_factory=list)
    messages: list[dict[str, Any]] = field(default_factory=list)
    message_idempotency: dict[str, dict[str, Any]] = field(default_factory=dict)
    approvals: dict[str, dict[str, Any]] = field(default_factory=dict)
    storage_files: dict[str, Any] = field(default_factory=dict)
    object_storage: dict[str, bytes] = field(default_factory=dict)
    scheduler_jobs: dict[str, Any] = field(default_factory=dict)
    container_images: list[ContainerImageSummary] = field(default_factory=list)
    worker_handlers: dict[str, Any] = field(default_factory=dict)
    worker_terminal_failure_handlers: dict[str, Any] = field(default_factory=dict)
    resource_runtime_event_handler: Any = None
    calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = field(default_factory=list)
    fixtures: list[FakeRequest | PluginEvent | FakeHookCall | FakePluginApiCall] = field(default_factory=list)
    fixed_time: int = 1_700_000_000
    random_seed: int = 42
    uuid_counter: int = 0
    is_api_v2: bool = True
    declared_v3_models: dict[str, _DeclaredV3Model] = field(default_factory=dict)
    declared_v3_cache_namespaces: dict[str, _DeclaredV3CacheNamespace] = field(default_factory=dict)
    v3_cache_values: dict[tuple[str, tuple[tuple[str, JsonValue], ...]], JsonValue] = field(default_factory=dict)
    v3_cache_expires_at: dict[tuple[str, tuple[tuple[str, JsonValue], ...]], int] = field(default_factory=dict)
    project_ids: tuple[str, ...] = ()
    v3_transaction_snapshots: list[tuple[dict[str, _DeclaredV3Model], dict[tuple[str, tuple[tuple[str, JsonValue], ...]], JsonValue], dict[tuple[str, tuple[tuple[str, JsonValue], ...]], int]]] = field(default_factory=list)
    gateway_endpoints: dict[str, dict[str, Any]] = field(default_factory=dict)
    gateway_routes: dict[str, dict[str, Any]] = field(default_factory=dict)
    gateway_grant_epochs: dict[tuple[str, str, str], int] = field(default_factory=dict)
    gateway_mutations: dict[tuple[str, str], tuple[str, dict[str, Any]]] = field(default_factory=dict)
    gateway_revision: int = 0

    def has_permission(self, permission: str) -> bool:
        """检查当前 Fake Host 或当前用户是否拥有权限。"""

        return "*" in self.permissions or permission in self.permissions or permission in set(self.current_user.get("permissions") or [])

    def _record_call(self, operation, args, kwargs):
        """记录一次能力调用；数据事务进行期间禁止外部能力调用。"""
        if self.v3_transaction_snapshots:
            raise PluginConflictError(f"数据事务中禁止调用外部能力: {operation}")

        self.calls.append((operation, args, kwargs))

    def call(self, operation: str, *args, **kwargs):
        """按能力名称调用 Fake Host mock 实现。"""
        self._record_call(operation, args, kwargs)
        handlers = {
            "settings.get": self._settings_get,
            "settings.set": self._settings_set,
            "settings.initialize_if_empty": self._settings_initialize_if_empty,
            "permissions.check": self._permissions_check,
            "auth.has_two_factor": self._auth_has_two_factor,
            "capabilities.available": self._capabilities_available,
            "events.publish": self._events_publish,
            "events.subscribe": self._events_subscribe,
            "events.subscribe_once": self._events_subscribe,
            "events.unsubscribe": self._events_unsubscribe,
            "audit.write": self._audit_write,
            "http.success": lambda data=None, message=None, **kw: {"status": 1, "message": message or "success", "data": data, **kw},
            "http.fail": lambda message=None, **kw: {"status": 0, "message": message or "failed", **kw},
            "http.error": lambda message=None, **kw: {"status": 0, "message": message or "error", **kw},
            "http.file_response": lambda filename, **kw: {"filename": filename, **kw},
            "storage.read": self._storage_read,
            "resources.read_bytes": self._resource_bytes,
            "resources.read_text": lambda name: self._resource_bytes(name).decode("utf-8"),
            "storage.write": self._storage_write,
            "storage.exists": lambda filename: str(filename) in self.storage_files,
            "storage.ensure_dir": lambda dirname="": f"/tmp/tenon-fake-host/{dirname}".rstrip("/"),
            "object_storage.presigned_get": self._object_presigned_get,
            "object_storage.presigned_put": self._object_presigned_put,
            "object_storage.presigned_put_many": self._object_presigned_put_many,
            "object_storage.temporary_credentials": self._object_temporary_credentials,
            "object_storage.head": self._object_head,
            "object_storage.read": self._object_read,
            "object_storage.write": self._object_write,
            "object_storage.compose": self._object_compose,
            "object_storage.sha256": self._object_sha256,
            "object_storage.delete": self._object_delete,
            "object_storage.list": self._object_list,
            "object_storage.list_page": self._object_list_page,
            "user_preferences.list": self._preferences_list,
            "user_preferences.upsert": self._preferences_upsert,
            "user_preferences.delete": self._preferences_delete,
            "stream.open": self._stream_open,
            "stream.push": self._stream_push,
            "stream.close": self._stream_close,
            "stream.ticket": self._stream_ticket,
            "secrets.store": self._secrets_store,
            "secrets.describe": self._secrets_describe,
            "secrets.resolve": self._secrets_resolve,
            "secrets.delete": self._secrets_delete,
            "authenticated_http.request": self._authenticated_http_request,
            "s3_inventory.read": self._s3_inventory_read,
            "external_archive.lease.issue": self._external_archive_lease_issue,
            "external_archive.import": self._external_archive_import,
            "secret_delegation.issue": self._secret_delegation_issue,
            "secret_delegation.accept": self._secret_delegation_accept,
            "workers.enqueue": self._workers_enqueue,
            "workers.register_handler": self._workers_register_handler,
            "workers.register_terminal_failure_handler": (
                self._workers_register_terminal_failure_handler
            ),
            "workers.unregister_handler": self._workers_unregister_handler,
            "workers.list_handlers": lambda: sorted(self.worker_handlers),
            "resource_runtime.events.register": self._resource_runtime_events_register,
            "resource_runtime.events.unregister": self._resource_runtime_events_unregister,
            "tasks.status": self._tasks_status,
            "tasks.cancel": self._tasks_cancel,
            "messages.send": self._messages_send,
            "messages.send_email": self._messages_send_email,
            "scheduler.list_jobs": lambda: list(self.scheduler_jobs.values()),
            "scheduler.register_job": self._scheduler_register_job,
            "scheduler.unregister_job": lambda job_id: self.scheduler_jobs.pop(str(job_id), None),
            "container_images.list_ready": self._container_images_list_ready,
            "debug.event": lambda event_type, data=None: {"event_type": event_type, "data": data or {}},
            "debug.source_index_for_exception": self._source_index_for_exception,
            "lifecycle.record": lambda lifecycle, status, **kw: {"lifecycle": lifecycle, "status": status, **kw},
            "gateway.routes.resolve_endpoint": self._gateway_resolve_endpoint,
            "gateway.routes.register": self._gateway_register,
            "gateway.routes.update": self._gateway_update,
            "gateway.routes.renew": self._gateway_renew,
            "gateway.routes.revoke": self._gateway_revoke,
            "gateway.routes.get_status": self._gateway_get_status,
            "gateway.routes.revoke_access": self._gateway_revoke_access,
            "log.debug": lambda message, fields=None: None,
            "log.info": lambda message, fields=None: None,
            "log.warning": lambda message, fields=None: None,
            "log.error": lambda message, fields=None: None,
        }
        handler = handlers.get(operation)
        if handler is None:
            raise PermissionError(f"FakeHost 未注册能力: {operation}")
        return handler(*args, **kwargs)

    def _auth_has_two_factor(self, user_id: int) -> bool:
        """返回当前用户是否启用二次验证；仅允许查询当前用户自身。"""
        if type(user_id) is not int or user_id <= 0:
            raise PluginValidationError("user_id 必须是正整数")
        current_user_id = int(self.current_user.get("id") or 0)
        if user_id != current_user_id:
            raise PluginPermissionError("只能读取当前用户的二次验证状态")
        return self.current_user.get("has_two_factor") is True

    def _require_gateway_dynamic_permission(self) -> None:
        """校验 FakeHost 插件具备动态网关路由权限。"""
        if not ("*" in self.permissions or "gateway.*" in self.permissions or "gateway.route.dynamic" in self.permissions):
            raise PluginPermissionError("缺少 gateway.route.dynamic 权限")

    def _gateway_next_uuid(self) -> str:
        """生成确定性的测试 UUID。"""
        self.uuid_counter += 1
        return str(uuid.UUID(int=self.uuid_counter))

    def _gateway_replay_or_store(
        self,
        operation: str,
        key: str,
        digest_payload: dict[str, Any],
        compute: Any,
    ) -> dict[str, Any]:
        """在 FakeHost 中模拟按 (operation, idempotency_key) 去重与参数冲突检测。"""
        import json

        digest = hashlib.sha256(
            json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        existing = self.gateway_mutations.get((operation, key))
        if existing is not None:
            saved_digest, saved_result = existing
            if saved_digest != digest:
                raise PluginConflictError("idempotency_conflict")
            return deepcopy(saved_result)
        result = compute()
        self.gateway_mutations[(operation, key)] = (digest, deepcopy(result))
        return result

    def _gateway_resolve_endpoint(self, payload: dict[str, Any]) -> dict[str, Any]:
        """模拟宿主端点解析。"""
        self._require_gateway_dynamic_permission()
        key = str(payload["idempotency_key"])
        digest_payload = {k: v for k, v in payload.items() if k != "idempotency_key"}

        def _build() -> dict[str, Any]:
            endpoint_id = self._gateway_next_uuid()
            record = {
                "id": endpoint_id,
                "generation": 1,
                "expires_at": None,
                "status": "ready",
            }
            self.gateway_endpoints[endpoint_id] = dict(record, service=payload["service"], resource_id=payload["resource_id"])
            return record

        return self._gateway_replay_or_store("resolve_endpoint", key, digest_payload, _build)

    def _gateway_register(self, payload: dict[str, Any]) -> dict[str, Any]:
        """模拟宿主动态路由注册。"""
        self._require_gateway_dynamic_permission()
        key = str(payload["idempotency_key"])
        digest_payload = {k: v for k, v in payload.items() if k != "idempotency_key"}

        def _build() -> dict[str, Any]:
            endpoint = self.gateway_endpoints.get(str(payload["endpoint_ref"]))
            if endpoint is None:
                raise PluginNotFoundError("endpoint_not_found")
            if endpoint.get("status") != "ready":
                raise PluginConflictError("endpoint_not_ready")
            for existing_route in self.gateway_routes.values():
                if (
                    existing_route["service"] == payload["service"]
                    and existing_route["resource_id"] == payload["resource_id"]
                    and existing_route["status"] in {"pending", "active"}
                ):
                    raise PluginConflictError("binding_exists")
            route_id = self._gateway_next_uuid()
            lease_id = self._gateway_next_uuid()
            self.gateway_revision += 1
            expires_ts = self.fixed_time + int(payload["ttl_seconds"])
            expires_iso = datetime.fromtimestamp(expires_ts, tz=timezone.utc).isoformat()
            result = {
                "id": route_id,
                "version": 1,
                "lease_id": lease_id,
                "expires_at": expires_iso,
                "url": f"https://{route_id}.apps.example.test/",
                "status": "pending",
                "revision": self.gateway_revision,
            }
            self.gateway_routes[route_id] = dict(
                result,
                service=payload["service"],
                resource_id=payload["resource_id"],
                endpoint_ref=payload["endpoint_ref"],
            )
            return result

        return self._gateway_replay_or_store("register", key, digest_payload, _build)

    def _gateway_update(self, payload: dict[str, Any]) -> dict[str, Any]:
        """模拟宿主路由端点更新与换代。"""
        self._require_gateway_dynamic_permission()
        key = str(payload["idempotency_key"])
        digest_payload = {k: v for k, v in payload.items() if k != "idempotency_key"}

        def _build() -> dict[str, Any]:
            route = self.gateway_routes.get(str(payload["route_id"]))
            if route is None:
                raise PluginNotFoundError("route_not_found")
            if int(route["version"]) != int(payload["expected_version"]):
                raise PluginConflictError("stale_version")
            if str(payload["endpoint_ref"]) not in self.gateway_endpoints:
                raise PluginNotFoundError("endpoint_not_found")
            self.gateway_revision += 1
            route["version"] = int(route["version"]) + 1
            route["lease_id"] = self._gateway_next_uuid()
            route["endpoint_ref"] = payload["endpoint_ref"]
            route["status"] = "pending"
            route["revision"] = self.gateway_revision
            return {
                k: route[k]
                for k in ("id", "version", "lease_id", "expires_at", "url", "status", "revision")
            }

        return self._gateway_replay_or_store("update", key, digest_payload, _build)

    def _gateway_renew(self, payload: dict[str, Any]) -> dict[str, Any]:
        """模拟宿主路由租约续期。"""
        self._require_gateway_dynamic_permission()
        key = str(payload["idempotency_key"])
        digest_payload = {k: v for k, v in payload.items() if k != "idempotency_key"}

        def _build() -> dict[str, Any]:
            route = self.gateway_routes.get(str(payload["route_id"]))
            if route is None:
                raise PluginNotFoundError("route_not_found")
            if route["status"] in {"revoked", "expired"}:
                raise PluginConflictError("lease_expired")
            if int(route["version"]) != int(payload["expected_version"]) or route["lease_id"] != payload["lease_id"]:
                raise PluginConflictError("stale_version")
            self.gateway_revision += 1
            expires_ts = self.fixed_time + int(payload["ttl_seconds"])
            route["expires_at"] = datetime.fromtimestamp(expires_ts, tz=timezone.utc).isoformat()
            route["revision"] = self.gateway_revision
            return {
                k: route[k]
                for k in ("id", "version", "lease_id", "expires_at", "url", "status", "revision")
            }

        return self._gateway_replay_or_store("renew", key, digest_payload, _build)

    def _gateway_revoke(self, payload: dict[str, Any]) -> dict[str, Any]:
        """模拟宿主路由撤销。"""
        self._require_gateway_dynamic_permission()
        key = str(payload["idempotency_key"])
        digest_payload = {k: v for k, v in payload.items() if k != "idempotency_key"}

        def _build() -> dict[str, Any]:
            route = self.gateway_routes.get(str(payload["route_id"]))
            if route is None:
                raise PluginNotFoundError("route_not_found")
            if int(route["version"]) != int(payload["expected_version"]):
                raise PluginConflictError("stale_version")
            if route["status"] != "revoked":
                self.gateway_revision += 1
                route["status"] = "revoked"
                route["revision"] = self.gateway_revision
            return {
                k: route[k]
                for k in ("id", "version", "lease_id", "expires_at", "url", "status", "revision")
            }

        return self._gateway_replay_or_store("revoke", key, digest_payload, _build)

    def _gateway_get_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        """模拟宿主路由状态查询。"""
        self._require_gateway_dynamic_permission()
        route = self.gateway_routes.get(str(payload["route_id"]))
        if route is None:
            raise PluginNotFoundError("route_not_found")
        status = str(route["status"])
        return {
            "id": route["id"],
            "version": route["version"],
            "lease_id": route["lease_id"],
            "expires_at": route["expires_at"],
            "url": route["url"],
            "status": status,
            "revision": route["revision"],
            "applied_replicas": 1 if status == "active" else 0,
            "required_replicas": 1,
            "availability": "ready" if status == "active" else ("syncing" if status == "pending" else "unavailable"),
            "error_code": None,
        }

    def _gateway_revoke_access(self, payload: dict[str, Any]) -> dict[str, Any]:
        """模拟宿主资源主体级撤权。"""
        self._require_gateway_dynamic_permission()
        key = str(payload["idempotency_key"])
        digest_payload = {k: v for k, v in payload.items() if k != "idempotency_key"}

        def _build() -> dict[str, Any]:
            epoch_key = (str(payload["service"]), str(payload["resource_id"]), str(payload["subject_id"]))
            next_epoch = self.gateway_grant_epochs.get(epoch_key, 1) + 1
            self.gateway_grant_epochs[epoch_key] = next_epoch
            self.gateway_revision += 1
            return {
                "service": payload["service"],
                "resource_id": payload["resource_id"],
                "subject_id": payload["subject_id"],
                "epoch": next_epoch,
                "revision": self.gateway_revision,
            }

        return self._gateway_replay_or_store("revoke_access", key, digest_payload, _build)

    def call_system(self, service: str, operation: str, request: object):
        """为 v3 固定系统客户端提供最小、类型化的测试响应。"""
        self.calls.append((f"system:{service}:{operation}", (request,), {}))
        if service == "users" and operation == "profile.read":
            from src.plugin_sdk.system.users import CurrentUserProfile

            return CurrentUserProfile(
                user_id=int(self.current_user.get("id") or 1),
                username=str(self.current_user.get("username") or "tester"),
                real_name="" if request.identity_only else str(self.current_user.get("real_name") or ""),
                email="" if request.identity_only else str(self.current_user.get("email") or ""),
                avatar="" if request.identity_only else str(self.current_user.get("avatar") or ""),
                role_id=(
                    None
                    if request.identity_only or self.current_user.get("role_id") is None
                    else int(self.current_user["role_id"])
                ),
                is_superuser=bool(self.current_user.get("is_superuser")),
            )
        if service == "users" and operation == "summaries.read":
            from src.plugin_sdk.system.users import (
                UserSummariesRequest,
                UserSummariesResponse,
                UserSummary,
            )

            if not isinstance(request, UserSummariesRequest):
                raise PluginValidationError("FakeHost 用户摘要请求无效")
            requested = tuple(int(user_id) for user_id in request.user_ids)
            current = int(self.current_user.get("id") or 0)
            users = () if current not in requested else (UserSummary(
                user_id=current,
                username=str(self.current_user.get("username") or "tester"),
                real_name=str(self.current_user.get("real_name") or ""),
                avatar=str(self.current_user.get("avatar") or ""),
            ),)
            return UserSummariesResponse(users=users)
        if service == "users" and operation == "account_status.read":
            from src.plugin_sdk.system.users import (
                UserAccountStatusRequest,
                UserAccountStatusResponse,
            )

            if not isinstance(request, UserAccountStatusRequest):
                raise PluginValidationError("FakeHost 用户账户状态请求无效")
            current = int(self.current_user.get("id") or 0)
            return UserAccountStatusResponse(
                user_id=int(request.user_id),
                is_active=int(request.user_id) == current,
                email=(str(self.current_user.get("email") or "") if int(request.user_id) == current else ""),
            )
        if service == "users" and operation == "visible.list":
            from src.plugin_sdk.system.users import UserSummary, VisibleUsersResponse

            user = UserSummary(
                user_id=int(self.current_user.get("id") or 1),
                username=str(self.current_user.get("username") or "tester"),
                real_name=str(self.current_user.get("real_name") or ""),
                avatar=str(self.current_user.get("avatar") or ""),
            )
            return VisibleUsersResponse(users=(user,), total=1)
        if service == "users" and operation == "permissions.check":
            from src.plugin_sdk.system.users import (
                UserPermissionCheckRequest,
                UserPermissionCheckResponse,
            )

            if not isinstance(request, UserPermissionCheckRequest):
                raise PluginValidationError("FakeHost 用户权限请求无效")
            admin = self.current_user.get("is_superuser") is True
            allowed = bool(request.permissions) and int(request.user_id) == int(self.current_user.get("id") or 0) and all(
                type(permission) is str and bool(permission.strip())
                and (admin or permission in set(self.current_user.get("permissions") or ()))
                for permission in request.permissions
            )
            return UserPermissionCheckResponse(allowed=allowed, self_is_superuser=allowed and admin)
        if service == "smtp" and operation in {"send", "connection.test"}:
            from src.plugin_sdk.system.smtp import SmtpResult

            return SmtpResult(ok=True, message="sent" if operation == "send" else "SMTP 连接测试成功")
        raise PluginPermissionError("FakeHost 未声明该系统服务操作")

    def call_data(self, repository: str, operation: str, request: object):
        """按声明的 v3 数据仓储与操作分发 mock 实现；未声明即拒绝。"""
        self.calls.append((f"data:{repository}:{operation}", (request,), {}))
        if repository == "_transaction":
            return self._v3_transaction(operation, request)
        model = self.declared_v3_models.get(repository)
        if model is None:
            raise PluginPermissionError("FakeHost 数据仓储或操作未声明")
        if operation == "related":
            if "get" not in model.operations:
                raise PluginPermissionError("FakeHost 数据仓储或操作未声明")
            return self._v3_related(repository, model, request)
        if operation == "query_grouped":
            if "list" not in model.operations:
                raise PluginPermissionError("FakeHost 数据仓储或操作未声明")
            if type(request) is not tuple or not 1 <= len(request) <= 16 or any(
                type(item) is not NamedQueryRequest or item.parameters or item.related_filters for item in request
            ):
                raise PluginValidationError("FakeHost 分组统计请求无效")
            first = model.named_queries.get(request[0].name)
            fields = {}
            for item in request:
                definition = model.named_queries.get(item.name)
                if (definition is None or not definition.group_fields or definition.group_fields != first.group_fields
                        or definition.filters != first.filters or definition.max_groups != first.max_groups
                        or item.filters != request[0].filters or item.name in first.group_fields or item.name in fields):
                    raise PluginPermissionError("FakeHost 分组统计范围无效")
                fields[item.name] = self._v3_query_named(repository, model, item).records
            records = tuple(RecordDTO(key=row.key, fields={
                **{name: row.fields[name] for name in first.group_fields},
                **{name: rows[i].fields["value"] for name, rows in fields.items()},
            }) for i, row in enumerate(fields[first.name]))
            return PageDTO(records, len(records), 1, first.max_groups)
        if operation == "query_named":
            if "list" not in model.operations:
                raise PluginPermissionError("FakeHost 数据仓储或操作未声明")
            return self._v3_query_named(repository, model, request)
        if operation == "get_for_update":
            if "update" not in model.operations:
                raise PluginPermissionError("锁定读取需要更新权限")
            if not self.v3_transaction_snapshots:
                raise PluginValidationError("锁定读取需要活动数据事务")
            operation = "get"
        required_operation = {"atomic_update": "update", "delete_many": "delete"}.get(operation, operation)
        if required_operation not in model.operations:
            raise PluginPermissionError("FakeHost 数据仓储或操作未声明")
        if operation == "create":
            return self._v3_create(repository, model, request)
        if operation == "list":
            return self._v3_list(repository, model, request)
        if operation == "count":
            return self._v3_list(repository, model, request).total
        if operation == "get":
            return self._v3_get(repository, model, request)
        if operation == "update":
            return self._v3_update(repository, model, request)
        if operation == "delete":
            return self._v3_delete(repository, model, request)
        if operation == "delete_many":
            if (model.version_field or type(request) is not tuple or not 1 <= len(request) <= 500
                    or any(type(key) is not RecordKey for key in request)):
                raise PluginValidationError("批量删除请求无效")
            ids = {key.id for key in request}
            if len(ids) != len(request) or not ids.issubset({row["id"] for row in self._v3_visible_rows(model)}):
                raise PluginNotFoundError()
            for key in request:
                self._v3_delete(repository, model, _RecordOperation(key=key))
            return None
        if operation == "upsert":
            return self._v3_upsert(repository, model, request)
        if operation == "atomic_update":
            return self._v3_atomic_update(repository, model, request)
        raise PluginPermissionError("FakeHost 尚未实现该声明式数据操作")

    def call_cache(self, namespace: str, operation: str, request: object):
        """按声明的缓存命名空间执行 get/add/delete mock；校验 TTL 与值上限。"""
        if self.v3_transaction_snapshots:
            raise PluginConflictError(f"数据事务中禁止调用外部能力: cache:{namespace}:{operation}")
        self.calls.append((f"cache:{namespace}:{operation}", (request,), {}))
        grant = self.declared_v3_cache_namespaces.get(namespace)
        if grant is None or operation not in grant.operations:
            raise PluginPermissionError("FakeHost 缓存命名空间或操作未声明")
        if not isinstance(request, (CacheRead, CacheWrite)):
            raise PluginValidationError("FakeHost 缓存请求无效")
        fields = dict(request.key.fields)
        expected = {name for name, _kind in grant.key_fields}
        if set(fields) != expected:
            raise PluginValidationError("FakeHost 缓存键字段未声明")
        key = (
            namespace,
            tuple(sorted(
                (name, self._v3_cache_key_value(kind, fields[name], grant.enum_values.get(name, frozenset())))
                for name, kind in grant.key_fields
            )),
        )
        expires_at = self.v3_cache_expires_at.get(key)
        if expires_at is not None and expires_at <= self.fixed_time:
            self.v3_cache_values.pop(key, None)
            self.v3_cache_expires_at.pop(key, None)
        if operation == "get":
            return self.v3_cache_values.get(key, request.default)
        if operation == "delete":
            self.v3_cache_values.pop(key, None)
            self.v3_cache_expires_at.pop(key, None)
            return None
        if not isinstance(request, CacheWrite) or request.ttl_seconds > grant.max_ttl_seconds:
            raise PluginValidationError("FakeHost 缓存写入 TTL 无效")
        if len(repr(request.value).encode("utf-8")) > grant.max_value_bytes:
            raise PluginValidationError("FakeHost 缓存值超过上限")
        if operation == "add" and key in self.v3_cache_values:
            return False
        self.v3_cache_values[key] = deepcopy(request.value)
        self.v3_cache_expires_at[key] = self.fixed_time + request.ttl_seconds
        return True if operation == "add" else None

    @staticmethod
    def _v3_cache_key_value(kind: str, value: JsonValue, enum_values: frozenset[str] = frozenset()):
        """按声明类型校验缓存键值；``uuid`` 键统一转字符串。"""
        if kind == "int" and (isinstance(value, bool) or not isinstance(value, int)):
            raise PluginValidationError("FakeHost 缓存整数键无效")
        if kind == "str" and not isinstance(value, str):
            raise PluginValidationError("FakeHost 缓存字符串键无效")
        if kind == "enum" and (not isinstance(value, str) or (enum_values and value not in enum_values)):
            raise PluginValidationError("FakeHost 缓存枚举键无效")
        return str(value) if kind == "uuid" else value

    def _v3_transaction(self, operation: str, request: object):
        """模拟数据事务的 begin/commit/rollback；用快照实现回滚。"""
        if request is not None:
            raise PluginValidationError("FakeHost 数据事务请求无效")
        if operation == "begin":
            if self.v3_transaction_snapshots:
                raise PluginConflictError("FakeHost 数据事务不允许嵌套")
            self.v3_transaction_snapshots.append((
                deepcopy(self.declared_v3_models), deepcopy(self.v3_cache_values), deepcopy(self.v3_cache_expires_at),
            ))
            return None
        if not self.v3_transaction_snapshots:
            raise PluginConflictError("FakeHost 数据事务未开始")
        models, cache_values, cache_expires_at = self.v3_transaction_snapshots.pop()
        if operation == "rollback":
            self.declared_v3_models = models
            self.v3_cache_values = cache_values
            self.v3_cache_expires_at = cache_expires_at
            return None
        if operation == "commit":
            return None
        raise PluginValidationError("FakeHost 数据事务操作无效")

    def _v3_visible_rows(self, model: _DeclaredV3Model) -> list[dict[str, JsonValue]]:
        """模拟宿主在仓储入口注入的作用域；测试代码不能绕过它。"""
        rows = model.rows
        if model.scope_kind in {"user", "user_project"}:
            user_id = int(self.current_user.get("id") or 0)
            rows = [row for row in rows if row.get(model.user_field) == user_id]
        if model.scope_kind in {"project", "user_project"}:
            if not self.project_ids:
                return []
            rows = [row for row in rows if str(row.get(model.project_field) or "") in self.project_ids]
        return rows

    @staticmethod
    def _v3_filter_matches(value: JsonValue, item: DataFilter) -> bool:
        """按操作符判定单个筛选条件是否命中字段值。"""
        if item.operator == "eq":
            return value == item.value
        if item.operator == "ne":
            return value != item.value
        if item.operator == "in":
            return isinstance(item.value, (list, tuple, set, frozenset)) and value in item.value
        if item.operator == "is_null":
            return (value is None) == bool(item.value)
        if item.operator == "contains":
            return isinstance(value, str) and str(item.value) in value
        if item.operator == "startswith":
            return isinstance(value, str) and value.startswith(str(item.value))
        if item.operator == "lt":
            return value is not None and value < item.value
        if item.operator == "lte":
            return value is not None and value <= item.value
        if item.operator == "gt":
            return value is not None and value > item.value
        if item.operator == "gte":
            return value is not None and value >= item.value
        return False

    def _v3_predicate_matches(self, row: Mapping[str, JsonValue], predicate: DataPredicate | DataFilter | None) -> bool:
        """递归判定布尔谓词（and/or/not）是否命中一行记录。"""
        if predicate is None:
            return True
        if isinstance(predicate, DataFilter):
            return self._v3_filter_matches(row.get(predicate.field), predicate)
        children = tuple(self._v3_predicate_matches(row, child) for child in predicate.children)
        if predicate.operator == "and":
            return all(children)
        if predicate.operator == "or":
            return any(children)
        return not children[0]

    def _v3_validate_query(self, model: _DeclaredV3Model, query: DataQuery) -> None:
        """校验查询的过滤字段、操作符与排序字段均已声明。"""
        filters = tuple(query.filters)
        if query.predicate is not None:
            def walk(predicate):
                """递归收集谓词树中的全部叶子筛选条件。"""
                for child in predicate.children:
                    if isinstance(child, DataFilter):
                        filters_list.append(child)
                    else:
                        walk(child)
            filters_list = list(filters)
            walk(query.predicate)
            filters = tuple(filters_list)
        for item in filters:
            allowed = model.filters.get(item.field)
            if allowed is None or item.operator not in allowed:
                raise PluginPermissionError("FakeHost 查询字段或操作未声明")
        for item in query.ordering:
            if item.field not in model.ordering:
                raise PluginPermissionError("FakeHost 排序字段未声明")

    def _v3_query_rows(self, model: _DeclaredV3Model, query: DataQuery) -> list[dict[str, JsonValue]]:
        """在作用域可见行上执行过滤、谓词与排序，返回命中行。"""
        self._v3_validate_query(model, query)
        rows = [
            row for row in self._v3_visible_rows(model)
            if all(self._v3_filter_matches(row.get(item.field), item) for item in query.filters)
            and self._v3_predicate_matches(row, query.predicate)
        ]
        for sort in reversed(query.ordering):
            rows.sort(key=lambda row: (row.get(sort.field) is None, row.get(sort.field)), reverse=sort.direction == "desc")
        return rows

    @staticmethod
    def _v3_record(
        model: _DeclaredV3Model,
        row: Mapping[str, JsonValue],
        *,
        created: bool = False,
        select: tuple[str, ...] = (),
    ) -> RecordDTO:
        """把内存行转为 ``RecordDTO``；投影字段必须已声明可读。"""
        selected = set(select) if select else model.readable_fields
        if not selected <= model.readable_fields:
            raise PluginPermissionError("FakeHost 投影字段未声明")
        return RecordDTO(
            key=RecordKey(row["id"]),
            fields={name: deepcopy(value) for name, value in row.items() if name in selected and name != "id"},
            version=int(row[model.version_field]) if model.version_field else None,
            created=created,
        )

    def _v3_create(self, _name: str, model: _DeclaredV3Model, request: object) -> RecordDTO:
        """模拟创建记录：校验写入字段、幂等键、作用域与主键策略。"""
        if not isinstance(request, _RecordOperation) or not isinstance(request.payload, CreateRecord):
            raise PluginValidationError("FakeHost 创建请求无效")
        values = dict(request.payload.values)
        if set(values) - model.writable_fields:
            raise PluginPermissionError("FakeHost 写入字段未声明")
        key = str(request.idempotency_key or "")
        if key and key in model.idempotency:
            existing = model.rows[model.idempotency[key]]
            if any(existing.get(name) != value for name, value in values.items()):
                raise PluginConflictError("FakeHost 幂等键已被不同请求使用")
            return self._v3_record(model, existing, select=request.select)
        if model.scope_kind in {"user", "user_project"}:
            values[model.user_field] = int(self.current_user.get("id") or 0)
        if model.scope_kind in {"project", "user_project"}:
            if len(self.project_ids) != 1:
                raise PluginPermissionError("FakeHost 项目范围不明确")
            values[model.project_field] = self.project_ids[0]
        if model.idempotency_field:
            values[model.idempotency_field] = key
        if model.fields.get("id") == "uuid":
            if request.key.id == "new":
                row_id = self.next_uuid(_name)
            else:
                try:
                    row_id = str(uuid.UUID(str(request.key.id)))
                except (AttributeError, TypeError, ValueError) as error:
                    raise PluginValidationError(
                        "FakeHost 调用方创建主键无效"
                    ) from error
                if row_id != request.key.id:
                    raise PluginValidationError("FakeHost 调用方创建主键无效")
                if any(item["id"] == row_id for item in model.rows):
                    raise PluginConflictError("FakeHost 创建主键已存在")
        elif request.key.id != "new":
            raise PluginValidationError("FakeHost 仅 UUID 模型允许调用方创建主键")
        else:
            row_id = model.next_integer_id
            model.next_integer_id += 1
        row = {"id": row_id, **deepcopy(model.defaults), **values}
        if model.version_field:
            row.setdefault(model.version_field, 1)
        now = datetime.fromtimestamp(self.fixed_time, tz=timezone.utc)
        for field_name in model.auto_now_add_fields | model.auto_now_fields:
            row[field_name] = now
        if "created_at" in model.fields:
            row.setdefault("created_at", now)
        if "updated_at" in model.fields:
            row.setdefault("updated_at", now)
        model.rows.append(row)
        if key:
            model.idempotency[key] = len(model.rows) - 1
        return self._v3_record(model, row, created=True, select=request.select)

    def _v3_list(self, _name: str, model: _DeclaredV3Model, request: object) -> PageDTO:
        """模拟分页列表：执行查询后按页切片并展开关系。"""
        if not isinstance(request, DataQuery):
            raise PluginValidationError("FakeHost 列表请求无效")
        rows = self._v3_query_rows(model, request)
        start = (request.page - 1) * request.page_size
        records = [self._v3_record(model, row, select=request.select) for row in rows[start:start + request.page_size]]
        if request.include:
            records = self._v3_expand_relations(model, records, request.include)
        return PageDTO(tuple(records), len(rows), request.page, request.page_size)

    @staticmethod
    def _v3_named_query_filters_allowed(
        definition: _DeclaredV3NamedQuery,
        predicate: DataPredicate | None,
    ) -> None:
        """递归校验命名查询的过滤字段与操作符均已声明。"""
        if predicate is None:
            return
        for child in predicate.children:
            if isinstance(child, DataFilter):
                operations = definition.filters.get(child.field)
                if operations is None or child.operator not in operations:
                    raise PluginPermissionError("FakeHost 命名查询过滤字段或操作未声明")
                continue
            FakeHostGateway._v3_named_query_filters_allowed(definition, child)

    def _v3_query_named(
        self,
        _name: str,
        model: _DeclaredV3Model,
        request: object,
    ) -> ScalarResultDTO | PageDTO:
        """模拟命名查询：校验声明后执行分页、分组聚合或标量聚合。"""
        if not isinstance(request, NamedQueryRequest):
            raise PluginValidationError("FakeHost 命名查询请求无效")
        if request.parameters:
            raise PluginPermissionError("FakeHost 命名查询不接受未声明参数")
        definition = model.named_queries.get(request.name)
        if definition is None:
            raise PluginPermissionError("FakeHost 命名查询未声明")
        self._v3_named_query_filters_allowed(definition, request.filters)
        query = DataQuery(predicate=request.filters) if request.filters is not None else DataQuery()
        if definition.result == "page" and not request.related_filters:
            return self._v3_list(_name, model, query)
        rows = self._v3_query_rows(model, query)
        for related in request.related_filters:
            relation = model.relations.get(related.relation)
            if relation is None:
                raise PluginPermissionError('FakeHost 关系未声明')
            target = self.declared_v3_models.get(relation.target)
            if target is None or ('get' if relation.cardinality == 'one' else 'list') not in target.operations:
                raise PluginPermissionError('FakeHost 关系目标未授权')
            for item in related.filters:
                if item.operator not in relation.filters.get(item.field, frozenset()):
                    raise PluginPermissionError('FakeHost 关系筛选未声明')
            values = {row.get(relation.remote_field) for row in self._v3_query_rows(target, DataQuery(filters=related.filters))}
            rows = [row for row in rows if row.get(relation.local_field) in values]
        if definition.result == 'page':
            return PageDTO(tuple(self._v3_record(model, row) for row in rows[:query.page_size]),
                len(rows), query.page, query.page_size)
        if definition.group_fields:
            groups: dict[tuple[JsonValue, ...], list[JsonValue]] = {}
            for row in rows:
                group_key = tuple(row.get(name) for name in definition.group_fields)
                groups.setdefault(group_key, []).append(row.get(definition.field))
            if len(groups) > definition.max_groups:
                raise PluginQuotaError("FakeHost 命名查询分组数超过声明上限")
            records = []
            for index, (group_key, values) in enumerate(sorted(groups.items(), key=lambda item: repr(item[0])), start=1):
                records.append(RecordDTO(
                    key=RecordKey(index),
                    fields={
                        **dict(zip(definition.group_fields, group_key)),
                        "value": self._v3_aggregate(definition.aggregate, values),
                    },
                ))
            return PageDTO(tuple(records), len(records), 1, definition.max_groups)
        return ScalarResultDTO(
            name=definition.name,
            value=self._v3_aggregate(definition.aggregate, [row.get(definition.field) for row in rows]),
        )

    @staticmethod
    def _v3_aggregate(aggregate: str, values: list[JsonValue]) -> int | float | str | bool | None:
        """按聚合名（count/min/max/sum）计算值列表的聚合结果。"""
        present = [value for value in values if value is not None]
        if aggregate == "count":
            return len(present)
        if not present:
            return None
        try:
            if aggregate == "min":
                value = min(present)
            elif aggregate == "max":
                value = max(present)
            else:
                value = sum(present)
        except TypeError as exc:
            raise PluginValidationError("FakeHost 命名查询聚合字段类型无效") from exc
        if not isinstance(value, (int, float, str, bool)):
            raise PluginValidationError("FakeHost 命名查询结果类型无效")
        return value

    def _v3_get(self, _name: str, model: _DeclaredV3Model, request: object) -> RecordDTO | None:
        """模拟按主键读取单条记录；不可见时返回 ``None``。"""
        if not isinstance(request, _RecordOperation):
            raise PluginValidationError("FakeHost 读取请求无效")
        row = next((row for row in self._v3_visible_rows(model) if row["id"] == request.key.id), None)
        if row is None:
            return None
        record = self._v3_record(model, row, select=request.select)
        return self._v3_expand_relations(model, [record], request.include)[0] if request.include else record

    def _v3_update(self, _name: str, model: _DeclaredV3Model, request: object) -> RecordDTO:
        """模拟更新记录：校验写入字段与期望版本，递增版本号。"""
        if not isinstance(request, _RecordOperation) or not isinstance(request.payload, UpdateRecord):
            raise PluginValidationError("FakeHost 更新请求无效")
        row = next((row for row in self._v3_visible_rows(model) if row["id"] == request.key.id), None)
        if row is None:
            raise PluginConflictError("FakeHost 记录不存在")
        if model.version_field and request.expected_version != row[model.version_field]:
            raise PluginConflictError("FakeHost 记录版本已变化")
        changes = dict(request.payload.changes)
        if set(changes) - model.writable_fields:
            raise PluginPermissionError("FakeHost 写入字段未声明")
        row.update(changes)
        if model.version_field:
            row[model.version_field] = int(row[model.version_field]) + 1
        now = datetime.fromtimestamp(self.fixed_time, tz=timezone.utc)
        for field_name in model.auto_now_fields:
            row[field_name] = now
        if "updated_at" in model.fields:
            row["updated_at"] = now
        return self._v3_record(model, row, select=request.select)

    def _v3_delete(self, _name: str, model: _DeclaredV3Model, request: object) -> None:
        """模拟删除记录：校验期望版本并修正幂等索引。"""
        if not isinstance(request, _RecordOperation):
            raise PluginValidationError("FakeHost 删除请求无效")
        row = next((row for row in self._v3_visible_rows(model) if row["id"] == request.key.id), None)
        if row is None:
            raise PluginConflictError("FakeHost 记录不存在")
        if model.version_field and request.expected_version != row[model.version_field]:
            raise PluginConflictError("FakeHost 记录版本已变化")
        deleted_index = model.rows.index(row)
        model.rows.pop(deleted_index)
        for idempotency_key, row_index in tuple(model.idempotency.items()):
            if row_index == deleted_index:
                del model.idempotency[idempotency_key]
            elif row_index > deleted_index:
                model.idempotency[idempotency_key] = row_index - 1
        return None

    def _v3_upsert(self, name: str, model: _DeclaredV3Model, request: object) -> RecordDTO:
        """模拟 upsert：Fake Host 直接走创建路径。"""
        return self._v3_create(name, model, request)

    def _v3_atomic_update(self, _name: str, model: _DeclaredV3Model, request: object) -> RecordDTO:
        """模拟原子更新：仅允许已声明的 increment/decrement/set 操作。"""
        if not isinstance(request, _RecordOperation) or not isinstance(request.payload, AtomicUpdate):
            raise PluginValidationError("FakeHost 原子更新请求无效")
        definition = model.atomic_updates.get(request.payload.name)
        if definition is None:
            raise PluginPermissionError("FakeHost 原子更新未声明")
        target_field, operation = definition
        row = next((item for item in self._v3_visible_rows(model) if item["id"] == request.key.id), None)
        if row is None:
            raise PluginConflictError("FakeHost 记录不存在")
        if model.version_field and request.expected_version != row[model.version_field]:
            raise PluginConflictError("FakeHost 记录版本已变化")
        values = dict(request.payload.values)
        expected = {"amount"} if operation in {"increment", "decrement"} else {"value"}
        if set(values) != expected:
            raise PluginPermissionError("FakeHost 原子更新参数无效")
        if operation == "increment":
            row[target_field] += values["amount"]
        elif operation == "decrement":
            row[target_field] -= values["amount"]
        elif row.get(target_field) is None:
            row[target_field] = values["value"]
        if model.version_field:
            row[model.version_field] = int(row[model.version_field]) + 1
        return self._v3_record(model, row, select=request.select)

    def _v3_related(self, _name: str, model: _DeclaredV3Model, request: object) -> PageDTO | RecordDTO | None:
        """模拟关系查询：校验关系声明与页大小后按基数返回单条或分页。"""
        if not isinstance(request, tuple) or len(request) != 3:
            raise PluginValidationError("FakeHost 关系查询请求无效")
        key, relation_name, query = request
        if not isinstance(key, RecordKey) or not isinstance(relation_name, str) or not isinstance(query, DataQuery):
            raise PluginValidationError("FakeHost 关系查询请求无效")
        source = next((row for row in self._v3_visible_rows(model) if row["id"] == key.id), None)
        if source is None:
            return None
        relation = model.relations.get(relation_name)
        if relation is None:
            raise PluginPermissionError("FakeHost 关系未声明")
        if query.page_size > relation.max_page_size:
            raise PluginValidationError("FakeHost 关系查询页大小超限")
        target = self.declared_v3_models.get(relation.target)
        if target is None:
            raise PluginPermissionError("FakeHost 关系目标未声明")
        matched = [
            row for row in self._v3_query_rows(target, query)
            if row.get(relation.remote_field) == source.get(relation.local_field)
        ]
        if relation.cardinality == "one":
            if len(matched) > 1:
                raise PluginConflictError("FakeHost 一对一关系返回多条记录")
            return self._v3_record(target, matched[0]) if matched else None
        start = (query.page - 1) * query.page_size
        records = [self._v3_record(target, row) for row in matched[start:start + query.page_size]]
        if query.include:
            records = self._v3_expand_relations(target, records, query.include)
        return PageDTO(tuple(records), len(matched), query.page, query.page_size)

    def _v3_expand_relations(
        self, model: _DeclaredV3Model, records: list[RecordDTO], paths: tuple[RelationPath, ...],
    ) -> list[RecordDTO]:
        """按声明路径递归展开记录的关系字段。"""
        if not paths:
            return records
        grouped: dict[str, list[tuple[str, ...]]] = {}
        for path in paths:
            grouped.setdefault(path.segments[0], []).append(path.segments[1:])
        result = list(records)
        for relation_name, tails in grouped.items():
            relation = model.relations.get(relation_name)
            if relation is None:
                raise PluginPermissionError("FakeHost 关系未声明")
            target = self.declared_v3_models.get(relation.target)
            if target is None:
                raise PluginPermissionError("FakeHost 关系目标未声明")
            rebuilt: list[RecordDTO] = []
            nested = tuple(RelationPath(tail) for tail in tails if tail)
            for record in result:
                source = next((row for row in self._v3_visible_rows(model) if row["id"] == record.key.id), None)
                matches = [
                    row for row in self._v3_visible_rows(target)
                    if source is not None and row.get(relation.remote_field) == source.get(relation.local_field)
                ][:relation.max_page_size]
                target_records = [self._v3_record(target, row) for row in matches]
                if nested and target_records:
                    target_records = self._v3_expand_relations(target, target_records, nested)
                relations = dict(record.relations)
                relations[relation_name] = (
                    target_records[0] if relation.cardinality == "one" and target_records else
                    None if relation.cardinality == "one" else
                    PageDTO(tuple(target_records), len(target_records), 1, relation.max_page_size)
                )
                rebuilt.append(RecordDTO(record.key, record.fields, record.version, relations))
            result = rebuilt
        return result

    async def call_async(self, operation: str, *args, **kwargs):
        """异步能力入口：事件发布走订阅分发，其余委托同步 ``call``。"""
        if operation in ("events.publish", "events.publish_strict"):
            self._record_call(operation, args, kwargs)
            event = self._record_event(*args, **kwargs)

            async def invoke(handler):
                """调用事件订阅处理器；处理器返回可等待对象时予以 await。"""
                result = handler(event)
                if inspect.isawaitable(result):
                    await result

            handlers = list(self.event_subscriptions.get(event["event_name"], ()))
            results = await asyncio.gather(*(invoke(h) for h in handlers), return_exceptions=True)
            if operation == "events.publish_strict":
                for result in results:
                    if isinstance(result, BaseException):
                        raise result
            return None
        return self.call(operation, *args, **kwargs)

    def _container_images_list_ready(self, search="", architecture="", limit=100):
        """按关键字与架构过滤可用容器镜像列表。"""
        needle = str(search or "").strip().casefold()
        target_architecture = str(architecture or "").strip()
        rows = []
        for image in self.container_images:
            if target_architecture and image.architecture != target_architecture:
                continue
            searchable = f"{image.name} {image.repository} {image.tag}".casefold()
            if needle and needle not in searchable:
                continue
            rows.append(image)
        return tuple(rows[: int(limit)])

    def make_request(
        self,
        method: str = "GET",
        path: str = "/",
        *,
        data: JsonValue | None = None,
        query: Mapping[str, JsonValue] | None = None,
        headers: Mapping[str, str] | None = None,
        user_id: int | None = None,
        path_params: Mapping[str, str] | None = None,
    ) -> FakeRequest:
        """生成请求 fixture，并记录到 ``fixtures`` 便于断言。"""

        request = FakeRequest(
            method=str(method or "GET").upper(),
            path=str(path or "/"),
            data={} if data is None else data,
            query_params=dict(query or {}),
            headers={str(key): str(value) for key, value in dict(headers or {}).items()},
            user_id=int(user_id if user_id is not None else self.current_user.get("id") or 1),
            path_params={str(key): str(value) for key, value in dict(path_params or {}).items()},
        )
        self.fixtures.append(request)
        return request

    def make_event(self, name: str, data: JsonObject | None = None, *, source_plugin: str = "") -> PluginEvent:
        """生成事件 fixture，并使用固定时间戳。"""

        event = PluginEvent(
            name=str(name or "").strip(),
            data=dict(data or {}),
            source_plugin=source_plugin or self.plugin_id,
            timestamp=self.fixed_time,
        )
        self.fixtures.append(event)
        return event

    def make_hook_call(
        self,
        name: str,
        payload: JsonObject | None = None,
        *,
        caller_plugin_id: str = "",
        user_id: int | None = None,
    ) -> FakeHookCall:
        """生成 Hook 调用 fixture。"""

        call = FakeHookCall(
            name=str(name or "").strip(),
            payload=dict(payload or {}),
            caller_plugin_id=caller_plugin_id or self.plugin_id,
            user_id=int(user_id if user_id is not None else self.current_user.get("id") or 1),
        )
        self.fixtures.append(call)
        return call

    def make_plugin_api_call(
        self,
        name: str,
        payload: JsonObject | None = None,
        *,
        caller_plugin_id: str = "",
        user_id: int | None = None,
    ) -> FakePluginApiCall:
        """生成 plugin_api 调用 fixture。"""

        call = FakePluginApiCall(
            name=str(name or "").strip(),
            payload=dict(payload or {}),
            caller_plugin_id=caller_plugin_id or self.plugin_id,
            user_id=int(user_id if user_id is not None else self.current_user.get("id") or 1),
        )
        self.fixtures.append(call)
        return call

    def next_uuid(self, name: str = "") -> str:
        """按固定种子和递增计数生成可复现 UUID。"""

        self.uuid_counter += 1
        token = f"{self.plugin_id}:{self.random_seed}:{self.uuid_counter}:{name}"
        return str(uuid.uuid5(uuid.NAMESPACE_URL, token))

    def _settings_get(self, key: str, default=None):
        """读取内存中的插件设置项。"""
        return self.settings.get(key, default)

    def _settings_set(self, key: str, value):
        """写入插件设置项并返回新值。"""
        self.settings[key] = value
        return value

    def _settings_initialize_if_empty(self, key: str, value):
        """仅当设置项为空时写入初始值，否则返回现有值。"""
        current = self.settings.get(key)
        if current not in (None, ""):
            return current
        self.settings[key] = value
        return value

    def _permissions_check(self, user_id: int, permission):
        """检查单个权限或权限集合中任一权限是否满足。"""
        _ = user_id
        if isinstance(permission, (list, tuple, set, frozenset)):
            return any(self.has_permission(str(item)) for item in permission)
        return self.has_permission(str(permission))

    def _capabilities_available(self, name: str, *, version=None):
        """返回能力是否可用及宿主侧版本信息。"""
        available = str(name or "") in self.capabilities
        return {"available": available, "name": name, "requested": version, "host_version": self.capabilities.get(str(name or ""))}

    def _record_event(self, event_name: str, data=None):
        """记录一条事件到内存事件列表并返回事件体。"""
        event = {"event_name": event_name, "data": data or {}, "published_at": self.fixed_time}
        self.events.append(event)
        return event

    def _events_publish(self, event_name: str, data=None):
        """记录事件并同步调用该事件的所有订阅处理器。"""
        event = self._record_event(event_name, data)
        for handler in list(self.event_subscriptions.get(event_name, [])):
            if callable(handler):
                handler(event)
        return event

    def _events_subscribe(self, event_name: str, handler=None):
        """登记事件订阅；不带处理器时仅创建订阅记录。"""
        self.event_subscriptions.setdefault(event_name, [])
        if handler is not None:
            self.event_subscriptions[event_name].append(handler)
        return {"event_name": event_name, "subscribed": True}

    def _events_unsubscribe(self, event_name: str):
        """移除事件的全部订阅。"""
        self.event_subscriptions.pop(event_name, None)
        return {"event_name": event_name, "unsubscribed": True}

    def _audit_write(self, user, action: str, module: str = "", content: str = ""):
        """记录一条审计记录并返回记录体。"""
        record = {"user": user, "action": action, "module": module, "content": content, "created_at": self.fixed_time}
        self.audit_records.append(record)
        return record

    def _resource_bytes(self, name: str) -> bytes:
        """读取插件内置资源字节；不存在时抛出 ``FileNotFoundError``。"""
        if name not in self.resources:
            raise FileNotFoundError(name)
        return self.resources[name]

    def _storage_read(self, filename: str, mode: str = "r"):
        """按文本或二进制模式读取内存存储文件。"""
        value = self.storage_files.get(str(filename))
        if "b" in str(mode):
            return value if isinstance(value, bytes) else str(value or "").encode("utf-8")
        return value.decode("utf-8") if isinstance(value, bytes) else value

    def _storage_write(self, filename: str, content, mode: str = "w"):
        """把内容写入内存存储并返回文件名。"""
        _ = mode
        self.storage_files[str(filename)] = content
        return str(filename)

    def _object_presigned_get(self, key: str, *, expires_seconds: int = 900, absolute: bool = False):
        """返回假的对象下载预签名 URL。"""
        return f"https://fake-object-storage.local/{self.plugin_id}/{key}?download_ticket=fake&expires={int(expires_seconds)}"

    def _object_presigned_put(self, key: str, *, expires_seconds: int = 900, content_type: str = "application/octet-stream", max_size_bytes=None, absolute: bool = False):
        """返回假的对象上传预签名信息。"""
        return {
            "url": f"https://fake-object-storage.local/{self.plugin_id}/{key}?upload_ticket=fake",
            "expires_at": self.fixed_time + int(expires_seconds),
            "content_type": content_type,
            "max_size_bytes": max_size_bytes,
        }

    def _object_presigned_put_many(self, specifications, *, expires_seconds: int = 900):
        """批量签发对象上传预签名信息；校验数量与字段形态。"""
        if type(specifications) not in (list, tuple) or not 1 <= len(specifications) <= 128:
            raise ValueError('批量上传对象数量无效')
        if any(type(item) is not dict or set(item) != {'key', 'content_type', 'max_size_bytes'} for item in specifications):
            raise ValueError('批量上传对象字段无效')
        return tuple(self._object_presigned_put(**item, expires_seconds=expires_seconds) for item in specifications)

    def _object_temporary_credentials(self, prefix: str, **kwargs):
        """返回假的临时对象存储凭据（仅引用，不含明文密钥）。"""
        return {"prefix": prefix, "access_key": "fake-access-key", "secret_ref": "fake-secret-ref", "session_token_ref": "fake-session-token-ref", **kwargs}

    def _object_head(self, key: str):
        """返回对象的元信息（大小、ETag）；不存在时返回 ``None``。"""
        data = self.object_storage.get(str(key))
        if data is None:
            return None
        return {"key": key, "size_bytes": len(data), "etag": self._object_sha256(key), "content_type": "application/octet-stream"}

    def _object_read(self, key: str, mode: str = "rb"):
        """按二进制或文本模式读取对象内容。"""
        data = self.object_storage[str(key)]
        if "b" in str(mode):
            return data
        return data.decode("utf-8", errors="replace")

    def _object_write(self, key: str, data, *, content_type: str = "application/octet-stream"):
        """把内容写入内存对象存储并返回元信息。"""
        _ = content_type
        if isinstance(data, bytes):
            payload = data
        elif isinstance(data, bytearray):
            payload = bytes(data)
        elif isinstance(data, str):
            payload = data.encode("utf-8")
        else:
            payload = bytes(data)
        self.object_storage[str(key)] = payload
        return {"key": key, "size_bytes": len(payload), "sha256": self._object_sha256(key)}

    def _object_compose(self, destination_key: str, sources, *, content_type: str = "application/octet-stream"):
        """把多个源对象按顺序拼接写入目标对象。"""
        payload = b"".join(self.object_storage.get(str(source), b"") for source in sources or [])
        return self._object_write(destination_key, payload, content_type=content_type)

    def _object_sha256(self, key: str):
        """返回对象的 SHA-256 摘要；不存在时按空内容计算。"""
        return hashlib.sha256(self.object_storage.get(str(key), b"")).hexdigest()

    def _object_delete(self, key: str):
        """删除对象；返回是否实际删除了内容。"""
        return self.object_storage.pop(str(key), None) is not None

    def _object_list(self, prefix: str = ""):
        """按前缀列出对象及其大小与摘要。"""
        page = self._object_list_page(prefix)
        if page["next_cursor"] is not None:
            raise RuntimeError("对象数量超过完整列表上限，请使用 list_page 分页")
        return list(page["items"])

    def _object_list_page(self, prefix="", *, cursor=None, limit=1000):
        """Mirror the host cursor contract for SDK callers in isolated tests."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("对象分页大小无效")
        if cursor is not None and (type(cursor) is not str or not cursor.startswith(prefix)):
            raise PermissionError("对象分页游标越界")
        rows = [
            {"key": key, "size_bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}
            for key, value in sorted(self.object_storage.items())
            if key.startswith(prefix) and (cursor is None or key > cursor)
        ]
        return {
            "items": tuple(rows[:limit]),
            "next_cursor": rows[limit - 1]["key"] if len(rows) > limit else None,
        }

    def _preferences_list(self, user_id: int, *, namespace="", key=""):
        """按用户、命名空间与键过滤内存偏好设置。"""
        rows = []
        for (uid, ns, pref_key), value in self.preferences.items():
            if uid != int(user_id):
                continue
            if namespace and ns != namespace:
                continue
            if key and pref_key != key:
                continue
            rows.append({"namespace": ns, "key": pref_key, "value": value, "version": 1})
        return rows

    def _preferences_upsert(self, user_id: int, items):
        """批量写入用户偏好设置并返回写入结果。"""
        rows = []
        for item in items or []:
            ns = str(item.get("namespace") or "default")
            key = str(item.get("key") or "")
            self.preferences[(int(user_id), ns, key)] = item.get("value")
            rows.append({"namespace": ns, "key": key, "value": item.get("value"), "version": int(item.get("version") or 1)})
        return {"preferences": rows}

    def _preferences_delete(self, user_id: int, items):
        """批量删除用户偏好设置并返回逐项删除结果。"""
        rows = []
        for item in items or []:
            ns = str(item.get("namespace") or "default")
            key = str(item.get("key") or "")
            deleted = self.preferences.pop((int(user_id), ns, key), None) is not None
            rows.append({"namespace": ns, "key": key, "deleted": deleted})
        return {"preferences": rows}

    def _stream_open(self, stream_id: str, **kwargs):
        """打开内存流并返回打开信息。"""
        self.streams.setdefault(stream_id, [])
        return {"stream_id": stream_id, "opened_at": self.fixed_time, **kwargs}

    def _stream_push(self, stream_id: str, event_type: str, data: dict, *, seq: int = 0):
        """向内存流推送一条事件。"""
        self.streams.setdefault(stream_id, []).append({"event_type": event_type, "data": data, "seq": seq})
        return {"stream_id": stream_id, "seq": seq}

    def _stream_close(self, stream_id: str):
        """关闭并移除内存流。"""
        self.streams.pop(stream_id, None)
        return {"stream_id": stream_id, "closed": True}

    def _stream_ticket(self, stream_id: str, **kwargs):
        """返回假的流访问票据 URL。"""
        return {"url": f"ws://fake/{stream_id}?ws_ticket=fake", "expires_at": self.fixed_time + 60, **kwargs}

    def _secrets_store(self, namespace: str, key: str, value: str, **kwargs):
        """存储 Secret 并返回引用 URI。"""
        self.secrets[(namespace, key)] = value
        return {"secret_ref": f"plugin-secret://{self.plugin_id}/{namespace}/{key}", **kwargs}

    def _secrets_describe(self, namespace: str, key: str):
        """返回 Secret 是否存在及其引用 URI，不返回明文。"""
        return {"exists": (namespace, key) in self.secrets, "secret_ref": f"plugin-secret://{self.plugin_id}/{namespace}/{key}"}

    def _secrets_resolve(self, namespace: str, key: str):
        """解析并返回 Secret 明文值（仅测试替身行为）。"""
        return self.secrets[(namespace, key)]

    def _secrets_delete(self, namespace: str, key: str):
        """删除 Secret；返回是否实际删除。"""
        return self.secrets.pop((namespace, key), None) is not None

    def _authenticated_http_request(self, request):
        """返回假的已认证出站 HTTP 请求回执。"""
        return {
            "status_code": 200,
            "plugin_id": request.plugin_id,
            "egress": request.egress,
            "url": request.url,
        }

    def _s3_inventory_read(self, request):
        """返回假的 S3 清单快照；校验插件身份一致。"""
        from src.plugin_sdk.s3_inventory import S3InventorySnapshot

        if request.plugin_id != self.plugin_id:
            raise PluginPermissionError("FakeHost S3 inventory plugin identity mismatch")
        return S3InventorySnapshot(
            versioning_status="disabled",
            object_count=0,
            current_object_bytes=0,
            version_count=0,
            version_bytes=0,
            delete_marker_count=0,
            multipart_upload_count=0,
            multipart_part_count=0,
            multipart_bytes=0,
            accounted_bytes=0,
            request_count=0,
        )

    def _external_archive_lease_issue(self, request):
        """签发假的跨插件归档租约。"""
        return {
            "token": "fake-signed-lease",
            "lease_id": self.next_uuid("external-archive-lease"),
            "caller_plugin_id": request.caller_plugin_id,
            "target_plugin_id": request.target_plugin_id,
            "project_id": request.project_id,
            "expires_at": request.expires_at,
        }

    def _external_archive_import(self, request):
        """返回假的归档导入回执；内容哈希按租约令牌计算。"""
        return {
            "lease_id": "fake-lease",
            "caller_plugin_id": request.caller_plugin_id,
            "content_hash": hashlib.sha256(request.lease_token.encode("utf-8")).hexdigest(),
            "entries": (),
        }

    def _secret_delegation_issue(self, request):
        """签发假的 Secret 委托令牌。"""
        return {
            "token": "fake-secret-delegation-token",
            "issuer_plugin_id": request.issuer_plugin_id,
            "target_plugin_id": request.target_plugin_id,
            "target_namespace": request.target_namespace,
            "target_key": request.target_key,
            "purpose": request.purpose,
            "expires_at": request.expires_at,
        }

    def _secret_delegation_accept(self, request):
        """返回假的 Secret 委托接受回执（值脱敏）。"""
        return {
            "plugin_id": request.target_plugin_id,
            "namespace": request.expected_target_namespace,
            "key": request.expected_target_key,
            "secret_ref": (
                f"plugin-secret://{request.target_plugin_id}/"
                f"{request.expected_target_namespace}/{request.expected_target_key}"
            ),
            "key_version": 1,
            "masked_value": "***ENCRYPTED***",
            "metadata": {"secret_delegation_purpose": request.expected_purpose},
            "expires_at": None,
            "revoked": False,
        }

    def _workers_enqueue(self, queue: str, task_type: str, payload: dict, idempotency_key=None, *, delay_seconds=0, coalesce_key=None):
        """入队一个假任务；存在同 coalesce 键的排队任务时直接复用。"""
        if coalesce_key is not None:
            for task in self.tasks.values():
                if (task["queue"], task["task_type"], task.get("coalesce_key"), task["status"]) == (queue, task_type, coalesce_key, "queued"):
                    return task
        task_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{queue}:{task_type}:{idempotency_key}:{len(self.tasks)}"))
        self.tasks[task_id] = {
            "task_id": task_id,
            "queue": queue,
            "task_type": task_type,
            "payload": payload,
            "status": "queued",
            "delay_seconds": int(delay_seconds),
            **({"coalesce_key": coalesce_key} if coalesce_key is not None else {}),
        }
        return self.tasks[task_id]

    def _workers_register_handler(self, task_type: str, handler, *, timeout_seconds: int | None = None):
        """登记 Worker 任务处理器。"""
        self.worker_handlers[str(task_type)] = handler
        return {"task_type": str(task_type), "registered": True}

    def _workers_register_terminal_failure_handler(self, task_type: str, handler):
        """登记终态失败处理器；要求同名任务处理器已先登记。"""
        task_name = str(task_type)
        if task_name not in self.worker_handlers:
            raise ValueError("Worker handler must be registered first")
        self.worker_terminal_failure_handlers[task_name] = handler
        return {"task_type": task_name, "registered": True}

    def _workers_unregister_handler(self, task_type: str):
        """注销任务处理器及其终态失败处理器。"""
        task_name = str(task_type)
        self.worker_terminal_failure_handlers.pop(task_name, None)
        return {"task_type": task_name, "removed": self.worker_handlers.pop(task_name, None) is not None}

    def _resource_runtime_events_register(self, handler):
        """登记资源运行时事件处理器。"""
        self.resource_runtime_event_handler = handler
        return {"registered": True}

    def _resource_runtime_events_unregister(self):
        """注销资源运行时事件处理器。"""
        self.resource_runtime_event_handler = None
        return {"registered": False}

    def _tasks_status(self, task_id: str):
        """返回任务状态；不存在时返回 ``missing`` 占位。"""
        return self.tasks.get(task_id, {"task_id": task_id, "status": "missing"})

    def _tasks_cancel(self, task_id: str, *, reason=""):
        """把任务标记为已取消并记录原因。"""
        task = self.tasks.setdefault(task_id, {"task_id": task_id})
        task.update({"status": "cancelled", "reason": reason})
        return task

    def _messages_send(self, payload: dict):
        """记录站内通知投递；按幂等键去重并支持重放回执。"""
        message = deepcopy(dict(payload or {}))
        idempotency_key = str(message.get("idempotency_key") or "")
        if idempotency_key:
            existing = self.message_idempotency.get(idempotency_key)
            if existing is not None:
                if existing["request"] != message:
                    raise PluginConflictError("通知幂等键已绑定不同投递事实")
                replay = deepcopy(existing["response"])
                replay["replayed"] = True
                return replay
        message.setdefault("created_at", self.fixed_time)
        self.messages.append(message)
        recipients = tuple(dict.fromkeys(int(value) for value in (message.get("user_ids") or ())))
        response = {
            "delivered_count": len(recipients),
            "skipped_count": 0,
            "replayed": False,
        }
        if idempotency_key:
            self.message_idempotency[idempotency_key] = {
                "request": deepcopy(dict(payload or {})),
                "response": deepcopy(response),
            }
        return response

    def _messages_send_email(self, payload: dict):
        """记录邮件通道通知投递。"""
        message = dict(payload or {})
        message["channel"] = "email"
        message.setdefault("created_at", self.fixed_time)
        self.messages.append(message)
        recipients = tuple(message.get("user_ids") or ())
        return {"delivered_count": len(recipients), "skipped_count": 0}

    def _scheduler_register_job(self, spec):
        """登记调度任务；接受 ``SchedulerJobSpec``、映射或任务 ID 字符串。"""
        from src.apps.plugin.ports.scheduler import SchedulerJobSpec

        if isinstance(spec, SchedulerJobSpec):
            job_id = spec.job_id
        elif isinstance(spec, Mapping) and isinstance(spec.get("job_id"), str):
            job_id = spec["job_id"]
        elif isinstance(spec, str):
            job_id = spec
        else:
            raise PluginValidationError("FakeHost 调度任务请求无效")
        self.scheduler_jobs[str(job_id)] = spec
        return {"job_id": str(job_id), "registered": True}

    def _source_index_for_exception(self, exc: Exception):
        """返回假的异常源码索引占位结构。"""
        return {"plugin_id": self.plugin_id, "frames": [{"file": "", "function": type(exc).__name__, "line": 0, "code": str(exc)}]}

    def fixed_random(self) -> random.Random:
        """返回按固定种子初始化的随机数发生器。"""
        return random.Random(self.random_seed)

    def now(self) -> int:
        """返回 Fake Host 的固定时间戳。"""
        return self.fixed_time


@dataclass(init=False)
class FakeHost:
    """插件单元测试宿主，提供可链式配置的 ctx mock。"""

    gateway: FakeHostGateway

    def __init__(self, gateway: FakeHostGateway | None = None, *, plugin_id: str | None = None):
        """绑定网关；缺省时按 ``plugin_id`` 新建网关替身。"""
        self.gateway = gateway or FakeHostGateway(plugin_id=plugin_id or "test-plugin")
        if plugin_id is not None and gateway is not None:
            self.gateway.plugin_id = plugin_id

    def context(self) -> PluginContext:
        """创建绑定当前 Fake Host gateway 的 ``PluginContext``。"""

        return PluginContext(plugin_id=self.gateway.plugin_id, _gateway=self.gateway)

    @staticmethod
    def _normalize_named_queries(
        definitions: tuple[Mapping[str, object], ...],
        *,
        fields: Mapping[str, str],
        filters: Mapping[str, frozenset[str]],
    ) -> dict[str, _DeclaredV3NamedQuery]:
        """校验并归一化命名查询声明；非法定义抛出 ``ValueError``。"""
        queries: dict[str, _DeclaredV3NamedQuery] = {}
        for raw_definition in definitions:
            if not isinstance(raw_definition, Mapping):
                raise ValueError("FakeHost 命名查询必须是对象")
            unknown = set(raw_definition) - {
                "name", "result", "filters", "aggregate", "field", "group_fields", "max_groups",
            }
            if unknown:
                raise ValueError("FakeHost 命名查询包含未知字段")
            name = str(raw_definition.get("name") or "").strip()
            if not name or "__" in name or not name.replace("_", "a").isalnum() or name in queries:
                raise ValueError("FakeHost 命名查询名称无效")
            result = str(raw_definition.get("result") or "").strip()
            if result not in {"scalar", "page"}:
                raise ValueError("FakeHost 命名查询结果类型无效")
            raw_filters = raw_definition.get("filters", {})
            if not isinstance(raw_filters, Mapping):
                raise ValueError("FakeHost 命名查询过滤器无效")
            query_filters: dict[str, frozenset[str]] = {}
            for field_name, raw_operations in raw_filters.items():
                field_text = str(field_name or "").strip()
                if isinstance(raw_operations, str) or not isinstance(raw_operations, (tuple, list, set)):
                    raise ValueError("FakeHost 命名查询过滤操作无效")
                operations = frozenset(str(item or "").strip() for item in raw_operations)
                if not operations or field_text not in filters or not operations <= filters[field_text]:
                    raise ValueError("FakeHost 命名查询过滤字段或操作未声明")
                query_filters[field_text] = operations
            aggregate = str(raw_definition.get("aggregate") or "").strip()
            field_name = str(raw_definition.get("field") or "").strip()
            raw_group_fields = raw_definition.get("group_fields", ())
            if isinstance(raw_group_fields, str) or not isinstance(raw_group_fields, (tuple, list)):
                raise ValueError("FakeHost 命名查询分组字段无效")
            group_fields = tuple(str(item or "").strip() for item in raw_group_fields)
            max_groups = int(raw_definition.get("max_groups", 0) or 0)
            if result == "scalar":
                if aggregate not in {"count", "min", "max", "sum"}:
                    raise ValueError("FakeHost 命名查询聚合无效")
                field_name = field_name or ("id" if aggregate == "count" else "")
                if field_name not in fields or any(not field for field in group_fields):
                    raise ValueError("FakeHost 命名查询字段未声明")
                if group_fields:
                    if not 1 <= max_groups <= 500:
                        raise ValueError("FakeHost 命名查询分组上限无效")
                elif max_groups:
                    raise ValueError("FakeHost 未分组命名查询不得声明分组上限")
            elif aggregate or field_name or group_fields or max_groups:
                raise ValueError("FakeHost 分页命名查询不得声明聚合字段")
            queries[name] = _DeclaredV3NamedQuery(
                name=name,
                result=result,
                filters=query_filters,
                aggregate=aggregate,
                field=field_name,
                group_fields=group_fields,
                max_groups=max_groups,
            )
        return queries

    def declare_model(
        self, name: str, *, fields: Mapping[str, str], operations: tuple[str, ...],
        readable_fields: tuple[str, ...], writable_fields: tuple[str, ...],
        filters: Mapping[str, tuple[str, ...]] | None = None,
        ordering: tuple[str, ...] = (),
        scope: str = "plugin",
        user_field: str = "user_id",
        project_field: str = "project_id",
        version_field: str | None = None,
        idempotency_field: str = "",
        defaults: Mapping[str, JsonValue] | None = None,
        auto_now_add_fields: tuple[str, ...] = (),
        auto_now_fields: tuple[str, ...] = (),
        named_queries: tuple[Mapping[str, object], ...] = (),
        atomic_updates: tuple[Mapping[str, object], ...] = (),
    ) -> "FakeHost":
        """声明一个 v3 数据模型（字段、操作、作用域与约束），返回自身供链式调用。"""
        if scope not in {"plugin", "user", "project", "user_project"}:
            raise ValueError("FakeHost 模型 scope 无效")
        normalized_idempotency_field = str(idempotency_field or "")
        if normalized_idempotency_field and normalized_idempotency_field not in fields:
            raise ValueError("FakeHost 幂等字段必须在模型字段中声明")
        normalized_version_field = "version" if version_field is None and "version" in fields else str(version_field or "")
        if normalized_version_field and normalized_version_field not in fields:
            raise ValueError("FakeHost 并发字段必须在模型字段中声明")
        normalized_defaults = dict(defaults or {})
        normalized_auto_now_add = frozenset(str(value) for value in auto_now_add_fields)
        normalized_auto_now = frozenset(str(value) for value in auto_now_fields)
        if (
            set(normalized_defaults) - set(fields)
            or normalized_auto_now_add - set(fields)
            or normalized_auto_now - set(fields)
        ):
            raise ValueError("FakeHost default/auto field 必须在模型字段中声明")
        normalized_filters = {
            str(field): frozenset(str(operation) for operation in operations)
            for field, operations in (filters or {}).items()
        }
        normalized_named_queries = self._normalize_named_queries(
            tuple(named_queries),
            fields=fields,
            filters=normalized_filters,
        )
        normalized_atomic_updates: dict[str, tuple[str, str]] = {}
        for definition in atomic_updates:
            if not isinstance(definition, Mapping) or set(definition) != {
                "name", "target_field", "operation", "input_fields",
            }:
                raise ValueError("FakeHost 原子更新声明无效")
            atomic_name = str(definition["name"])
            target_field = str(definition["target_field"])
            operation = str(definition["operation"])
            inputs = tuple(definition["input_fields"])
            expected = ("amount",) if operation in {"increment", "decrement"} else ("value",)
            if (
                not atomic_name or atomic_name in normalized_atomic_updates
                or target_field not in fields or target_field not in writable_fields
                or operation not in {"increment", "decrement", "set_if_null"}
                or inputs != expected
            ):
                raise ValueError("FakeHost 原子更新声明无效")
            normalized_atomic_updates[atomic_name] = (target_field, operation)
        self.gateway.is_api_v2 = True
        self.gateway.declared_v3_models[str(name)] = _DeclaredV3Model(
            fields={str(key): str(value) for key, value in fields.items()}, operations=set(operations),
            readable_fields=set(readable_fields), writable_fields=set(writable_fields),
            filters=normalized_filters,
            ordering=frozenset(str(field) for field in ordering), scope_kind=scope,
            user_field=str(user_field), project_field=str(project_field),
            version_field=normalized_version_field,
            idempotency_field=normalized_idempotency_field,
            named_queries=normalized_named_queries,
            defaults=deepcopy(normalized_defaults),
            auto_now_add_fields=normalized_auto_now_add,
            auto_now_fields=normalized_auto_now,
            atomic_updates=normalized_atomic_updates,
        )
        return self

    def declare_relation(
        self, model: str, *, name: str, target: str, direction: str, local_field: str,
        remote_field: str, cardinality: str, max_page_size: int = 100,
        filters: Mapping[str, tuple[str, ...]] = {},
    ) -> "FakeHost":
        """声明两个已声明模型间的关系；校验方向、基数与页大小。"""
        source = self.gateway.declared_v3_models.get(str(model))
        if source is None or str(target) not in self.gateway.declared_v3_models:
            raise ValueError("FakeHost 关系模型必须先声明")
        if direction not in {"forward", "reverse"} or cardinality not in {"one", "many"}:
            raise ValueError("FakeHost 关系定义无效")
        if not 1 <= int(max_page_size) <= 500:
            raise ValueError("FakeHost 关系页大小无效")
        target_model = self.gateway.declared_v3_models[str(target)]
        normalized_filters = {key: frozenset(values) for key, values in filters.items()}
        if any(key not in target_model.readable_fields or not values <= target_model.filters.get(key, frozenset())
            for key, values in normalized_filters.items()):
            raise ValueError('FakeHost 关系筛选未获授权')
        source.relations[str(name)] = _DeclaredV3Relation(
            target=str(target), direction=direction, local_field=str(local_field),
            remote_field=str(remote_field), cardinality=cardinality, max_page_size=int(max_page_size),
            filters=normalized_filters,
        )
        return self

    def declare_cache_namespace(
        self, name: str, *, operations: tuple[str, ...], key_fields: tuple[tuple[str, str], ...],
        default_ttl_seconds: int, max_ttl_seconds: int, max_value_bytes: int, recovery: str,
        enum_values: Mapping[str, tuple[str, ...]] | None = None,
    ) -> "FakeHost":
        """声明一个缓存命名空间（操作、键字段与 TTL/大小上限）。"""
        _ = recovery
        self.gateway.is_api_v2 = True
        self.gateway.declared_v3_cache_namespaces[str(name)] = _DeclaredV3CacheNamespace(
            operations=frozenset(operations), key_fields=tuple(key_fields),
            default_ttl_seconds=int(default_ttl_seconds), max_ttl_seconds=int(max_ttl_seconds),
            max_value_bytes=int(max_value_bytes),
            enum_values={str(field): frozenset(str(value) for value in values) for field, values in (enum_values or {}).items()},
        )
        return self

    def freeze_time(self, timestamp: int):
        """固定 Fake Host 时间戳，便于稳定断言。"""

        self.gateway.fixed_time = int(timestamp)
        return self

    def clear_cache(self) -> "FakeHost":
        """模拟易失缓存全部丢失，同时清理对应 TTL 元数据。"""

        self.gateway.v3_cache_values.clear()
        self.gateway.v3_cache_expires_at.clear()
        return self

    def seed_random(self, seed: int) -> "FakeHost":
        """固定随机数种子，并重置可复现 UUID 计数器。"""

        self.gateway.random_seed = int(seed)
        self.gateway.uuid_counter = 0
        return self

    def next_uuid(self, name: str = "") -> str:
        """返回 Fake Host 的下一枚可复现 UUID。"""

        return self.gateway.next_uuid(name)

    def grant(self, *permissions: str):
        """授予 Fake Host 全局权限。"""

        self.gateway.permissions.update(str(item) for item in permissions)
        return self

    def with_user(
        self, user_id: int, username: str = "tester", permissions: list[str] | None = None,
        *, real_name: str = "", email: str = "", avatar: str = "",
    ):
        """设置当前测试用户和其权限。"""

        self.gateway.current_user = {
            "id": int(user_id), "username": username, "permissions": list(permissions or []),
            "real_name": real_name, "email": email, "avatar": avatar,
        }
        return self

    def with_projects(self, *project_ids: str):
        """设置由宿主授予的项目范围；空范围对项目模型失败关闭。"""
        self.gateway.project_ids = tuple(str(project_id) for project_id in project_ids if str(project_id))
        return self

    def request(
        self,
        method: str = "GET",
        path: str = "/",
        *,
        data: JsonValue | None = None,
        query: Mapping[str, JsonValue] | None = None,
        headers: Mapping[str, str] | None = None,
        user_id: int | None = None,
        path_params: Mapping[str, str] | None = None,
    ) -> FakeRequest:
        """生成 API 请求 fixture。"""

        return self.gateway.make_request(
            method,
            path,
            data=data,
            query=query,
            headers=headers,
            user_id=user_id,
            path_params=path_params,
        )

    def event(self, name: str, data: JsonObject | None = None, *, source_plugin: str = "") -> PluginEvent:
        """生成事件 fixture。"""

        return self.gateway.make_event(name, data, source_plugin=source_plugin)

    def hook_call(
        self,
        name: str,
        payload: JsonObject | None = None,
        *,
        caller_plugin_id: str = "",
        user_id: int | None = None,
    ) -> FakeHookCall:
        """生成 Hook 调用 fixture。"""

        return self.gateway.make_hook_call(
            name,
            payload,
            caller_plugin_id=caller_plugin_id,
            user_id=user_id,
        )

    def plugin_api_call(
        self,
        name: str,
        payload: JsonObject | None = None,
        *,
        caller_plugin_id: str = "",
        user_id: int | None = None,
    ) -> FakePluginApiCall:
        """生成 plugin_api 调用 fixture。"""

        return self.gateway.make_plugin_api_call(
            name,
            payload,
            caller_plugin_id=caller_plugin_id,
            user_id=user_id,
        )
