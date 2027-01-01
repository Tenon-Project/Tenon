"""能力型 SDK 插件的宿主适配器：把公开 SDK 调用桥接到宿主受控能力。"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import ipaddress
import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Callable

from src.apps.core.runtime_control.ticket_control import (
    default_runtime_ticket_service as _default_runtime_ticket_service,
)
from src.apps.plugin.base import BasePlugin
from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
from src.apps.plugin.core.sandbox import (
    PluginExecutionError,
    host_runtime_context,
    trusted_internal_imports,
)
from src.plugin_sdk.context import PluginContext as SdkPluginContext
from src.plugin_sdk.definition import Plugin as SdkPluginDefinition
from src.plugin_sdk.events import PluginEvent
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginQuotaError,
    PluginQuotaUnconfiguredError,
    PluginRateLimitError,
    PluginUnavailableError,
    PluginValidationError,
)
from src.plugin_sdk.runtime import bind_context, bind_plugin, get_context
from src.plugin_sdk.service import PluginService


_SECRET_OPERATIONS = frozenset({
    "secrets.store_many",
    "secrets.resolve_many",
    "secrets.delete_many",
    "secrets.store",
    "secrets.claim",
    "secrets.describe",
    "secrets.resolve",
    "secrets.delete",
    "secrets.delete_claim",
})

# per-process GPU 端口的 actor 允许字段。service_caller_plugin_id 是调度器
# 信封里的可信来源标记，出现在映射中但不参与节点授权判定。
_GPU_PROCESS_ACTOR_FIELDS = frozenset({
    "user_id",
    "is_superuser",
    "allowed_nodes",
    "service_caller_plugin_id",
})

_PLUGIN_CALL_ERROR_TYPES = {
    "PluginConflictError": PluginConflictError,
    "PluginNotFoundError": PluginNotFoundError,
    "PluginPermissionError": PluginPermissionError,
    "PluginQuotaError": PluginQuotaError,
    "PluginQuotaUnconfiguredError": PluginQuotaUnconfiguredError,
    "PluginRateLimitError": PluginRateLimitError,
    "PluginUnavailableError": PluginUnavailableError,
    "PluginValidationError": PluginValidationError,
}


def _authorize_gpu_process_node(
    actor_context,
    node_uuid: str,
    *,
    trusted_user_id: int | None,
) -> None:
    """用宿主权威身份与可见节点集合裁决插件申请的节点范围。

    插件自报的 ``user_id`` 与 ``allowed_nodes`` 都只是"申请"，不能作为
    授权依据：否则任何声明了 enable 权限的插件填一个超管 id 就能操作任意
    节点。这里以宿主 invocation 的可信最终用户为准，并要求插件申请的用户
    与之完全一致。
    """
    import uuid as uuid_module

    from src.apps.core.authz.service import default_authorization_service
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    from src.apps.node_manager.models import Node
    from src.apps.user_manager.models import User

    claimed_user_id = int(actor_context.user_id)
    if trusted_user_id is None or int(trusted_user_id) != claimed_user_id:
        raise PermissionError("per-process GPU 端口的最终用户与宿主可信身份不一致")

    try:
        normalized_uuid = str(uuid_module.UUID(str(node_uuid)))
    except (TypeError, ValueError) as exc:
        raise PermissionError(f"节点标识非法: {node_uuid}") from exc

    try:
        user = User.objects.get(id=claimed_user_id, disable=False)
    except User.DoesNotExist as exc:
        raise PermissionError("per-process GPU 端口要求有效最终用户") from exc

    # 超管在宿主侧可见全量，但仍要求目标节点真实存在。
    if default_authorization_service.is_superuser(user):
        if not Node.objects.filter(uuid=normalized_uuid).exists():
            raise PermissionError(f"节点不存在: {node_uuid}")
        return
    visible = {
        str(uuid_module.UUID(str(item)))
        for item in GroupAccessRepository.visible_node_uuids_for_user(user)
    }
    if normalized_uuid not in visible:
        raise PermissionError(f"actor 无权访问节点: {node_uuid}")


def _require_gpu_process_node_exists(node_uuid: str) -> None:
    """校验节点标识合法且真实存在（匿名清理路径的归属校验前置）。

    插件 Worker 清理任务没有最终用户身份，不能按用户可见节点裁决；这里
    只确认目标节点真实存在，配置归属由端口层按 ``owner_plugin_id`` 校验。
    """
    import uuid as uuid_module

    from src.apps.node_manager.models import Node

    try:
        normalized_uuid = str(uuid_module.UUID(str(node_uuid)))
    except (TypeError, ValueError) as exc:
        raise PermissionError(f"节点标识非法: {node_uuid}") from exc
    if not Node.objects.filter(uuid=normalized_uuid).exists():
        raise PermissionError(f"节点不存在: {node_uuid}")


def _coerce_gpu_process_actor(value: object) -> object:
    """把插件传入的 actor 映射校验并转换为按进程 GPU 端口 DTO。

    per-process GPU 端口只能按显式节点授权做 IDOR 校验，因此这里：

    - 只接受固定字段映射，禁止缺省回退；
    - 拒绝插件自报 ``is_superuser``，否则任何声明了 ``plugin.gpu_process.enable``
      的插件都能对任意节点下发采集动作；
    - 只接受单个节点授权，插件不得借采样把范围扩大到多节点。

    `service_caller_plugin_id` 是调度器派发信封里的可信来源标记，允许出现
    但不参与节点授权判定。
    """
    from src.apps.plugin.ports.command import ActorContext

    if isinstance(value, ActorContext):
        if value.is_superuser:
            raise ValueError("per-process GPU 端口不接受自报超级用户身份")
        if len(value.allowed_nodes) != 1:
            raise ValueError("per-process GPU 端口只接受单一节点授权")
        return value
    if isinstance(value, Mapping):
        unknown = set(value) - _GPU_PROCESS_ACTOR_FIELDS
        if unknown:
            raise ValueError(
                f"actor_context 包含未知字段: {', '.join(sorted(unknown))}"
            )
        if value.get("is_superuser"):
            raise ValueError("per-process GPU 端口不接受自报超级用户身份")
        allowed_nodes_raw = value.get("allowed_nodes", ())
        if not isinstance(allowed_nodes_raw, (list, tuple)):
            raise ValueError("actor_context.allowed_nodes 必须是数组")
        allowed_nodes = tuple(allowed_nodes_raw)
        if len(allowed_nodes) != 1:
            raise ValueError("per-process GPU 端口只接受单一节点授权")
        user_id = value.get("user_id")
        if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
            raise ValueError("actor_context.user_id 必须是正整数")
        return ActorContext(
            user_id=user_id,
            is_superuser=False,
            allowed_nodes=allowed_nodes,
        )
    raise ValueError("actor_context 必须是 ActorContext 或固定字段对象")


def _raise_stable_plugin_call_error(error: PluginExecutionError) -> None:
    """把插件执行错误映射为 SDK 稳定错误类型后重新抛出。"""
    error_class = _PLUGIN_CALL_ERROR_TYPES.get(error.error_type)
    if error_class is None:
        raise error
    raise error_class(
        "target plugin call failed",
        retryable=error.retryable,
        retry_after=error.retry_after,
    ) from error


@dataclass(frozen=True, slots=True)
class _SecretOperationPlan:
    """一次 Secret 操作的执行计划：请求、最终用户与延迟执行体。"""

    request: object
    actor_id: int | None
    execute: Callable[[], object]


class _SecretAttemptRateLimitError(PermissionError):
    """Secret 操作尝试次数超限；携带是否需要写审计的标记。"""

    def __init__(self, message: str, *, audit_event: bool):
        """初始化限流错误并记录审计标记。"""
        super().__init__(message)
        self.audit_event = audit_event


class _NotificationAttemptRateLimitError(PermissionError):
    """通知投递尝试次数超限；携带审计标记与可选的投递声明。"""

    def __init__(self, message: str, *, audit_event: bool, audit_claim=None):
        """初始化限流错误并记录审计标记与投递声明。"""
        super().__init__(message)
        self.audit_event = audit_event
        self.audit_claim = audit_claim


def _safe_secret_audit_name(value: object, *, max_len: int) -> str:
    """校验审计名称为受限 ASCII 字符集，非法时返回占位符。"""
    if (
        type(value) is str
        and 1 <= len(value) <= max_len
        and value == value.strip()
        and all(character.isascii() and (character.isalnum() or character in "_.-") for character in value)
    ):
        return value
    return "<invalid>"


def _secret_audit_resource_id(plugin_id: str, namespace: str, key: str) -> str:
    """用 HMAC 派生 Secret 资源的不可逆审计标识，避免明文泄漏。"""
    from django.conf import settings

    audit_key = hmac.new(
        str(settings.SECRET_KEY).encode("utf-8"),
        b"tenon:plugin-secret-audit-key:v1",
        hashlib.sha256,
    ).digest()
    framed = bytearray(b"tenon:plugin-secret-audit-resource:v1")
    for value in (plugin_id, namespace, key):
        encoded = value.encode("utf-8")
        framed.extend(len(encoded).to_bytes(8, "big"))
        framed.extend(encoded)
    return hmac.new(audit_key, bytes(framed), hashlib.sha256).hexdigest()


def _audit_secret_access(
    plugin_id: str,
    operation: str,
    namespace: str,
    key: str,
    *,
    actor_id: int | None,
    result: str,
    failure_type: str = "",
    attempt_count: int = 1,
    attempts_truncated: bool = False,
    batch_keys: tuple[str, ...] = (),
) -> None:
    """在调用方事务内持久化结构化、已脱敏的宿主 Secret 访问审计。"""
    with trusted_internal_imports():
        from src.apps.audit.repositories.audit_repository import AuditRepository
        from src.apps.core.audit.actions import write_registered_audit

        target_id = _secret_audit_resource_id(plugin_id, namespace, key)
        payload = {
            "caller_plugin_id": plugin_id,
            "final_user_id": actor_id,
            "operation": operation,
            "resource_id": target_id,
            "result": result,
            "failure_type": failure_type,
        }
        if batch_keys:
            payload['batch_count'] = len(batch_keys)
            payload['batch_resource_ids'] = sorted(_secret_audit_resource_id(plugin_id, namespace, item) for item in batch_keys)
        if attempt_count > 1 or attempts_truncated:
            payload["attempt_count"] = attempt_count
            payload["attempts_truncated"] = attempts_truncated
        record = write_registered_audit(
            action_id="plugin.secret.access",
            actor=actor_id,
            content=(
                f"plugin={plugin_id} operation={operation} resource_id={target_id} "
                f"result={result} failure_type={failure_type} attempt_count={attempt_count} "
                f"attempts_truncated={attempts_truncated}"
            ),
            payload=payload,
            target_type="plugin_secret",
            target_id=target_id,
            related_user_id=actor_id,
            publish=False,
        )
        AuditRepository.create_operation(record)


class PluginCapabilityGateway:
    """公开 SDK 到宿主能力的白名单桥接网关。"""

    def __init__(self, plugin: "SdkPluginAdapter", manifest: dict):
        """绑定所属插件与清单，初始化出口策略、限速窗口与各端口实例。"""
        self._plugin = plugin
        self._manifest = dict(manifest or {})
        self._egress = {
            str(item.get("name") or "").strip(): dict(item)
            for item in ((self._manifest.get("network") or {}).get("egress") or [])
            if isinstance(item, dict) and str(item.get("name") or "").strip()
        }
        # 按调用名记录时间戳，用滑动窗口统计插件侧的调用速率
        self._rate_windows: dict[str, list[float]] = {}
        self._rate_lock = threading.RLock()
        self._secret_attempt_limit_reported = False
        self._runtime_event_port_instance = None
        self._system_dispatcher = None
        self._system_registry = None
        self._external_archive_port_instance = None
        self._secret_delegation_port_instance = None
        self._data_transaction_identity: ContextVar[object | None] = ContextVar(
            f"plugin_data_transaction_identity_{id(self)}",
            default=None,
        )
        self._handlers = self._build_handlers()

    @property
    def plugin_dir(self) -> str:
        """返回所属插件的根目录。

        SDK 上下文把 ``plugin_dir`` 暴露给插件代码（例如拼 venv 路径），
        因此网关转发底层插件解析出的真实目录。

        Returns:
            插件根目录；未注入时为字符串。
        """
        return str(self._plugin.plugin_dir or '')

    @property
    def is_api_v2(self) -> bool:
        """清单声明的宿主 API 版本是否为 v2。"""
        return self._manifest.get("api_version") == 2

    @property
    def permissions(self) -> frozenset[str]:
        """只暴露宿主计算后的有效 Runtime 权限集合。"""
        context = self._plugin.context
        capability_set = context.capability_set
        raw_permissions = (
            capability_set.permissions
            if capability_set is not None
            else context.permissions
        )
        if isinstance(raw_permissions, str):
            return frozenset({raw_permissions})
        try:
            return frozenset(str(item) for item in (raw_permissions or ()))
        except TypeError:
            return frozenset()

    def call_system(self, service: str, operation: str, request: object) -> object:
        """SDK v3 专用系统客户端的私有分发入口。"""
        if not self.is_api_v2:
            raise PermissionError("仅 api_version: 2 插件可以调用声明式系统服务")
        from src.apps.core.modules.registry import default_module_registry
        from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher

        assert_external_side_effect_allowed(f"system:{service}:{operation}")

        registry = default_module_registry.plugin_service_registry()
        if registry is not self._system_registry:
            self._system_registry = registry
            self._system_dispatcher = SystemServiceDispatcher(
                registry,
                audit_sink=self._audit_system_service_call,
            )
        identity = self._trusted_invocation_identity()
        capabilities = self._plugin.context.capability_set
        if capabilities is None:
            raise PermissionError("插件运行能力尚未编译")
        grants = tuple(capabilities.system_operations or ())
        # 系统服务 handler 是宿主代码，可能惰性导入宿主内部模块（如凭据服务）；
        # 这里必须切到宿主运行上下文，否则会被调用方插件的沙箱导入守卫拦截。
        with host_runtime_context():
            return self._system_dispatcher.dispatch(identity, grants, service, operation, request)

    def call_data(self, repository: str, operation: str, request: object) -> object:
        """SDK v3 数据客户端的私有分发入口，不接受目标插件标识。"""
        if not self.is_api_v2:
            raise PermissionError("仅 api_version: 2 插件可以调用声明式数据仓储")
        # PluginDataGateway is host infrastructure, reached through the SDK Port.
        # Keep the import in the trusted host context so the plugin sandbox does
        # not mistake this adapter-internal import for a plugin import.
        with trusted_internal_imports():
            from src.apps.plugin.core.plugin_data import PluginDataGateway

            capabilities = self._plugin.context.capability_set
            grants = tuple(capabilities.plugin_models or ())
            active_identity = self._data_transaction_identity.get()
            identity = active_identity or self._trusted_invocation_identity()
            gateway = PluginDataGateway(
                plugin_id=self._plugin.plugin_id,
                identity=identity,
                grants=grants,
            )
            if repository == "_transaction" and operation == "begin":
                result = gateway.call(repository, operation, request)
                if active_identity is None:
                    self._data_transaction_identity.set(identity)
                return result
            if repository == "_transaction" and operation in {"commit", "rollback"}:
                try:
                    return gateway.call(repository, operation, request)
                finally:
                    if active_identity is not None:
                        self._data_transaction_identity.set(None)
            return gateway.call(repository, operation, request)

    def call_cache(self, namespace: str, operation: str, request: object) -> object:
        """SDK v3 缓存客户端的私有分发入口，物理 key 不跨越此边界。"""
        if not self.is_api_v2:
            raise PermissionError("仅 api_version: 2 插件可以调用声明式缓存")
        from src.apps.plugin.core.plugin_cache import PluginCacheGateway

        assert_external_side_effect_allowed(f"cache:{namespace}:{operation}")
        capabilities = self._plugin.context.capability_set
        grants = tuple(capabilities.cache_namespaces or ())
        return PluginCacheGateway(plugin_id=self._plugin.plugin_id, grants=grants).call(namespace, operation, request)

    def _trusted_invocation_identity(self):
        """仅从宿主 invocation 获取最终身份，SDK 请求无权覆盖这些字段。"""
        from src.apps.plugin.core.invocation import trusted_plugin_invocation_identity

        return trusted_plugin_invocation_identity(
            self._plugin.plugin_id,
        )

    @staticmethod
    def _audit_system_service_call(record) -> None:
        """审计已授权系统服务调用，绝不记录插件请求或响应内容。"""
        with trusted_internal_imports():
            from src.apps.core.audit.actions import write_registered_audit

            identity = record.identity
            target_id = f"{record.service}.{record.operation}"
            write_registered_audit(
                action_id="plugin.system_service.invoke",
                actor=identity.final_user_id,
                content=(
                    f"plugin={identity.caller_plugin_id} system_service={target_id} "
                    f"effect={record.effect} result=succeeded"
                ),
                payload={
                    "caller_plugin_id": identity.caller_plugin_id,
                    "final_user_id": identity.final_user_id,
                    "project_ids": list(identity.project_ids),
                    "invocation_id": identity.invocation_id,
                    "source": identity.source,
                    "service": record.service,
                    "operation": record.operation,
                    "effect": record.effect,
                    "audit_level": record.level,
                    "result": "succeeded",
                },
                target_type="system_service",
                target_id=target_id,
                related_user_id=identity.final_user_id,
            )

    def _check_rate(self, key: str, *, max_calls: int = 60, window_seconds: float = 10.0):
        """简单滑动窗口速率限制。

        限流是瞬时背压而非权限错误：抛 ``PluginRateLimitError``（retryable，带
        窗口剩余时长作为 retry_after），让 worker 侧按 retry_after 退避重派，
        而不是裸 PermissionError 被判不可重试、打挂熔断并刷进死信队列。
        """
        with self._rate_lock:
            now = time.monotonic()
            bucket = self._rate_windows.setdefault(key, [])
            cutoff = now - window_seconds
            while bucket and bucket[0] < cutoff:
                bucket.pop(0)
            if len(bucket) >= max_calls:
                wait_seconds = max(1, int(bucket[0] + window_seconds - now) + 1)
                raise PluginRateLimitError(
                    f"插件调用 {key} 超过速率限制（{max_calls}/{window_seconds}s）",
                    retry_after=wait_seconds,
                )
            bucket.append(now)

    def _check_secret_attempt_rate(self) -> None:
        """限制每一次 Secret 尝试，包括在 DTO 组装前就被拒绝的调用。"""

        with self._rate_lock:
            try:
                self._check_rate("secrets.attempt", max_calls=40, window_seconds=10.0)
            except PluginRateLimitError as exc:
                audit_event = not self._secret_attempt_limit_reported
                self._secret_attempt_limit_reported = True
                raise _SecretAttemptRateLimitError(
                    str(exc),
                    audit_event=audit_event,
                ) from exc
            self._secret_attempt_limit_reported = False

    def _check_notification_attempt_rate(self):
        """在宿主全局通知窗口中预约一次投递尝试。"""

        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import (
                NotificationPortAdapter,
                _NotificationPortRateLimitError,
            )

            try:
                return NotificationPortAdapter._begin_attempt(self._plugin.plugin_id)
            except _NotificationPortRateLimitError as exc:
                raise _NotificationAttemptRateLimitError(
                    str(exc),
                    audit_event=exc.audit_event,
                    audit_claim=exc.audit_claim,
                ) from exc

    def _require_exact_plugin_permission(self, permission: str) -> None:
        """要求插件持有显式权限（或通配权限），否则拒绝。"""
        values = self.permissions
        if permission not in values and "*" not in values:
            raise PermissionError(f"插件缺少显式权限: {permission}")

    def _build_handlers(self) -> MappingProxyType:
        """构建操作名到宿主能力处理函数的冻结映射表。"""
        return MappingProxyType({
            "packages.build_wheelhouse": self._packages_build_wheelhouse,
            "packages.preheat": self._packages_preheat,
            "packages.os_preheat": self._packages_os_preheat,
            "packages.os_session": self._packages_os_session,
            "packages.preheat_status": self._packages_preheat_status,
            "packages.preheat_files": self._packages_preheat_files,
            "packages.preheat_cancel": self._packages_preheat_cancel,
            "packages.lock_artifact": self._packages_lock_artifact,
            "packages.unlock_artifact": self._packages_unlock_artifact,
            "settings.get": self._settings_get,
            "settings.set": self._settings_set,
            "settings.initialize_if_empty": self._settings_initialize_if_empty,
            "auth.issue_tokens": self._auth_issue_tokens,
            "auth.has_two_factor": self._auth_has_two_factor,
            "auth.two_factor_state": self._auth_two_factor_state,
            "auth.verify_two_factor": self._auth_verify_two_factor,
            "users.ids_by_permission": self._users_ids_by_permission,
            "users.permission_codes": self._users_permission_codes,
            "users.role_id": self._users_role_id,
            "users.summary": self._users_summary,
            "users.active_users": self._users_active_users,
            "users.roles": self._users_roles,
            "users.check_permission": self._users_check_permission,
            "container_images.list_ready": self._container_images_list_ready,
            "runtime.pools.list": self._runtime_pools_list,
            "runtime.lease.resolve": self._runtime_lease_resolve,
            "runtime.placement.resolve": self._runtime_placement_resolve,
            "runtime.placement.choose": self._runtime_placement_choose,
            "runtime.lease.absence": self._runtime_lease_absence,
            "runtime.lease.resolve_usage": self._runtime_usage_lease_resolve,
            "runtime.control.prepare": self._runtime_control_prepare,
            "runtime.control.cancel_start": self._runtime_control_cancel_start,
            "runtime.control.start": self._runtime_control_start,
            "runtime.control.renew": self._runtime_control_renew,
            "runtime.control.stop": self._runtime_control_stop,
            "runtime.control.stop_notice": self._runtime_control_stop_notice,
            "runtime.release.verify": self._runtime_release_verify,
            "runtime.image.admit": self._runtime_image_admit,
            "runtime.image.check": self._runtime_image_check,
            "runtime.image.verify": self._runtime_image_verify,
            "runtime.image.revoke": self._runtime_image_revoke,
            "runtime.volume.recovery.create": self._runtime_volume_recovery_create,
            "runtime.volume.migrate": self._runtime_volume_migrate,
            "runtime.volume.recovery.restore": self._runtime_volume_recovery_restore,
            "runtime.volume.recovery.delete": self._runtime_volume_recovery_delete,
            "runtime.volume.delete": self._runtime_volume_delete,
            "runtime.ticket.issue": self._runtime_ticket_issue,
            "runtime.events.register": self._runtime_events_register,
            "runtime.events.unregister": self._runtime_events_unregister,
            "scm.provider.register": self._scm_provider_register,
            "scm.provider.unregister": self._scm_provider_unregister,
            "scm.provider.call": self._scm_provider_call,
            "help.search": self._help_search,
            "permissions.check": self._permissions_check,
            "authz.check_global": self._authz_check_global,
            "authz.can_node": self._authz_can_node,
            "authz.can_group": self._authz_can_group,
            "authz.filter_node_uuids": self._authz_filter_node_uuids,
            "authz.effective_node_permissions": self._authz_effective_node_permissions,
            "capabilities.available": self._capabilities_available,
            "nodes.list": self._nodes_list,
            "nodes.get": self._nodes_get,
            "nodes.usage": self._nodes_usage,
            "nodes.events": self._nodes_events,
            "nodes.alarm": self._nodes_alarm,
            "nodes.set_alarm": self._nodes_set_alarm,
            "nodes.performance": self._nodes_performance,
            "nodes.processes": self._nodes_processes,
            "nodes.kill_process": self._nodes_kill_process,
            "ops.dispatch_node_file_action": self._ops_dispatch_node_file_action,
            "ops.dispatch_docker_action": self._ops_dispatch_docker_action,
            "ops.dispatch_node_action": self._ops_dispatch_node_action,
            "ops.execute_cluster_command": self._ops_execute_cluster_command,
            "ops.get_node_operation_result": self._ops_get_node_operation_result,
            "ops.complete_node_operation": self._ops_complete_node_operation,
            "network.request": self._network_request,
            "probe.execute": self._probe_execute,
            "telemetry.write_metrics": self._telemetry_write_metrics,
            "telemetry.enqueue_metrics": self._telemetry_enqueue_metrics,
            "telemetry.write_history_metrics": self._telemetry_write_history_metrics,
            "telemetry.query": self._telemetry_query,
            "gpu_process.enable": self._gpu_process_enable,
            "gpu_process.disable": self._gpu_process_disable,
            "gpu_process.configure": self._gpu_process_configure,
            "gpu_process.read": self._gpu_process_read,
            "authenticated_http.request": self._authenticated_http_request,
            "transfer.download": self._transfer_download,
            "source_archive.create_git": self._source_archive_create_git,
            "source_edit.commit_git": self._source_edit_commit_git,
            "source_add.commit_git": self._source_add_commit_git,
            "s3_inventory.read": self._s3_inventory_read,
            "external_archive.lease.issue": self._external_archive_lease_issue,
            "external_archive.import": self._external_archive_import,
            "external_archive.result.verify": self._external_archive_result_verify,
            "secret_delegation.issue": self._secret_delegation_issue,
            "secret_delegation.accept": self._secret_delegation_accept,
            "invocation_delegation.issue": self._invocation_delegation_issue,
            "plugins.call_api": self._plugins_call_api,
            "plugins.call_api_delegated": self._plugins_call_api_delegated,
            "plugins.trigger_hook": self._plugins_trigger_hook,
            "plugins.list_hook_providers": self._plugins_list_hook_providers,
            "events.publish": self._events_publish,
            "events.publish_strict": self._events_publish_strict,
            "stream.open": self._stream_open,
            "stream.push": self._stream_push,
            "stream.close": self._stream_close,
            "stream.ticket": self._stream_ticket,
            "workers.enqueue": self._workers_enqueue,
            "workers.register_handler": self._workers_register_handler,
            "workers.register_terminal_failure_handler": (
                self._workers_register_terminal_failure_handler
            ),
            "workers.unregister_handler": self._workers_unregister_handler,
            "workers.list_handlers": self._workers_list_handlers,
            "tasks.status": self._tasks_status,
            "tasks.cancel": self._tasks_cancel,
            "user_preferences.list": self._user_preferences_list,
            "user_preferences.upsert": self._user_preferences_upsert,
            "user_preferences.delete": self._user_preferences_delete,
            "debug.event": self._debug_event,
            "debug.source_index_for_exception": self._debug_source_index_for_exception,
            "lifecycle.record": self._lifecycle_record,
            "audit.write": self._audit_write,
            "http.success": self._http_success,
            "http.fail": self._http_fail,
            "http.error": self._http_error,
            "http.file_response": self._http_file_response,
            "storage.read": self._storage_read,
            "resources.read_text": self._resource_text,
            "resources.read_bytes": self._resource_bytes,
            "storage.write": self._storage_write,
            "storage.write_private": self._storage_write_private,
            "storage.ensure_managed_dir": self._storage_ensure_managed_dir,
            "storage.exists": self._storage_exists,
            "storage.ensure_dir": self._storage_ensure_dir,
            "object_storage.presigned_get": self._object_storage_presigned_get,
            "object_storage.presigned_put": self._object_storage_presigned_put,
            "object_storage.presigned_put_many": self._object_storage_presigned_put_many,
            "object_storage.temporary_credentials": self._object_storage_temporary_credentials,
            "object_storage.head": self._object_storage_head,
            "object_storage.read": self._object_storage_read,
            "object_storage.read_range": self._object_storage_read_range,
            "object_storage.write": self._object_storage_write,
            "object_storage.write_verified_many": self._object_storage_write_verified_many,
            "object_storage.write_immutable": self._object_storage_write_immutable,
            "object_storage.read_immutable": self._object_storage_read_immutable,
            "object_storage.read_immutable_many": self._object_storage_read_immutable_many,
            "object_storage.tombstone_immutable": self._object_storage_tombstone_immutable,
            "object_storage.compose": self._object_storage_compose,
            "object_storage.sha256": self._object_storage_sha256,
            "object_storage.delete": self._object_storage_delete,
            "object_storage.list": self._object_storage_list,
            "object_storage.list_page": self._object_storage_list_page,
            "webhooks.validate_url": self._webhooks_validate_url,
            "webhooks.deliver": self._webhooks_deliver,
            "messages.send": self._messages_send,
            "messages.send_email": self._messages_send_email,
            "secrets.store_many": self._secrets_store_many,
            "secrets.resolve_many": self._secrets_resolve_many,
            "secrets.delete_many": self._secrets_delete_many,
            "secrets.store": self._secrets_store,
            "secrets.claim": self._secrets_claim,
            "secrets.describe": self._secrets_describe,
            "secrets.resolve": self._secrets_resolve,
            "secrets.delete": self._secrets_delete,
            "secrets.delete_claim": self._secrets_delete_claim,
            "log.debug": self._log_debug,
            "log.info": self._log_info,
            "log.warning": self._log_warning,
            "log.error": self._log_error,
            "log.exception": self._log_exception,
            "events.subscribe": self._events_subscribe,
            "events.subscribe_once": self._events_subscribe,
            "events.unsubscribe": self._events_unsubscribe,
            "runners.resolve": self._runners_resolve,
            "screen.hook.register": self._screen_hook_register,
            "command.execute_on_node": self._command_execute_on_node,
            "command.get_command_handle": self._command_get_command_handle,
            "command.read_command_output": self._command_read_command_output,
            "command.stream_command_output": self._command_stream_command_output,
            "scheduler.list_jobs": self._scheduler_list_jobs,
            "scheduler.register_job": self._scheduler_register_job,
            "scheduler.unregister_job": self._scheduler_unregister_job,
            "groups.get": self._groups_get,
            "groups.list": self._groups_list,
            "groups.nodes": self._groups_nodes,
            "artifacts.request_upload": self._artifacts_request_upload,
            "artifacts.get_upload_status": self._artifacts_get_upload_status,
            "realtime.send_group": self._realtime_send_group,
            "realtime.send_group_sync": self._realtime_send_group_sync,
            "host.process.managed": self._host_process_managed,
            "host.process.managed.register_runtime": self._host_process_register_runtime,
            "host.process.managed.list_runtimes": self._host_process_list_runtimes,
            "host.process.managed.start": self._host_process_start,
            "host.process.managed.stop": self._host_process_stop,
            "host.process.managed.restart": self._host_process_restart,
            "host.process.managed.status": self._host_process_status,
            "host.process.managed.list": self._host_process_list,
            "host.process.managed.logs": self._host_process_logs,
            "host.process.managed.remove": self._host_process_remove,
            "host.process.managed.loopback_tcp_exchange": self._host_process_loopback_tcp_exchange,
            "host.process.managed.exec_once": self._host_process_exec_once,
            "host.process.managed.send_wol": self._host_process_send_wol,
            "host.process.managed.ipmi_power": self._host_process_ipmi_power,
            "host.sftp.upload": self._host_sftp_upload,
            "host.sftp.upload.issue": self._host_sftp_issue_upload,
            "host.sftp.upload.revoke": self._host_sftp_revoke_upload,
            "host.sftp.upload.status": self._host_sftp_upload_status,
            "host.git.push": self._host_git_push,
            "host.git.push.issue": self._host_git_push_issue,
            "host.git.push.status": self._host_git_push_status,
            "gateway.routes.resolve_endpoint": self._gateway_resolve_endpoint,
            "gateway.routes.register": self._gateway_register,
            "gateway.routes.update": self._gateway_update,
            "gateway.routes.renew": self._gateway_renew,
            "gateway.routes.revoke": self._gateway_revoke,
            "gateway.routes.get_status": self._gateway_get_status,
            "gateway.routes.revoke_access": self._gateway_revoke_access,
            "business_logs.capabilities": self._business_logs_capabilities,
            "business_logs.append_batch": self._business_logs_append_batch,
            "business_logs.query": self._business_logs_query,
            "business_logs.context": self._business_logs_context,
            "business_logs.search": self._business_logs_search,
            "business_logs.execution_view": self._business_logs_execution_view,
            "business_logs.execution_search": self._business_logs_execution_search,
            "business_logs.execution_commit_frame": self._business_logs_execution_commit_frame,
            "business_logs.execution_commit_platform": self._business_logs_execution_commit_platform,
            "business_logs.execution_commit_batch": self._business_logs_execution_commit_batch,
            "business_logs.execution_commit_gap": self._business_logs_execution_commit_gap,
            "business_logs.execution_read_frame": self._business_logs_execution_read_frame,
            "business_logs.execution_read_history": self._business_logs_execution_read_history,
            "business_logs.execution_read_export_range": self._business_logs_execution_read_export_range,
            "business_logs.execution_export_fence": self._business_logs_execution_export_fence,
            "business_logs.execution_pending_metric_cursors": self._business_logs_execution_pending_metric_cursors,
            "business_logs.execution_read_confirmed_range": self._business_logs_execution_read_confirmed_range,
            "business_logs.execution_delete_output": self._business_logs_execution_delete_output,
            "business_logs.delete_scope": self._business_logs_delete_scope,
        })

    def call(self, operation: str, *args, **kwargs):
        """同步分发宿主能力调用：外部副作用前置校验后路由到处理函数。"""
        secret_attempt = type(operation) is str and operation.startswith("secrets.")
        if not secret_attempt:
            assert_external_side_effect_allowed(operation)
        handler = self._handlers.get(operation)
        if handler is None:
            if secret_attempt:
                with host_runtime_context():
                    return self._run_secret_operation(
                        "unknown",
                        lambda: self._deny_unknown_secret_operation(operation),
                        raw_args=args,
                        raw_kwargs=kwargs,
                    )
            raise PermissionError(f"插件无权调用宿主能力: {operation}")
        with host_runtime_context():
            if operation in _SECRET_OPERATIONS:
                return self._run_secret_operation(
                    operation.removeprefix("secrets."),
                    lambda: handler(*args, **kwargs),
                    raw_args=args,
                    raw_kwargs=kwargs,
                )
            return handler(*args, **kwargs)

    @staticmethod
    def _deny_unknown_secret_operation(operation: object):
        """拒绝未登记的 Secret 操作名。"""
        raise PermissionError(f"插件无权调用宿主 Secret 能力: {type(operation).__name__}")

    async def call_async(self, operation: str, *args, **kwargs):
        """异步分发：跨插件调用与事件发布走异步路径，其余委托同步分发。"""
        if operation in ("plugins.call_api", "plugins.trigger_hook", "events.publish", "events.publish_strict"):
            assert_external_side_effect_allowed(operation)
            with host_runtime_context():
                if operation == "plugins.call_api":
                    return await BasePlugin.call_plugin_api_async(self._plugin, *args, **kwargs)
                if operation == "plugins.trigger_hook":
                    return await BasePlugin.trigger_plugin_hook_async(self._plugin, *args, **kwargs)
                return await self._events_publish_async(operation == "events.publish_strict", *args, **kwargs)
        result = self.call(operation, *args, **kwargs)
        if inspect.isawaitable(result):
            return await result
        return result

    def has_permission(self, permission: str) -> bool:
        """查询插件上下文是否持有指定权限。"""
        context = self._plugin.context
        return bool(context and context.has_permission(permission))

    def _business_logs_owner(self) -> str:
        """从可信宿主插件上下文解析 owner，禁止插件冒充其他 owner。"""
        owner = str(getattr(self._plugin, "plugin_id", "") or "").strip()
        if not owner:
            raise PermissionError("无法确定可信插件身份")
        return owner

    def _business_log_scope(self, scope_id: str, kinds=()):
        from src.apps.core.business_logs.contracts import LogScope
        identity = self._trusted_invocation_identity()
        if not scope_id or scope_id not in identity.project_ids:
            raise PermissionError("当前调用未获项目日志授权")
        return LogScope(owner=self._business_logs_owner(), scope_id=scope_id, kinds=kinds,
                        actor_ref=str(identity.final_user_id or identity.caller_plugin_id))

    def _business_logs_capabilities(self) -> dict:
        from src.apps.core.business_logs.adapters.base import build_adapter
        from src.apps.core.business_logs.routing import get_routing_snapshot

        routing = get_routing_snapshot()
        caps = build_adapter(routing.profile).capabilities()
        return {
            "driver": caps.driver,
            "query": caps.query,
            "append": caps.append,
            "purge": caps.purge,
            "supports_seq_range": caps.supports_seq_range,
            "max_record_bytes": caps.max_record_bytes,
        }

    def _business_logs_append_batch(self, *, scope_id: str, events: list, prefer_queue: bool = False) -> dict:
        from src.apps.core.business_logs.contracts import LogEventV1, LogScope
        from src.apps.core.business_logs.service import BusinessLogService

        owner = self._business_logs_owner()
        if not scope_id:
            raise ValueError("scope_id is required")
        scope = self._business_log_scope(scope_id)
        parsed: list[LogEventV1] = []
        for raw in events:
            if not isinstance(raw, dict):
                raise ValueError("event must be a mapping")
            # 强制覆盖身份域，禁止插件伪造 owner / scope_id
            if raw.get("owner") not in (None, "", owner) or raw.get("scope_id") not in (None, "", str(scope_id)):
                raise PermissionError("插件禁止跨 owner 或跨 scope_id 写入日志")
            normalized = {**raw, "owner": owner, "scope_id": str(scope_id)}
            parsed.append(LogEventV1.from_envelope_dict(normalized))
        res = BusinessLogService().append_batch(scope, parsed, prefer_queue=bool(prefer_queue), fallback_to_staging=True)
        return {
            "backend_epoch": str(res.backend_epoch),
            "driver": res.driver,
            "items": [
                {"event_id": i.event_id, "status": i.status, "error_code": i.error_code, "retryable": i.retryable}
                for i in res.items
            ],
        }

    def _business_logs_query(
        self,
        *,
        scope_id: str,
        kind: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        execution_id: str | None = None,
        stream: str | None = None,
        seq_from: int | None = None,
        seq_to: int | None = None,
        direction: str = "older",
        cursor: str | None = None,
        limit: int = 100,
    ) -> dict:
        from src.apps.core.business_logs.contracts import LogQueryFilter, LogScope
        from src.apps.core.business_logs.service import BusinessLogService

        owner = self._business_logs_owner()
        scope = self._business_log_scope(scope_id, (kind,) if kind else ())
        qf = LogQueryFilter(
            kinds=(kind,) if kind else (),
            resource_type=resource_type,
            resource_id=resource_id,
            execution_id=execution_id,
            stream=stream,
            seq_from=seq_from,
            seq_to=seq_to,
            direction=direction,  # type: ignore[arg-type]
        )
        page = BusinessLogService().query(scope, qf, cursor=cursor, limit=limit)
        return {
            "items": [ev.to_envelope_dict() for ev in page.items],
            "next_cursor": page.next_cursor,
            "coverage": page.coverage,
            "backend_epoch": str(page.backend_epoch),
            "has_more": page.has_more,
        }

    def _business_logs_context(
        self,
        *,
        scope_id: str,
        execution_id: str,
        stream: str | None,
        byte_start: int,
        before: int = 20,
        after: int = 20,
    ) -> dict:
        from src.apps.core.business_logs.contracts import LogScope
        from src.apps.core.business_logs.service import BusinessLogService

        owner = self._business_logs_owner()
        ctx = BusinessLogService().context(
            self._business_log_scope(scope_id),
            execution_id=str(execution_id),
            stream=stream,
            byte_start=int(byte_start),
            before=int(before),
            after=int(after),
        )
        return {
            "items": [ev.to_envelope_dict() for ev in ctx.items],
            "coverage": ctx.coverage,
            "backend_epoch": str(ctx.backend_epoch),
        }

    def _business_logs_execution_commit_gap(self, *, outbox_id):
        from src.apps.core.business_logs.execution_output import commit_execution_gap
        return commit_execution_gap(self._business_logs_owner(),outbox_id=outbox_id)

    def _business_logs_execution_commit_batch(self, *, batch_id, bodies):
        from src.apps.core.business_logs.execution_output import commit_execution_batch
        return commit_execution_batch(self._business_logs_owner(),batch_id=batch_id,bodies=bodies)

    def _business_logs_execution_commit_platform(self, *, intent_id, body):
        from src.apps.core.business_logs.execution_platform import commit_execution_platform
        return commit_execution_platform(self._business_logs_owner(), intent_id=intent_id, body=body)

    def _business_logs_execution_commit_frame(self, *, receipt_id, body):
        from src.apps.core.business_logs.execution_output import commit_execution_frame
        return commit_execution_frame(self._business_logs_owner(), receipt_id=receipt_id, body=body)

    def _business_logs_execution_export_fence(self, *, job_id):
        from src.apps.core.business_logs.execution_output import execution_export_fence
        return execution_export_fence(self._business_logs_owner(),job_id=job_id)

    def _business_logs_execution_read_export_range(self, *, job_id, execution_id, start, end, stream):
        from src.apps.core.business_logs.execution_output import read_execution_export_range
        return read_execution_export_range(self._business_logs_owner(),job_id=job_id,execution_id=execution_id,
                                           start=start,end=end,stream=stream)

    def _business_logs_execution_read_history(self, *, job_id, execution_id, stream, limit, max_bytes):
        from src.apps.core.business_logs.execution_output import read_execution_history
        return read_execution_history(self._business_logs_owner(),job_id=job_id,execution_id=execution_id,
                                     stream=stream,limit=limit,max_bytes=max_bytes)

    def _business_logs_execution_read_frame(self, *, job_id, reference):
        from src.apps.core.business_logs.execution_output import read_execution_frame
        return read_execution_frame(self._business_logs_owner(), job_id=job_id, reference=reference)

    def _business_logs_execution_pending_metric_cursors(self, *, limit, after_id=""):
        from src.apps.core.business_logs.execution_metric_range import execution_pending_metric_cursors
        return execution_pending_metric_cursors(self._business_logs_owner(), limit=limit, after_id=after_id)

    def _business_logs_execution_read_confirmed_range(self, *, cursor_id, start, end):
        from src.apps.core.business_logs.execution_metric_range import execution_read_confirmed_range
        return execution_read_confirmed_range(self._business_logs_owner(), cursor_id=cursor_id, start=start, end=end)

    def _business_logs_execution_delete_output(self, *, outbox_id):
        from src.apps.core.business_logs.execution_output import delete_execution_output
        return delete_execution_output(self._business_logs_owner(), outbox_id=outbox_id)

    def _business_logs_execution_search(self, **params):
        from src.apps.core.business_logs.execution_search import dispatch
        return dispatch(self._business_logs_owner(), **params)

    def _business_logs_execution_view(self, **params):
        from src.apps.core.business_logs.execution_view import read_execution_view
        return read_execution_view(self._business_logs_owner(), **params)

    def _business_logs_search(
        self,
        *,
        scope_id: str,
        execution_id: str,
        keyword: str,
        stream: str | None = None,
        limit: int = 100,
    ) -> dict:
        from src.apps.core.business_logs.contracts import LogScope
        from src.apps.core.business_logs.service import BusinessLogService

        owner = self._business_logs_owner()
        res = BusinessLogService().search_execution(
            self._business_log_scope(scope_id),
            execution_id=str(execution_id),
            keyword=str(keyword),
            stream=stream,
            limit=limit,
        )
        return {
            "hits": [
                {
                    "execution_id": h.execution_id,
                    "stream": h.stream,
                    "seq_start": h.seq_start,
                    "seq_end": h.seq_end,
                    "line_start": h.line_start,
                    "match_start": h.match_start,
                    "match_end": h.match_end,
                    "text": h.text,
                    "refresh_index": h.refresh_index,
                    "display_ranges": [list(r) for r in h.display_ranges],
                }
                for h in res.hits
            ],
            "coverage": res.coverage,
            "scanned_bytes": str(res.scanned_bytes),
            "total_bytes": str(res.total_bytes) if res.total_bytes is not None else None,
            "matched_count": res.matched_count,
            "state": res.state,
        }

    def _business_logs_delete_scope(
        self,
        *,
        scope_id: str,
        kind: str,
        selector_type: str,
        resource_ref: str | None = None,
        event_id: str | None = None,
        cutoff_at: str | None = None,
    ) -> dict:
        from datetime import datetime, timezone as _tz
        from src.apps.core.business_logs.contracts import LogDeletionSelector, LogScope
        from src.apps.core.business_logs.service import BusinessLogService

        owner = self._business_logs_owner()
        dt = (
            datetime.fromisoformat(str(cutoff_at).replace("Z", "+00:00")).astimezone(_tz.utc)
            if cutoff_at
            else None
        )
        selector = LogDeletionSelector(
            selector_type=selector_type,  # type: ignore[arg-type]
            kind=str(kind),
            resource_ref=resource_ref,
            event_id=event_id,
            cutoff_at=dt,
        )
        if not self._plugin.context or not self._plugin.context.has_permission("business_logs.delete"):
            raise PermissionError("当前插件无日志删除权限")
        return BusinessLogService().delete_scope(
            self._business_log_scope(scope_id),
            selector,
            created_by=f"plugin:{owner}",
        )

    def _settings_get(self, key, default=None):
        """读取插件设置项；key 必须为字符串。"""
        # 插件传入的 key 不受信任，非字符串会让下游的设置表查询行为不可预期
        if not isinstance(key, str):
            raise TypeError(f"settings.get key 必须是字符串，收到 {type(key).__name__}")
        return BasePlugin.get_setting(self._plugin, key, default)

    def _settings_set(self, key, value):
        """写入插件设置项；拒绝可调用值以防被误当作工厂函数。"""
        # key 必须是字符串；value 若可调用，后续读取时可能被误当作工厂函数执行
        if not isinstance(key, str):
            raise TypeError(f"settings.set key 必须是字符串，收到 {type(key).__name__}")
        if callable(value):
            raise TypeError("settings.set value 不能是可执行对象")
        return BasePlugin.set_setting(self._plugin, key, value)

    def _settings_initialize_if_empty(self, key, value):
        """设置项为空时初始化默认值；拒绝可调用值。"""
        if not isinstance(key, str):
            raise TypeError(
                "settings.initialize_if_empty key 必须是字符串，"
                f"收到 {type(key).__name__}"
            )
        if callable(value):
            raise TypeError("settings.initialize_if_empty value 不能是可执行对象")
        return BasePlugin.initialize_setting_if_empty(self._plugin, key, value)

    def _auth_issue_tokens(self, user_id, username=""):
        """为指定用户签发 JWT 访问与刷新令牌。"""
        return BasePlugin.issue_user_tokens(self._plugin, int(user_id), str(username or ""))

    def _auth_has_two_factor(self, user_id):
        """查询用户是否已绑定二次验证。"""
        return BasePlugin.user_has_two_factor(self._plugin, int(user_id))

    def _auth_two_factor_state(self, user_id, purpose="operation"):
        """查询用户在指定用途下的二次验证状态。"""
        return BasePlugin.get_two_factor_state(self._plugin, int(user_id), str(purpose or "operation"))

    def _auth_verify_two_factor(self, user_id, code, purpose="operation", method=""):
        """校验用户的二次验证码。"""
        return BasePlugin.verify_user_two_factor(
            self._plugin,
            int(user_id),
            str(code or ""),
            purpose=str(purpose or "operation"),
            method=str(method or ""),
        )

    @staticmethod
    def _user_summary_from_model(user):
        """把用户模型转换为面向插件的摘要字典（含驼峰与下划线双键）。"""
        if user is None:
            return {}
        return {
            "id": int(user.id),
            "user_id": int(user.id),
            "userName": user.userName or "",
            "username": user.userName or "",
            "realName": user.realName or "",
            "real_name": user.realName or "",
            "email": user.email or "",
            "avatar": user.avatar or "",
            "disable": bool(user.disable),
            "is_active": not bool(user.disable),
        }

    def _users_summary(self, user_id):
        """按 ID 返回单个用户的摘要信息。"""
        with trusted_internal_imports():
            from src.apps.user_manager.models import User

            user = User.objects.filter(id=int(user_id)).first()
            return self._user_summary_from_model(user)

    def _users_active_users(self):
        """返回全部未禁用用户的摘要列表。"""
        with trusted_internal_imports():
            from src.apps.user_manager.models import User

            return [
                self._user_summary_from_model(user)
                for user in User.objects.filter(disable=False).order_by("id")
            ]

    def _users_permission_codes(self, user_id):
        """返回用户的有效权限码集合。"""
        with trusted_internal_imports():
            from src.apps.auth.service import get_permissions

            return tuple(get_permissions(int(user_id)))

    def _users_role_id(self, user_id):
        """返回用户主角色 ID；无角色时返回 None。"""
        with trusted_internal_imports():
            from src.apps.auth.service import get_primary_role

            role = get_primary_role(int(user_id))
            return int(role.id) if role is not None else None

    def _users_roles(self):
        """返回全部权限组（角色）的摘要列表。"""
        with trusted_internal_imports():
            from src.apps.permission_manager.models import PermissionGroup

            return [
                {
                    "id": int(group.id),
                    "key": group.key,
                    "name": group.name,
                    "weight": int(group.weight),
                    "disable": bool(group.disable),
                    "builtin": bool(group.builtin),
                }
                for group in PermissionGroup.objects.all().order_by("-weight", "id")
            ]

    def _users_check_permission(self, user_id, permission_code, context=None):
        """按权限快照裁决用户对指定权限码的访问。"""
        with trusted_internal_imports():
            from src.apps.auth.service import get_permission_snapshot
            from src.apps.permission_manager.engine.resolver import resolve_permission

            snapshot = get_permission_snapshot(int(user_id))
            return resolve_permission(snapshot, str(permission_code), context).allowed

    def _container_images_list_ready(self, search="", architecture="", limit=100):
        """列出就绪的容器镜像；校验 container.image.read 权限与参数类型。"""
        BasePlugin._require_permission(self._plugin, "container.image.read")
        if not isinstance(search, str):
            raise TypeError("search 必须是字符串")
        if not isinstance(architecture, str):
            raise TypeError("architecture 必须是字符串")
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError("limit 必须是整数")
        if limit < 1 or limit > 100:
            raise ValueError("limit 必须在 1 到 100 之间")
        self._check_rate("container_images.list_ready", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import ContainerImageCatalogPortAdapter

            return ContainerImageCatalogPortAdapter().list_ready(
                search=search,
                architecture=architecture,
                limit=limit,
            )

    def _runtime_pools_list(self, actor_context):
        """列出启用中的 Runtime 资源池及其架构、健康与可调度状态。"""
        BasePlugin._require_permission(self._plugin, "runtime.read")
        if not isinstance(actor_context, dict) or set(actor_context) != {
            "user_id",
            "username",
            "is_superuser",
        }:
            raise ValueError("actor_context fields are invalid")
        user_id = actor_context["user_id"]
        if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
            raise ValueError("actor_context.user_id is invalid")
        if not isinstance(actor_context["username"], str):
            raise ValueError("actor_context.username is invalid")
        if not isinstance(actor_context["is_superuser"], bool):
            raise ValueError("actor_context.is_superuser is invalid")
        self._check_rate("runtime.pools.list", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.runtime_control.models import RuntimePool
            from src.apps.core.runtime_control.registry import (
                RuntimePlacementRequirement,
                RuntimePlacementService,
                _canonical_architecture,
            )

            from src.apps.core.runtime_control.managed_images import managed_image_candidates

            pools = RuntimePool.objects.filter(enabled=True).order_by(
                "priority",
                "id",
            )
            placement_service = RuntimePlacementService()

            def pool_architectures(pool) -> list[str]:
                """返回资源池去重后的规范架构列表。"""
                if type(pool.architectures) is not list:
                    return []
                try:
                    return list(dict.fromkeys(_canonical_architecture(arch) for arch in pool.architectures))
                except ValueError:
                    return []

            def has_schedulable_host(pool) -> bool:
                """判断资源池是否存在可承载本插件镜像的合格宿主。"""
                static_digest = next(iter(pool.allowed_image_digests or ()), None)
                choices = [(arch, static_digest) for arch in pool_architectures(pool) if static_digest]
                choices.extend(managed_image_candidates(owner=self._plugin.plugin_id, pool_id=pool.id))
                for architecture, image_digest in choices:
                    try:
                        requirement = RuntimePlacementRequirement(
                            resource_id="00000000-0000-0000-0000-000000000001",
                            image_digest=image_digest,
                            architecture=architecture,
                            storage_mode=str(pool.storage_mode),
                            cpu_millicores=1,
                            memory_bytes=1,
                            disk_bytes=1,
                            owner_plugin_id=self._plugin.plugin_id,
                        )
                        if placement_service.eligible_hosts(
                            pool_id=pool.id,
                            requirement=requirement,
                        ):
                            return True
                    except (TypeError, ValueError):
                        continue
                return False

            return tuple(
                {
                    "id": str(pool.id),
                    "name": str(pool.name),
                    "target_kind": str(pool.target_kind),
                    "storage_mode": str(pool.storage_mode),
                    "architectures": pool_architectures(pool),
                    "health": str(pool.health),
                    "draining": bool(pool.draining),
                    "available": (
                        pool.health == "healthy"
                        and not pool.draining
                        and has_schedulable_host(pool)
                    ),
                }
                for pool in pools
            )

    def _runtime_placement_choose(self, value: object) -> dict[str, object]:
        """在候选架构 / 镜像摘要中选择当前可用的第一个。

        仅作建议：不做容量预留，也不暴露物理宿主身份；prepare() 会
        原子地重复放置裁决。
        """
        self._require_exact_plugin_permission("runtime.control")
        required = {"pool_id", "candidates", "storage_mode", "cpu_millicores", "memory_bytes", "disk_bytes"}
        if type(value) is not dict or set(value) not in (required, required | {'diagnose'}) or ('diagnose' in value and value['diagnose'] is not True):
            raise ValueError("runtime target selection fields invalid")
        pool_id = value["pool_id"]
        if type(pool_id) is not str or str(uuid.UUID(pool_id)) != pool_id:
            raise ValueError("runtime target selection pool ID must be canonical")
        candidates = value["candidates"]
        if type(candidates) is not list or not 1 <= len(candidates) <= 3:
            raise ValueError("runtime target selection requires one to three architecture candidates")
        for name in ("cpu_millicores", "memory_bytes", "disk_bytes"):
            if type(value[name]) is not int or not 0 < value[name] <= 2**63 - 1:
                raise ValueError("runtime target selection resources invalid")
        self._check_rate("runtime.placement.choose", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.runtime_control.registry import RuntimePlacementRequirement, RuntimePlacementService, RuntimePoolUnavailable, diagnose_runtime_capacity
            seen = set()
            choices = []
            for candidate in candidates:
                if (type(candidate) is not dict or set(candidate) != {"architecture", "image_digest"}
                        or type(candidate["architecture"]) is not str
                        or candidate["architecture"] not in {"x86_64", "arm64", "loongarch64"}
                        or candidate["architecture"] in seen):
                    raise ValueError("runtime target selection architecture invalid")
                seen.add(candidate["architecture"])
                choices.append(RuntimePlacementRequirement(
                    resource_id="00000000-0000-0000-0000-000000000001", owner_plugin_id=self._plugin.plugin_id,
                    architecture=candidate["architecture"], image_digest=candidate["image_digest"],
                    storage_mode=value["storage_mode"], cpu_millicores=value["cpu_millicores"],
                    memory_bytes=value["memory_bytes"], disk_bytes=value["disk_bytes"],
                ))
            placement_service = RuntimePlacementService()
            try:
                for choice in choices:
                    if placement_service.eligible_hosts(pool_id=pool_id, requirement=choice):
                        return {"architecture": choice.architecture, "image_digest": choice.image_digest}
            except RuntimePoolUnavailable:
                pass
            if value.get('diagnose') is True:
                return {'architecture': None, 'image_digest': None, 'failure': diagnose_runtime_capacity(pool_id=pool_id, requirements=tuple(choices))}
        return {"architecture": None, "image_digest": None}

    def _runtime_placement_resolve(self, resource_id: str) -> dict[str, object]:
        """只暴露本归属插件当前放置的架构与资源池信息。"""
        self._require_exact_plugin_permission("runtime.lease.read")
        if type(resource_id) is not str or str(uuid.UUID(resource_id)) != resource_id:
            raise ValueError("runtime placement resource ID must be canonical")
        self._check_rate("runtime.placement.resolve", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from django.utils import timezone
            from src.apps.core.runtime_control.contracts import ContractValidationError, parse_runtime_host_capability
            from src.apps.core.runtime_control.models import RuntimeHostStatus, RuntimePlacement
            from src.apps.core.runtime_control.registry import _canonical_architecture
            placement = RuntimePlacement.objects.filter(
                resource_id=resource_id, owner_plugin_id=self._plugin.plugin_id, is_current=True,
            ).values("architecture", "pool_id", "host_id", "host_instance_id", "host__host_instance_id",
                     "host__status", "host__capability_verified_at", "host__probe_expires_at", "host__capabilities").first()
            architecture = _canonical_architecture(placement["architecture"]) if placement is not None else None
            quota = None
            storage_backend = disk_quota_metric = storage_backend_verified_at = None
            if (placement is not None and placement["host__status"] == RuntimeHostStatus.READY
                    and placement["host__capability_verified_at"] is not None
                    and placement["host__probe_expires_at"] is not None
                    and placement["host__probe_expires_at"] > timezone.now()
                    and placement["host_instance_id"] == placement["host__host_instance_id"]):
                try:
                    capability = parse_runtime_host_capability(placement["host__capabilities"])
                    if (capability.host_id == str(placement["host_id"])
                            and capability.host_instance_id == str(placement["host_instance_id"])
                            and _canonical_architecture(capability.architecture) == architecture):
                        quota = capability.disk_hard_quota
                        storage_backend = capability.storage_backend
                        disk_quota_metric = capability.disk_quota_metric
                        if storage_backend is not None:
                            storage_backend_verified_at = int(placement["host__capability_verified_at"].timestamp())
                except (TypeError, ValueError, ContractValidationError):
                    pass
        result = {"resource_id": resource_id,
                "architecture": architecture,
                "pool_id": str(placement["pool_id"]) if placement is not None else None,
                "disk_hard_quota": quota}
        if storage_backend is not None:
            result.update(storage_backend=storage_backend, disk_quota_metric=disk_quota_metric,
                          storage_backend_verified_at=storage_backend_verified_at)
        return result

    def _runtime_lease_absence(self, resource_id: str) -> dict[str, object]:
        """仅在调用插件范围内核对未释放租约是否已不存在。"""
        self._require_exact_plugin_permission('runtime.lease.read')
        if type(resource_id) is not str or str(uuid.UUID(resource_id)) != resource_id:
            raise ValueError('runtime absence resource ID must be canonical')
        self._check_rate('runtime.lease.absence', max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.runtime_control.models import RuntimeLease, RuntimeLeaseState

            unresolved = RuntimeLease.objects.filter(resource_id=resource_id,
                placement__owner_plugin_id=self._plugin.plugin_id).exclude(state=RuntimeLeaseState.RELEASED).exists()
        return {'resource_id': resource_id, 'absent': not unresolved}

    def _runtime_lease_resolve(self, resource_id):
        """解析资源当前活跃租约；无活跃租约时返回非活跃占位。"""
        self._require_exact_plugin_permission("runtime.lease.read")
        try:
            normalized_resource_id = str(uuid.UUID(str(resource_id)))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError("resource_id must be a UUID") from exc
        if normalized_resource_id != resource_id:
            raise ValueError("resource_id must be canonical")
        self._check_rate("runtime.lease.resolve", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from django.utils import timezone
            from src.apps.core.runtime_control.models import (
                ACTIVE_LEASE_STATES,
                RuntimeLease,
            )

            lease = RuntimeLease.objects.filter(
                resource_id=normalized_resource_id,
                placement__owner_plugin_id=self._plugin.plugin_id,
                state__in=ACTIVE_LEASE_STATES,
                expires_at__gt=timezone.now(),
            ).order_by("-fencing_epoch").first()
        if lease is None:
            return {
                "resource_id": normalized_resource_id,
                "lease_id": None,
                "fencing_epoch": 0,
                "placement_version": 0,
                "active": False,
                "expires_at": None,
            }
        return {
            "resource_id": normalized_resource_id,
            "lease_id": str(lease.id),
            "fencing_epoch": int(lease.fencing_epoch),
            "placement_version": int(lease.placement_version),
            "active": True,
            "expires_at": lease.expires_at.isoformat(),
        }

    def _runtime_usage_lease_resolve(self, resource_id, lease_id):
        """解析指定租约的使用状态与终止时间，校验归属与规范 UUID。"""
        self._require_exact_plugin_permission("runtime.lease.read")
        try:
            normalized_resource_id = str(uuid.UUID(str(resource_id)))
            normalized_lease_id = str(uuid.UUID(str(lease_id)))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError("resource and lease IDs must be UUIDs") from exc
        if (
            normalized_resource_id != resource_id
            or normalized_lease_id != lease_id
        ):
            raise ValueError("resource and lease IDs must be canonical")
        self._check_rate(
            "runtime.lease.resolve_usage",
            max_calls=60,
            window_seconds=10.0,
        )
        with trusted_internal_imports():
            from datetime import timedelta

            from django.utils import timezone

            from src.apps.core.runtime_control.models import (
                RuntimeLeaseState,
                RuntimeLease,
            )

            now = timezone.now()
            lease = RuntimeLease.objects.filter(
                pk=normalized_lease_id,
                resource_id=normalized_resource_id,
                placement__owner_plugin_id=self._plugin.plugin_id,
            ).first()
            terminal_at = None
            eligible = False
            if lease is not None:
                if lease.state in {
                    RuntimeLeaseState.ACQUIRING,
                    RuntimeLeaseState.ACTIVE,
                }:
                    terminal_at = lease.expires_at
                    eligible = lease.expires_at > now and lease.placement.is_current
                elif lease.state == RuntimeLeaseState.REVOKING:
                    terminal_at = lease.updated_at
                    eligible = terminal_at >= now - timedelta(hours=24)
                elif lease.state == RuntimeLeaseState.RELEASED:
                    terminal_at = lease.released_at
                    eligible = (
                        terminal_at is not None
                        and terminal_at >= now - timedelta(hours=24)
                    )
                elif lease.state in {
                    RuntimeLeaseState.EXPIRED,
                    RuntimeLeaseState.FAILED,
                }:
                    terminal_at = lease.updated_at
                    eligible = terminal_at >= now - timedelta(hours=24)
        if lease is None or not eligible or terminal_at is None:
            return {
                "resource_id": normalized_resource_id,
                "lease_id": None,
                "fencing_epoch": 0,
                "placement_version": 0,
                "state": "unavailable",
                "issued_at": None,
                "expires_at": None,
                "terminal_at": None,
            }
        return {
            "resource_id": normalized_resource_id,
            "lease_id": str(lease.id),
            "fencing_epoch": int(lease.fencing_epoch),
            "placement_version": int(lease.placement_version),
            "state": str(lease.state),
            "issued_at": lease.issued_at.isoformat(),
            "expires_at": lease.expires_at.isoformat(),
            "terminal_at": terminal_at.isoformat(),
        }

    @staticmethod
    def _runtime_start_fields(value):
        """校验启动请求字段集合恰好为 pool_id / request_id / idempotency_key / spec。"""
        fields = {"pool_id", "request_id", "idempotency_key", "spec"}
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("runtime start fields are invalid")

    def _runtime_control_cancel_start(self, value: object) -> dict[str, object]:
        """仅允许可信后台 Worker 按原请求取消启动。"""
        self._require_exact_plugin_permission('runtime.control')
        if type(value) is not dict or set(value) != {'resource_id', 'request_id', 'idempotency_key'}:
            raise ValueError('runtime start cancellation fields are invalid')
        if self._trusted_invocation_identity().source != 'worker':
            raise PermissionError('runtime start cancellation requires a background Worker')
        self._check_rate('runtime.control.cancel_start', max_calls=10, window_seconds=10.0)
        with trusted_internal_imports():
            from src.plugin_sdk.runtime import get_actor_user_id
            from src.apps.plugin.core.runtime_control_adapter import RuntimeControlPortAdapter
            from src.apps.plugin.ports.runtime import RuntimeCancelStartRequest

            request = RuntimeCancelStartRequest(plugin_id=self._plugin.plugin_id,
                resource_id=value['resource_id'], request_id=value['request_id'],
                idempotency_key=value['idempotency_key'], actor_user_id=get_actor_user_id(default=None))
            return RuntimeControlPortAdapter().cancel_start(request)

    def _runtime_control_prepare(self, value):
        """预备 Runtime 租约与放置；diagnose 模式下返回容量失败诊断。"""
        self._require_exact_plugin_permission("runtime.control")
        diagnose = isinstance(value, dict) and value.get('diagnose') is True
        if diagnose:
            value = {key: item for key, item in value.items() if key != 'diagnose'}
        self._runtime_start_fields(value)
        self._check_rate(
            "runtime.control.prepare", max_calls=10, window_seconds=10.0
        )
        with trusted_internal_imports():
            from src.apps.plugin.core.runtime_control_adapter import (
                RuntimeControlPortAdapter,
            )
            from src.apps.plugin.ports.runtime import (
                RuntimePrepareRequest,
            )

            from src.apps.core.runtime_control.registry import NoEligibleRuntimeHost, RuntimePoolUnavailable, RuntimePlacementRequirement, diagnose_runtime_capacity
            from src.apps.core.runtime_control.control_plane import RuntimeImagePreparationPending
            from src.apps.core.runtime_control.services import LeaseCapacityUnavailable
            from src.apps.core.runtime_control.contracts import parse_runtime_spec
            from src.apps.core.runtime_control.models import RuntimePlacement, RuntimePool
            from src.apps.core.runtime_control.registry import _canonical_architecture
            try:
                return RuntimeControlPortAdapter().prepare(
                    RuntimePrepareRequest(
                        plugin_id=self._plugin.plugin_id,
                        pool_id=value["pool_id"],
                        request_id=value["request_id"],
                        idempotency_key=value["idempotency_key"],
                        spec=value["spec"],
                    )
                )
            except RuntimeImagePreparationPending as error:
                raise PluginConflictError(message=str(error), code="RUNTIME_IMAGE_PREPARATION_PENDING", retryable=True, retry_after=10) from error
            except (NoEligibleRuntimeHost, LeaseCapacityUnavailable, RuntimePoolUnavailable) as error:
                if not diagnose:
                    raise
                spec = parse_runtime_spec(value['spec'])
                current = RuntimePlacement.objects.filter(resource_id=spec.resource_id, is_current=True).first()
                if current is not None and (current.owner_plugin_id != self._plugin.plugin_id or str(current.pool_id) != value['pool_id']):
                    raise
                pool = RuntimePool.objects.filter(pk=value['pool_id']).first()
                arches = (current.architecture,) if current is not None else tuple(pool.architectures or ()) if pool is not None else ()
                if not arches:
                    # Missing pool can be identified without guessing resource availability.
                    if pool is None:
                        return {'failure': {'code': 'runtime_pool_missing', 'details': {}}}
                    raise
                choices = tuple(RuntimePlacementRequirement(resource_id=spec.resource_id, owner_plugin_id=self._plugin.plugin_id,
                    image_digest=spec.image_digest, architecture=_canonical_architecture(arch), storage_mode=spec.volume.storage_mode,
                    cpu_millicores=spec.resources.cpu_millicores, memory_bytes=spec.resources.memory_max_bytes,
                    disk_bytes=spec.volume.bytes_logical_limit) for arch in arches)
                failure = diagnose_runtime_capacity(pool_id=value['pool_id'], requirements=choices)
                if isinstance(error, RuntimePoolUnavailable) and failure['code'] not in {'runtime_pool_missing', 'runtime_pool_down', 'runtime_pool_draining'}:
                    raise
                if isinstance(error, LeaseCapacityUnavailable) and failure['code'] == 'runtime_pool_placement_unavailable':
                    # The reservation rejected capacity atomically; the later advisory snapshot cannot prove quantities.
                    failure = {'code': 'runtime_pool_capacity_unavailable', 'details': {'requested': failure['details']['requested']}}
                return {'failure': failure}

    def _runtime_control_start(self, value):
        """启动已预备的 Runtime 实例。"""
        self._require_exact_plugin_permission("runtime.control")
        self._runtime_start_fields(value)
        self._check_rate(
            "runtime.control.start", max_calls=10, window_seconds=10.0
        )
        with trusted_internal_imports():
            from src.apps.plugin.core.runtime_control_adapter import (
                RuntimeControlPortAdapter,
            )
            from src.apps.plugin.ports.runtime import (
                RuntimeStartRequest,
            )

            from src.apps.core.runtime_control.control_plane import RuntimeImagePreparationPending

            try:
                return RuntimeControlPortAdapter().start(
                    RuntimeStartRequest(
                        plugin_id=self._plugin.plugin_id,
                        pool_id=value["pool_id"],
                        request_id=value["request_id"],
                        idempotency_key=value["idempotency_key"],
                        spec=value["spec"],
                    )
                )
            except RuntimeImagePreparationPending as error:
                raise PluginConflictError(message=str(error), code="RUNTIME_IMAGE_PREPARATION_PENDING", retryable=True, retry_after=10) from error

    def _runtime_control_stop(self, value):
        """按租约与栅栏纪元停止 Runtime 实例。"""
        self._require_exact_plugin_permission("runtime.control")
        fields = {
            "request_id",
            "idempotency_key",
            "resource_id",
            "lease_id",
            "fencing_epoch",
            "placement_version",
            "grace_seconds",
            "reason",
        }
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("runtime stop fields are invalid")
        self._check_rate(
            "runtime.control.stop", max_calls=10, window_seconds=10.0
        )
        with trusted_internal_imports():
            from src.apps.plugin.core.runtime_control_adapter import (
                RuntimeControlPortAdapter,
            )
            from src.apps.plugin.ports.runtime import (
                RuntimeStopRequest,
            )

            return RuntimeControlPortAdapter().stop(
                RuntimeStopRequest(
                    plugin_id=self._plugin.plugin_id,
                    request_id=value["request_id"],
                    idempotency_key=value["idempotency_key"],
                    resource_id=value["resource_id"],
                    lease_id=value["lease_id"],
                    fencing_epoch=value["fencing_epoch"],
                    placement_version=value["placement_version"],
                    grace_seconds=value["grace_seconds"],
                    reason=value["reason"],
                )
            )

    def _runtime_control_stop_notice(self, value):
        """向实例发出即将停止的倒计时通知。"""
        self._require_exact_plugin_permission("runtime.control")
        fields = {
            "request_id",
            "idempotency_key",
            "resource_id",
            "lease_id",
            "fencing_epoch",
            "placement_version",
            "reason",
            "countdown_seconds",
        }
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("runtime stop_notice fields are invalid")
        self._check_rate(
            "runtime.control.stop_notice",
            max_calls=10,
            window_seconds=10.0,
        )
        with trusted_internal_imports():
            from src.apps.plugin.core.runtime_control_adapter import (
                RuntimeControlPortAdapter,
            )
            from src.apps.plugin.ports.runtime import (
                RuntimeStopNoticeRequest,
            )

            return RuntimeControlPortAdapter().notify_stop_imminent(
                RuntimeStopNoticeRequest(
                    plugin_id=self._plugin.plugin_id,
                    request_id=value["request_id"],
                    idempotency_key=value["idempotency_key"],
                    resource_id=value["resource_id"],
                    lease_id=value["lease_id"],
                    fencing_epoch=value["fencing_epoch"],
                    placement_version=value["placement_version"],
                    reason=value["reason"],
                    countdown_seconds=value["countdown_seconds"],
                )
            )

    def _runtime_control_renew(self, value):
        """续期 Runtime 租约。"""
        self._require_exact_plugin_permission("runtime.control")
        fields = {
            "resource_id",
            "lease_id",
            "fencing_epoch",
            "placement_version",
        }
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("runtime renew fields are invalid")
        self._check_rate(
            "runtime.control.renew", max_calls=1200, window_seconds=60.0
        )
        with trusted_internal_imports():
            from src.apps.plugin.core.runtime_control_adapter import (
                RuntimeControlPortAdapter,
            )
            from src.apps.plugin.ports.runtime import (
                RuntimeRenewRequest,
            )

            return RuntimeControlPortAdapter().renew(
                RuntimeRenewRequest(
                    plugin_id=self._plugin.plugin_id,
                    resource_id=value["resource_id"],
                    lease_id=value["lease_id"],
                    fencing_epoch=value["fencing_epoch"],
                    placement_version=value["placement_version"],
                )
            )

    def _runtime_image_admit(self, value):
        """登记受管镜像（仅后台 Worker 可调用）。"""
        self._require_exact_plugin_permission("runtime.image.admit")
        if self._trusted_invocation_identity().source != "worker":
            raise PermissionError("runtime image admission requires a background Worker")
        self._check_rate("runtime.image.admit", max_calls=10, window_seconds=60.0)
        with trusted_internal_imports():
            from src.apps.core.runtime_control.managed_images import admit_managed_image
            return admit_managed_image(owner=self._plugin.plugin_id, value=value)

    def _runtime_image_check(self, value):
        """检查受管镜像的登记状态。"""
        self._require_exact_plugin_permission("runtime.image.admit")
        self._check_rate("runtime.image.check", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.runtime_control.managed_images import check_managed_image
            return check_managed_image(owner=self._plugin.plugin_id, value=value)

    def _runtime_image_verify(self, value):
        """校验受管镜像可用性；Worker 与当前超管 Guard/route 两条可信路径。"""
        self._require_exact_plugin_permission("runtime.image.admit")
        worker = self._trusted_invocation_identity().source == "worker"
        with trusted_internal_imports():
            from src.apps.core.runtime_control.managed_images import verify_managed_image
            if not worker:
                # Bounded read-only preflight for an authenticated administrator
                # immediately before guarded apply/rollback, outside the data
                # transaction. Do not trust a plugin-supplied actor, capability,
                # Guard ID or URL. Enqueue long operations in the Worker instead.
                from src.apps.auth.service import is_super_admin_user
                from src.apps.plugin.core.invocation import get_current_invocation
                from src.apps.user_manager.models import User

                invocation = get_current_invocation()
                trusted_route = invocation is not None and invocation.capability == "plugin.route" and invocation.caller_plugin_id == "system"
                trusted_guard = invocation is not None and invocation.capability == "plugin.guard" and invocation.caller_plugin_id == "guard" and invocation.callable_name == "execute"
                if (invocation is None or invocation.target_plugin_id != self._plugin.plugin_id
                        or not (trusted_route or trusted_guard) or type(invocation.actor_user_id) is not int
                        or invocation.actor_user_id <= 0
                        or not User.objects.filter(pk=invocation.actor_user_id, disable=False).exists()
                        or not is_super_admin_user(invocation.actor_user_id)):
                    raise PermissionError("runtime image live verification requires a background Worker or current super-admin Guard/route")
                # Only one small, authenticated manifest/config preflight per
                # digest; registry unavailability times out and prevents apply.
                self._check_rate("runtime.image.verify.interactive", max_calls=6, window_seconds=30.0)
            else:
                self._check_rate("runtime.image.verify", max_calls=30, window_seconds=60.0)
            return verify_managed_image(owner=self._plugin.plugin_id, value=value, timeout_seconds=10.0 if worker else 6.0)

    def _runtime_image_revoke(self, value):
        """注销受管镜像（仅后台 Worker 可调用）。"""
        self._require_exact_plugin_permission("runtime.image.admit")
        if self._trusted_invocation_identity().source != "worker":
            raise PermissionError("runtime image retirement requires a background Worker")
        self._check_rate("runtime.image.revoke", max_calls=30, window_seconds=60.0)
        with trusted_internal_imports():
            from src.apps.core.runtime_control.managed_images import revoke_managed_image
            return revoke_managed_image(owner=self._plugin.plugin_id, value=value)

    def _runtime_release_verify(self, value):
        """校验 Runtime 发布证明信封。"""
        self._require_exact_plugin_permission("runtime.release.verify")
        if not isinstance(value, dict):
            raise ValueError("runtime release envelope is invalid")
        self._check_rate(
            "runtime.release.verify", max_calls=10, window_seconds=60.0
        )
        with trusted_internal_imports():
            from src.apps.core.runtime_control.release_attestation import (
                default_runtime_release_verifier,
            )

            return default_runtime_release_verifier().verify(value)

    def _runtime_volume_operation(self, value, operation: str):
        """按操作类型分发卷恢复点 / 迁移 / 删除请求到对应端口适配器。"""
        permission = (
            "runtime.volume.delete"
            if operation == "delete"
            else "runtime.volume.migrate"
        )
        self._require_exact_plugin_permission(permission)
        if not isinstance(value, dict):
            raise ValueError("runtime volume operation is invalid")
        self._check_rate(
            f"runtime.volume.{operation}",
            max_calls=10,
            window_seconds=60.0,
        )
        with trusted_internal_imports():
            from src.apps.plugin.core.runtime_control_adapter import (
                RuntimeVolumeControlPortAdapter,
            )
            from src.apps.plugin.ports.runtime import (
                RuntimeVolumeOperationRequest,
            )

            adapter = RuntimeVolumeControlPortAdapter()
            request = RuntimeVolumeOperationRequest(
                plugin_id=self._plugin.plugin_id,
                value=dict(value),
            )
            if operation == "recovery.create":
                return adapter.create_recovery_point(request)
            if operation == "migrate":
                return adapter.migrate_volume(request)
            if operation == "recovery.restore":
                return adapter.restore_recovery_point(request)
            if operation == "recovery.delete":
                return adapter.delete_recovery_point(request)
            if operation == "delete":
                return adapter.delete_volume(request)
            raise ValueError("runtime volume operation is invalid")

    def _runtime_volume_recovery_create(self, value):
        """创建卷恢复点。"""
        return self._runtime_volume_operation(value, "recovery.create")

    def _runtime_volume_migrate(self, value):
        """迁移卷到新的存储位置。"""
        return self._runtime_volume_operation(value, "migrate")

    def _runtime_volume_recovery_restore(self, value):
        """从恢复点还原卷。"""
        return self._runtime_volume_operation(value, "recovery.restore")

    def _runtime_volume_recovery_delete(self, value):
        """删除卷恢复点。"""
        return self._runtime_volume_operation(value, "recovery.delete")

    def _runtime_volume_delete(self, value):
        """删除卷。"""
        return self._runtime_volume_operation(value, "delete")

    def _runtime_ticket_issue(self, value):
        """签发 Runtime 网关访问票据（限定资源与用户）。"""
        self._require_exact_plugin_permission("runtime.ticket.issue")
        if not isinstance(value, dict) or frozenset(value) not in {
            frozenset(("resource_id", "user_id")),
            frozenset(("resource_id", "user_id", "route_namespace")),
        }:
            raise ValueError("runtime ticket fields are invalid")
        self._check_rate(
            "runtime.ticket.issue", max_calls=30, window_seconds=60.0
        )
        with host_runtime_context():
            return _default_runtime_ticket_service().issue(
                owner_plugin_id=self._plugin.plugin_id,
                resource_id=value["resource_id"],
                user_id=value["user_id"],
                route_namespace=value.get("route_namespace"),
            )

    def _runtime_event_port(self):
        """惰性创建并复用本插件的 Runtime 事件端口适配器。"""
        port = self._runtime_event_port_instance
        if port is None:
            from src.apps.plugin.core.runtime_event_port import (
                PluginRuntimeEventPortAdapter,
            )

            port = PluginRuntimeEventPortAdapter(self._plugin, self._plugin.context)
            self._runtime_event_port_instance = port
        return port

    def _runtime_events_register(self, handler):
        """注册 Runtime 事件消费处理器。"""
        self._require_exact_plugin_permission("runtime.event.consume")
        return self._runtime_event_port().register(handler)

    def _runtime_events_unregister(self):
        """注销 Runtime 事件消费处理器。"""
        self._require_exact_plugin_permission("runtime.event.consume")
        return self._runtime_event_port().unregister()

    def _scm_provider_register(self, definition):
        """注册 SCM 提供者定义；身份必须与注册插件一致。"""
        self._require_exact_plugin_permission("scm.provider.register")
        if not isinstance(definition, dict) or set(definition) != {"provider_id", "operations"}:
            raise ValueError("SCM provider definition is invalid")
        provider_id = str(definition.get("provider_id") or "").strip()
        if provider_id != self._plugin.plugin_id:
            raise PermissionError("SCM provider identity must match the registering plugin")
        operations = dict(definition.get("operations") or {})
        operations = {
            name: self._plugin.bind_external_handler(handler)
            for name, handler in operations.items()
        }
        with trusted_internal_imports():
            from src.apps.plugin.ports.scm import (
                ScmProviderDefinition,
                default_scm_provider_registry,
            )
        default_scm_provider_registry.register(ScmProviderDefinition(
            provider_id=provider_id,
            operations=operations,
        ))
        return {"provider_id": provider_id, "registered": True}

    def _scm_provider_unregister(self):
        """注销本插件的 SCM 提供者注册。"""
        self._require_exact_plugin_permission("scm.provider.register")
        with trusted_internal_imports():
            from src.apps.plugin.ports.scm import default_scm_provider_registry
        default_scm_provider_registry.unregister(self._plugin.plugin_id)
        return {"provider_id": self._plugin.plugin_id, "registered": False}

    def _scm_provider_call(self, operation, payload):
        """经 SCM 提供者注册表调用指定操作。"""
        self._require_exact_plugin_permission("scm.provider.use")
        self._check_rate("scm.provider.call", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.ports.scm import default_scm_provider_registry
        return default_scm_provider_registry.call(
            caller_plugin_id=self._plugin.plugin_id,
            operation=operation,
            payload=payload,
        )

    def _help_search(
        self,
        user_id,
        query,
        *,
        language="zh-CN",
        limit=5,
    ):
        """通过宿主帮助服务执行权限过滤和长度受控的检索。"""

        BasePlugin._require_permission(self._plugin, "help.search")
        self._check_rate("help.search", max_calls=30, window_seconds=10.0)
        return BasePlugin.search_help(
            self._plugin,
            int(user_id),
            str(query),
            language=str(language or "zh-CN"),
            limit=int(limit),
        )

    def _permissions_check(self, user_id, permission_code, *, node_uuid=None, group_id=None):
        """校验用户权限；禁止越权查询其他用户，资源级走 ResourceAuthz。"""
        identity = self._trusted_invocation_identity()
        trusted_uid = identity.final_user_id
        if trusted_uid is not None and int(user_id) != int(trusted_uid):
            raise PermissionError("禁止越权查询其他用户权限")
        if node_uuid or group_id:
            with trusted_internal_imports():
                from src.apps.core.authz.resource import default_resource_authz_service
                from src.apps.user_manager.models import User
                user = User.objects.filter(id=int(user_id), disable=False).first()
                if user is None:
                    return False
                codes = list(permission_code) if isinstance(permission_code, (list, tuple, set, frozenset)) else [permission_code]
                if node_uuid:
                    return any(default_resource_authz_service.can_node(user, str(node_uuid), str(c)) for c in codes)
                return any(default_resource_authz_service.can_group(user, str(group_id), str(c)) for c in codes)
        if isinstance(permission_code, (list, tuple, set, frozenset)):
            return any(self._users_check_permission(int(user_id), item) for item in permission_code)
        return self._users_check_permission(int(user_id), permission_code)

    def _resolve_authz_target_user(self, explicit_user_id=None):
        """解析鉴权目标用户：以宿主可信最终用户为准，禁止冒充。"""
        with trusted_internal_imports():
            from src.apps.user_manager.models import User
            identity = self._trusted_invocation_identity()
            fid = identity.final_user_id
            if fid is not None:
                if explicit_user_id is not None and int(explicit_user_id) != int(fid):
                    raise PermissionError("禁止冒充其他用户身份进行权限校验")
                return User.objects.filter(id=int(fid), disable=False).first()
            if explicit_user_id is not None:
                raise PermissionError("当前调用上下文无用户身份，禁止指定 user_id")
            return None

    def _authz_check_global(self, payload: dict):
        """校验目标用户的全局权限。"""
        user = self._resolve_authz_target_user(payload.get("user_id"))
        if user is None:
            return False
        with trusted_internal_imports():
            from src.apps.core.authz.service import default_authorization_service
            return default_authorization_service.check_user_permission(user, str(payload.get("permission") or ""))

    def _authz_can_node(self, payload: dict):
        """校验目标用户对节点的访问权限。"""
        user = self._resolve_authz_target_user(payload.get("user_id"))
        if user is None:
            return False
        with trusted_internal_imports():
            from src.apps.core.authz.resource import default_resource_authz_service
            return default_resource_authz_service.can_node(
                user, str(payload.get("node_uuid") or ""), str(payload.get("permission") or "node.view")
            )

    def _authz_can_group(self, payload: dict):
        """校验目标用户对集群（节点组）的访问权限。"""
        user = self._resolve_authz_target_user(payload.get("user_id"))
        if user is None:
            return False
        with trusted_internal_imports():
            from src.apps.core.authz.resource import default_resource_authz_service
            return default_resource_authz_service.can_group(
                user, str(payload.get("group_id") or ""), str(payload.get("permission") or "cluster.group.read")
            )

    def _authz_filter_node_uuids(self, payload: dict):
        """按权限过滤节点 UUID 列表，返回有权子集与跳过数。"""
        user = self._resolve_authz_target_user(payload.get("user_id"))
        with trusted_internal_imports():
            from src.apps.plugin.core.resource_guard import PluginResourceGuard
            allowed, skipped = PluginResourceGuard.filter_node_uuids(
                self._plugin.plugin_id,
                payload.get("node_uuids") or (),
                str(payload.get("permission") or "node.view"),
                mode=str(payload.get("mode") or "filter"),
                explicit_user=user,
            )
            return {"authorized": allowed, "skipped": skipped}

    def _authz_effective_node_permissions(self, payload: dict):
        """返回目标用户在指定节点上的有效权限码列表。"""
        user = self._resolve_authz_target_user(payload.get("user_id"))
        if user is None:
            return {"permissions": []}
        with trusted_internal_imports():
            from src.apps.core.authz.resource import default_resource_authz_service
            eff = default_resource_authz_service.effective_node_permissions(
                user, str(payload.get("node_uuid") or "")
            )
            return {"permissions": list(eff.allowed_codes)}

    def _capabilities_available(self, name, *, version=None):
        """查询宿主能力是否可用：宿主支持且清单已声明才返回可用。"""
        name = str(name or "").strip()
        if not name:
            return {"available": False, "reason": "capability name required"}
        manifest_caps = self._manifest.get("capabilities") or {}
        if isinstance(manifest_caps, list):
            manifest_caps = {str(item): ">=1" for item in manifest_caps}
        if not isinstance(manifest_caps, dict):
            manifest_caps = {}
        host_caps = {
            "realtime": "1",
            "preferences": "1",
            "storage": "1",
            "devtools": "1",
            "source_map": "1",
            "tasks": "1",
            "notifications": "1",
            "s3_inventory": "1",
            "host.process.managed": "1",
            "gateway": "1",
        }
        available = name in host_caps
        declared = name in manifest_caps or not manifest_caps
        reason = "" if available and declared else ("host unsupported" if not available else "manifest capability not declared")
        return {
            "available": bool(available and declared),
            "name": name,
            "requested": version,
            "host_version": host_caps.get(name),
            "declared": manifest_caps.get(name),
            "reason": reason,
        }

    def _users_ids_by_permission(self, permission_code, exclude_user_id=None, fallback_role_key=None):
        """按权限码筛选未禁用用户 ID，可选回退角色与排除用户。"""
        with trusted_internal_imports():
            from src.apps.user_manager.models import User

            exclude = int(exclude_user_id) if exclude_user_id is not None else None
            permission = str(permission_code or "").strip()
            users = User.objects.filter(disable=False).order_by("id")
            if fallback_role_key:
                users = users.filter(
                    group_memberships__group__key=str(fallback_role_key),
                    group_memberships__group__disable=False,
                )
            result = []
            for user in users.distinct():
                if exclude is not None and int(user.id) == exclude:
                    continue
                if permission and not self._users_check_permission(int(user.id), permission):
                    continue
                result.append(int(user.id))
            return tuple(result)

    def _nodes_list(self, online_only=False):
        """列出插件可见范围内的节点。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import NodePortAdapter
            from src.apps.plugin.core.resource_guard import PluginResourceGuard
            visible_qs = PluginResourceGuard.filter_visible_nodes(
                self._plugin.plugin_id,
                "node.view",
                plugin_capabilities=self.permissions,
                background_capability="node.info",
            )
            visible_ids = {str(u) for u in visible_qs.values_list("uuid", flat=True)}
            all_nodes = NodePortAdapter().list(online_only=bool(online_only))
            return [
                n
                for n in all_nodes
                if str(n.get("uuid") if isinstance(n, Mapping) else n.uuid) in visible_ids
            ]

    def _nodes_get(self, uuid):
        """按 UUID 获取单个节点详情（先做节点可见性授权）。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import NodePortAdapter
            from src.apps.plugin.core.resource_guard import PluginResourceGuard
            PluginResourceGuard.authorize_node(
                self._plugin.plugin_id,
                str(uuid),
                "node.view",
                plugin_capabilities=self.permissions,
                background_capability="node.info",
            )
            return NodePortAdapter().get(uuid)

    def _nodes_usage(self, node_uuid):
        """读取节点遥测用量（需 node.telemetry.read 授权）。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import NodePortAdapter
            from src.apps.plugin.core.resource_guard import PluginResourceGuard
            PluginResourceGuard.authorize_node(
                self._plugin.plugin_id,
                str(node_uuid),
                "node.telemetry.read",
                plugin_capabilities=self.permissions,
                background_capability="node.info",
            )
            return NodePortAdapter().get_usage(node_uuid)

    def _nodes_events(self, node_uuid, **kwargs):
        """节点事件查询占位：当前未暴露该能力，显式拒绝。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            # NodePortAdapter currently exposes node metadata and usage only.
            # Preserve a structured failure rather than silently returning
            # fabricated results for unsupported capabilities.
            raise PermissionError("插件当前未暴露 nodes.events 能力")

    def _nodes_alarm(self, node_uuid):
        """节点告警查询占位：当前未暴露该能力，显式拒绝。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            raise PermissionError("插件当前未暴露 nodes.alarm 能力")

    def _nodes_set_alarm(self, node_uuid, settings):
        """节点告警配置占位：当前未暴露该能力，显式拒绝。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            raise PermissionError("插件当前未暴露 nodes.set_alarm 能力")

    def _nodes_performance(self, node_uuid, start_time, end_time, device="cpu"):
        """节点性能历史查询占位：当前未暴露该能力，显式拒绝。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            raise PermissionError("插件当前未暴露 nodes.performance 能力")

    def _nodes_processes(self, node_uuid):
        """节点进程列表占位：当前未暴露该能力，显式拒绝。"""
        BasePlugin._require_permission(self._plugin, "node.info")
        with trusted_internal_imports():
            raise PermissionError("插件当前未暴露 nodes.processes 能力")

    def _nodes_kill_process(self, node_uuid, pid, tree_mode=False):
        """节点进程终止占位：当前未暴露该能力，显式拒绝。"""
        BasePlugin._require_permission(self._plugin, "node.command")
        with trusted_internal_imports():
            raise PermissionError("插件当前未暴露 nodes.kill_process 能力")

    def _ops_dispatch_docker_action(self, actor_context, node_uuid, resource, operation, payload):
        """分发 Docker 操作到宿主运维端口适配器。"""
        BasePlugin._require_permission(self._plugin, "node.command")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        return HostOpsPortAdapter(self._plugin.plugin_id).dispatch_docker_action(
            actor_context,
            node_uuid,
            resource,
            operation,
            payload,
        )

    def _ops_dispatch_node_file_action(self, actor_context, node_uuid, operation, payload):
        """分发节点文件操作到宿主运维端口适配器。"""
        BasePlugin._require_permission(self._plugin, "node.command")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        return HostOpsPortAdapter(self._plugin.plugin_id).dispatch_node_file_action(
            actor_context,
            node_uuid,
            operation,
            payload,
        )

    def _ops_dispatch_node_action(self, actor_context, node_uuid, action, payload):
        """分发通用节点动作到宿主运维端口适配器。"""
        BasePlugin._require_permission(self._plugin, "node.command")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        return HostOpsPortAdapter(self._plugin.plugin_id).dispatch_node_action(
            actor_context,
            node_uuid,
            action,
            payload,
        )

    def _ops_execute_cluster_command(self, group_id, shell, base_path="/", user_id=None):
        """为插件代执行集群命令（走宿主统一命令安全门控）。

        agent-ops-module 的 execute_command 适配链最终落到本能力。命令经由
        ``ExecuteService.create_command_task_for_user`` 以最终用户身份创建，
        宿主统一完成禁用命令检查、执行策略校验、审批门控、审计与事件发布；
        插件不接触 ORM 与命令执行内部实现。
        """
        BasePlugin._require_permission(self._plugin, "command.execute")
        with trusted_internal_imports():
            from src.apps.group.commandExecution.services.execute_service import ExecuteService
            from src.apps.user_manager.models import User

        actor = User.objects.filter(id=int(user_id or 0)).first()
        if actor is None:
            raise PermissionError("集群命令执行缺少有效最终用户")
        # ExecuteService 已统一完成审批门控、审计与领域事件发布，这里不重复审计。
        task = ExecuteService.create_command_task_for_user(
            user=actor,
            group_id=int(group_id),
            shell=str(shell or ""),
            base_path=str(base_path or ""),
            source="plugin_agent",
            guard_async=True,
        )
        return str(task.uuid)

    def _ops_get_node_operation_result(self, actor_context, request_id):
        """查询节点操作的结果状态。"""
        BasePlugin._require_permission(self._plugin, "node.command")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        return HostOpsPortAdapter(self._plugin.plugin_id).get_node_operation_result(
            actor_context,
            request_id,
        )

    def _ops_complete_node_operation(
        self,
        actor_context,
        request_id,
        status,
        result,
        error="",
    ):
        """完成节点操作并回写状态与结果。"""
        BasePlugin._require_permission(self._plugin, "node.command")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import HostOpsPortAdapter

        return HostOpsPortAdapter(self._plugin.plugin_id).complete_node_operation(
            actor_context,
            request_id,
            status,
            result,
            error,
        )

    def _network_request(self, method, egress, **kwargs):
        """经声明的网络出口发起受控 HTTP 请求（URL 与策略先校验）。"""
        BasePlugin._require_permission(self._plugin, "network.access")
        self._check_rate("network.request", max_calls=30, window_seconds=10.0)
        egress = str(egress or "").strip()
        capability_set = self._plugin.context.capability_set
        definition = capability_set.get_network_egress(egress)
        if definition is None:
            definition = self._egress.get(egress)
        if not definition:
            raise PermissionError(f"插件未声明网络出口: {egress}")
        with trusted_internal_imports():
            from src.apps.plugin.core.network_policy import (
                policy_from_egress,
                url_from_egress,
                validate_url,
            )

            policy = policy_from_egress(definition)
            target_url = url_from_egress(
                definition,
                self._settings_get,
                url=str(kwargs.get("url") or ""),
                path=str(kwargs.get("path") or ""),
            )
            validate_url(method, target_url, policy)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import NetworkPortAdapter
            adapter = NetworkPortAdapter(
                egress_definition=definition,
                setting_reader=self._settings_get,
            )
        with host_runtime_context():
            return adapter.request(method, **kwargs)

    def _telemetry_write_metrics(self, stream, samples, *, project_id=""):
        """以本插件身份写入已声明的指标流。"""
        return self._telemetry_submit_metrics(stream, samples, project_id=project_id, enqueue=False)

    def _telemetry_enqueue_metrics(self, stream, samples, *, project_id=""):
        """提交尽力而为的历史指标，返回入队数量。"""
        return self._telemetry_submit_metrics(stream, samples, project_id=project_id, enqueue=True)

    def _telemetry_write_history_metrics(self, stream, samples, *, project_id=""):
        """同步写入可选历史，返回已确认落盘数量。"""
        return self._telemetry_submit_metrics(stream, samples, project_id=project_id, enqueue=False, history=True)

    def _telemetry_submit_metrics(self, stream, samples, *, project_id, enqueue, history=False):
        self._require_exact_plugin_permission("plugin.telemetry.write")
        self._check_rate("telemetry.write_metrics", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.ports.telemetry import TelemetryMetricSample
            from src.apps.plugin.core.port_adapters import default_telemetry_port_adapter

            normalized = []
            for item in tuple(samples or ()):
                if isinstance(item, TelemetryMetricSample):
                    normalized.append(item)
                elif type(item) is dict:
                    normalized.append(TelemetryMetricSample(**item))
                else:
                    raise TypeError("telemetry 样本必须是 TelemetryMetricSample")
        with host_runtime_context():
            adapter = default_telemetry_port_adapter()
            submit = adapter.write_history_metrics if history else (
                adapter.enqueue_metrics if enqueue else adapter.write_metrics
            )
            return submit(
                plugin_id=self._plugin.plugin_id,
                project_id=str(project_id or ""),
                stream=str(stream or ""),
                samples=tuple(normalized),
            )

    def _telemetry_query(self, super_table, filters, *, time_range=None, aggregation=None, actor_context=None):
        """按 manifest telemetry_access 白名单查询时序数据。"""
        self._require_exact_plugin_permission("plugin.telemetry.read")
        self._check_rate("telemetry.query", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_telemetry_port_adapter

            # 后台（无最终用户）调用不得伪造 user_id=0：scope 为 project_scoped
            # 时宿主会因缺少最终用户而拒绝。
            actor = actor_context
        with host_runtime_context():
            return default_telemetry_port_adapter().query(
                plugin_id=self._plugin.plugin_id,
                actor_context=actor,
                super_table=str(super_table or ""),
                filters=tuple(filters or ()),
                time_range=time_range,
                aggregation=aggregation,
            )

    def _gpu_process_enable(self, actor_context, node_uuid, **kwargs):
        """按插件声明的采样参数启用节点按进程加速器采样。"""
        self._require_exact_plugin_permission("plugin.gpu_process.enable")
        self._check_rate("gpu_process.enable", max_calls=20, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_per_process_gpu_port_adapter
            from src.apps.plugin.ports.per_process_gpu import (
                PerProcessGpuEnableSpec,
            )

            actor = _coerce_gpu_process_actor(actor_context)
            _authorize_gpu_process_node(
                actor, str(node_uuid or "").strip(),
                trusted_user_id=self._trusted_invocation_identity().final_user_id,
            )
            spec = PerProcessGpuEnableSpec(
                node_uuid=str(node_uuid or "").strip(),
                sample_interval_seconds=int(kwargs.get("sample_interval_seconds") or 5),
                batch_seconds=int(kwargs.get("batch_seconds") or 30),
                max_samples_per_batch=int(kwargs.get("max_samples_per_batch") or 60),
            )
        with host_runtime_context():
            return default_per_process_gpu_port_adapter().enable(
                actor, spec, owner_plugin_id=self._plugin.plugin_id,
            )

    def _gpu_process_disable(self, actor_context, node_uuid):
        """按插件身份停止节点按进程加速器采样。

        Worker 清理路径没有最终用户身份：此时不按用户可见节点裁决，改为
        校验节点真实存在，并要求缓存配置归属当前插件（端口层校验），避免
        任意插件关闭其他插件开启的采样。
        """
        self._require_exact_plugin_permission("plugin.gpu_process.enable")
        self._check_rate("gpu_process.disable", max_calls=20, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_per_process_gpu_port_adapter

            actor = _coerce_gpu_process_actor(actor_context)
            node = str(node_uuid or "").strip()
            trusted_user_id = self._trusted_invocation_identity().final_user_id
            allow_anonymous = trusted_user_id is None
            if allow_anonymous:
                _require_gpu_process_node_exists(node)
            else:
                _authorize_gpu_process_node(
                    actor, node, trusted_user_id=trusted_user_id,
                )
        with host_runtime_context():
            return default_per_process_gpu_port_adapter().disable(
                actor,
                node,
                owner_plugin_id=self._plugin.plugin_id,
                allow_anonymous=allow_anonymous,
            )

    def _gpu_process_configure(self, actor_context, node_uuid, config):
        """按插件身份改写节点按进程加速器采样配置。"""
        self._require_exact_plugin_permission("plugin.gpu_process.enable")
        self._check_rate("gpu_process.configure", max_calls=20, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_per_process_gpu_port_adapter
            from src.apps.plugin.ports.per_process_gpu import PerProcessGpuConfig

            actor = _coerce_gpu_process_actor(actor_context)
            _authorize_gpu_process_node(
                actor, str(node_uuid or "").strip(),
                trusted_user_id=self._trusted_invocation_identity().final_user_id,
            )
            if isinstance(config, PerProcessGpuConfig):
                normalized = config
            elif type(config) is dict:
                normalized = PerProcessGpuConfig(**config)
            else:
                raise TypeError("per-process GPU 配置必须是 PerProcessGpuConfig 或固定字段 dict")
        with host_runtime_context():
            return default_per_process_gpu_port_adapter().configure(
                actor, str(node_uuid or "").strip(), normalized,
                owner_plugin_id=self._plugin.plugin_id,
            )

    def _gpu_process_read(self, actor_context, node_uuid):
        """按插件身份读取节点按进程加速器采样配置。

        返回值固定为普通映射，避免插件依赖宿主内部配置类型；内容只含采样
        开关与间隔，不含进程环境或命令行。
        """
        self._require_exact_plugin_permission("plugin.gpu_process.read")
        self._check_rate("gpu_process.read", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_per_process_gpu_port_adapter

            actor = _coerce_gpu_process_actor(actor_context)
            _authorize_gpu_process_node(
                actor, str(node_uuid or "").strip(),
                trusted_user_id=self._trusted_invocation_identity().final_user_id,
            )
        with host_runtime_context():
            config = default_per_process_gpu_port_adapter().get_config(
                actor, str(node_uuid or "").strip(),
            )
        if config is None:
            return None
        return {
            "enabled": bool(config.enabled),
            "sample_interval_seconds": int(config.sample_interval_seconds),
            "batch_seconds": int(config.batch_seconds),
            "max_samples_per_batch": int(config.max_samples_per_batch),
            "disabled_reason": str(config.disabled_reason),
        }

    def _probe_execute(self, values: object) -> object:
        """按调用插件身份执行一次受控外部探测。

        插件只能提交目标与判定规则；套接字、DNS 应答与证书原始字节留在宿主。
        """
        self._require_exact_plugin_permission("plugin.probe.execute")
        self._check_rate("probe.execute", max_calls=60, window_seconds=10.0)
        fields = {
            "kind", "host", "port", "path", "scheme",
            "timeout_ms", "follow_redirects", "verify_tls",
            "expected_status", "keyword", "keyword_invert",
            "custom_headers", "dns_server", "dns_record_type", "egress",
        }
        if (
            type(values) is not dict
            or any(type(key) is not str for key in values)
            or not set(values) <= fields
        ):
            raise ValueError("探测请求字段非法")

        egress = str(values.get("egress") or "").strip()
        capability_set = self._plugin.context.capability_set
        definition = None
        if egress:
            definition = (
                capability_set.get_network_egress(egress)
                if capability_set
                else self._egress.get(egress)
            )
            if not definition:
                raise PermissionError(f"插件未声明网络出口: {egress}")

        with trusted_internal_imports():
            from src.apps.plugin.ports.probe import ProbeOptions, ProbeTarget
            from src.apps.plugin.core.probe_adapter import default_probe_port_adapter

            target = ProbeTarget(
                kind=str(values.get("kind") or ""),
                host=str(values.get("host") or ""),
                port=None if values.get("port") is None else int(values["port"]),
                path=str(values.get("path") or "/"),
                scheme=str(values.get("scheme") or "https"),
            )
            options = ProbeOptions(
                timeout_ms=int(values.get("timeout_ms") or 10_000),
                follow_redirects=bool(values.get("follow_redirects", True)),
                verify_tls=bool(values.get("verify_tls", True)),
                expected_status=tuple(int(item) for item in values.get("expected_status") or ()),
                keyword=str(values.get("keyword") or ""),
                keyword_invert=bool(values.get("keyword_invert", False)),
                custom_headers=tuple(
                    (str(item[0]), str(item[1]))
                    for item in values.get("custom_headers") or ()
                ),
                dns_server=str(values.get("dns_server") or ""),
                dns_record_type=str(values.get("dns_record_type") or "A"),
            )
            adapter = default_probe_port_adapter(
                permissions=self._plugin.context,
                egress_definition=definition,
            )
        with host_runtime_context():
            return adapter.probe(
                self._plugin.plugin_id,
                target,
                options,
                egress=egress,
            )

    def _source_archive_create_git(self, values: object) -> object:
        """按调用插件身份执行受权源码归档，并拒绝额外字段。"""
        self._require_exact_plugin_permission('plugin.source.archive.create')
        self._require_exact_plugin_permission('plugin.storage.write')
        if self._trusted_invocation_identity().source != 'worker':
            raise PermissionError('源码归档只能由后台Worker执行')
        fields = {'object_prefix', 'repository_url', 'ref', 'egress', 'credential_namespace', 'credential_key'}
        if (type(values) is not dict or any(type(key) is not str for key in values)
                or set(values) != fields or any(type(value) is not str for value in values.values())):
            raise ValueError('源码归档请求字段非法')
        capabilities = self._plugin.context.capability_set
        definition = capabilities.get_network_egress(values['egress']) if capabilities else self._egress.get(values['egress'])
        if definition is None:
            raise PermissionError('插件未声明源码网络出口')
        with trusted_internal_imports():
            from src.apps.plugin.ports.source_archive import GitSourceArchiveRequest
            from src.apps.plugin.core.source_archive_adapter import default_source_archive_port_adapter
            request = GitSourceArchiveRequest(plugin_id=self._plugin.plugin_id, **values)
        with host_runtime_context():
            return default_source_archive_port_adapter(egress_definition=definition).create_git_archive(request)

    def _source_edit_commit_git(self, values: object):
        """按受权源码变更归属提交文本编辑；凭据范围与操作者双重校验。"""
        self._require_exact_plugin_permission('plugin.source.edit.commit')
        self._check_rate('source_edit.commit_git', max_calls=10, window_seconds=60.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.source_mutation_policy import require_source_mutation_owner
        require_source_mutation_owner(self._plugin.plugin_id, "edit_text")
        fields = {'url', 'branch', 'base_commit', 'path', 'content', 'message', 'author', 'email', 'credential_namespace', 'credential_key'}
        if type(values) is not dict or set(values) != fields or any(type(value) is not str for value in values.values()):
            raise ValueError('Invalid code edit request')
        if values['credential_namespace'] != 'code-editor' or not values['credential_key'].startswith('edit-'):
            raise PermissionError('Invalid code editor credential scope')
        capabilities = self._plugin.context.capability_set
        definition = capabilities.get_network_egress('managed_code_editor') if capabilities else self._egress.get('managed_code_editor')
        if definition is None:
            raise PermissionError('Missing managed Git egress')
        with trusted_internal_imports():
            from src.apps.plugin.core.source_edit_adapter import commit_file
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretLookupRequest
            secret_port = SecretPortAdapter()
            lookup = SecretLookupRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=values['credential_namespace'], key=values['credential_key'],
            )
        with host_runtime_context():
            description = secret_port.describe(lookup)
            credential = secret_port.resolve(lookup)
        from src.plugin_sdk.runtime import get_actor_user_id
        actor = get_actor_user_id(None)
        if description.revoked or description.key_version != credential.key_version or type(actor) is not int or actor <= 0 or values['author'] != f'sm-u-{actor}' or description.metadata.get('actor_user_id') != actor:
            raise PermissionError('Code editor actor differs')
        if any(description.metadata.get(key) != values[key] for key in ('url', 'branch', 'base_commit', 'path')):
            raise PermissionError('Code editor credential scope differs')
        args = {key: values[key] for key in ('url', 'branch', 'base_commit', 'path', 'content', 'message', 'author', 'email')}
        with host_runtime_context():
            return commit_file(**args, credential=credential.value, egress_definition=definition)

    def _source_add_commit_git(self, values: object):
        """按受权源码变更归属提交新增文件；校验显式审批与凭据范围。"""
        if 'plugin.source.add.commit' not in self.permissions:
            raise PermissionError('Missing explicit code upload approval')
        self._check_rate('source_add.commit_git', max_calls=10, window_seconds=60.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.source_mutation_policy import require_source_mutation_owner
        require_source_mutation_owner(self._plugin.plugin_id, "add_files")
        fields = {'url', 'branch', 'target_branch', 'base_commit', 'files', 'message',
                  'description', 'author', 'email', 'credential_namespace', 'credential_key'}
        if type(values) is not dict or set(values) != fields or any(
                type(values[key]) is not str for key in fields - {'files'}) or type(values['files']) is not list:
            raise ValueError('Invalid code upload request')
        if values['credential_namespace'] != 'code-editor' or not values['credential_key'].startswith('edit-'):
            raise PermissionError('Invalid code upload credential scope')
        capabilities = self._plugin.context.capability_set
        definition = capabilities.get_network_egress('managed_code_editor') if capabilities else self._egress.get('managed_code_editor')
        if definition is None:
            raise PermissionError('Missing managed Git egress')
        with trusted_internal_imports():
            from src.apps.plugin.core.source_add_adapter import commit_added_files, parse_files, files_scope_digest
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretLookupRequest
            parse_files(values['files'])
            secret_port = SecretPortAdapter()
            lookup = SecretLookupRequest(plugin_id=self._plugin.plugin_id,
                namespace=values['credential_namespace'], key=values['credential_key'])
        with host_runtime_context():
            description = secret_port.describe(lookup)
            credential = secret_port.resolve(lookup)
        from src.plugin_sdk.runtime import get_actor_user_id
        actor = get_actor_user_id(None)
        if description.revoked or description.key_version != credential.key_version or type(actor) is not int or actor <= 0 or values['author'] != f'sm-u-{actor}' or description.metadata.get('actor_user_id') != actor:
            raise PermissionError('Code upload actor differs')
        import hashlib
        import json
        intent_digest = hashlib.sha256(json.dumps([values['message'], values['description'], values['author'], values['email']], ensure_ascii=False, separators=(',', ':')).encode('utf-8')).hexdigest()
        if any(description.metadata.get(key) != values[key] for key in ('url', 'branch', 'target_branch', 'base_commit')) or description.metadata.get('files_digest') != files_scope_digest(values['files']) or description.metadata.get('intent_digest') != intent_digest:
            raise PermissionError('Code upload credential scope differs')
        args = {key: values[key] for key in fields - {'credential_namespace', 'credential_key'}}
        with host_runtime_context():
            return commit_added_files(**args, credential=credential.value, egress_definition=definition)

    def _authenticated_http_request(self, request):
        """经声明出口发起带认证的内部 HTTP 请求；信任策略仅限受管构建源。"""
        self._require_exact_plugin_permission("plugin.authenticated_http.request")
        if str(request.plugin_id) != self._plugin.plugin_id:
            raise PermissionError("authenticated_http_plugin_mismatch")
        capability_set = self._plugin.context.capability_set
        definition = (
            capability_set.get_network_egress(request.egress)
            if capability_set
            else self._egress.get(request.egress)
        )
        if definition is None:
            raise PermissionError(f"插件未声明网络出口: {request.egress}")
        with trusted_internal_imports():
            from src.apps.plugin.core.authenticated_http_adapter import (
                AuthenticatedHttpPortAdapter,
            )
            from src.apps.plugin.core.port_adapters import NetworkPortAdapter

            from src.apps.core.runtime_control.managed_images import managed_builder_tls_policy

            # Admin-provisioned trust applies only to this plugin's exact
            # configured builder origin, not arbitrary declared egress.
            policy = managed_builder_tls_policy(owner=self._plugin.plugin_id, url=request.url)
            host_tls_options = {} if policy is None else {"host_tls_policy": policy}
            adapter = AuthenticatedHttpPortAdapter(
                session=NetworkPortAdapter(
                    egress_definition=definition,
                    setting_reader=self._settings_get,
                    **host_tls_options,
                ),
            )
        with host_runtime_context():
            return adapter.request(request)

    def _transfer_download(self, request):
        """在宿主传输线程池内并行下载插件声明的来源。

        Args:
            request: 插件提交的传输载荷。

        Returns:
            每个来源的结果与汇总统计。
        """
        self._require_exact_plugin_permission("plugin.transfer.download")
        from src.plugin_sdk.transfer import TransferRequest

        parsed = TransferRequest.parse(request, plugin_id=self._plugin.plugin_id)
        capability_set = self._plugin.context.capability_set
        definition = (
            capability_set.get_network_egress(parsed.egress)
            if capability_set
            else self._egress.get(parsed.egress)
        )
        if definition is None:
            raise PermissionError(f"插件未声明网络出口: {parsed.egress}")
        from src.apps.plugin.core.port_adapters import StoragePortAdapter
        from src.apps.plugin.core.transfer_adapter import ParallelTransferAdapter

        storage = StoragePortAdapter(
            self._plugin.plugin_id,
            str(self._plugin.plugin_dir or ''),
        )
        adapter = ParallelTransferAdapter(
            egress_resolver=lambda name: definition if name == parsed.egress else None,
            storage=storage,
            secret_resolver=self._transfer_secret_resolver,
        )
        with host_runtime_context():
            return adapter.download(parsed).payload()

    def _transfer_secret_resolver(self, secret_ref: str) -> str:
        """解析传输所需的插件自有 Secret 明文。

        只允许解析本插件命名空间下的引用，且要求 ``plugin.secret.read``：
        并行下载把 Secret 注入请求头，等价于一次受控的凭据使用。

        Args:
            secret_ref: ``plugin-secret://`` 引用。

        Returns:
            Secret 明文，仅在本次请求生命周期内存在。

        Raises:
            PermissionError: 引用不属于本插件或缺少权限。
        """
        BasePlugin._require_permission(self._plugin, "plugin.secret.read")
        from urllib.parse import unquote, urlsplit

        parsed = urlsplit(str(secret_ref or ""))
        parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
        if parsed.scheme != "plugin-secret" or not parsed.netloc or len(parts) != 2:
            raise ValueError("secret_ref_invalid")
        if parsed.netloc != self._plugin.plugin_id:
            raise PermissionError("secret_owner_mismatch")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretLookupRequest

            request = SecretLookupRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=parts[0],
                key=parts[1],
            )
            adapter = SecretPortAdapter()
            prepared = adapter.prepare_resolve(request)
            result = adapter.resolve(request, prepared_resolution=prepared)
        value = str(result.value or '')
        if not value:
            raise ValueError("secret_unresolved")
        return value

    def _s3_inventory_read(self, request):
        """读取 S3 存储清单；请求必须归属本插件且出口已声明。"""
        self._require_exact_plugin_permission("plugin.s3.inventory.read")
        self._check_rate("s3_inventory.read", max_calls=10, window_seconds=60.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.s3_inventory_adapter import S3InventoryPortAdapter
            from src.apps.plugin.ports.s3_inventory import S3InventoryReadRequest

            if not isinstance(request, S3InventoryReadRequest):
                request = S3InventoryReadRequest(**dict(request or {}))
        if request.plugin_id != self._plugin.plugin_id:
            raise PermissionError("s3_inventory_plugin_mismatch")
        capability_set = self._plugin.context.capability_set
        definition = (
            capability_set.get_network_egress(request.egress)
            if capability_set
            else self._egress.get(request.egress)
        )
        if definition is None:
            raise PermissionError(f"插件未声明网络出口: {request.egress}")
        with trusted_internal_imports():
            adapter = S3InventoryPortAdapter(
                egress_definition=definition,
                setting_reader=self._settings_get,
            )
        with host_runtime_context():
            return adapter.read(request)

    def _external_archive_port(self):
        """惰性构建外部归档导入端口适配器（含跨插件目标存储）。"""
        adapter = self._external_archive_port_instance
        if adapter is not None:
            return adapter
        with trusted_internal_imports():
            from src.apps.plugin.core.capabilities import build_runtime_capability_set
            from src.apps.plugin.core.external_archive_import_adapter import (
                ExternalArchiveImportPortAdapter,
                PolicyStreamingDownloader,
                default_external_archive_signing_key,
            )
            from src.apps.plugin.core.port_adapters import SecretPortAdapter, StoragePortAdapter
            from src.apps.plugin.models import Plugin

            gateway = self

            class _TargetStorage:
                """按目标插件解析归档存储适配器的临时存储视图。"""

                def __init__(self):
                    """初始化目标插件适配器缓存。"""
                    self._adapters = {}

                def _resolve(self, key):
                    """解析归档目标 key 到目标插件的存储适配器与相对 key。"""
                    parts = str(key or "").split("/", 3)
                    if len(parts) != 4 or parts[0] != "plugin":
                        raise PermissionError("archive_target_key_invalid")
                    target_plugin_id = parts[1]
                    relative_key = parts[2] + "/" + parts[3]
                    adapter = self._adapters.get(target_plugin_id)
                    if adapter is None:
                        row = Plugin.objects.get(name=target_plugin_id)
                        manifest = dict(row.manifest or {})
                        approved = list(row.approved_permissions or row.permissions or [])
                        capabilities = build_runtime_capability_set(
                            target_plugin_id,
                            manifest,
                            approved,
                            approved_capability_ids=approved,
                        )
                        from src.apps.plugin.core.manager import plugin_manager

                        resolved_dir, _is_builtin = plugin_manager.resolve_plugin_dir(
                            str(row.directory_name or target_plugin_id),
                        )
                        if not resolved_dir:
                            raise ValueError(
                                f"无法解析插件 {target_plugin_id} 的目录，"
                                "跨插件归档存储不可用"
                            )
                        adapter = StoragePortAdapter(
                            target_plugin_id,
                            resolved_dir,
                            quota_config=capabilities.storage_quota,
                        )
                        self._adapters[target_plugin_id] = adapter
                    return target_plugin_id, relative_key, adapter

                def head(self, key):
                    """读取目标插件存储对象的元数据。"""
                    plugin_id, relative_key, adapter = self._resolve(key)
                    return adapter.head_object(plugin_id, relative_key)

                def write(self, key, data, *, content_type):
                    """写入目标插件存储对象。"""
                    plugin_id, relative_key, adapter = self._resolve(key)
                    return adapter.write_object(
                        plugin_id,
                        relative_key,
                        data,
                        content_type=content_type,
                    )

            def resolve_egress(name):
                """按名称解析调用插件声明的网络出口定义。"""
                definition = gateway._plugin.context.capability_set.get_network_egress(name)
                return definition if definition is not None else gateway._egress.get(name)

            adapter = ExternalArchiveImportPortAdapter(
                downloader=PolicyStreamingDownloader(
                    egress_resolver=resolve_egress,
                    setting_reader=self._settings_get,
                ),
                storage=_TargetStorage(),
                secret_port=SecretPortAdapter(),
                signing_key=default_external_archive_signing_key(),
                clock=lambda: int(time.time()),
            )
            self._external_archive_port_instance = adapter
            return adapter

    def _external_archive_lease_issue(self, request):
        """签发外部归档导入租约；签发方与目标必须都是本插件。"""
        self._require_exact_plugin_permission("plugin.external_archive.lease.issue")
        if (
            str(request.issuer_plugin_id) != self._plugin.plugin_id
            or str(request.target_plugin_id) != self._plugin.plugin_id
        ):
            raise PermissionError("archive_lease_issuer_mismatch")
        port = self._external_archive_port()
        with host_runtime_context():
            return port.issue_lease(request)

    def _external_archive_import(self, request):
        """执行外部归档导入；调用方必须与本插件一致。"""
        self._require_exact_plugin_permission("plugin.external_archive.import")
        if str(request.caller_plugin_id) != self._plugin.plugin_id:
            raise PermissionError("archive_import_caller_mismatch")
        port = self._external_archive_port()
        with host_runtime_context():
            return port.import_archive(request)

    def _external_archive_result_verify(self, request):
        """校验外部归档导入结果；目标必须与本插件一致。"""
        self._require_exact_plugin_permission("plugin.external_archive.lease.issue")
        from src.apps.plugin.ports.external_archive_import import ExternalArchiveResultVerification
        if type(request) is not ExternalArchiveResultVerification or request.target_plugin_id != self._plugin.plugin_id:
            raise PermissionError('archive_result_target_mismatch')
        with host_runtime_context():
            return self._external_archive_port().verify_result(request)

    def _secret_delegation_port(self):
        """惰性构建 Secret 委托端口适配器。"""
        adapter = self._secret_delegation_port_instance
        if adapter is not None:
            return adapter
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.core.secret_delegation_adapter import (
                SecretDelegationPortAdapter,
                default_secret_delegation_signing_key,
            )

            adapter = SecretDelegationPortAdapter(
                secret_port=SecretPortAdapter(),
                signing_key=default_secret_delegation_signing_key(),
                clock=lambda: int(time.time()),
            )
        self._secret_delegation_port_instance = adapter
        return adapter

    def _secret_delegation_issue(self, request):
        """签发 Secret 委托；签发方必须与本插件一致。"""
        self._require_exact_plugin_permission("plugin.secret.delegate")
        if str(request.issuer_plugin_id) != self._plugin.plugin_id:
            raise PermissionError("secret_delegation_issuer_mismatch")
        with host_runtime_context():
            return self._secret_delegation_port().issue(request)

    def _secret_delegation_accept(self, request):
        """接受 Secret 委托；目标必须与本插件一致。"""
        self._require_exact_plugin_permission("plugin.secret.delegation.accept")
        if str(request.target_plugin_id) != self._plugin.plugin_id:
            raise PermissionError("secret_delegation_target_mismatch")
        with host_runtime_context():
            return self._secret_delegation_port().accept(request)

    def _invocation_delegation_issue(self, request):
        """签发插件 API 调用委托引用。"""
        self._require_exact_plugin_permission("plugin.invocation.delegate")
        return self._plugin.context.registry.issue_plugin_api_delegation(
            self._plugin.plugin_id,
            request,
        )

    @classmethod
    def _check_ssrf(cls, host: str):
        """拒绝内网 IP 地址作为网络出口目标。"""
        host = str(host or "").strip()
        if not host:
            return
        # 仅检查 IP 地址；域名由 egress 白名单控制
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return  # 非 IP 格式（域名），由 egress 声明控制
        for network in cls._SSRF_BLOCKED_NETWORKS:
            if addr in network:
                raise PermissionError(f"禁止访问内网地址: {host}")

    def _plugins_call_api(self, plugin_id, api_name, *args, **kwargs):
        """跨插件调用目标插件的公开 API；执行错误映射为稳定错误类型。"""
        if not isinstance(plugin_id, str) or not plugin_id.strip():
            raise TypeError("plugins.call_api plugin_id 必须是非空字符串")
        if not isinstance(api_name, str) or not api_name.strip():
            raise TypeError("plugins.call_api api_name 必须是非空字符串")
        try:
            return BasePlugin.call_plugin_api(
                self._plugin,
                plugin_id,
                api_name,
                *args,
                **kwargs,
            )
        except PluginExecutionError as error:
            _raise_stable_plugin_call_error(error)

    def _plugins_call_api_delegated(
        self,
        plugin_id,
        api_name,
        delegation_reference,
        expected_purpose,
        *args,
        **kwargs,
    ):
        """携带委托引用跨插件调用 API；校验引用与预期用途。"""
        if not isinstance(plugin_id, str) or not plugin_id.strip():
            raise TypeError("plugins.call_api_delegated plugin_id 必须是非空字符串")
        if not isinstance(api_name, str) or not api_name.strip():
            raise TypeError("plugins.call_api_delegated api_name 必须是非空字符串")
        if not isinstance(delegation_reference, str) or not delegation_reference:
            raise TypeError("plugins.call_api_delegated delegation reference 无效")
        if not isinstance(expected_purpose, str) or not expected_purpose.strip():
            raise TypeError("plugins.call_api_delegated expected purpose 无效")
        try:
            return BasePlugin.call_plugin_api_delegated(
                self._plugin,
                plugin_id,
                api_name,
                delegation_reference,
                expected_purpose,
                *args,
                **kwargs,
            )
        except PluginExecutionError as error:
            _raise_stable_plugin_call_error(error)

    def _plugins_trigger_hook(self, plugin_id, hook_name, *args, **kwargs):
        """触发目标插件注册的 Hook。"""
        if not isinstance(plugin_id, str) or not plugin_id.strip():
            raise TypeError("plugins.trigger_hook plugin_id 必须是非空字符串")
        if not isinstance(hook_name, str) or not hook_name.strip():
            raise TypeError("plugins.trigger_hook hook_name 必须是非空字符串")
        return BasePlugin.trigger_plugin_hook(self._plugin, plugin_id, hook_name, *args, **kwargs)

    def _plugins_list_hook_providers(self, hook_name):
        """列出指定 Hook 的提供方插件。"""
        self._require_exact_plugin_permission("plugin.hook")
        if type(hook_name) is not str or not 1 <= len(hook_name) <= 128:
            raise ValueError("Hook 名称非法")
        registry = self._plugin.context.registry
        return registry.list_hook_providers(self._plugin.plugin_id, hook_name)

    def _events_publish(self, event_name, data=None):
        """发布宿主流域事件（宽松模式）。"""
        return BasePlugin.publish_event(self._plugin, event_name, data)

    def _events_publish_strict(self, event_name, data=None):
        """发布宿主流域事件（严格模式，消费失败即报错）。"""
        return BasePlugin.publish_event_strict(self._plugin, event_name, data)

    async def _events_publish_async(self, strict, event_name, data=None):
        """异步发布事件到宿主事件总线；strict 控制是否抛出消费错误。"""
        BasePlugin._require_permission(self._plugin, "event.publish")
        return await self._plugin.context.event_bus.publish(
            event_name, data, source_plugin=self._plugin.plugin_id, raise_on_error=strict,
        )

    def _stream_open(self, stream_id, *, owner_user_id, transport="ws", metadata=None, shared=False):
        """打开实时流并返回流句柄信息。"""
        BasePlugin._require_permission(self._plugin, "plugin.realtime.publish")
        if not isinstance(shared, bool):
            raise ValueError("shared 必须是布尔值")
        with trusted_internal_imports():
            from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
            from src.apps.plugin.ports.command import ActorContext
            from src.apps.plugin.ports.realtime import StreamSpec

            spec = StreamSpec(
                stream_id=str(stream_id or ""),
                owner_actor_context=ActorContext(user_id=int(owner_user_id), is_superuser=False),
                transport=str(transport or "ws"),
                metadata=tuple((str(k), str(v)) for k, v in dict(metadata or {}).items()),
                shared=shared,
            )
            handle = RealtimeStreamPortAdapter().open_stream(self._plugin.plugin_id, spec)
            return {"stream_id": handle.stream_id, "opened_at": handle.opened_at}

    def _stream_push(self, stream_id, event_type, data, *, seq=0):
        """向实时流推送一条事件。"""
        BasePlugin._require_permission(self._plugin, "plugin.realtime.publish")
        with trusted_internal_imports():
            import time
            from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
            from src.apps.plugin.ports.realtime import StreamEvent

            event = StreamEvent(seq=int(seq), event_type=str(event_type or "message"), data=dict(data or {}), ts=int(time.time() * 1000))
            RealtimeStreamPortAdapter().push_event(self._plugin.plugin_id, str(stream_id or ""), event)
            return {"stream_id": str(stream_id or ""), "seq": int(seq)}

    def _stream_close(self, stream_id):
        """关闭实时流。"""
        BasePlugin._require_permission(self._plugin, "plugin.realtime.publish")
        with trusted_internal_imports():
            from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter

            RealtimeStreamPortAdapter().close_stream(self._plugin.plugin_id, str(stream_id or ""))
            return {"stream_id": str(stream_id or ""), "closed": True}

    def _stream_ticket(self, stream_id, *, requester_user_id):
        """为请求用户签发实时流订阅票据。"""
        BasePlugin._require_permission(self._plugin, "plugin.realtime.publish")
        with trusted_internal_imports():
            from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
            from src.apps.plugin.ports.command import ActorContext

            ticket = RealtimeStreamPortAdapter().issue_subscription_ticket(
                self._plugin.plugin_id,
                str(stream_id or ""),
                ActorContext(user_id=int(requester_user_id), is_superuser=False),
            )
            return {"url": ticket.url, "expires_at": ticket.expires_at}

    def _workers_enqueue(self, queue, task_type, payload, idempotency_key=None, *, delay_seconds=0, coalesce_key=None):
        """向 Worker 队列入队任务；预留队列需通过访问校验。"""
        BasePlugin._require_permission(self._plugin, "worker.enqueue")
        if coalesce_key is not None and (type(coalesce_key) is not str or not coalesce_key or len(coalesce_key) > 128):
            raise ValueError("coalesce_key must be a nonempty string of at most 128 characters")
        with trusted_internal_imports():
            from src.apps.plugin.core.worker_port import require_reserved_worker_queue_access
            from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable

            require_reserved_worker_queue_access(str(self._plugin.plugin_id or "").strip(), queue, task_type)
            try:
                return TaskQueue.enqueue(
                    str(queue or ""),
                    str(task_type or ""),
                    dict(payload or {}),
                    idempotency_key=idempotency_key,
                    delay_seconds=delay_seconds,
                    producer_plugin_id=str(self._plugin.plugin_id or "").strip(),
                    **({"coalesce_key": f"{self._plugin.plugin_id}:{coalesce_key}"} if coalesce_key is not None else {}),
                )
            except WorkerQueueUnavailable as error:
                raise PluginUnavailableError(
                    "worker queue is unavailable"
                ) from error

    def _worker_port(self):
        """获取或确保本插件的 Worker 端口存在。"""
        from src.apps.plugin.core.worker_port import ensure_plugin_worker_port

        return ensure_plugin_worker_port(self._plugin, self._plugin.context)

    def _workers_register_handler(self, task_type, handler, timeout_seconds=None, *, lane=""):
        """注册 Worker 任务处理函数。"""
        return self._worker_port().register_handler(
            task_type,
            handler,
            timeout_seconds=timeout_seconds,
            **({"lane": lane} if lane else {}),
        )

    def _workers_register_terminal_failure_handler(self, task_type, handler):
        """注册任务终态失败处理函数。"""
        return self._worker_port().register_terminal_failure_handler(
            task_type,
            handler,
        )

    def _workers_unregister_handler(self, task_type):
        """注销 Worker 任务处理函数。"""
        return self._worker_port().unregister_handler(task_type)

    def _workers_list_handlers(self):
        """列出已注册的 Worker 任务处理函数。"""
        return self._worker_port().list_handlers()

    def _tasks_status(self, task_id):
        """任务状态查询占位：当前未暴露该能力，显式拒绝。"""
        raise PermissionError("插件当前未暴露 tasks.status 能力")

    def _tasks_cancel(self, task_id, *, reason=""):
        """任务取消占位：当前未暴露该能力，显式拒绝。"""
        raise PermissionError("插件当前未暴露 tasks.cancel 能力")

    def _user_preferences_list(self, user_id, *, namespace="", key=""):
        """列出用户的插件偏好项。"""
        BasePlugin._require_permission(self._plugin, "plugin.preference.read")
        with trusted_internal_imports():
            from src.apps.plugin.services import devtools_service

            return devtools_service.list_user_preferences(self._plugin.plugin_id, int(user_id), namespace=namespace, key=key)

    def _user_preferences_upsert(self, user_id, items):
        """批量写入用户插件偏好项。"""
        BasePlugin._require_permission(self._plugin, "plugin.preference.write")
        with trusted_internal_imports():
            from src.apps.plugin.services import devtools_service

            return devtools_service.upsert_user_preferences(self._plugin.plugin_id, int(user_id), list(items or ()))

    def _user_preferences_delete(self, user_id, items):
        """批量删除用户插件偏好项。"""
        BasePlugin._require_permission(self._plugin, "plugin.preference.write")
        with trusted_internal_imports():
            from src.apps.plugin.services import devtools_service

            return devtools_service.delete_user_preferences(self._plugin.plugin_id, int(user_id), list(items or ()))

    def _debug_event(self, event_type, data=None):
        """记录插件调试事件到 Trace 会话。"""
        BasePlugin._require_permission(self._plugin, "plugin.debug")
        logging.getLogger(__name__).debug("[plugin-debug] %s %s %s", self._plugin.plugin_id, event_type, data or {})
        with trusted_internal_imports():
            from src.apps.plugin.services import devtools_service

            result = devtools_service.record_trace_event(
                self._plugin.plugin_id,
                event_type=str(event_type or "debug.event"),
                data=data if isinstance(data, dict) else {"value": data},
                level="debug",
                source="sdk.ctx.debug",
            )
        return {"recorded": bool(result.get("recorded")), "event_type": str(event_type or ""), **result}

    def _debug_source_index_for_exception(self, exc):
        """为异常构建插件调试源码索引。"""
        with trusted_internal_imports():
            from src.apps.plugin.services import devtools_service

            return devtools_service.source_index_for_exception(self._plugin.plugin_id, exc)

    def _lifecycle_record(self, lifecycle, status, *, idempotency_key="", metadata=None, error_message=""):
        """按幂等键记录插件生命周期执行状态。"""
        with trusted_internal_imports():
            from django.utils import timezone
            from src.apps.plugin.models import Plugin as PluginModel, PluginLifecycleRun

            db_plugin = PluginModel.objects.filter(name=self._plugin.plugin_id).first()
            if db_plugin is None:
                raise RuntimeError(f"插件不存在: {self._plugin.plugin_id}")
            run, created = PluginLifecycleRun.objects.get_or_create(
                plugin=db_plugin,
                idempotency_key=str(idempotency_key or ""),
                lifecycle=str(lifecycle or ""),
                defaults={"status": str(status or "pending"), "metadata": dict(metadata or {})},
            )
            if not created:
                run.status = str(status or run.status)
                run.metadata = dict(metadata or {})
            run.error_message = str(error_message or "")
            if run.status == "running" and run.started_at is None:
                run.started_at = timezone.now()
            if run.status in {"succeeded", "failed", "rolled_back"}:
                run.finished_at = timezone.now()
            run.save()
            return {"id": str(run.id), "lifecycle": run.lifecycle, "status": run.status}

    def _audit_write(self, user, action, module="", content=""):
        """以插件身份写审计日志。"""
        return BasePlugin.write_audit(self._plugin, user, action, module, content)

    def _http_success(self, data=None, message=None, **kwargs):
        """构造统一成功响应结构。"""
        with trusted_internal_imports():
            from src.util.response_serializers import api_success
            return api_success(data=data, message=message, **kwargs)

    def _http_fail(self, message=None, **kwargs):
        """构造统一业务失败响应结构。"""
        with trusted_internal_imports():
            from src.util.response_serializers import api_fail
            return api_fail(message=message, **kwargs)

    def _http_error(self, message=None, **kwargs):
        """构造统一错误响应结构。"""
        with trusted_internal_imports():
            from src.util.response_serializers import api_error
            return api_error(message=message, **kwargs)

    def _http_file_response(self, filename, **kwargs):
        """构造文件下载响应。"""
        return BasePlugin.data_file_response(self._plugin, filename, **kwargs)

    def _packages_build_wheelhouse(self, **kwargs):
        """宿主受控 pip wheelhouse 构建（声明 package.install 的插件专用）。"""
        from src.apps.plugin.core.packages_capability import PackagesBuildWheelhouseHandler
        from src.apps.plugin.base import BasePlugin

        BasePlugin._require_permission(self._plugin, "package.install")
        handler = PackagesBuildWheelhouseHandler(
            managed=True,
            plugin_id=self._plugin.plugin_id,
            permissions=self.permissions,
            data_dir=self._plugin.context.get_plugin_data_dir(),
            plugin_dir=self.plugin_dir,
            # 回调在插件沙箱帧内执行，需要插件自身的完整运行时权限。
            sandbox_permissions=self.permissions,
        )
        return handler.run(**kwargs)

    def _package_owner(self, identity):
        """构造包代理归属标识：插件 + 最终用户，超长时取哈希。"""
        from hashlib import sha256

        owner = f"plugin:{self._plugin.plugin_id}"
        if identity.final_user_id is not None:
            owner += f":user:{identity.final_user_id}"
        return owner if len(owner) <= 64 else sha256(owner.encode()).hexdigest()

    def _owned_preheat(self, job_id):
        """查询归属本插件与当前用户的预热任务。"""
        from src.apps.package_proxy.models import PreheatJob

        identity = self._trusted_invocation_identity()
        return PreheatJob.objects.filter(
            pk=job_id, plugin_id=self._plugin.plugin_id, requested_by=self._package_owner(identity),
            project_id__in=["", *map(str, identity.project_ids)],
        ).first()

    def _packages_os_preheat(self, *, group_id, architecture, packages_text, idempotency_key):
        from src.apps.plugin.base import BasePlugin
        from src.apps.os_package_proxy.services.plugin_access import preheat
        BasePlugin._require_permission(self._plugin,"package.os.preheat")
        self._check_rate("packages.os_preheat",max_calls=10,window_seconds=60.0)
        return preheat(self._plugin.plugin_id,self._trusted_invocation_identity(),group_id,
                       architecture,packages_text,idempotency_key)

    def _packages_os_session(self, *, operation_id, repositories):
        from src.apps.plugin.base import BasePlugin
        from src.apps.os_package_proxy.services.plugin_access import issue
        BasePlugin._require_permission(self._plugin,"package.os.session")
        self._check_rate("packages.os_session",max_calls=10,window_seconds=60.0)
        return issue(self._plugin.plugin_id,self._trusted_invocation_identity(),operation_id,repositories)

    def _packages_preheat(self, **kwargs):
        """插件创建预热任务（声明 package.install；身份从插件上下文推导）。

        项目授权：``project_id`` 必须属于当前可信调用的项目范围
        （invocation 推导，插件不可伪造）；最终用户身份写入审计字段。
        """
        from src.apps.plugin.base import BasePlugin
        from src.apps.package_proxy.services import preheats
        from src.apps.package_proxy.services.preheats import PreheatError

        BasePlugin._require_permission(self._plugin, "package.install")
        requirements_text = kwargs.get("requirements_text")
        idempotency_key = kwargs.get("idempotency_key")
        if type(requirements_text) is not str or not requirements_text:
            raise ValueError("requirements_text 必须是非空字符串")
        if type(idempotency_key) is not str or not idempotency_key:
            raise ValueError("idempotency_key 必须是非空字符串")
        if len(idempotency_key) > 200:
            idempotency_key = idempotency_key[:200]
        group_id = kwargs.get("group_id")
        if group_id is not None and type(group_id) is not str:
            raise ValueError("group_id 必须是字符串")
        target = kwargs.get("target")
        if target is not None and type(target) is not dict:
            raise ValueError("target 必须是对象")
        # 项目授权：project_id 只能取可信调用身份的项目范围（invocation
        # 推导，插件载荷不可伪造）；未声明项目范围的调用不得指定项目
        identity = self._trusted_invocation_identity()
        requested_project = str(kwargs.get("project_id") or "")
        allowed_projects = {str(p) for p in identity.project_ids}
        if requested_project and requested_project not in allowed_projects:
            raise ValueError("project_id 不在当前调用的项目授权范围内")
        from hashlib import sha256
        owner = self._package_owner(identity)
        scope = sha256(f"{owner}\0{requested_project}\0{idempotency_key}".encode()).hexdigest()
        try:
            job, created = preheats.create_preheat_job(
                requested_by=owner,
                requirements_text=requirements_text,
                idempotency_key=f"plugin:{self._plugin.plugin_id}:{scope}",
                group_id=group_id or None,
                plugin_id=self._plugin.plugin_id,
                project_id=requested_project,
                target=target or {},
            )
        except (ValueError, PreheatError) as exc:
            raise ValueError(str(exc)) from exc
        return {
            "job_id": str(job.id),
            "status": job.status,
            "created": created,
        }

    def _packages_preheat_status(self, job_id, **kwargs):
        """插件查询预热任务详情（只可见自己发起的任务）。"""
        from src.apps.package_proxy.services.preheat_presentation import plugin_progress
        from src.apps.package_proxy.models import PreheatItem, PreheatJob
        from src.apps.plugin.base import BasePlugin

        BasePlugin._require_permission(self._plugin, "package.install")
        if type(job_id) is not str or not job_id:
            raise ValueError("job_id 必须是非空字符串")
        job = self._owned_preheat(job_id)
        if job is None:
            # 不泄露其他插件任务的存在性：统一按未找到
            return {"job_id": job_id, "found": False}
        return {
            "job_id": str(job.id),
            "found": True,
            "status": job.status,
            "attempt_count": job.attempt_count,
            **plugin_progress(job),
        }

    def _packages_preheat_files(self, job_id, operation):
        from src.apps.package_proxy.services.preheat_files import preheat_files
        from src.apps.plugin.base import BasePlugin
        from uuid import UUID

        BasePlugin._require_permission(self._plugin, "package.install")
        if type(job_id) is not str or str(UUID(job_id)) != job_id:
            raise ValueError("预热任务标识无效")
        job = self._owned_preheat(job_id)
        if job is None:
            raise ValueError("预热任务不存在")
        return preheat_files(job, operation)

    def _packages_preheat_cancel(self, job_id, **kwargs):
        """插件取消预热任务（只可取消自己发起的）。"""
        from src.apps.package_proxy.models import PreheatJob
        from src.apps.package_proxy.services import preheats
        from src.apps.plugin.base import BasePlugin

        BasePlugin._require_permission(self._plugin, "package.install")
        if type(job_id) is not str or not job_id:
            raise ValueError("job_id 必须是非空字符串")
        job = self._owned_preheat(job_id)
        if job is None:
            return {"job_id": job_id, "found": False, "accepted": False}
        accepted = preheats.request_cancel(job)
        return {"job_id": str(job.id), "found": True, "accepted": accepted}

    def _packages_lock_artifact(self, artifact_id, **kwargs):
        """插件锁定缓存文件（holder 固定为 plugin:<id>，不可伪造）。"""
        from src.apps.package_proxy.models import Artifact
        from src.apps.package_proxy.services import locks as locks_svc
        from src.apps.plugin.base import BasePlugin

        BasePlugin._require_permission(self._plugin, "package.install")
        if type(artifact_id) is not str or not artifact_id:
            raise ValueError("artifact_id 必须是非空字符串")
        artifact = Artifact.objects.filter(pk=artifact_id).first()
        if artifact is None:
            raise ValueError("缓存文件不存在")
        from src.apps.package_proxy.services.plugin_locks import request_files
        if request_files(self._plugin.plugin_id, self._plugin.plugin_id, [artifact.pk]):
            return {"status": "restoring", "lock_id": ""}
        lock = locks_svc.lock_artifact(
            artifact, holder_kind="plugin", holder_id=self._plugin.plugin_id
        )
        return {"lock_id": str(lock.id)}

    def _packages_unlock_artifact(self, artifact_id, **kwargs):
        """插件解除自己持有的锁（不能解除他人锁）。"""
        from src.apps.package_proxy.models import Artifact
        from src.apps.package_proxy.services import locks as locks_svc
        from src.apps.package_proxy.services.locks import LockError
        from src.apps.plugin.base import BasePlugin

        BasePlugin._require_permission(self._plugin, "package.install")
        if type(artifact_id) is not str or not artifact_id:
            raise ValueError("artifact_id 必须是非空字符串")
        artifact = Artifact.objects.filter(pk=artifact_id).first()
        if artifact is None:
            raise ValueError("缓存文件不存在")
        try:
            removed = locks_svc.unlock_artifact(
                artifact, holder_kind="plugin", holder_id=self._plugin.plugin_id
            )
        except LockError as exc:
            raise ValueError(str(exc)) from exc
        return {"removed": removed}

    def _resource_text(self, filename):
        """读取插件目录内的文本资源文件。"""
        from src.apps.plugin.core.file_paths import read_resource
        return read_resource(self.plugin_dir, filename, binary=False)

    def _resource_bytes(self, filename):
        """读取插件目录内的二进制资源文件。"""
        from src.apps.plugin.core.file_paths import read_resource
        return read_resource(self.plugin_dir, filename, binary=True)

    def _storage_read(self, filename, mode="r"):
        """读取插件数据目录中的文件。"""
        return BasePlugin.read_file(self._plugin, filename, mode)

    def _storage_write(self, filename, content, mode="w"):
        """写入插件数据目录中的文件。"""
        return BasePlugin.write_file(self._plugin, filename, content, mode)

    def _storage_write_private(self, filename, content, *, managed_reader=False):
        """写入 0600 私有权限文件；托管读取模式下切换属主供降权进程读取。"""
        from pathlib import Path
        BasePlugin._require_permission(self._plugin, "file.write")
        if type(filename) is not str or not filename or type(content) is not str or len(content.encode()) > 1024 * 1024:
            raise ValueError("私有文件参数非法")
        if type(managed_reader) is not bool:
            raise ValueError("托管读取标识非法")
        owner = self._managed_storage_owner() if managed_reader else None
        root = Path(self._plugin.context.get_plugin_data_dir())
        path = Path(BasePlugin.data_path(self._plugin, filename))
        if path == root:
            raise PermissionError("私有文件超出插件数据目录")
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            if owner is not None:
                root.chmod(0o711)
                os.fchown(output.fileno(), *owner)
            os.fchmod(output.fileno(), 0o600)
            output.write(content)

    def _managed_storage_owner(self):
        """解析宿主托管进程的降权属主（需 host.process.managed 权限）。"""
        self._require_exact_plugin_permission("host.process.managed")
        from src.apps.core.host_process.services import resolve_drop_privileges
        return resolve_drop_privileges("")

    def _storage_ensure_managed_dir(self, dirname):
        """创建 0700 托管目录并切换属主，供降权进程访问。"""
        from pathlib import Path
        BasePlugin._require_permission(self._plugin, "file.write")
        if type(dirname) is not str or not dirname or len(dirname) > 128:
            raise ValueError("托管目录名称非法")
        owner = self._managed_storage_owner()
        root = Path(self._plugin.context.get_plugin_data_dir())
        path = Path(BasePlugin.data_path(self._plugin, dirname))
        if path == root:
            raise PermissionError("托管目录超出插件数据目录")
        path.mkdir(parents=True, exist_ok=True)
        if owner is not None:
            root.chmod(0o711)
            os.chown(path, *owner)
        path.chmod(0o700)
        return str(path)

    def _storage_exists(self, filename):
        """判断插件数据目录中文件是否存在。"""
        return BasePlugin.data_file_exists(self._plugin, filename)

    def _storage_ensure_dir(self, dirname=""):
        """确保插件数据目录子目录存在。"""
        return BasePlugin.ensure_data_dir(self._plugin, dirname)

    def _object_storage_port(self):
        """获取对象存储端口；未声明 storage 能力时给出可诊断错误。"""
        port = self._plugin.context.storage
        if port is None:
            # context.storage 只在 manifest 声明 storage 配额时注入；
            # 未声明时给出可诊断的错误，而不是 AttributeError 500。
            raise PluginUnavailableError(
                "插件未在 manifest 中声明 storage 能力，对象存储不可用",
            )
        return port

    def _object_storage_presigned_get(self, key, **kwargs):
        """签发经作用域校验的下载地址。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        url = self._object_storage_port().presigned_get_url(
            self._plugin.plugin_id,
            key,
            expires_seconds=int(kwargs.get("expires_seconds") or kwargs.get("expires") or 600),
        )
        if kwargs.get('absolute') is True:
            from src.util.s3Utils import absolute_url

            return absolute_url(url)
        return url

    def _object_storage_presigned_put(self, key, **kwargs):
        """签发经作用域和配额校验的上传地址。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.write")
        result = self._object_storage_port().presigned_put_url(
            self._plugin.plugin_id,
            key,
            expires_seconds=int(kwargs.get("expires_seconds") or kwargs.get("expires") or 900),
            content_type=str(kwargs.get("content_type") or "application/octet-stream"),
            max_size_bytes=int(kwargs.get("max_size_bytes") or 1),
        )
        if kwargs.get('absolute') is True:
            from src.util.s3Utils import absolute_url

            return replace(result, url=absolute_url(result.url))
        return result

    def _object_storage_presigned_put_many(self, specifications, *, expires_seconds=900):
        """批量签发预签名 PUT 上传地址；配额不足时抛 PluginQuotaError。"""
        BasePlugin._require_permission(self._plugin, 'plugin.storage.write')
        from src.apps.plugin.ports.storage import PresignedPutSpec, StorageQuotaExceededError
        if type(specifications) not in (list, tuple) or not 1 <= len(specifications) <= 128:
            raise ValueError('批量上传对象数量无效')
        parsed = []
        for item in specifications:
            if type(item) is not dict or set(item) != {'key', 'content_type', 'max_size_bytes'}:
                raise ValueError('批量上传对象字段无效')
            parsed.append(PresignedPutSpec(**item))
        if type(expires_seconds) is not int:
            raise ValueError('上传有效期无效')
        try:
            return self._object_storage_port().presigned_put_urls(self._plugin.plugin_id,
                tuple(parsed), expires_seconds=expires_seconds)
        except StorageQuotaExceededError as exc:
            raise PluginQuotaError('插件存储配额不足') from exc

    def _object_storage_temporary_credentials(self, prefix, **kwargs):
        """签发限定前缀的临时对象存储凭据；本地存储模式显式不可用。"""
        from src.util.s3Utils import S3StorageUnavailable

        BasePlugin._require_permission(self._plugin, "plugin.storage.write")
        try:
            return self._object_storage_port().temporary_credentials(
                self._plugin.plugin_id,
                prefix,
                expires_seconds=int(kwargs.get("expires_seconds") or kwargs.get("expires") or 3600),
                content_type=str(kwargs.get("content_type") or "application/octet-stream"),
                max_size_bytes=int(kwargs.get("max_size_bytes") or 1),
                actions=tuple(kwargs.get("actions") or ()),
            )
        except S3StorageUnavailable as exc:
            # 本地存储模式下 STS 不存在等价物，显式失败告知插件，
            # 而不是放任裸异常穿透沙箱边界。
            from src.plugin_sdk.errors import PluginUnavailableError

            raise PluginUnavailableError("插件存储临时凭证不可用：当前运行于本地存储模式", code="STORAGE_STS_UNAVAILABLE") from exc

    def _object_storage_head(self, key):
        """读取对象元数据（大小、类型、ETag）。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        return self._object_storage_port().head_object(self._plugin.plugin_id, key)

    def _object_storage_read(self, key, mode="rb", *, max_bytes=None):
        """读取对象内容，可限制最大字节数。"""
        _ = mode
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        return self._object_storage_port().read_object(
            self._plugin.plugin_id,
            key,
            max_bytes=max_bytes,
        )

    def _object_storage_read_range(self, key, *, offset, length):
        """按区间读取对象，供插件流式消费大对象（归档打包）。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        return self._object_storage_port().read_range(
            self._plugin.plugin_id,
            key,
            offset=offset,
            length=length,
        )

    def _object_storage_write_verified_many(self, entries):
        """以有界批次落盘插件本地 SHA256 CAS 对象。

        内容寻址键防止竞争性的已验证批次向同一目标写入不同内容。
        这不是独立的 guarded 对象存储 API，不得用于 guarded 对象。
        """
        from concurrent.futures import ThreadPoolExecutor
        from contextvars import copy_context

        from django.db import connections, close_old_connections
        from src.apps.plugin.core.port_adapters import StoragePortAdapter

        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        BasePlugin._require_permission(self._plugin, "plugin.storage.write")
        if type(entries) is not tuple or not 1 <= len(entries) <= 64:
            raise PluginValidationError("对象批次无效")
        owner = self._plugin.plugin_id
        port = self._object_storage_port()
        unique = {}
        total = 0
        for entry in entries:
            if type(entry) is not tuple or len(entry) != 3:
                raise PluginValidationError("对象参数无效")
            key, data, digest = entry
            if type(key) is not str or type(data) is not bytes or type(digest) is not str:
                raise PluginValidationError("对象参数无效")
            total += len(data)
            if total > 8 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != digest:
                raise PluginValidationError("对象大小或摘要无效")
            key = StoragePortAdapter._normalize_object_key(owner, key)
            if key != f"plugin/{owner}/cas/{digest[:2]}/{digest}":
                raise PluginValidationError("批量写入仅允许与摘要一致的 CAS 对象键")
            # Validate every object before any worker starts. The ordinary storage
            # port also enforces these constraints on each physical write.
            port._validate_write_constraints(content_type="application/octet-stream", max_size_bytes=len(data) or 1)
            if unique.setdefault(key, (data, digest)) != (data, digest):
                raise PluginValidationError("对象键冲突")

        def store_lane(lane):
            """单线程分道写入：已存在对象校验一致性，缺失则写入。"""
            close_old_connections()
            try:
                for key, (data, digest) in lane:
                    existing = port.head_object(owner, key)
                    if existing is None:
                        port.write_object(owner, key, data, content_type="application/octet-stream")
                    elif existing.size_bytes != len(data) or port.sha256_object(owner, key) != digest:
                        raise PluginValidationError("已有文件对象内容不匹配")
            finally:
                # Fallback storage can access Django connections inside a host
                # worker; don't leak those thread-local connections between batches.
                connections.close_all()

        items = tuple(unique.items())
        workers = min(8, len(items))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(copy_context().run, store_lane, items[index::workers]) for index in range(workers)]
            for future in futures:
                future.result()
        return len(entries)

    def _object_storage_write(self, key, data, **kwargs):
        """写入对象到插件命名空间。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.write")
        return self._object_storage_port().write_object(
            self._plugin.plugin_id,
            key,
            bytes(data or b""),
            content_type=str(kwargs.get("content_type") or "application/octet-stream"),
        )

    def _guarded_storage(self, permission):
        """获取 guarded 对象存储端口（要求清单声明 storage）。"""
        BasePlugin._require_permission(self._plugin, permission)
        self._object_storage_port()  # require manifest storage declaration
        from src.apps.plugin.core.guarded_object_factory import guarded_storage_for_owner
        return guarded_storage_for_owner(self._plugin.plugin_id)

    def _guarded_call(self, permission, operation):
        """执行 guarded 存储操作并把冲突 / 不可用映射为 SDK 稳定错误。"""
        from src.apps.plugin.core.guarded_object_storage import GuardedStorageConflict, GuardedStorageUnavailable, GuardedStorageMissing
        from botocore.exceptions import BotoCoreError, ClientError
        try:
            return operation(self._guarded_storage(permission))
        except GuardedStorageConflict as exc:
            raise PluginConflictError("Guarded object identity or lifecycle conflict") from exc
        except GuardedStorageMissing as exc:
            raise PluginUnavailableError("Guarded object absent", code="GUARDED_OBJECT_MISSING") from exc
        except (GuardedStorageUnavailable, BotoCoreError, ClientError) as exc:
            raise PluginUnavailableError("Guarded object storage unavailable") from exc

    def _object_storage_write_immutable(self, key, data, *, expected_sha256, content_type="application/octet-stream"):
        """写入不可变 guarded 对象（校验期望摘要）。"""
        return self._guarded_call(
            "plugin.storage.guarded.write",
            lambda port: port.write_immutable(key, data, expected_sha256=expected_sha256, content_type=content_type),
        )

    def _object_storage_read_immutable(self, key, *, expected_sha256, expected_size):
        """读取不可变 guarded 对象（校验摘要与大小）。"""
        return self._guarded_call(
            "plugin.storage.guarded.read",
            lambda port: port.read_immutable(key, expected_sha256=expected_sha256, expected_size=expected_size),
        )

    def _object_storage_read_immutable_many(self, specifications, *, timeout_seconds):
        """批量读取不可变 guarded 对象。"""
        return self._guarded_call(
            "plugin.storage.guarded.read",
            lambda port: port.read_immutable_many(specifications, timeout_seconds=timeout_seconds),
        )

    def _object_storage_tombstone_immutable(self, key, *, expected_sha256, expected_size):
        """为不可变 guarded 对象写入墓碑标记。"""
        return self._guarded_call(
            "plugin.storage.guarded.tombstone",
            lambda port: port.tombstone_immutable(key, expected_sha256=expected_sha256, expected_size=expected_size),
        )

    def _object_storage_compose(self, destination_key, sources, **kwargs):
        """合并多个源分片对象为目标对象。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        BasePlugin._require_permission(self._plugin, "plugin.storage.write")
        with trusted_internal_imports():
            from src.apps.plugin.ports.storage import ComposeSourceSpec
        source_specs = tuple(
            source
            if isinstance(source, ComposeSourceSpec)
            else ComposeSourceSpec(
                key=str(source.get("key") or ""),
                size_bytes=int(source.get("size_bytes") or 0),
            )
            for source in (sources or ())
        )
        return self._object_storage_port().compose_object(
            self._plugin.plugin_id,
            destination_key,
            source_specs,
            content_type=str(kwargs.get("content_type") or "application/octet-stream"),
        )

    def _object_storage_sha256(self, key):
        """计算对象的 SHA-256 摘要。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        return self._object_storage_port().sha256_object(self._plugin.plugin_id, key)

    def _object_storage_delete(self, key):
        """删除插件命名空间下的对象。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.delete")
        return self._object_storage_port().delete_object(self._plugin.plugin_id, key)

    def _object_storage_list(self, prefix=""):
        """按前缀列出插件命名空间下的对象。"""
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        return self._object_storage_port().list_objects(self._plugin.plugin_id, prefix)

    def _object_storage_list_page(self, prefix="", *, cursor=None, limit=1000):
        """Read one complete bounded page under the existing storage.read scope."""
        BasePlugin._require_permission(self._plugin, "plugin.storage.read")
        page = self._object_storage_port().list_objects_page(
            self._plugin.plugin_id, prefix, cursor=cursor, limit=limit,
        )
        return {"items": page.items, "next_cursor": page.next_cursor}

    def _webhooks_validate_url(self, url):
        """校验 Webhook 目标 URL 合法性。"""
        BasePlugin._require_permission(self._plugin, "webhook.deliver")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import WebhookPortAdapter
            return WebhookPortAdapter().validate_url(url)

    def _webhooks_deliver(self, url, payload, **kwargs):
        """投递一次 Webhook 通知。"""
        BasePlugin._require_permission(self._plugin, "webhook.deliver")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import WebhookPortAdapter
            from src.apps.plugin.ports.webhooks import WebhookDeliveryRequest
            return WebhookPortAdapter().deliver(WebhookDeliveryRequest(
                plugin_id=self._plugin.plugin_id,
                url=url,
                payload=dict(payload or {}),
                headers=dict(kwargs.get("headers") or {}),
                timeout_seconds=float(kwargs.get("timeout_seconds") or 5.0),
            ))

    def _messages_send(self, payload):
        """发送站内通知：先占尝试许可，端口未启动失败时归还许可。"""
        port_started = False
        attempt_permit = None
        try:
            attempt_permit = self._check_notification_attempt_rate()
            BasePlugin._require_permission(self._plugin, "notification.send")
            with trusted_internal_imports():
                from src.apps.plugin.core.port_adapters import NotificationPortAdapter
                from src.apps.plugin.ports.notifications import NotificationSendRequest

                if type(payload) is not dict:
                    raise ValueError("站内通知请求无效")
                data = dict(payload)
                allowed = {
                    "user_ids",
                    "title",
                    "content",
                    "level",
                    "category",
                    "template_key",
                    "variables",
                    "link_url",
                    "link_label",
                    "metadata",
                    "idempotency_key",
                }
                if set(data) - allowed:
                    raise ValueError("站内通知包含未声明字段")
                request = NotificationSendRequest(
                    plugin_id=self._plugin.plugin_id,
                    user_ids=data.get("user_ids", ()),
                    title=data.get("title", ""),
                    content=data.get("content", ""),
                    level=data.get("level", "info"),
                    category=data.get("category", ""),
                    template_key=data.get("template_key", ""),
                    variables=data.get("variables"),
                    link_url=data.get("link_url", ""),
                    link_label=data.get("link_label", ""),
                    metadata=data.get("metadata", {}),
                    idempotency_key=data.get("idempotency_key", ""),
                )
                port_started = True
                result = NotificationPortAdapter().send(
                    request,
                    _attempt_permit=attempt_permit,
                )
                return {
                    "delivered_count": result.delivered_count,
                    "skipped_count": result.skipped_count,
                    "replayed": result.replayed,
                }
        except Exception as exc:
            if not port_started and attempt_permit is not None:
                try:
                    with trusted_internal_imports():
                        from src.apps.plugin.core.port_adapters import NotificationPortAdapter

                        NotificationPortAdapter._discard_attempt_permit(attempt_permit)
                except Exception:
                    logging.getLogger(__name__).exception(
                        "plugin notification attempt permit cleanup unavailable plugin=%s",
                        self._plugin.plugin_id,
                    )
            if not port_started and (
                not isinstance(exc, _NotificationAttemptRateLimitError)
                or exc.audit_event
            ):
                try:
                    self._audit_notification_failure(payload, exc)
                except Exception:
                    if (
                        isinstance(exc, _NotificationAttemptRateLimitError)
                        and exc.audit_event
                    ):
                        try:
                            with trusted_internal_imports():
                                from src.apps.plugin.core.port_adapters import NotificationPortAdapter

                                NotificationPortAdapter._release_rate_limit_audit_claim(
                                    self._plugin.plugin_id,
                                    exc.audit_claim,
                                )
                        except Exception:
                            logging.getLogger(__name__).exception(
                                "plugin notification audit claim cleanup unavailable plugin=%s",
                                self._plugin.plugin_id,
                            )
                    logging.getLogger(__name__).exception(
                        "plugin notification failure audit unavailable plugin=%s",
                        self._plugin.plugin_id,
                    )
            raise

    def _audit_notification_failure(self, payload: object, exc: Exception) -> None:
        """记录通知发送失败的审计（含调用身份与失败类型摘要）。"""
        from src.apps.audit.repositories.audit_repository import AuditRepository
        from src.apps.core.audit.actions import write_registered_audit
        from src.apps.plugin.core.port_adapters import NotificationPortAdapter

        try:
            identity = self._trusted_invocation_identity()
        except Exception:
            identity = None
        recipient_count = 0
        if type(payload) is dict:
            raw_user_ids = payload.get("user_ids")
            if type(raw_user_ids) in {list, tuple} and len(raw_user_ids) <= 100:
                recipient_count = len({
                    value
                    for value in raw_user_ids
                    if type(value) is int and value > 0
                })
        failure_type = (
            "PermissionError"
            if isinstance(exc, _NotificationAttemptRateLimitError)
            else type(exc).__name__
        )
        invocation_id = identity.invocation_id if identity is not None else ""
        target_id = hashlib.sha256(
            f"{self._plugin.plugin_id}:{invocation_id}:{failure_type}".encode("utf-8")
        ).hexdigest()
        record = write_registered_audit(
            action_id="plugin.notification.send",
            actor=identity.final_user_id if identity is not None else None,
            content=(
                f"plugin={self._plugin.plugin_id} recipients={recipient_count} "
                f"result=failed failure_type={failure_type}"
            ),
            payload={
                "caller_plugin_id": (
                    identity.caller_plugin_id
                    if identity is not None
                    else self._plugin.plugin_id
                ),
                "final_user_id": identity.final_user_id if identity is not None else None,
                "project_ids": (
                    list(NotificationPortAdapter._canonical_project_scope(identity))
                    if identity is not None
                    else []
                ),
                "invocation_id": invocation_id,
                "source": identity.source if identity is not None else "event",
                "recipient_count": recipient_count,
                "result": "failed",
                "failure_type": failure_type,
            },
            target_type="plugin_notification",
            target_id=target_id,
            related_user_id=identity.final_user_id if identity is not None else None,
            publish=False,
        )
        AuditRepository.create_operation(record)

    def _messages_send_email(self, payload):
        """固定邮件投递能力：只接受接收用户 ID 和文本，不暴露通道实现。"""
        BasePlugin._require_permission(self._plugin, "notification.send")
        if not isinstance(payload, dict):
            raise ValueError("邮件通知请求无效")
        data = dict(payload)
        if set(data) - {"user_ids", "title", "content"}:
            raise ValueError("邮件通知包含未声明字段")
        user_ids = tuple(dict.fromkeys(int(value) for value in (data.get("user_ids") or ())))
        if not user_ids or len(user_ids) > 100 or any(value <= 0 for value in user_ids):
            raise ValueError("邮件通知接收用户无效")
        title = str(data.get("title") or "").strip()
        content = str(data.get("content") or "")
        if not title or len(title) > 100 or len(content) > 20_000:
            raise ValueError("邮件通知内容无效")
        with trusted_internal_imports():
            from src.apps.message.services.notification_service import NotificationService

            delivered = sum(
                1
                for user_id in user_ids
                if NotificationService.send_email(title=title, content=content, recipient_id=user_id)
            )
        return {"delivered_count": delivered, "skipped_count": len(user_ids) - delivered}

    def _secret_actor_id(self, identity=None) -> int | None:
        """解析 Secret 操作的最终用户 ID；无效身份直接拒绝。"""
        if identity is None:
            identity = self._trusted_invocation_identity()
        actor_id = identity.final_user_id
        if actor_id is None:
            return None
        if type(actor_id) is not int or actor_id <= 0:
            raise PermissionError("Secret Port 最终用户身份无效")
        return actor_id

    def _run_secret_operation(
        self,
        operation: str,
        prepare_callback,
        *,
        raw_args: tuple[object, ...],
        raw_kwargs: dict[str, object],
    ):
        """在持久事务内执行 Secret 操作并落审计；失败路径补记失败审计。"""
        from django.db import OperationalError, connection, transaction

        from src.apps.plugin.core.database_errors import is_transient_database_conflict
        from src.plugin_sdk.errors import PluginConflictError, PluginUnavailableError

        raw_namespace = raw_args[0] if raw_args else raw_kwargs.get("namespace")
        raw_key = raw_args[1] if len(raw_args) > 1 else raw_kwargs.get("key")
        namespace = _safe_secret_audit_name(raw_namespace, max_len=120)
        key = _safe_secret_audit_name(raw_key, max_len=160)
        actor_id = None
        identity = None
        batch_keys: tuple[str, ...] = ()

        try:
            self._check_secret_attempt_rate()
            identity = self._trusted_invocation_identity()
            actor_id = self._secret_actor_id(identity)
            assert_external_side_effect_allowed(f"secrets.{operation}")
            if connection.in_atomic_block:
                raise PluginConflictError("Secret Port 不允许在宿主数据库事务内调用")
            plan = prepare_callback()
            if type(plan) is not _SecretOperationPlan or not callable(plan.execute):
                raise RuntimeError("Secret Port 操作计划无效")
            if plan.actor_id != actor_id:
                raise RuntimeError("Secret Port 操作身份发生变化")
            namespace = plan.request.namespace
            key = plan.request.key
            from src.apps.plugin.ports.secret_batches import SecretBatchRequest
            if type(plan.request) is SecretBatchRequest:
                batch_keys = plan.request.keys
            with transaction.atomic(durable=True):
                result = plan.execute()
                outcome = self._secret_audit_outcome(operation, result)
                _audit_secret_access(
                    self._plugin.plugin_id,
                    operation,
                    namespace,
                    key,
                    actor_id=actor_id,
                    result=outcome,
                    batch_keys=batch_keys,
                )
        except Exception as exc:
            if not isinstance(exc, _SecretAttemptRateLimitError) or exc.audit_event:
                if identity is None:
                    try:
                        identity = self._trusted_invocation_identity()
                        actor_id = self._secret_actor_id(identity)
                    except Exception:
                        identity = None
                self._record_failed_secret_audit(
                    operation,
                    namespace,
                    key,
                    identity=identity,
                    actor_id=actor_id,
                    batch_keys=batch_keys,
                    failure_type=(
                        "PermissionError"
                        if isinstance(exc, _SecretAttemptRateLimitError)
                        else type(exc).__name__
                    ),
                )
            if isinstance(exc, OperationalError):
                if is_transient_database_conflict(exc):
                    raise PluginConflictError() from exc
                raise PluginUnavailableError() from exc
            raise
        return result

    def _record_failed_secret_audit(
        self,
        operation: str,
        namespace: str,
        key: str,
        *,
        identity,
        actor_id: int | None,
        failure_type: str,
        batch_keys: tuple[str, ...] = (),
    ) -> None:
        """记录 Secret 操作失败审计；数据事务未结束时延迟到事务完成后落盘。"""
        from django.db import connection, transaction

        from src.apps.plugin.core.data_transactions import (
            defer_until_data_transaction_finished,
        )

        def persist(attempt_count: int = 1, attempts_truncated: bool = False) -> None:
            """在持久事务内写失败审计；审计自身失败时降级为安全日志。"""
            try:
                with transaction.atomic(durable=True):
                    _audit_secret_access(
                        self._plugin.plugin_id,
                        operation,
                        namespace,
                        key,
                        actor_id=actor_id,
                        result="failed",
                        batch_keys=batch_keys,
                        failure_type=failure_type,
                        attempt_count=attempt_count,
                        attempts_truncated=attempts_truncated,
                    )
            except Exception as audit_exc:
                self._log_secret_security_fallback(
                    operation,
                    namespace,
                    key,
                    actor_id=actor_id,
                    failure_type=failure_type,
                    audit_failure_type=type(audit_exc).__name__,
                    attempt_count=attempt_count,
                    attempts_truncated=attempts_truncated,
                )
        if identity is not None:
            merge_key = hashlib.sha256(
                json.dumps(
                    {
                        "operation": operation,
                        "resource_id": _secret_audit_resource_id(
                            self._plugin.plugin_id,
                            namespace,
                            key,
                        ),
                        "actor_id": actor_id,
                        "failure_type": failure_type,
                    },
                    ensure_ascii=True,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()
            try:
                if defer_until_data_transaction_finished(
                    self._plugin.plugin_id,
                    identity,
                    merge_key,
                    persist,
                ):
                    return
            except Exception as defer_exc:
                self._log_secret_security_fallback(
                    operation,
                    namespace,
                    key,
                    actor_id=actor_id,
                    failure_type=failure_type,
                    audit_failure_type=type(defer_exc).__name__,
                )
                return
        if not connection.in_atomic_block:
            persist()
            return
        try:
            self._log_secret_security_fallback(
                operation,
                namespace,
                key,
                actor_id=actor_id,
                failure_type=failure_type,
                audit_failure_type="ambient_transaction",
            )
            _audit_secret_access(
                self._plugin.plugin_id,
                operation,
                namespace,
                key,
                actor_id=actor_id,
                result="failed",
                batch_keys=batch_keys,
                failure_type=failure_type,
            )
        except Exception as audit_exc:
            self._log_secret_security_fallback(
                operation,
                namespace,
                key,
                actor_id=actor_id,
                failure_type=failure_type,
                audit_failure_type=type(audit_exc).__name__,
            )

    def _log_secret_security_fallback(
        self,
        operation: str,
        namespace: str,
        key: str,
        *,
        actor_id: int | None,
        failure_type: str,
        audit_failure_type: str,
        attempt_count: int = 1,
        attempts_truncated: bool = False,
    ) -> None:
        """审计不可用时降级输出脱敏安全日志（结构化 JSON，不泄漏明文）。"""
        from src.apps.plugin.core.invocation import get_current_invocation

        invocation = get_current_invocation()
        raw_request_id = invocation.request_id if invocation is not None else ""
        request_id = (
            raw_request_id
            if type(raw_request_id) is str
            and 0 < len(raw_request_id) <= 64
            and all(32 <= ord(character) < 127 for character in raw_request_id)
            else "<invalid>"
        )
        record = {
            "event": "plugin.secret.access",
            "caller_plugin_id": self._plugin.plugin_id,
            "final_user_id": actor_id,
            "operation": operation,
            "resource_id": _secret_audit_resource_id(
                self._plugin.plugin_id,
                namespace,
                key,
            ),
            "result": "failed",
            "failure_type": failure_type,
            "audit_failure_type": audit_failure_type,
            "attempt_count": attempt_count,
            "attempts_truncated": attempts_truncated,
            "request_id": request_id,
        }
        logging.getLogger(__name__).warning(
            "plugin_secret_security_audit=%s",
            json.dumps(record, ensure_ascii=True, separators=(",", ":"), sort_keys=True),
        )

    @staticmethod
    def _secret_audit_outcome(operation: str, result: object) -> str:
        """把 Secret 操作结果归一为审计结果枚举，非法结果抛 RuntimeError。"""
        if operation in {'store_many', 'resolve_many', 'delete_many'}:
            if type(result) is not tuple or not 1 <= len(result) <= 256:
                raise RuntimeError('Secret batch 审计结果无效')
            if operation == 'delete_many':
                if any(type(item) is not bool for item in result):
                    raise RuntimeError('Secret batch 删除结果无效')
                return 'deleted' if any(result) else 'not_deleted'
            return {'store_many': 'stored', 'resolve_many': 'resolved', 'delete_many': 'deleted'}[operation]
        if operation == "claim":
            if type(result) is not dict or type(result.get("created")) is not bool:
                raise RuntimeError("Secret claim 审计结果无效")
            return "created" if result["created"] else "replayed"
        if operation == "delete_claim":
            if type(result) is not dict:
                raise RuntimeError("Secret compare-delete 审计结果无效")
            flags = tuple(result.get(name) for name in ("deleted", "replayed", "stale"))
            if any(type(value) is not bool for value in flags) or sum(flags) != 1:
                raise RuntimeError("Secret compare-delete 审计结果无效")
            return ("deleted", "replayed", "stale")[flags.index(True)]
        if operation == "delete":
            if type(result) is not bool:
                raise RuntimeError("Secret delete 审计结果无效")
            return "deleted" if result else "not_deleted"
        return {
            "store": "stored",
            "describe": "described",
            "resolve": "resolved",
        }.get(operation, "succeeded")

    def _check_secret_batch_rate(self, operation: str) -> None:
        """限制 Secret 批处理请求频率，超限映射为可重试限流错误。"""
        try:
            self._check_rate(operation, max_calls=4, window_seconds=10.0)
        except PermissionError:
            raise PluginRateLimitError('Secret 批处理请求过于频繁', retry_after=10) from None

    def _secrets_store_many(self, namespace, key, items, *, expires_at=None):
        """批量写入 Secret；组装写计划交由统一 Secret 操作管线执行。"""
        BasePlugin._require_permission(self._plugin, 'plugin.secret.write')
        self._check_secret_batch_rate('secrets.store_many')
        if (type(items) is not tuple or not 1 <= len(items) <= 256
                or any(type(item) is not tuple or len(item) != 2 for item in items)):
            raise ValueError('Secret batch items must be key/value tuples')
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secret_batches import SecretBatchRequest
            from src.apps.plugin.ports.secrets import SecretWriteRequest
            request = SecretBatchRequest(self._plugin.plugin_id, namespace, key,
                tuple(item[0] for item in items), tuple(item[1] for item in items),
                expires_at, self._secret_actor_id())
            adapter = SecretPortAdapter()
            writes = tuple(SecretWriteRequest(request.plugin_id, request.namespace, item_key, value,
                expires_at=request.expires_at, actor_id=request.actor_id)
                for item_key, value in sorted(zip(request.keys, request.values)))
            prepared = tuple(adapter.prepare_write(write) for write in writes)
            return _SecretOperationPlan(request, request.actor_id, lambda: tuple(
                self._secret_reference_payload(adapter.store(write, prepared_value=value))
                for write, value in zip(writes, prepared)))

    def _secrets_resolve_many(self, namespace, key, keys):
        """批量解析 Secret 明文；总量超过 8 MiB 拒绝。"""
        BasePlugin._require_permission(self._plugin, 'plugin.secret.read')
        self._check_secret_batch_rate('secrets.resolve_many')
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secret_batches import SecretBatchRequest
            from src.apps.plugin.ports.secrets import SecretLookupRequest
            request = SecretBatchRequest(self._plugin.plugin_id, namespace, key, keys, actor_id=self._secret_actor_id())
            adapter = SecretPortAdapter()
            lookups = tuple(SecretLookupRequest(request.plugin_id, request.namespace, item_key) for item_key in request.keys)
            prepared = tuple(adapter.prepare_resolve(lookup) for lookup in lookups)
            if sum(len(value.value.encode('utf-8')) for value in prepared) > 8 * 1024**2:
                raise ValueError('Secret batch exceeds 8 MiB')
            return _SecretOperationPlan(request, request.actor_id, lambda: tuple(
                adapter.resolve(lookup, prepared_resolution=value) for lookup, value in zip(lookups, prepared)))

    def _secrets_delete_many(self, namespace, key, keys):
        """批量删除 Secret。"""
        BasePlugin._require_permission(self._plugin, 'plugin.secret.write')
        self._check_secret_batch_rate('secrets.delete_many')
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secret_batches import SecretBatchRequest
            request = SecretBatchRequest(self._plugin.plugin_id, namespace, key, keys, actor_id=self._secret_actor_id())
            adapter = SecretPortAdapter()
            return _SecretOperationPlan(request, request.actor_id, lambda: adapter.delete_many(request))

    def _secrets_store(self, namespace, key, value, *, metadata=None, expires_at=None):
        """写入单个 Secret 并返回引用载荷。"""
        BasePlugin._require_permission(self._plugin, "plugin.secret.write")
        self._check_rate("secrets.store", max_calls=20, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretWriteRequest

            request = SecretWriteRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=namespace,
                key=key,
                value=value,
                metadata={} if metadata is None else metadata,
                expires_at=expires_at,
                actor_id=self._secret_actor_id(),
            )
            adapter = SecretPortAdapter()
            prepared_value = adapter.prepare_write(request)
            return _SecretOperationPlan(
                request,
                request.actor_id,
                lambda: self._secret_reference_payload(
                    adapter.store(request, prepared_value=prepared_value)
                ),
            )

    def _secrets_claim(
        self,
        namespace,
        key,
        value,
        claim_token,
        *,
        metadata=None,
        expires_at=None,
        allow_reclaim: bool = True,
    ):
        """以声明令牌原子认领（创建或重放）Secret。"""
        BasePlugin._require_permission(self._plugin, "plugin.secret.write")
        self._check_rate("secrets.claim", max_calls=20, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretClaimReference, SecretClaimRequest

            request = SecretClaimRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=namespace,
                key=key,
                value=value,
                claim_token=claim_token,
                metadata={} if metadata is None else metadata,
                expires_at=expires_at,
                allow_reclaim=allow_reclaim,
                actor_id=self._secret_actor_id(),
            )
            adapter = SecretPortAdapter()
            prepared_value = adapter.prepare_write(request)

            def claim():
                """执行认领并组装含声明令牌与代次的引用载荷。"""
                claimed = adapter.claim(request, prepared_value=prepared_value)
                if type(claimed) is not SecretClaimReference:
                    raise RuntimeError("Secret Port 返回非法 claim 引用")
                payload = self._secret_reference_payload(claimed.reference)
                payload["claim_token"] = claimed.claim_token
                payload["claim_id"] = claimed.claim_id
                payload["claim_generation"] = claimed.claim_generation
                payload["created"] = claimed.created
                return payload

            return _SecretOperationPlan(
                request,
                request.actor_id,
                claim,
            )

    def _secrets_describe(self, namespace, key):
        """查询 Secret 元数据描述（不回显明文）。"""
        BasePlugin._require_permission(self._plugin, "plugin.secret.write")
        self._check_rate("secrets.describe", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretLookupRequest

            actor_id = self._secret_actor_id()
            request = SecretLookupRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=namespace,
                key=key,
            )
            adapter = SecretPortAdapter()
            return _SecretOperationPlan(
                request,
                actor_id,
                lambda: self._secret_reference_payload(adapter.describe(request)),
            )

    @staticmethod
    def _secret_reference_payload(reference):
        """将 SecretReference 归一化为插件可见的引用字典。"""
        from src.apps.plugin.ports.secrets import SecretReference

        if type(reference) is not SecretReference:
            raise RuntimeError("Secret Port 返回非法引用")
        expires_at = reference.expires_at
        return {
            "plugin_id": reference.plugin_id,
            "namespace": reference.namespace,
            "key": reference.key,
            "secret_ref": reference.secret_ref,
            "key_version": reference.key_version,
            "masked_value": reference.masked_value,
            "metadata": dict(reference.metadata),
            "expires_at": expires_at.isoformat() if expires_at is not None else None,
            "revoked": reference.revoked,
        }

    def _secrets_resolve(self, namespace, key):
        """解析 Secret 明文引用（需 plugin.secret.read 权限）。"""
        BasePlugin._require_permission(self._plugin, "plugin.secret.read")
        self._check_rate("secrets.resolve", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretLookupRequest

            actor_id = self._secret_actor_id()
            request = SecretLookupRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=namespace,
                key=key,
            )
            adapter = SecretPortAdapter()
            prepared_resolution = adapter.prepare_resolve(request)

            def resolve():
                """执行解析并校验返回结果类型。"""
                from src.apps.plugin.ports.secrets import SecretResolveResult

                result = adapter.resolve(
                    request,
                    prepared_resolution=prepared_resolution,
                )
                if type(result) is not SecretResolveResult:
                    raise RuntimeError("Secret Port 返回非法 resolve 结果")
                return result

            return _SecretOperationPlan(
                request,
                actor_id,
                resolve,
            )

    def _secrets_delete(self, namespace, key):
        """删除单个 Secret。"""
        BasePlugin._require_permission(self._plugin, "plugin.secret.write")
        self._check_rate("secrets.delete", max_calls=20, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import SecretDeleteRequest

            request = SecretDeleteRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=namespace,
                key=key,
                actor_id=self._secret_actor_id(),
            )
            adapter = SecretPortAdapter()
            return _SecretOperationPlan(
                request,
                request.actor_id,
                lambda: adapter.delete(request),
            )

    def _secrets_delete_claim(
        self,
        namespace,
        key,
        claim_token,
        claim_id,
        claim_generation,
    ):
        """按认领令牌比较并删除 Secret（防误删他人认领）。"""
        BasePlugin._require_permission(self._plugin, "plugin.secret.write")
        self._check_rate("secrets.delete_claim", max_calls=20, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import SecretPortAdapter
            from src.apps.plugin.ports.secrets import (
                SecretCompareDeleteRequest,
                SecretCompareDeleteResult,
            )

            request = SecretCompareDeleteRequest(
                plugin_id=self._plugin.plugin_id,
                namespace=namespace,
                key=key,
                claim_token=claim_token,
                claim_id=claim_id,
                claim_generation=claim_generation,
                actor_id=self._secret_actor_id(),
            )
            adapter = SecretPortAdapter()

            def delete_claim():
                """执行比较删除并返回结果字典。"""
                result = adapter.delete_claim(request)
                if type(result) is not SecretCompareDeleteResult:
                    raise RuntimeError("Secret Port 返回非法 compare-delete 结果")
                return {
                    "deleted": result.deleted,
                    "replayed": result.replayed,
                    "stale": result.stale,
                }

            return _SecretOperationPlan(
                request,
                request.actor_id,
                delete_claim,
            )

    # 插件可写的实际日志等级：info/warning/error 直写；debug 走真实日志等级
    # （默认 LOG_LEVEL=INFO 下不可见，排障时 LOG_LEVEL=DEBUG 才落盘/入控制台），
    # 不再升级为 INFO 灌进生产日志；CRITICAL 会被宿主降为 ERROR，避免伪造告警级别
    _ALLOWED_LOG_LEVELS = {"info", "warning", "error", "debug"}

    @staticmethod
    def _safe_log_text(value) -> str:
        """将任意值安全转为日志文本，转换失败时返回占位符。"""
        try:
            return str(value)
        except Exception:
            return f"<unprintable {type(value).__name__}>"

    @classmethod
    def _safe_log_fields_suffix(cls, fields) -> str:
        """将结构化字段序列化为日志后缀文本，序列化失败时降级为安全文本。"""
        if not fields:
            return ""
        try:
            return f" {json.dumps(fields, ensure_ascii=False, default=cls._safe_log_text)}"
        except Exception:
            return f" {cls._safe_log_text(fields)}"

    def _log(self, level, message, fields):
        """按白名单等级输出插件日志。"""
        # 白名单外的级别统一降级为 debug（不可见），避免插件越权控制宿主日志等级
        if level not in self._ALLOWED_LOG_LEVELS:
            level = "debug"
        self._check_rate(f"log.{level}", max_calls=100, window_seconds=10.0)
        with trusted_internal_imports():
            from src.util.logger import Log
            safe_msg = self._safe_log_text(message)
            suffix = self._safe_log_fields_suffix(fields)
            bound = Log.bind(plugin_id=self._plugin.plugin_id)
            logger_methods = {
                "info": bound.info,
                "warning": bound.warning,
                "error": bound.error,
                "debug": bound.debug,
            }
            return logger_methods[level](f"[plugin:{self._plugin.plugin_id}] {safe_msg}{suffix}")

    def _log_debug(self, message, fields=None):
        """输出 debug 等级插件日志。"""
        # 插件调试输出走真实 debug 日志等级：默认 LOG_LEVEL=INFO 下不可见，
        # 排障时 LOG_LEVEL=DEBUG 才落盘/入控制台，不再升级为 info 灌进生产日志
        return self._log("debug", message, fields)

    def _log_info(self, message, fields=None):
        """输出 info 等级插件日志。"""
        return self._log("info", message, fields)

    def _log_warning(self, message, fields=None):
        """输出 warning 等级插件日志。"""
        return self._log("warning", message, fields)

    def _log_error(self, message, fields=None):
        """输出 error 等级插件日志。"""
        return self._log("error", message, fields)

    def _log_exception(self, message, fields=None):
        """输出带异常堆栈的 error 等级插件日志。"""
        self._check_rate("log.error", max_calls=100, window_seconds=10.0)
        with trusted_internal_imports():
            from src.util.logger import Log
            safe_msg = self._safe_log_text(message)
            suffix = self._safe_log_fields_suffix(fields)
            bound = Log.bind(plugin_id=self._plugin.plugin_id)
            return bound.opt(exception=True).error(f"[plugin:{self._plugin.plugin_id}] {safe_msg}{suffix}")

    # 订阅握手必须有超时，避免插件在事件总线上无期限阻塞
    _EVENT_SUBSCRIBE_TIMEOUT = 30.0

    def _events_subscribe(self, event_name, handler=None, **kwargs):
        """事件订阅带超时保护，防止插件长时间阻塞事件总线。"""
        self._check_rate("events.subscribe", max_calls=20, window_seconds=10.0)
        timeout = float(kwargs.get("timeout_seconds") or self._EVENT_SUBSCRIBE_TIMEOUT)
        if timeout > self._EVENT_SUBSCRIBE_TIMEOUT:
            timeout = self._EVENT_SUBSCRIBE_TIMEOUT
        # 事件订阅通过 BasePlugin 的 attach 机制处理，此处仅校验权限和超时
        BasePlugin._require_permission(self._plugin, "event.subscribe")
        return {"event": event_name, "timeout_seconds": timeout}

    def _events_unsubscribe(self, event_name):
        """清理通过同一能力创建的订阅。"""
        BasePlugin._require_permission(self._plugin, "event.subscribe")
        return {"event": str(event_name or ""), "unsubscribed": True}

    def _runners_resolve(self, kind):
        """解析一个已加载的 runner，不暴露宿主插件注册表。"""
        BasePlugin._require_permission(self._plugin, "plugin.api")
        normalized_kind = str(kind or "").strip()
        if normalized_kind not in {"docker", "venv"}:
            return None
        from src.apps.plugin.core.registry import PluginRegistry

        registry = PluginRegistry()
        for plugin_id, plugin in sorted(registry.get_all_plugins().items()):
            try:
                runner_kind = plugin.KIND
            except AttributeError:
                runner_kind = None
            if runner_kind is None:
                try:
                    service = plugin.sdk_service
                    runner_kind = service.KIND if service is not None else None
                except AttributeError:
                    runner_kind = None
            if runner_kind == normalized_kind and registry._is_enabled_plugin(str(plugin_id)):
                return str(plugin_id)
        return None

    def _command_execute_on_node(self, actor_context, node_uuid, shell, **kwargs):
        """在目标节点执行命令（无 actor 时回退为插件系统身份）。"""
        BasePlugin._require_permission(self._plugin, "command.execute")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import CommandPortAdapter
            from src.apps.plugin.ports.command import SystemActorContext

            # 无 actor 的后台调用（worker / 定时任务）不伪造用户身份，改用当前插件
            # 的系统执行身份，由宿主按可信 invocation 与后台能力裁决。
            actor_context = (
                SystemActorContext(plugin_id=str(self._plugin.plugin_id or ""))
                if actor_context is None
                else actor_context
            )
            plugin_caps = tuple(self.permissions)
            return CommandPortAdapter().execute_on_node(
                actor_context,
                node_uuid,
                shell,
                _plugin_id=self._plugin.plugin_id,
                _plugin_capabilities=plugin_caps,
                **kwargs,
            )

    def _command_get_command_handle(self, handle_id, owner_user_id=None, owner=None):
        """按句柄查询已派发命令的执行状态。"""
        BasePlugin._require_permission(self._plugin, "command.read")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import CommandPortAdapter

            return CommandPortAdapter().get_command_handle(
                handle_id,
                owner_user_id=owner_user_id,
                owner=owner,
            )

    def _command_read_command_output(
        self,
        handle_id,
        wait_seconds=2,
        max_bytes=65536,
        owner_user_id=None,
        owner=None,
    ):
        """读取命令句柄的输出（可等待与限长）。"""
        BasePlugin._require_permission(self._plugin, "command.read")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import CommandPortAdapter

            return CommandPortAdapter().read_command_output(
                handle_id,
                wait_seconds=wait_seconds,
                max_bytes=max_bytes,
                owner_user_id=owner_user_id,
                owner=owner,
            )

    def _command_stream_command_output(self, handle_id):
        """订阅命令句柄的输出流。"""
        BasePlugin._require_permission(self._plugin, "command.read")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import CommandPortAdapter

            return CommandPortAdapter().stream_command_output(handle_id)

    def _scheduler_list_jobs(self):
        """列出本插件注册的调度任务。"""
        BasePlugin._require_permission(self._plugin, "scheduler.read")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_scheduler_port_adapter

            return default_scheduler_port_adapter().list_jobs(self._plugin.plugin_id)

    def _scheduler_register_job(self, spec):
        """注册（或替换）本插件命名空间内的调度任务。"""
        BasePlugin._require_permission(self._plugin, "scheduler.manage")
        with trusted_internal_imports():
            from src.apps.plugin.ports.scheduler import SchedulerJobSpec
            from src.apps.plugin.core.port_adapters import default_scheduler_port_adapter

            if not isinstance(spec, SchedulerJobSpec) or spec.plugin_id != self._plugin.plugin_id:
                raise PermissionError("插件只能注册自身命名空间内的调度任务")
            return default_scheduler_port_adapter().register_job(spec, replace=True)

    def _scheduler_unregister_job(self, job_id):
        """注销本插件注册的调度任务。"""
        BasePlugin._require_permission(self._plugin, "scheduler.manage")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_scheduler_port_adapter

            return default_scheduler_port_adapter().unregister_job(self._plugin.plugin_id, job_id)

    def _groups_get(self, group_id):
        """获取节点组详情。"""
        return BasePlugin.get_group_detail(self._plugin, group_id)

    def _groups_list(self, **kwargs):
        """列出节点组。"""
        return BasePlugin.get_groups(self._plugin, **kwargs)

    def _groups_nodes(self, group_id):
        """列出节点组内的节点。"""
        return BasePlugin.get_group_nodes(self._plugin, group_id)

    def _artifacts_request_upload(self, actor_context, node_uuid, local_path, namespace_key, **kwargs):
        """申请制品上传。"""
        BasePlugin._require_permission(self._plugin, "artifact.upload")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import ArtifactUploadPortAdapter
            from src.apps.plugin.ports.artifact import ArtifactUploadRequest

            request = ArtifactUploadRequest(
                plugin_id=self._plugin.plugin_id,
                node_uuid=str(node_uuid),
                local_path=str(local_path),
                namespace_key=str(namespace_key),
                **kwargs,
            )
            return ArtifactUploadPortAdapter().request_upload(actor_context, request)

    def _artifacts_get_upload_status(self, request_id, requesting_user_id):
        """查询制品上传请求状态。"""
        BasePlugin._require_permission(self._plugin, "artifact.upload")
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import ArtifactUploadPortAdapter

            return ArtifactUploadPortAdapter().get_status(str(request_id), int(requesting_user_id))

    def _assert_owned_realtime_group(self, group_name: str) -> str:
        """校验实时组名属于当前插件命名空间，返回规范化组名。"""
        name = str(group_name or "").strip()
        allowed_prefixes = (
            f"plugin.{self._plugin.plugin_id}.",
            f"plugin_{self._plugin.plugin_id}_",
            f"plugin:{self._plugin.plugin_id}:",
        )
        if not name or not name.startswith(allowed_prefixes):
            raise PermissionError(f"插件 {self._plugin.plugin_id} 只能向自身命名空间广播实时事件: {name!r}")
        return name

    async def _realtime_send_group(self, group_name, event):
        """向本插件命名空间实时组广播事件（异步）。"""
        BasePlugin._require_permission(self._plugin, "plugin.realtime.publish")
        safe_group = self._assert_owned_realtime_group(group_name)
        with trusted_internal_imports():
            from src.apps.core.realtime.group_events import RealtimeGroupEvent, send_group_event

            await send_group_event(RealtimeGroupEvent(group=safe_group, payload=dict(event or {})))

    def _realtime_send_group_sync(self, group_name, event):
        """向本插件命名空间实时组广播事件（同步）。"""
        BasePlugin._require_permission(self._plugin, "plugin.realtime.publish")
        safe_group = self._assert_owned_realtime_group(group_name)
        with trusted_internal_imports():
            from src.apps.core.realtime.group_events import RealtimeGroupEvent, send_group_event_sync

            send_group_event_sync(RealtimeGroupEvent(group=safe_group, payload=dict(event or {})))

    def _screen_hook_register(self, hook_type, config):
        """注册数据大屏 Hook（中性端口：权限精确校验 + 注册表写入）。

        权限语义与 ``BasePlugin.register_screen_hook`` 保持一致：
        通用 ``screen.hook`` + 按类型的细粒度权限（transform_data /
        inject_panel / inject_stat 各自要求对应精确权限）。
        """
        BasePlugin._require_permission(self._plugin, "screen.hook")
        normalized_type = str(hook_type or "").strip()
        permission_map = {
            "transform_data": "screen.transform_data",
            "inject_panel": "screen.inject_panel",
            "inject_stat": "screen.inject_stat",
        }
        if normalized_type not in permission_map:
            raise ValueError(f"未知的大屏 Hook 类型: {normalized_type!r}")
        BasePlugin._require_permission(self._plugin, permission_map[normalized_type])
        with trusted_internal_imports():
            from src.apps.screen.hooks import ScreenHookRegistry

            ScreenHookRegistry().register_hook(
                self._plugin.plugin_id, normalized_type, config
            )
        return {"plugin_id": self._plugin.plugin_id, "hook_type": normalized_type}

    def _host_process_allowed_source_roots(self):
        """返回宿主托管进程允许的源码根目录（插件目录与数据目录）。"""
        from pathlib import Path

        roots: list[Path] = []
        raw_plugin_dir = str(self._plugin.plugin_dir or "").strip()
        if raw_plugin_dir:
            roots.append(Path(raw_plugin_dir).resolve())
        context = self._plugin.context
        if context is not None:
            raw_data_dir = str(context.get_plugin_data_dir() or "").strip()
            if raw_data_dir:
                roots.append(Path(raw_data_dir).resolve())
        if not roots:
            raise PermissionError("插件缺少有效的目录边界，禁止注册运行时包")
        return tuple(roots)

    @staticmethod
    def _coerce_host_process_name(payload: object, *, req_cls) -> str:
        """从请求对象或载荷中解析并校验 process_name。"""
        if isinstance(payload, req_cls):
            return payload.process_name
        if type(payload) is dict:
            unknown = set(payload.keys()) - {"process_name"}
            if unknown:
                raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
            value = payload.get("process_name")
            if type(value) is not str or not value.strip():
                raise ValueError("process_name 必须是非空字符串")
            return value.strip()
        if type(payload) is str and payload.strip():
            return payload.strip()
        raise ValueError("process_name 请求载荷非法")

    def _host_process_managed(self, action_or_request: object, payload: object = None):
        """统一入口：``ctx.call_capability("host.process.managed", request_or_action, ...)``。"""
        self._require_exact_plugin_permission("host.process.managed")
        with trusted_internal_imports():
            from src.plugin_sdk.host_process import (
                HostIpmiPowerRequest,
                HostLoopbackTcpExchangeRequest,
                HostManagedProcessExecRequest,
                HostManagedProcessListRequest,
                HostManagedProcessLogsRequest,
                HostManagedProcessRemoveRequest,
                HostManagedProcessRestartRequest,
                HostManagedProcessStartRequest,
                HostManagedProcessStatusRequest,
                HostManagedProcessStopRequest,
                HostRuntimePackageListRequest,
                HostRuntimePackageRegisterRequest,
                HostWolSendRequest,
            )

        if payload is None:
            if isinstance(action_or_request, HostRuntimePackageRegisterRequest):
                return self._host_process_register_runtime(action_or_request)
            if isinstance(action_or_request, HostRuntimePackageListRequest):
                return self._host_process_list_runtimes(action_or_request)
            if isinstance(action_or_request, HostManagedProcessStartRequest):
                return self._host_process_start(action_or_request)
            if isinstance(action_or_request, HostManagedProcessStopRequest):
                return self._host_process_stop(action_or_request)
            if isinstance(action_or_request, HostManagedProcessRestartRequest):
                return self._host_process_restart(action_or_request)
            if isinstance(action_or_request, HostManagedProcessStatusRequest):
                return self._host_process_status(action_or_request)
            if isinstance(action_or_request, HostManagedProcessListRequest):
                return self._host_process_list(action_or_request)
            if isinstance(action_or_request, HostManagedProcessLogsRequest):
                return self._host_process_logs(action_or_request)
            if isinstance(action_or_request, HostManagedProcessRemoveRequest):
                return self._host_process_remove(action_or_request)
            if isinstance(action_or_request, HostLoopbackTcpExchangeRequest):
                return self._host_process_loopback_tcp_exchange(action_or_request)
            if isinstance(action_or_request, HostManagedProcessExecRequest):
                return self._host_process_exec_once(action_or_request)
            if isinstance(action_or_request, HostWolSendRequest):
                return self._host_process_send_wol(action_or_request)
            if isinstance(action_or_request, HostIpmiPowerRequest):
                return self._host_process_ipmi_power(action_or_request)
            if type(action_or_request) is dict:
                data = dict(action_or_request)
                action = data.pop("action", None)
                return self._dispatch_host_process_action(action, data)
            raise ValueError("host.process.managed 请求载荷类型非法")

        if type(action_or_request) is not str:
            raise ValueError("host.process.managed action 必须是字符串")
        return self._dispatch_host_process_action(action_or_request, payload)

    def _dispatch_host_process_action(self, action: object, payload: object):
        """将字符串动作分发到对应的宿主托管进程处理器。"""
        action_name = str(action or "").strip()
        dispatch = {
            "register_runtime": self._host_process_register_runtime,
            "list_runtimes": self._host_process_list_runtimes,
            "start": self._host_process_start,
            "stop": self._host_process_stop,
            "restart": self._host_process_restart,
            "status": self._host_process_status,
            "list": self._host_process_list,
            "logs": self._host_process_logs,
            "remove": self._host_process_remove,
            "loopback_tcp_exchange": self._host_process_loopback_tcp_exchange,
            "exec_once": self._host_process_exec_once,
            "send_wol": self._host_process_send_wol,
            "ipmi_power": self._host_process_ipmi_power,
        }
        handler = dispatch.get(action_name)
        if handler is None:
            raise ValueError(f"未知的 host.process.managed 动作: {action!r}")
        return handler(payload)

    def _host_process_register_runtime(self, payload: object):
        """注册宿主托管运行时包（校验源码根目录后交由服务落盘）。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.register_runtime", max_calls=10, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.contracts import RegisterRuntimePackageSpec
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostRuntimePackageRegisterRequest

            if isinstance(payload, HostRuntimePackageRegisterRequest):
                req = payload
            elif type(payload) is dict:
                req = HostRuntimePackageRegisterRequest.from_mapping(payload)
            else:
                raise ValueError("register_runtime 请求载荷非法")

            spec = RegisterRuntimePackageSpec(
                plugin_id=self._plugin.plugin_id,
                name=req.name,
                version=req.version,
                arch=req.arch,
                archive_path=req.archive_path,
                manifest_path=req.manifest_path,
                expected_archive_sha256=req.expected_archive_sha256,
                manifest_data=req.manifest,
            )
            allowed_roots = self._host_process_allowed_source_roots()
        with host_runtime_context():
            return (
                HostProcessService()
                .register_runtime_package(spec, allowed_source_roots=allowed_roots)
                .to_dict()
            )

    def _host_process_list_runtimes(self, payload: object = None):
        """列出本插件已注册的宿主托管运行时包。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.list_runtimes", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostRuntimePackageListRequest

            if payload is None:
                req = HostRuntimePackageListRequest()
            elif isinstance(payload, HostRuntimePackageListRequest):
                req = payload
            elif type(payload) is dict:
                req = HostRuntimePackageListRequest.from_mapping(payload)
            else:
                raise ValueError("list_runtimes 请求载荷非法")
        with host_runtime_context():
            items = HostProcessService().list_runtime_packages(
                self._plugin.plugin_id,
                name=req.name,
            )
            return [item.to_dict() for item in items]

    def _host_process_start(self, payload: object):
        """启动宿主托管进程（含重启策略与退避配置）。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.start", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.contracts import StartManagedProcessSpec
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessStartRequest

            if isinstance(payload, HostManagedProcessStartRequest):
                req = payload
            elif type(payload) is dict:
                req = HostManagedProcessStartRequest.from_mapping(payload)
            else:
                raise ValueError("start 请求载荷非法")

            spec = StartManagedProcessSpec(
                plugin_id=self._plugin.plugin_id,
                process_name=req.process_name,
                runtime_name=req.runtime_name,
                runtime_version=req.runtime_version,
                runtime_arch=req.runtime_arch,
                executable=req.executable,
                args=req.args,
                env=req.env,
                env_whitelist=req.env_whitelist,
                working_subdir=req.working_subdir,
                run_as_user=req.run_as_user,
                restart_policy=req.restart_policy,
                max_restarts=req.max_restarts,
                backoff_initial_seconds=req.backoff_initial_seconds,
                backoff_max_seconds=req.backoff_max_seconds,
                stop_timeout_seconds=req.stop_timeout_seconds,
                reset_backoff=req.reset_backoff,
            )
        with host_runtime_context():
            return HostProcessService().start_process(spec).to_dict()

    def _host_process_stop(self, payload: object):
        """停止宿主托管进程。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.stop", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessStopRequest

            process_name = self._coerce_host_process_name(
                payload,
                req_cls=HostManagedProcessStopRequest,
            )
        with host_runtime_context():
            return HostProcessService().stop_process(
                self._plugin.plugin_id,
                process_name,
            ).to_dict()

    def _host_process_restart(self, payload: object):
        """重启宿主托管进程。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.restart", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessRestartRequest

            process_name = self._coerce_host_process_name(
                payload,
                req_cls=HostManagedProcessRestartRequest,
            )
        with host_runtime_context():
            return HostProcessService().restart_process(
                self._plugin.plugin_id,
                process_name,
            ).to_dict()

    def _host_process_status(self, payload: object):
        """查询宿主托管进程运行状态。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.status", max_calls=120, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessStatusRequest

            process_name = self._coerce_host_process_name(
                payload,
                req_cls=HostManagedProcessStatusRequest,
            )
        with host_runtime_context():
            return HostProcessService().get_process_status(
                self._plugin.plugin_id,
                process_name,
            ).to_dict()

    def _host_process_list(self, payload: object = None):
        """列出本插件的宿主托管进程。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.list", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessListRequest

            if payload is None:
                req = HostManagedProcessListRequest()
            elif isinstance(payload, HostManagedProcessListRequest):
                req = payload
            elif type(payload) is dict:
                req = HostManagedProcessListRequest.from_mapping(payload)
            else:
                raise ValueError("list 请求载荷非法")
        with host_runtime_context():
            items = HostProcessService().list_processes(
                self._plugin.plugin_id,
                runtime_name=req.runtime_name,
            )
            return [item.to_dict() for item in items]

    def _host_process_logs(self, payload: object):
        """读取宿主托管进程日志（支持流式与尾行截断）。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.logs", max_calls=60, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessLogsRequest

            if isinstance(payload, HostManagedProcessLogsRequest):
                req = payload
            elif type(payload) is dict:
                req = HostManagedProcessLogsRequest.from_mapping(payload)
            else:
                raise ValueError("logs 请求载荷非法")
        with host_runtime_context():
            return (
                HostProcessService()
                .read_process_logs(
                    self._plugin.plugin_id,
                    req.process_name,
                    stream=req.stream,
                    tail_lines=req.tail_lines,
                )
                .to_dict()
            )

    def _host_process_remove(self, payload: object):
        """移除宿主托管进程及其记录。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.remove", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessRemoveRequest

            process_name = self._coerce_host_process_name(
                payload,
                req_cls=HostManagedProcessRemoveRequest,
            )
        with host_runtime_context():
            return HostProcessService().remove_process(
                self._plugin.plugin_id,
                process_name,
            )

    def _host_process_loopback_tcp_exchange(self, payload: object):
        """通过本机回环 TCP 端口执行一次交互式命令交换。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.loopback_tcp_exchange", max_calls=120, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.contracts import HostLoopbackTcpExchangeSpec
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostLoopbackTcpExchangeRequest

            if isinstance(payload, HostLoopbackTcpExchangeRequest):
                req = payload
            elif type(payload) is dict:
                req = HostLoopbackTcpExchangeRequest.from_mapping(payload)
            else:
                raise ValueError("loopback_tcp_exchange 请求载荷非法")

            spec = HostLoopbackTcpExchangeSpec(
                plugin_id=self._plugin.plugin_id,
                port=req.port,
                commands=req.commands,
                block_start_prefix=req.block_start_prefix,
                block_end_prefix=req.block_end_prefix,
                timeout_seconds=req.timeout_seconds,
                max_lines=req.max_lines,
                max_line_bytes=req.max_line_bytes,
            )
        with host_runtime_context():
            return HostProcessService().loopback_tcp_exchange(spec).to_dict()

    def _host_process_exec_once(self, payload: object):
        """在宿主托管运行时内执行一次性命令。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._check_rate("host.process.managed.exec_once", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.contracts import HostManagedProcessExecSpec
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostManagedProcessExecRequest

            if isinstance(payload, HostManagedProcessExecRequest):
                req = payload
            elif type(payload) is dict:
                req = HostManagedProcessExecRequest.from_mapping(payload)
            else:
                raise ValueError("exec_once 请求载荷非法")

            spec = HostManagedProcessExecSpec(
                plugin_id=self._plugin.plugin_id,
                runtime_name=req.runtime_name,
                runtime_version=req.runtime_version,
                runtime_arch=req.runtime_arch,
                executable=req.executable,
                args=req.args,
                env=req.env,
                env_whitelist=req.env_whitelist,
                working_subdir=req.working_subdir,
                timeout_seconds=req.timeout_seconds,
                max_output_bytes=req.max_output_bytes,
            )
        with host_runtime_context():
            return HostProcessService().exec_once(spec).to_dict()

    def _require_background_host_execution(self):
        """要求当前调用为本插件独立 worker 的后台调用，否则拒绝。"""
        from src.apps.plugin.core.invocation import get_current_invocation
        invocation = get_current_invocation()
        if invocation is None or invocation.capability != "plugin.worker" or invocation.caller_plugin_id != self._plugin.plugin_id or invocation.target_plugin_id != self._plugin.plugin_id or invocation.actor_user_id is not None:
            raise PluginPermissionError("宿主电源操作仅允许本插件独立 worker 执行")

    def _host_process_send_wol(self, payload: object):
        """发送 Wake-on-LAN 魔术包（仅限后台 worker 调用）。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._require_background_host_execution()
        self._check_rate("host.process.managed.send_wol", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.contracts import HostWolSendSpec
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostWolSendRequest

            if isinstance(payload, HostWolSendRequest):
                req = payload
            elif type(payload) is dict:
                req = HostWolSendRequest.from_mapping(payload)
            else:
                raise ValueError("send_wol 请求载荷非法")

            spec = HostWolSendSpec(
                plugin_id=self._plugin.plugin_id,
                mac_address=req.mac_address,
                broadcast_address=req.broadcast_address,
                port=req.port,
                interface_ip=req.interface_ip,
            )
        with host_runtime_context():
            return HostProcessService().send_wol(spec)

    def _host_process_ipmi_power(self, payload: object):
        """执行 IPMI 电源操作（仅限后台 worker，且 BMC 需在已授权网络出口内）。"""
        self._require_exact_plugin_permission("host.process.managed")
        self._require_background_host_execution()
        self._require_exact_plugin_permission("network.access")
        self._check_rate("host.process.managed.ipmi_power", max_calls=30, window_seconds=10.0)
        with trusted_internal_imports():
            from src.apps.core.host_process.contracts import HostIpmiPowerSpec
            from src.apps.core.host_process.services import HostProcessService
            from src.plugin_sdk.host_process import HostIpmiPowerRequest

            if isinstance(payload, HostIpmiPowerRequest):
                req = payload
            elif type(payload) is dict:
                req = HostIpmiPowerRequest.from_mapping(payload)
            else:
                raise ValueError("ipmi_power 请求载荷非法")

            import fnmatch
            from src.apps.plugin.core.network_policy import policy_from_egress
            definition = self._plugin.context.capability_set.get_network_egress(req.egress) or self._egress.get(req.egress)
            if definition is None:
                raise PluginPermissionError("IPMI 未声明网络出口")
            policy = policy_from_egress(definition)
            if not policy.hosts or not any(fnmatch.fnmatchcase(req.bmc_host.lower(), host) for host in policy.hosts) or req.port not in policy.ports:
                raise PluginPermissionError("BMC 不在已授权网络出口范围")

            spec = HostIpmiPowerSpec(
                plugin_id=self._plugin.plugin_id,
                bmc_host=req.bmc_host,
                username=req.username,
                password=req.password,
                action=req.action,
                port=req.port,
                timeout_seconds=req.timeout_seconds,
                allow_private_network=policy.allow_private_network,
            )
        with host_runtime_context():
            return HostProcessService().ipmi_power(spec)

    # ------------------------------------------------------------------
    # 宿主托管 SFTPGo：为插件对象前缀签发短期上传凭据。
    # ------------------------------------------------------------------

    def _host_sftp_upload(self, action_or_request: object, payload: object = None):
        """兼容 ``host.sftp.upload`` 泛化调用的动作分发。"""
        if type(action_or_request) is str:
            action = action_or_request
            if action == "issue":
                return self._host_sftp_issue_upload(payload)
            if action == "revoke":
                return self._host_sftp_revoke_upload(payload)
            if action == "status":
                return self._host_sftp_upload_status(payload)
            raise ValueError(f"未知的 host.sftp.upload 动作: {action!r}")
        from src.plugin_sdk.sftp import SftpUploadIssueRequest
        if isinstance(action_or_request, SftpUploadIssueRequest):
            return self._host_sftp_issue_upload(action_or_request)
        raise ValueError("host.sftp.upload 请求载荷非法")

    def _host_sftp_issue_upload(self, payload: object):
        """签发绑定插件对象前缀、最终用户与业务作用域的临时 SFTP 凭据。"""
        self._require_exact_plugin_permission("host.sftp.upload")
        self._check_rate("host.sftp.upload.issue", max_calls=10, window_seconds=60.0)
        from src.plugin_sdk.runtime import get_actor_user_id
        from src.plugin_sdk.sftp import SftpUploadIssueRequest

        if isinstance(payload, SftpUploadIssueRequest):
            req = payload
        elif type(payload) is dict:
            req = SftpUploadIssueRequest.from_mapping(payload)
        else:
            raise ValueError("issue 请求载荷非法")
        actor_user_id = get_actor_user_id(default=None)
        if type(actor_user_id) is not int or actor_user_id <= 0:
            raise PluginPermissionError("SFTP 凭据必须绑定最终用户身份")

        with trusted_internal_imports():
            from src.apps.plugin.core.sftp_gateway import credentials
            from src.apps.plugin.core.sftp_gateway.config import (
                resolve_public_host,
                sftpgo_settings,
            )
            from src.apps.plugin.core.sftp_gateway.supervisor import status_snapshot

            snapshot = status_snapshot()
            if not bool(snapshot.get("available")):
                reason = str(snapshot.get("reason") or "unavailable")
                raise PluginUnavailableError(f"SFTP 上传暂不可用（{reason}）")
            settings_snapshot = sftpgo_settings()
            remaining = self._object_storage_port().remaining_bucket_bytes(self._plugin.plugin_id)
            if remaining is not None and remaining <= 0:
                raise PluginQuotaError("插件存储配额不足")
            issued = credentials.issue_credential(
                plugin_id=self._plugin.plugin_id,
                actor_user_id=actor_user_id,
                prefix=req.prefix,
                scope=dict(req.frozen_scope()),
                ttl_seconds=req.ttl_seconds or None,
                max_total_bytes=req.max_total_bytes,
                max_files=req.max_files or int(settings_snapshot.get("MAX_FILES") or 0),
                bucket_remaining_bytes=0 if remaining is None else remaining,
            )
            public_host = resolve_public_host(
                req.public_host,
                configured=str(settings_snapshot.get("PUBLIC_HOST") or ""),
            )
            public_port = int(
                settings_snapshot.get("PUBLIC_PORT")
                or settings_snapshot.get("SFTP_PORT")
                or 2022
            )
            expires_in_seconds = max(0, issued.record.expires_at - int(time.time()))
            self._audit_sftp_credential(
                action_id="plugin.sftp.credential_issue",
                actor_user_id=actor_user_id,
                payload={
                    "caller_plugin_id": self._plugin.plugin_id,
                    "final_user_id": actor_user_id,
                    "username": issued.record.username,
                    "prefix": issued.record.storage_prefix,
                    "scope": dict(issued.record.scope),
                    "expires_at": issued.record.expires_at,
                    "quota_size": issued.record.quota_size,
                    "quota_files": issued.record.quota_files,
                },
                content=(
                    f"plugin={self._plugin.plugin_id} username={issued.record.username} "
                    f"prefix={issued.record.storage_prefix} expires_at={issued.record.expires_at}"
                ),
            )
            return {
                "host": public_host,
                "port": public_port,
                "username": issued.record.username,
                "password": issued.password,
                "expires_at": issued.record.expires_at,
                "expires_in_seconds": expires_in_seconds,
                "storage_prefix": issued.record.storage_prefix,
                "relative_prefix": issued.record.relative_prefix,
                "quota_size": issued.record.quota_size,
                "quota_files": issued.record.quota_files,
            }

    def _host_sftp_revoke_upload(self, payload: object):
        """按插件对象前缀吊销当前活跃的临时 SFTP 凭据。"""
        self._require_exact_plugin_permission("host.sftp.upload")
        self._check_rate("host.sftp.upload.revoke", max_calls=30, window_seconds=10.0)
        from src.plugin_sdk.sftp import SftpUploadRevokeRequest

        if isinstance(payload, SftpUploadRevokeRequest):
            req = payload
        elif type(payload) is dict:
            req = SftpUploadRevokeRequest.from_mapping(payload)
        else:
            raise ValueError("revoke 请求载荷非法")
        with trusted_internal_imports():
            from src.apps.plugin.core.sftp_gateway import credentials

            relative_prefix, storage_prefix = credentials.normalize_plugin_prefix(
                self._plugin.plugin_id,
                req.prefix,
            )
            revoked_username = credentials.revoke_by_prefix(storage_prefix)
            from src.plugin_sdk.runtime import get_actor_user_id

            self._audit_sftp_credential(
                action_id="plugin.sftp.credential_revoke",
                actor_user_id=get_actor_user_id(default=None),
                payload={
                    "caller_plugin_id": self._plugin.plugin_id,
                    "prefix": storage_prefix,
                    "username": revoked_username,
                    "revoked": bool(revoked_username),
                },
                content=(
                    f"plugin={self._plugin.plugin_id} prefix={storage_prefix} "
                    f"username={revoked_username or '-'}"
                ),
            )
            return {
                "relative_prefix": relative_prefix,
                "storage_prefix": storage_prefix,
                "revoked": bool(revoked_username),
                "username": revoked_username,
            }

    def _host_sftp_upload_status(self, payload: object):
        """返回 SFTP 能力可用性、对外端口与原因码。"""
        self._require_exact_plugin_permission("host.sftp.upload")
        self._check_rate("host.sftp.upload.status", max_calls=60, window_seconds=10.0)
        from src.plugin_sdk.sftp import SftpUploadStatusRequest

        if payload is None:
            req = SftpUploadStatusRequest()
        elif isinstance(payload, SftpUploadStatusRequest):
            req = payload
        elif type(payload) is dict:
            req = SftpUploadStatusRequest.from_mapping(payload)
        else:
            raise ValueError("status 请求载荷非法")
        with trusted_internal_imports():
            from src.apps.plugin.core.sftp_gateway.config import (
                resolve_public_host,
                sftpgo_settings,
            )
            from src.apps.plugin.core.sftp_gateway.supervisor import status_snapshot

            snapshot = status_snapshot()
            settings_snapshot = sftpgo_settings()
            snapshot["host"] = resolve_public_host(
                req.public_host,
                configured=str(settings_snapshot.get("PUBLIC_HOST") or ""),
            )
            return snapshot

    # ------------------------------------------------------------------
    # 宿主 Git 推送数据面：为插件签发短期 Grant。
    # ------------------------------------------------------------------

    def _host_git_push(self, action_or_request: object, payload: object = None):
        """兼容 ``host.git.push`` 泛化调用的动作分发。"""
        if type(action_or_request) is str:
            action = action_or_request
            if action == "issue":
                return self._host_git_push_issue(payload)
            if action == "status":
                return self._host_git_push_status(payload)
            raise ValueError(f"未知的 host.git.push 动作: {action!r}")
        from src.plugin_sdk.git_push import GitPushIssueRequest

        if isinstance(action_or_request, GitPushIssueRequest):
            return self._host_git_push_issue(action_or_request)
        raise ValueError("host.git.push 请求载荷非法")

    def _host_git_push_issue(self, payload: object):
        """签发绑定插件对象 key、最终用户与仓库路径的短期推送 Token。"""
        self._require_exact_plugin_permission("host.git.push")
        self._check_rate("host.git.push.issue", max_calls=10, window_seconds=60.0)
        from src.plugin_sdk.git_push import GitPushIssueRequest
        from src.plugin_sdk.runtime import get_actor_user_id

        if isinstance(payload, GitPushIssueRequest):
            req = payload
        elif type(payload) is dict:
            req = GitPushIssueRequest.from_mapping(payload)
        else:
            raise PluginValidationError("issue 请求载荷非法")
        actor_user_id = get_actor_user_id(default=None)
        if type(actor_user_id) is not int or actor_user_id <= 0:
            raise PluginPermissionError("Git 推送 Grant 必须绑定最终用户身份")

        with trusted_internal_imports():
            from src.apps.plugin.core.git_push_gateway.config import DEFAULT_MAX_BUNDLE_BYTES
            from src.apps.plugin.core.git_push_gateway.grants import (
                IssueGrantRequest,
                issue_grant,
                revoke_grant,
            )
            from src.apps.plugin.core.port_adapters import StoragePortAdapter
            from src.apps.s3_storage.state import is_s3_configured

            if not is_s3_configured():
                raise PluginUnavailableError("Git 直推需要 S3 对象存储（当前为本地存储模式）")
            storage_port = self._object_storage_port()
            remaining = storage_port.remaining_bucket_bytes(self._plugin.plugin_id)
            if remaining is not None and remaining <= 0:
                raise PluginQuotaError("插件存储配额不足")
            try:
                storage_key = StoragePortAdapter._normalize_object_key(
                    self._plugin.plugin_id,
                    req.object_key,
                )
                requested = int(req.max_bytes) if req.max_bytes > 0 else DEFAULT_MAX_BUNDLE_BYTES
                max_bytes = requested if remaining is None else min(requested, remaining)
                if max_bytes <= 0:
                    raise PluginQuotaError("插件存储配额不足")
                issued = issue_grant(
                    IssueGrantRequest(
                        plugin_id=self._plugin.plugin_id,
                        actor_user_id=actor_user_id,
                        namespace=req.namespace,
                        resource_id=req.resource_id,
                        repo=req.repo,
                        relative_object_key=req.object_key,
                        storage_object_key=storage_key,
                        max_bytes=max_bytes,
                        scope=req.frozen_scope(),
                    ),
                    ttl_seconds=req.ttl_seconds or None,
                )
            except (ValueError, PermissionError) as exc:
                raise PluginValidationError(str(exc)) from exc
            try:
                self._audit_git_push_credential(
                    action_id="plugin.git.push.credential_issue",
                    actor_user_id=actor_user_id,
                    payload={
                        "caller_plugin_id": self._plugin.plugin_id,
                        "final_user_id": actor_user_id,
                        "grant_id": issued.grant.grant_id,
                        "namespace": issued.grant.namespace,
                        "resource_id": issued.grant.resource_id,
                        "repo": issued.grant.repo,
                        "object_key": issued.grant.relative_object_key,
                        "scope": dict(issued.grant.scope),
                        "max_bytes": issued.grant.max_bytes,
                        "expires_at": issued.grant.expires_at,
                    },
                    content=(
                        f"plugin={self._plugin.plugin_id} grant={issued.grant.grant_id} "
                        f"repo={issued.grant.namespace}/{issued.grant.resource_id}/{issued.grant.repo} "
                        f"object={issued.grant.relative_object_key} expires_at={issued.grant.expires_at}"
                    ),
                )
            except Exception:
                revoke_grant(issued.grant)
                raise

            return {
                "path": f"/git/{req.namespace}/{req.resource_id}/{req.repo}.git",
                "token": issued.token,
                "grant_id": issued.grant.grant_id,
                "expires_at": issued.grant.expires_at,
                "expires_in_seconds": max(0, issued.grant.expires_at - int(time.time())),
                "max_bytes": issued.grant.max_bytes,
            }

    def _host_git_push_status(self, payload: object):
        """查询某仓库的推送状态与成功回执。"""
        self._require_exact_plugin_permission("host.git.push")
        self._check_rate("host.git.push.status", max_calls=120, window_seconds=60.0)
        from src.plugin_sdk.git_push import GitPushStatusRequest
        from src.plugin_sdk.runtime import get_actor_user_id

        if isinstance(payload, GitPushStatusRequest):
            req = payload
        elif type(payload) is dict:
            req = GitPushStatusRequest.from_mapping(payload)
        else:
            raise PluginValidationError("status 请求载荷非法")
        actor_user_id = get_actor_user_id(default=None)
        if type(actor_user_id) is not int or actor_user_id <= 0:
            raise PluginPermissionError("Git 推送状态必须绑定最终用户身份")
        with trusted_internal_imports():
            from src.apps.plugin.core.git_push_gateway import grants

            try:
                return grants.get_status(
                    self._plugin.plugin_id,
                    actor_user_id,
                    req.namespace,
                    req.resource_id,
                    req.repo,
                )
            except Exception as exc:
                raise PluginUnavailableError("Git 推送状态暂不可用") from exc

    def _require_gateway_route_capability(self) -> None:
        """要求当前沙箱插件显式持有 ``gateway.route.dynamic`` 与 ``gateway.service.declare`` 权限。"""
        self._require_exact_plugin_permission("gateway.service.declare")
        self._require_exact_plugin_permission("gateway.route.dynamic")

    @staticmethod
    def _parse_gateway_strict_dict(payload: object, expected_keys: frozenset[str], op_name: str) -> dict[str, object]:
        """校验网关 SDK 载荷为封闭字段字典，拒绝调用方注入 plugin_id、host 或未知键。"""
        if type(payload) is not dict:
            raise PluginValidationError(f"{op_name} 请求载荷必须是字典")
        actual_keys = frozenset(payload.keys())
        unknown = actual_keys - expected_keys
        if unknown:
            raise PluginValidationError(
                f"{op_name} 包含越界或未知字段: {', '.join(sorted(str(k) for k in unknown))}"
            )
        missing = expected_keys - actual_keys
        if missing:
            raise PluginValidationError(
                f"{op_name} 缺少必填字段: {', '.join(sorted(str(k) for k in missing))}"
            )
        return payload

    @staticmethod
    def _parse_gateway_target(raw_target: object):
        """把封闭字典载荷反序列化为 ``ManagedTarget`` 或 ``GrantedTarget``。"""
        from src.plugin_sdk.gateway import GrantedTarget, ManagedTarget

        if isinstance(raw_target, (ManagedTarget, GrantedTarget)):
            return raw_target
        if type(raw_target) is not dict:
            raise PluginValidationError("target 必须是封闭字典或目标 DTO")
        kind = raw_target.get("kind")
        if kind == "managed":
            expected = frozenset({"kind", "runtime_ref", "port_name"})
            if frozenset(raw_target.keys()) != expected:
                raise PluginValidationError("ManagedTarget 包含未知或缺失字段")
            return ManagedTarget(
                runtime_ref=raw_target["runtime_ref"],
                port_name=raw_target["port_name"],
            )
        if kind == "grant":
            allowed = frozenset({"kind", "host", "port", "node_ref"})
            if not frozenset(raw_target.keys()).issubset(allowed) or not {"kind", "host", "port"}.issubset(raw_target.keys()):
                raise PluginValidationError("GrantedTarget 包含未知或缺失字段")
            return GrantedTarget(
                host=raw_target["host"],
                port=raw_target["port"],
                node_ref=raw_target.get("node_ref"),
            )
        raise PluginValidationError(f"未知 target.kind: {kind!r}")

    def _audit_gateway_sdk_action(
        self,
        *,
        action_id: str,
        actor_user_id: int | None,
        payload: dict[str, object],
        content: str,
    ) -> None:
        """记录插件网关 SDK 操作审计（不写入票据或凭据明文）。"""
        with trusted_internal_imports():
            from src.apps.plugin.services.gateway.repository import write_gateway_audit

            try:
                write_gateway_audit(
                    action_id=action_id,
                    actor=actor_user_id if (type(actor_user_id) is int and actor_user_id > 0) else None,
                    content=content,
                    payload=payload,
                )
            except Exception:
                pass

    def _gateway_resolve_endpoint(self, payload: object):
        """解析受管或管理员批准的上游端点引用。"""
        self._require_gateway_route_capability()
        self._check_rate("gateway.routes.resolve_endpoint", max_calls=120, window_seconds=60.0)
        data = self._parse_gateway_strict_dict(
            payload,
            frozenset({"service", "resource_id", "binding", "target", "idempotency_key"}),
            "gateway.routes.resolve_endpoint",
        )
        target = self._parse_gateway_target(data["target"])
        from src.plugin_sdk.runtime import get_actor_user_id

        actor_id = get_actor_user_id(default=None)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_gateway_port_adapter
            from src.apps.plugin.ports.gateway import GatewayResolveEndpointCommand

            cmd = GatewayResolveEndpointCommand(
                plugin_id=self._plugin.plugin_id,
                service=str(data["service"]),
                resource_id=str(data["resource_id"]),
                binding=str(data["binding"]),
                target=target,
                idempotency_key=str(data["idempotency_key"]),
                actor_user_id=actor_id if type(actor_id) is int else None,
            )
            try:
                result = default_gateway_port_adapter().resolve_endpoint(cmd)
            except Exception as exc:
                self._audit_gateway_sdk_action(
                    action_id="plugin.gateway.endpoint_resolve",
                    actor_user_id=actor_id if type(actor_id) is int else None,
                    payload={
                        "plugin_id": self._plugin.plugin_id,
                        "service": cmd.service,
                        "resource_id": cmd.resource_id,
                        "binding": cmd.binding,
                        "ok": False,
                        "error_type": type(exc).__name__,
                    },
                    content=f"插件 {self._plugin.plugin_id} 解析网关端点失败: {cmd.service}/{cmd.resource_id}",
                )
                raise
            self._audit_gateway_sdk_action(
                action_id="plugin.gateway.endpoint_resolve",
                actor_user_id=actor_id if type(actor_id) is int else None,
                payload={
                    "plugin_id": self._plugin.plugin_id,
                    "service": cmd.service,
                    "resource_id": cmd.resource_id,
                    "binding": cmd.binding,
                    "endpoint_id": result.id,
                    "generation": result.generation,
                    "status": result.status,
                    "ok": True,
                },
                content=f"插件 {self._plugin.plugin_id} 解析网关端点: {cmd.service}/{cmd.resource_id}",
            )
            return result

    def _gateway_register(self, payload: object):
        """注册动态网关路由实例（调用方插件身份由宿主上下文强制绑定）。"""
        self._require_gateway_route_capability()
        self._check_rate("gateway.routes.register", max_calls=120, window_seconds=60.0)
        data = self._parse_gateway_strict_dict(
            payload,
            frozenset({"service", "resource_id", "endpoint_ref", "ttl_seconds", "idempotency_key"}),
            "gateway.routes.register",
        )
        ttl_val = data["ttl_seconds"]
        if type(ttl_val) is not int or isinstance(ttl_val, bool) or ttl_val < 1:
            raise PluginValidationError("ttl_seconds 必须是正整数")
        from src.plugin_sdk.runtime import get_actor_user_id

        actor_id = get_actor_user_id(default=None)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_gateway_port_adapter
            from src.apps.plugin.ports.gateway import GatewayRegisterRouteCommand

            cmd = GatewayRegisterRouteCommand(
                plugin_id=self._plugin.plugin_id,
                service=str(data["service"]),
                resource_id=str(data["resource_id"]),
                endpoint_id=str(data["endpoint_ref"]),
                ttl_seconds=ttl_val,
                idempotency_key=str(data["idempotency_key"]),
                actor_user_id=actor_id if type(actor_id) is int else None,
            )
            try:
                route = default_gateway_port_adapter().register(cmd)
            except Exception as exc:
                self._audit_gateway_sdk_action(
                    action_id="plugin.gateway.route_register",
                    actor_user_id=actor_id if type(actor_id) is int else None,
                    payload={
                        "plugin_id": self._plugin.plugin_id,
                        "service": cmd.service,
                        "resource_id": cmd.resource_id,
                        "ok": False,
                        "error_type": type(exc).__name__,
                    },
                    content=f"插件 {self._plugin.plugin_id} 注册网关路由失败: {cmd.service}/{cmd.resource_id}",
                )
                raise
            self._audit_gateway_sdk_action(
                action_id="plugin.gateway.route_register",
                actor_user_id=actor_id if type(actor_id) is int else None,
                payload={
                    "plugin_id": self._plugin.plugin_id,
                    "service": cmd.service,
                    "resource_id": cmd.resource_id,
                    "route_id": route.id,
                    "version": route.version,
                    "revision": route.revision,
                    "ok": True,
                },
                content=f"插件 {self._plugin.plugin_id} 注册网关路由: {route.id} v{route.version}",
            )
            return route

    def _gateway_update(self, payload: object):
        """按期望版本替换路由端点并换发租约。"""
        self._require_gateway_route_capability()
        self._check_rate("gateway.routes.update", max_calls=120, window_seconds=60.0)
        data = self._parse_gateway_strict_dict(
            payload,
            frozenset({"route_id", "expected_version", "endpoint_ref", "idempotency_key"}),
            "gateway.routes.update",
        )
        ver = data["expected_version"]
        if type(ver) is not int or isinstance(ver, bool) or ver < 1:
            raise PluginValidationError("expected_version 必须是正整数")
        from src.plugin_sdk.runtime import get_actor_user_id

        actor_id = get_actor_user_id(default=None)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_gateway_port_adapter
            from src.apps.plugin.ports.gateway import GatewayUpdateRouteCommand

            cmd = GatewayUpdateRouteCommand(
                plugin_id=self._plugin.plugin_id,
                route_id=str(data["route_id"]),
                expected_version=ver,
                endpoint_id=str(data["endpoint_ref"]),
                idempotency_key=str(data["idempotency_key"]),
                actor_user_id=actor_id if type(actor_id) is int else None,
            )
            route = default_gateway_port_adapter().update(cmd)
            self._audit_gateway_sdk_action(
                action_id="plugin.gateway.route_update",
                actor_user_id=actor_id if type(actor_id) is int else None,
                payload={
                    "plugin_id": self._plugin.plugin_id,
                    "route_id": route.id,
                    "version": route.version,
                    "revision": route.revision,
                    "ok": True,
                },
                content=f"插件 {self._plugin.plugin_id} 更新网关路由端点: {route.id} -> v{route.version}",
            )
            return route

    def _gateway_renew(self, payload: object):
        """按期望版本与租约 ID 延长路由有效期。"""
        self._require_gateway_route_capability()
        self._check_rate("gateway.routes.renew", max_calls=600, window_seconds=60.0)
        data = self._parse_gateway_strict_dict(
            payload,
            frozenset({"route_id", "expected_version", "lease_id", "ttl_seconds", "idempotency_key"}),
            "gateway.routes.renew",
        )
        ver = data["expected_version"]
        ttl_val = data["ttl_seconds"]
        if type(ver) is not int or isinstance(ver, bool) or ver < 1:
            raise PluginValidationError("expected_version 必须是正整数")
        if type(ttl_val) is not int or isinstance(ttl_val, bool) or ttl_val < 1:
            raise PluginValidationError("ttl_seconds 必须是正整数")
        from src.plugin_sdk.runtime import get_actor_user_id

        actor_id = get_actor_user_id(default=None)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_gateway_port_adapter
            from src.apps.plugin.ports.gateway import GatewayRenewRouteCommand

            cmd = GatewayRenewRouteCommand(
                plugin_id=self._plugin.plugin_id,
                route_id=str(data["route_id"]),
                expected_version=ver,
                lease_id=str(data["lease_id"]),
                ttl_seconds=ttl_val,
                idempotency_key=str(data["idempotency_key"]),
                actor_user_id=actor_id if type(actor_id) is int else None,
            )
            return default_gateway_port_adapter().renew(cmd)

    def _gateway_revoke(self, payload: object):
        """按期望版本撤销动态路由实例。"""
        self._require_gateway_route_capability()
        self._check_rate("gateway.routes.revoke", max_calls=240, window_seconds=60.0)
        data = self._parse_gateway_strict_dict(
            payload,
            frozenset({"route_id", "expected_version", "idempotency_key"}),
            "gateway.routes.revoke",
        )
        ver = data["expected_version"]
        if type(ver) is not int or isinstance(ver, bool) or ver < 1:
            raise PluginValidationError("expected_version 必须是正整数")
        from src.plugin_sdk.runtime import get_actor_user_id

        actor_id = get_actor_user_id(default=None)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_gateway_port_adapter
            from src.apps.plugin.ports.gateway import GatewayRevokeRouteCommand

            cmd = GatewayRevokeRouteCommand(
                plugin_id=self._plugin.plugin_id,
                route_id=str(data["route_id"]),
                expected_version=ver,
                idempotency_key=str(data["idempotency_key"]),
                actor_user_id=actor_id if type(actor_id) is int else None,
            )
            route = default_gateway_port_adapter().revoke(cmd)
            self._audit_gateway_sdk_action(
                action_id="plugin.gateway.route_revoke",
                actor_user_id=actor_id if type(actor_id) is int else None,
                payload={
                    "plugin_id": self._plugin.plugin_id,
                    "route_id": route.id,
                    "version": route.version,
                    "revision": route.revision,
                    "ok": True,
                },
                content=f"插件 {self._plugin.plugin_id} 撤销网关路由: {route.id} v{route.version}",
            )
            return route

    def _gateway_get_status(self, payload: object):
        """查询本插件动态或静态路由状态与副本确认水位。"""
        self._require_exact_plugin_permission("gateway.service.declare")
        self._check_rate("gateway.routes.get_status", max_calls=600, window_seconds=60.0)
        data = self._parse_gateway_strict_dict(
            payload,
            frozenset({"route_id"}),
            "gateway.routes.get_status",
        )
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_gateway_port_adapter
            from src.apps.plugin.ports.gateway import GatewayGetRouteStatusQuery

            return default_gateway_port_adapter().get_status(
                GatewayGetRouteStatusQuery(
                    plugin_id=self._plugin.plugin_id,
                    route_id=str(data["route_id"]),
                )
            )

    def _gateway_revoke_access(self, payload: object):
        """撤销指定主体对本插件资源的网关访问会话。"""
        self._require_gateway_route_capability()
        self._check_rate("gateway.routes.revoke_access", max_calls=240, window_seconds=60.0)
        data = self._parse_gateway_strict_dict(
            payload,
            frozenset({"service", "resource_id", "subject_id", "idempotency_key"}),
            "gateway.routes.revoke_access",
        )
        from src.plugin_sdk.runtime import get_actor_user_id

        actor_id = get_actor_user_id(default=None)
        with trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import default_gateway_port_adapter
            from src.apps.plugin.ports.gateway import GatewayRevokeAccessCommand

            cmd = GatewayRevokeAccessCommand(
                plugin_id=self._plugin.plugin_id,
                service=str(data["service"]),
                resource_id=str(data["resource_id"]),
                subject_id=str(data["subject_id"]),
                idempotency_key=str(data["idempotency_key"]),
                actor_user_id=actor_id if type(actor_id) is int else None,
            )
            epoch = default_gateway_port_adapter().revoke_access(cmd)
            self._audit_gateway_sdk_action(
                action_id="plugin.gateway.access_revoke",
                actor_user_id=actor_id if type(actor_id) is int else None,
                payload={
                    "plugin_id": self._plugin.plugin_id,
                    "service": epoch.service,
                    "resource_id": epoch.resource_id,
                    "subject_id": epoch.subject_id,
                    "epoch": epoch.epoch,
                    "revision": epoch.revision,
                },
                content=f"插件 {self._plugin.plugin_id} 撤销网关资源访问授权: {epoch.service}/{epoch.resource_id}",
            )
            return epoch

    @staticmethod
    def _audit_git_push_credential(
        *,
        action_id: str,
        actor_user_id: int | None,
        payload: dict,
        content: str,
    ) -> None:
        """写入已注册的 Git 推送凭据审计；失败时让调用方失败关闭。"""
        with trusted_internal_imports():
            from src.apps.audit.repositories.audit_repository import AuditRepository
            from src.apps.core.audit.actions import write_registered_audit

            record = write_registered_audit(
                action_id=action_id,
                actor=actor_user_id,
                content=content,
                payload=payload,
                publish=False,
            )
            AuditRepository.create_operation(record)

    @staticmethod
    def _audit_sftp_credential(
        *,
        action_id: str,
        actor_user_id: int | None,
        payload: dict,
        content: str,
    ) -> None:
        """写入已注册的 SFTP 凭据审计；失败时让调用方失败关闭。"""
        with trusted_internal_imports():
            from src.apps.audit.repositories.audit_repository import AuditRepository
            from src.apps.core.audit.actions import write_registered_audit

            record = write_registered_audit(
                action_id=action_id,
                actor=actor_user_id,
                content=content,
                payload=payload,
                publish=False,
            )
            AuditRepository.create_operation(record)


class SdkPluginAdapter(BasePlugin):
    """让公开 SDK 插件声明可被现有注册表消费的适配器。"""

    sdk_definition: SdkPluginDefinition = None
    sdk_manifest: dict = {}
    sdk_plugin_dir: str = ''

    def __init__(self):
        """校验 SDK 定义并构造能力网关与 SDK 上下文。"""
        definition = self.sdk_definition
        if not isinstance(definition, SdkPluginDefinition):
            raise TypeError("SDK plugin definition is missing")
        definition.freeze()
        self._gateway = PluginCapabilityGateway(self, self.sdk_manifest)
        self._sdk_context = SdkPluginContext(definition.plugin_id, self._gateway)

    @property
    def plugin_dir(self) -> str:
        """返回插件根目录。

        本适配器不走 ``BasePlugin.__init__``，``_plugin_dir`` 并不存在，因此
        覆盖基类属性，返回宿主在构造适配类时注入的目录。

        Returns:
            插件根目录；宿主未提供时为空字符串。
        """
        return str(self.sdk_plugin_dir or '')

    def _invoke(self, handler, *args, **kwargs):
        """在绑定 SDK 上下文中调用处理器。"""
        if handler is None:
            return None
        with bind_context(self._sdk_context):
            return handler(self._sdk_context, *args, **kwargs)

    async def _invoke_async(self, handler, *args, **kwargs):
        """调用处理器；结果为可等待对象时予以等待。"""
        result = self._invoke(handler, *args, **kwargs)
        if inspect.isawaitable(result):
            return await result
        return result

    def bind_external_handler(self, handler):
        """将外部处理器绑定到插件上下文后返回。"""
        if handler is None:
            return None
        if not callable(handler):
            raise TypeError("handler must be callable")
        if inspect.iscoroutinefunction(handler):
            async def async_handler(*args, **kwargs):
                """绑定插件上下文后异步调用处理器。"""
                with bind_plugin(self):
                    return await self._invoke_async(handler, *args, **kwargs)

            return async_handler

        def sync_handler(*args, **kwargs):
            """绑定插件上下文后同步调用处理器。"""
            with bind_plugin(self):
                return self._invoke(handler, *args, **kwargs)

        return sync_handler

    def bind_event_handler(self, handler, default_name: str = ""):
        """归一化事件后把外部事件处理器绑定到插件上下文。"""
        if handler is None:
            return None
        if not callable(handler):
            raise TypeError("handler must be callable")

        def normalize_event(event):
            """将宿主事件归一化为 SDK PluginEvent。"""
            from src.apps.plugin.core.event_bus import Event

            if isinstance(event, Event):
                return PluginEvent(name=event.name or default_name, data=event.data,
                                   source_plugin=event.source_plugin, timestamp=event.timestamp)
            return PluginEvent.from_any(event, default_name=default_name)

        if inspect.iscoroutinefunction(handler):
            async def async_event_handler(event, *args, **kwargs):
                """绑定插件上下文后异步调用事件处理器。"""
                with bind_plugin(self):
                    return await self._invoke_async(handler, normalize_event(event), *args, **kwargs)

            return async_event_handler

        def event_handler(event, *args, **kwargs):
            """绑定插件上下文后同步调用事件处理器。"""
            with bind_plugin(self):
                return self._invoke(handler, normalize_event(event), *args, **kwargs)

        return event_handler

    def _invoke_lifecycle(self, phase: str):
        """调用 SDK 定义中对应生命周期阶段的处理器。"""
        return self._invoke(self.sdk_definition.get_lifecycle_handler(phase))

    def _bound_sdk_context(self):
        """返回本插件绑定的 SDK 上下文。

        Worker / 实时事件等通用端口按统一接口读取插件上下文；声明式 SDK
        插件与 ``PluginServiceAdapter`` 都必须提供该访问器，否则后台任务
        会在宿主侧抛出 ``AttributeError``。
        """
        return self._sdk_context

    def on_load(self):
        """执行 load 生命周期。"""
        return self._invoke_lifecycle("load")

    def on_unload(self):
        """执行 unload 生命周期。"""
        return self._invoke_lifecycle("unload")

    def on_enable(self):
        """执行 enable 生命周期。"""
        return self._invoke_lifecycle("enable")

    def on_disable(self):
        """执行 disable 生命周期。"""
        return self._invoke_lifecycle("disable")

    def resolve_handler(self, handler_name: str):
        """按名称解析 SDK 声明的处理器并绑定调用。"""
        handler = self.sdk_definition.get_handler(handler_name)
        if handler is None:
            return None
        if inspect.iscoroutinefunction(handler):
            async def async_handler(*args, **kwargs):
                """异步调用已解析的处理器。"""
                return await self._invoke_async(handler, *args, **kwargs)

            return async_handler

        def sync_handler(*args, **kwargs):
            """同步调用已解析的处理器。"""
            return self._invoke(handler, *args, **kwargs)

        return sync_handler

    def _auto_subscribe_hooks(self):
        """SDK 插件通过 plugin.yaml 声明事件订阅，无自动订阅逻辑。"""
        # SDK plugins declare event subscriptions in plugin.yaml.
        return None

    def registered_gateway_authorizer_names(self) -> tuple[str, ...]:
        """返回本插件已显式登记的全部网关资源授权处理器名。"""
        return tuple(self.sdk_definition.gateway_authorizers.keys())

    def invoke_gateway_authorizer(self, authorizer_name: str, principal, access_request):
        """在插件沙箱上下文中同步执行已登记的网关资源授权处理器。"""
        authorizer = self.sdk_definition.get_gateway_authorizer(authorizer_name)
        if authorizer is None:
            return None
        with bind_plugin(self), bind_context(self._sdk_context):
            result = authorizer(principal, access_request)
        if inspect.isawaitable(result):
            import asyncio as _asyncio

            return _asyncio.run(result)
        return result


def build_sdk_plugin_class(plugin_id: str, module, manifest: dict, plugin_dir: str = ''):
    """按插件模块构造宿主适配类。

    Args:
        plugin_id: 插件 ID。
        module: 已加载的插件 backend 模块，需导出 ``plugin`` 定义。
        manifest: 插件 manifest 内容。
        plugin_dir: 插件根目录。``SdkPluginAdapter`` 未调用 ``BasePlugin.__init__``，
            因此必须由宿主显式注入目录，避免运行期靠动态属性探测兜底。

    Returns:
        可直接实例化的适配器类。

    Raises:
        ValueError: 插件 ID 与 manifest 不一致，或未导出合法的插件定义。
    """
    definition = module.plugin

    # Newer SDK plugins export a PluginService instance instead of a bare
    # Plugin definition. PluginService carries its own host_* capability
    # surface and lifecycle, so route it through the PluginServiceAdapter.
    if isinstance(definition, PluginService):
        service_plugin_id = str(definition.plugin_id or "").strip()
        if service_plugin_id and service_plugin_id != plugin_id:
            raise ValueError(f"SDK 插件 ID 不一致: manifest={plugin_id}, sdk={service_plugin_id}")
        if not service_plugin_id:
            definition.plugin_id = plugin_id

        class LoadedPluginServiceAdapter(PluginServiceAdapter):
            """承载 SDK PluginService 定义的动态适配器类。"""

            sdk_service = definition
            sdk_manifest = dict(manifest or {})
            sdk_plugin_dir = str(plugin_dir or '')

        LoadedPluginServiceAdapter.__name__ = f"{plugin_id.replace('-', '_').title()}PluginServiceAdapter"
        return LoadedPluginServiceAdapter

    if not isinstance(definition, SdkPluginDefinition):
        raise ValueError(f"SDK 插件 {plugin_id} 必须导出 src.plugin_sdk.Plugin 实例: plugin")
    if definition.plugin_id != plugin_id:
        raise ValueError(f"SDK 插件 ID 不一致: manifest={plugin_id}, sdk={definition.plugin_id}")

    class LoadedSdkPluginAdapter(SdkPluginAdapter):
        """承载 SdkPluginDefinition 的动态适配器类。"""

        sdk_definition = definition
        sdk_manifest = dict(manifest or {})
        sdk_plugin_dir = str(plugin_dir or '')

    LoadedSdkPluginAdapter.__name__ = f"{plugin_id.replace('-', '_').title()}SdkPluginAdapter"
    return LoadedSdkPluginAdapter


class PluginServiceAdapter(BasePlugin):
    """基于 :class:`PluginService` 构建的 SDK 插件的宿主适配器。

    :class:`PluginService` 实例自身持有能力面（``host_*`` 辅助方法）与
    生命周期钩子。本适配器把宿主上下文绑定到该服务上，并将生命周期与
    处理器解析委托给它，从而桥接到注册表的 :class:`BasePlugin` 契约。
    """

    sdk_service: PluginService = None
    sdk_manifest: dict = {}
    sdk_plugin_dir: str = ''

    def __init__(self):
        """校验服务实例并构造能力网关与 SDK 上下文。"""
        if not isinstance(self.sdk_service, PluginService):
            raise TypeError("PluginService instance is missing")
        if not self.plugin_id:
            self.plugin_id = self.sdk_service.plugin_id
        self._gateway = PluginCapabilityGateway(self, self.sdk_manifest)
        self._sdk_context = SdkPluginContext(self.sdk_service.plugin_id, self._gateway)

    @property
    def plugin_dir(self) -> str:
        """返回插件根目录。

        与 :class:`SdkPluginAdapter` 同理：本适配器不走 ``BasePlugin.__init__``，
        ``_plugin_dir`` 并不存在，目录由宿主在构造适配类时注入。

        Returns:
            插件根目录；宿主未提供时为空字符串。
        """
        return str(self.sdk_plugin_dir or '')

    def set_context(self, context):
        """绑定宿主上下文并确保插件 worker 端口就绪。"""
        super().set_context(context)
        from src.apps.plugin.core.worker_port import ensure_plugin_worker_port
        ensure_plugin_worker_port(self, context)
        context.cache = self._sdk_context.cache
        self.sdk_service.set_context(self._sdk_context)

    def _bound_sdk_context(self):
        """返回本插件绑定的 SDK 上下文。"""
        return self._sdk_context

    def _invocation_sdk_context(self):
        """返回当前调用上下文；不匹配本插件时回退为绑定的 SDK 上下文。"""
        try:
            current_context = get_context()
        except RuntimeError:
            current_context = None
        if current_context is not None:
            try:
                current_plugin_id = current_context.plugin_id
                call_context = current_context.call_context
                data_client = current_context.data
            except AttributeError:
                current_plugin_id = ''
                call_context = None
                data_client = None
            if str(current_plugin_id or '') == str(self.plugin_id) and call_context and data_client is not None:
                return current_context
        return self._sdk_context

    def bind_external_handler(self, handler):
        """将外部处理器绑定到调用上下文后返回。"""
        if handler is None:
            return None
        if not callable(handler):
            raise TypeError("handler must be callable")
        if inspect.iscoroutinefunction(handler):
            async def async_handler(*args, **kwargs):
                """绑定插件上下文后异步调用处理器。"""
                with bind_plugin(self):
                    return await self._invoke_async_bound(handler, *args, **kwargs)

            return async_handler

        def sync_handler(*args, **kwargs):
            """绑定插件上下文后同步调用处理器。"""
            with bind_plugin(self):
                return self._invoke_bound(handler, *args, **kwargs)

        return sync_handler

    def on_load(self):
        """执行 load 生命周期。"""
        return self._call_service_lifecycle("load")

    def on_enable(self):
        """执行 enable 生命周期。"""
        return self._call_service_lifecycle("enable")

    def on_disable(self):
        """执行 disable 生命周期。"""
        return self._call_service_lifecycle("disable")

    def on_unload(self):
        """执行 unload 生命周期；无论结果如何都清理服务资源。"""
        try:
            return self._call_service_lifecycle("unload")
        finally:
            self.sdk_service.cleanup()

    def _call_service_lifecycle(self, phase: str):
        """按阶段调用服务生命周期钩子。"""
        service = self.sdk_service
        if phase == "load":
            return self._invoke_bound(service.on_load)
        if phase == "enable":
            return self._invoke_bound(service.on_enable)
        if phase == "disable":
            return self._invoke_bound(service.on_disable)
        if phase == "unload":
            return self._invoke_bound(service.on_unload)
        raise ValueError(f"未知插件生命周期阶段: {phase}")

    def _invoke_bound(self, fn, *args, **kwargs):
        """在调用上下文中执行函数；结果为协程时驱动事件循环等待。"""
        if fn is None:
            return None
        with bind_context(self._invocation_sdk_context()):
            result = fn(*args, **kwargs)
        if inspect.isawaitable(result):
            import asyncio as _asyncio
            try:
                loop = _asyncio.get_event_loop()
            except RuntimeError:
                loop = _asyncio.new_event_loop()
            return loop.run_until_complete(result)
        return result

    def bind_event_handler(self, handler, default_name: str = ""):
        """将宿主 Event 转换为 SDK PluginEvent 后再进入插件上下文。"""
        if handler is None:
            return None
        if not callable(handler):
            raise TypeError("handler must be callable")

        def normalize_event(event):
            """将宿主事件归一化为 SDK PluginEvent。"""
            from src.apps.plugin.core.event_bus import Event

            if isinstance(event, Event):
                return PluginEvent(
                    name=event.name or default_name,
                    data=event.data,
                    source_plugin=event.source_plugin,
                    timestamp=event.timestamp,
                    raw=event,
                )
            return PluginEvent.from_any(event, default_name=default_name)

        if inspect.iscoroutinefunction(handler):
            async def event_handler(event, *args, **kwargs):
                """绑定插件上下文后异步调用事件处理器。"""
                with bind_plugin(self):
                    normalized = normalize_event(event)
                    return await self._invoke_async_bound(handler, normalized, *args, **kwargs)

            return event_handler

        def sync_event_handler(event, *args, **kwargs):
            """绑定插件上下文后同步调用事件处理器。"""
            with bind_plugin(self):
                return self._invoke_bound(
                    handler,
                    normalize_event(event),
                    *args,
                    **kwargs,
                )

        return sync_event_handler

    def resolve_handler(self, handler_name: str):
        """按名称从服务解析处理器并绑定调用。"""
        service = self.sdk_service
        # PluginService exposes its declared event specs via sdk_definition();
        # manifest handlers (backend.api.x.func) are resolvable through the
        # service instance's methods or module-level callables.
        handler = service.resolve_handler(handler_name)
        if handler is None:
            return None
        if inspect.iscoroutinefunction(handler):
            async def async_handler(*args, **kwargs):
                """异步调用已解析的处理器。"""
                return await self._invoke_async_bound(handler, *args, **kwargs)
            return async_handler

        def sync_handler(*args, **kwargs):
            """同步调用已解析的处理器。"""
            return self._invoke_bound(handler, *args, **kwargs)
        return sync_handler

    async def _invoke_async_bound(self, handler, *args, **kwargs):
        """在调用上下文中异步执行处理器。"""
        with bind_context(self._invocation_sdk_context()):
            return await handler(*args, **kwargs)

    def _auto_subscribe_hooks(self):
        """无自动订阅逻辑，事件订阅由服务声明。"""
        return None

    def registered_gateway_authorizer_names(self) -> tuple[str, ...]:
        """返回本插件服务已显式登记的全部网关资源授权处理器名。"""
        return tuple(self.sdk_service.gateway_authorizers.keys())

    def invoke_gateway_authorizer(self, authorizer_name: str, principal, access_request):
        """在插件服务沙箱上下文中执行已登记的网关资源授权处理器。"""
        authorizer = self.sdk_service.get_gateway_authorizer(authorizer_name)
        if authorizer is None:
            return None
        with bind_plugin(self):
            return self._invoke_bound(authorizer, principal, access_request)
