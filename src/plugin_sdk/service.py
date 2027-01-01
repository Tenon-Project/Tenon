"""面向复杂插件的面向对象 SDK 门面。

``PluginService`` 仍属于对外 SDK 的公开部分：它服务于需要自身状态与
辅助方法的大型插件，而 ``Plugin`` 保持小型函数注册式 API 的形态。
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass, field
from datetime import datetime
import inspect
from types import MappingProxyType
from typing import Any

from src.plugin_sdk.definition import Plugin, normalize_event_name
from src.plugin_sdk.events import EventSubscription, PluginEvent
from src.plugin_sdk.node_service import NodeTcpRelayHandle
from src.plugin_sdk.runtime import get_context
from src.plugin_sdk.system.users import UsersClient


_DECLARED_EVENT_ATTR = "_sdk_declared_event_names"
# ``migration_system`` is the persistent, disabled system actor seeded before
# plugin migrations. Background work must use this stable audit identity rather
# than depend on an optional authentication-provider adapter.
SYSTEM_AUDIT_USER_ID = 1


@dataclass(slots=True)
class SecretDelegationAcceptance:
    """SDK 对一次性 Secret 委托接受结果的冻结视图。

    该对象只包含目标 Secret 的引用和审计元数据，绝不携带明文值。
    """

    plugin_id: str
    namespace: str
    key: str
    secret_ref: str
    key_version: int
    masked_value: str
    metadata: Mapping[str, object]
    expires_at: datetime | None
    revoked: bool
    claim_token: str = field(default='', repr=False)
    claim_id: str = field(default='', repr=False)
    claim_generation: int = field(default=0, repr=False)

    def __post_init__(self) -> None:
        """校验委托接受结果的必填身份字段与认领信息，并把 metadata 冻结为只读映射。"""
        if not self.plugin_id or not self.namespace or not self.key or not self.secret_ref:
            raise ValueError("Secret 委托接受结果缺少身份字段")
        if self.key_version < 0:
            raise ValueError("Secret 委托 key_version 非法")
        if not isinstance(self.metadata, Mapping):
            raise TypeError("Secret 委托 metadata 必须是对象")
        self.metadata = MappingProxyType(dict(self.metadata))
        if type(self.claim_token) is not str or type(self.claim_id) is not str or type(self.claim_generation) is not int or self.claim_generation < 0:
            raise ValueError('Secret 委托认领类型非法')
        if self.claim_token or self.claim_id or self.claim_generation:
            import re
            from uuid import UUID
            if type(self.claim_token) is not str or re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', self.claim_token) is None or type(self.claim_id) is not str or str(UUID(self.claim_id)) != self.claim_id or type(self.claim_generation) is not int or self.claim_generation < 1:
                raise ValueError('Secret 委托认领信息非法')


def _is_api_v2_context(context: object) -> bool:
    """判断上下文对象是否声明为 API v2（属性缺失或非对象时按否处理）。"""
    if context is None:
        return False
    try:
        return bool(context.is_api_v2)
    except AttributeError:
        return False


def _normalize_event_name(event_name: str) -> str:
    """转发 SDK 的事件名规范化函数。"""
    return normalize_event_name(event_name)


def _network_accepts_egress(network) -> bool:
    """探测网络端口是否接受命名出口（egress）作为第一个位置参数。"""
    try:
        signature = inspect.signature(network.get)
    except (TypeError, ValueError, AttributeError):
        return False
    parameters = list(signature.parameters.values())
    return bool(parameters and parameters[0].name == "egress")


def _coerce_command_actor_context(
    value: object,
    *,
    allow_default: bool = False,
    background_plugin_id: str = "",
) -> Any:
    """把插件传入的 Actor 映射校验并转换为宿主命令端口 DTO。

    Args:
        value: 插件传入的 ``ActorContext`` / ``SystemActorContext`` / 固定字段映射。
        allow_default: 允许缺省。缺省时不再伪造 ``user_id``，而是养成
            后台系统执行身份（无最终用户的后台路径）。
        background_plugin_id: 缺省时使用的插件标识（即当前插件）。

    Returns:
        宿主命令端口可接受的执行身份 DTO。

    Raises:
        ValueError: 身份结构非法或后台身份缺少插件标识。
    """
    from src.apps.plugin.ports.command import ActorContext, SystemActorContext

    if isinstance(value, ActorContext):
        return value
    if isinstance(value, SystemActorContext):
        return value
    if isinstance(value, Mapping):
        allowed_nodes_raw = value.get("allowed_nodes", ())
        if not isinstance(allowed_nodes_raw, (list, tuple)):
            raise ValueError("actor_context.allowed_nodes 必须是数组")
        return ActorContext(
            user_id=value.get("user_id"),
            is_superuser=value.get("is_superuser", False),
            allowed_nodes=tuple(allowed_nodes_raw),
        )
    if allow_default and value is None:
        # 严禁默认提权为 user_id=1 / is_superuser=True，也不允许把所有无用户
        # 调用都拒掉（worker / 定时任务本来就没有最终用户）——改为声明后台系统身份，
        # 由宿主按可信 invocation identity 与后台服务能力裁决。
        plugin_id = str(background_plugin_id or "").strip()
        if not plugin_id:
            raise ValueError("无用户的后台命令必须能确定发起插件")
        return SystemActorContext(plugin_id=plugin_id)
    raise ValueError("actor_context 必须是 ActorContext / SystemActorContext 或对象")


def _normalize_scheduler_schedule(schedule):
    """将插件声明式调度配置转换为宿主调度 DTO。"""
    from src.apps.plugin.ports.scheduler import CronSchedule, IntervalSchedule

    if isinstance(schedule, (IntervalSchedule, CronSchedule)):
        return schedule
    if not isinstance(schedule, Mapping):
        raise ValueError("schedule 必须是对象、IntervalSchedule 或 CronSchedule")

    allowed_schedule_keys = {"interval_seconds", "cron"}
    unknown_schedule_keys = set(schedule.keys()) - allowed_schedule_keys
    if unknown_schedule_keys:
        raise ValueError(f"schedule 包含未知字段: {sorted(unknown_schedule_keys)}")

    has_interval = "interval_seconds" in schedule
    has_cron = "cron" in schedule
    if has_interval == has_cron:
        raise ValueError("schedule 必须且只能声明 interval_seconds 或 cron 之一")

    if has_interval:
        interval_seconds = schedule["interval_seconds"]
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int):
            raise ValueError("schedule.interval_seconds 必须是 int")
        return IntervalSchedule(seconds=interval_seconds)

    cron = schedule["cron"]
    if not isinstance(cron, Mapping):
        raise ValueError("schedule.cron 必须是对象")
    allowed_cron_keys = {"hour", "minute", "day_of_week"}
    unknown_cron_keys = set(cron.keys()) - allowed_cron_keys
    if unknown_cron_keys:
        raise ValueError(f"schedule.cron 包含未知字段: {sorted(unknown_cron_keys)}")
    return CronSchedule(
        hour=str(cron.get("hour", "*")),
        minute=str(cron.get("minute", "0")),
        day_of_week=str(cron.get("day_of_week", "*")),
    )


class PluginService:
    """插件服务基类：聚合事件订阅、宿主能力转发与生命周期清理的统一门面。"""

    plugin_id: str = ""
    plugin_name: str = ""
    version: str = "1.0.0"
    author: str = ""
    description: str = ""
    event_handlers: Mapping[str, Callable] = {}

    def __init__(self, plugin_id: str = ""):
        """初始化服务实例：绑定插件标识、SDK 定义、上下文覆盖与清理栈。"""
        self.plugin_id = str(plugin_id or self.plugin_id).strip()
        self._sdk_definition = Plugin(self.plugin_id) if self.plugin_id else None
        self._context_override = None
        self._cleanup_stack = ExitStack()
        self._runtime_event_names: set[str] = set()

    def __enter__(self):
        """进入同步上下文管理器，确保内部状态就绪。"""
        self._ensure_internal_state()
        return self

    def __exit__(self, exc_type, exc, tb):
        """退出同步上下文时执行资源清理，不吞异常。"""
        self.cleanup()
        return False

    async def __aenter__(self):
        """进入异步上下文管理器，确保内部状态就绪。"""
        self._ensure_internal_state()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        """退出异步上下文时执行资源清理，不吞异常。"""
        await self.acleanup()
        return False

    def _ensure_internal_state(self):
        """内部状态就绪钩子（当前实现为空操作）。"""
        return None

    @property
    def ctx(self):
        """返回当前上下文：优先测试注入的覆盖上下文，否则取宿主运行时上下文。"""
        if self._context_override is not None:
            return self._context_override
        return get_context()

    @property
    def context(self):
        """``ctx`` 的别名属性。"""
        return self.ctx

    def set_context(self, context) -> None:
        """绑定上下文，供宿主适配器之外的直接单元测试使用。"""
        from src.plugin_sdk.context import PluginContext

        if not isinstance(context, PluginContext):
            raise TypeError("PluginService.set_context 只接受 PluginContext")
        self._context_override = context

    def load_request(self, request):
        """把 Django/DRF 风格请求规范化为可复用的包装对象。"""
        from src.plugin_sdk.request import load_request as _load_request
        return _load_request(request)

    def _runtime_plugin_id(self) -> str:
        """解析运行时插件标识：实例字段优先，其次上下文，最后宿主运行时。"""
        plugin_id = str(self.plugin_id or "").strip()
        if plugin_id:
            return plugin_id
        if self._context_override is not None:
            return str(self._context_override.plugin_id or "").strip()
        try:
            return str(get_context().plugin_id or "").strip()
        except RuntimeError:
            return ""

    def _has_permission(self, permission: str) -> bool:
        """检查当前上下文是否具备指定权限；无上下文或异常时默认拒绝。"""
        context = self._context_override
        if context is None:
            try:
                context = get_context()
            except RuntimeError:
                # 无上下文时默认拒绝（fail-closed）
                from src.util.logger import Log
                Log.warning(f"[{self.plugin_id}] _has_permission({permission!r}) 无上下文，拒绝")
                return False
        try:
            return bool(context.has_permission(permission))
        except Exception as error:
            from src.util.logger import Log
            Log.warning(f"[{self.plugin_id}] _has_permission({permission!r}) 检查异常: {error}")
            return False

    def _require_permission(self, permission: str) -> None:
        """要求指定权限，缺失时抛 PermissionError。"""
        if not self._has_permission(permission):
            raise PermissionError(f"缺少权限: {permission}")

    def _require_exact_permission(self, permission: str) -> None:
        """高风险宿主 Port 必须显式授权，不能由 ``plugin.*`` 代替。"""
        context = self.ctx
        try:
            values = context.explicit_permissions
        except AttributeError:
            try:
                raw_permissions = context._permissions
            except AttributeError:
                raw_permissions = ()
            if isinstance(raw_permissions, str):
                values = {raw_permissions}
            else:
                try:
                    values = {str(item) for item in raw_permissions}
                except TypeError:
                    values = set()
        if permission not in values and "*" not in values:
            raise PermissionError(f"缺少显式权限: {permission}")

    def _call_host_capability(self, operation: str, *args):
        """经上下文转发调用宿主声明式能力。"""
        return self.ctx.call_capability(operation, *args)

    @staticmethod
    def _plugin_stream_full_id(plugin_id: str, stream_id_local: str) -> str:
        """拼装插件流的完整标识并拒绝空值与路径穿越。"""
        plugin_id = str(plugin_id or "").strip()
        local = str(stream_id_local or "").strip().lstrip("/")
        if not plugin_id:
            raise ValueError("plugin_id 必填")
        if not local:
            raise ValueError("stream_id_local 必填")
        if ".." in local.split("/"):
            raise ValueError(f"stream_id_local 含路径穿越: {stream_id_local!r}")
        return f"plugin/{plugin_id}/{local}"

    def _get_object_storage_port(self):
        """返回上下文中的对象存储端口。"""
        return self.ctx.object_storage

    def _get_event_facade(self):
        """返回事件门面及其模式标记（当前固定为 modern）。"""
        return "modern", self.ctx.events

    def _get_realtime_port(self):
        """返回实时流端口适配器。"""
        from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
        return RealtimeStreamPortAdapter()

    def _get_scheduler_port(self):
        """返回调度器端口适配器。"""
        from src.apps.plugin.core.port_adapters import default_scheduler_port_adapter
        return default_scheduler_port_adapter()

    def _get_local_service_port(self):
        """返回宿主管理的插件本地 HTTP 服务端口。"""
        from src.apps.plugin.core.port_adapters import default_local_service_port_adapter
        return default_local_service_port_adapter()

    def _get_node_service_port(self):
        """返回宿主管理的在线节点服务代理端口。"""
        from src.apps.plugin.core.port_adapters import default_node_service_port_adapter
        return default_node_service_port_adapter()

    def _get_telemetry_port(self):
        """返回遥测端口适配器。"""
        from src.apps.plugin.core.port_adapters import default_telemetry_port_adapter
        return default_telemetry_port_adapter()

    def _definition(self) -> Plugin:
        """返回或惰性创建本服务的 SDK Plugin 定义对象。"""
        self._ensure_internal_state()
        definition = self._sdk_definition
        if definition is None:
            if not self.plugin_id:
                raise ValueError("plugin_id is required")
            definition = Plugin(self.plugin_id)
            self._sdk_definition = definition
        return definition

    def gateway_authorizer(self, name: str | Callable | None = None):
        """注册网关资源级访问授权处理器（委托给底层 ``Plugin`` 定义）。"""
        return self._definition().gateway_authorizer(name)

    def get_gateway_authorizer(self, name: str):
        """按名称读取已注册的网关资源授权处理器。"""
        return self._definition().get_gateway_authorizer(name)

    @property
    def gateway_authorizers(self):
        """返回本服务已注册网关资源授权处理器的只读映射。"""
        return self._definition().gateway_authorizers

    def _wrap_lifecycle_handler(self, phase: str, handler):
        """包装卸载/禁用阶段的生命周期回调，确保其结束时执行清理。"""
        if phase not in {"unload", "disable"}:
            return handler

        def wrapped(*args, **kwargs):
            """执行原回调并在 finally 中触发清理。"""
            try:
                return handler(*args, **kwargs)
            finally:
                self.cleanup()

        return wrapped

    def _normalize_event(self, event: Any, *, default_name: str = "") -> PluginEvent:
        """把任意事件形态规范化为 PluginEvent。"""
        return PluginEvent.from_any(event, default_name=default_name)

    def _call_with_optional_ctx(self, handler, *args, **kwargs):
        """按签名决定是否向 handler 注入当前上下文后调用。"""
        signature = inspect.signature(handler)
        if "ctx" in signature.parameters:
            return handler(self.ctx, *args, **kwargs)
        return handler(*args, **kwargs)

    def _call_event_handler(self, handler, event: Any, *args, default_name: str = "", **kwargs):
        """规范化事件后按需注入上下文调用事件处理器。"""
        normalized = self._normalize_event(event, default_name=default_name)
        return self._call_with_optional_ctx(handler, normalized, *args, **kwargs)

    def _wrap_event_handler(self, handler, *, default_name: str = ""):
        """把同步/异步处理器统一包装为异步事件回调。"""
        if handler is None:
            return None
        if not callable(handler):
            raise TypeError("event handler must be callable")

        async def async_handler(event, *args, **kwargs):
            """统一事件入口：协程直接调用，同步函数丢线程池执行。"""
            if inspect.iscoroutinefunction(handler):
                result = self._call_event_handler(handler, event, *args, default_name=default_name, **kwargs)
            else:
                result = await asyncio.to_thread(
                    self._call_event_handler,
                    handler,
                    event,
                    *args,
                    default_name=default_name,
                    **kwargs,
                )
            if inspect.isawaitable(result):
                return await result
            return result

        return async_handler

    def _coerce_event_subscription(self, event_name: str, result):
        """把订阅返回值统一为 EventSubscription，并挂接收尾清理与运行名跟踪。"""
        if isinstance(result, EventSubscription):
            subscription = result
            original_close_callback = subscription._close_callback

            def _close_callback():
                """关闭订阅并从运行时事件名集合中移除该事件。"""
                try:
                    return original_close_callback()
                finally:
                    self._runtime_event_names.discard(event_name)

            subscription._close_callback = _close_callback
        else:
            subscription = EventSubscription(
                event_name=event_name,
                _close_callback=lambda: self.unsubscribe_event(event_name),
                handle=result,
            )
        self._runtime_event_names.add(event_name)
        self.register_cleanup(subscription.close)
        return subscription

    def _is_default_lifecycle_handler(self, phase: str) -> bool:
        """判断某生命周期阶段是否仍使用基类默认实现（未被业务覆写）。"""
        handlers = {
            "load": (type(self).on_load, PluginService.on_load),
            "unload": (type(self).on_unload, PluginService.on_unload),
            "enable": (type(self).on_enable, PluginService.on_enable),
            "disable": (type(self).on_disable, PluginService.on_disable),
        }
        current, default = handlers[phase]
        return current is default

    def register_event(self, event_name: str):
        """声明事件注册装饰器（``event`` 的别名）。"""
        return self.event(event_name)

    def event_subscriptions(self):
        """返回声明与运行时订阅事件名的合并有序集合。"""
        self._ensure_internal_state()
        declared = set()
        try:
            declared = set(self._definition().events.keys())
        except Exception:
            declared = set()
        return tuple(sorted(declared | set(self._runtime_event_names)))

    def resolve_handler(self, handler_name: str):
        """按名称查找已注册的事件处理器。"""
        return self.event_handlers.get(str(handler_name or "").strip())

    def sdk_definition(self) -> Plugin:
        """把事件处理器与生命周期方法投影到 SDK Plugin 定义并返回。"""
        definition = self._definition()
        for event_name, handler in self.event_handlers.items():
            if definition.get_event_handler(event_name) is not None:
                continue
            if callable(handler):
                definition.event(event_name)(self._wrap_event_handler(handler, default_name=event_name))
        lifecycle_methods = {
            "load": self.on_load,
            "unload": self.on_unload,
            "enable": self.on_enable,
            "disable": self.on_disable,
        }
        for phase, method in lifecycle_methods.items():
            if callable(method) and definition.get_lifecycle_handler(phase) is None:
                if phase in {"unload", "disable"} and not self._is_default_lifecycle_handler(phase):
                    method = self._wrap_lifecycle_handler(phase, method)
                definition.lifecycle(phase)(method)
        return definition

    def on_load(self):
        """插件加载完成钩子（默认无操作）。"""
        ...
    def on_unload(self):
        """插件卸载钩子：默认触发资源清理。"""
        self.cleanup()
    def on_enable(self):
        """插件启用钩子（默认无操作）。"""
        ...
    def on_disable(self):
        """插件禁用钩子：默认触发资源清理。"""
        self.cleanup()

    def _auto_subscribe_hooks(self):
        """自动订阅钩子（PluginService 显式声明事件，无需自动接线）。"""
        # Host loader calls this hook on legacy BasePlugin-style plugins too.
        # PluginService plugins register their manifest events explicitly, so
        # there is nothing to auto-wire here.
        return None

    async def _default_event_handler(self, event):
        """默认事件处理器占位（不处理任何事件）。"""
        return None

    # Common host capabilities. These wrappers keep complex plugins readable
    # while all permissions still live in the host gateway.
    def get_setting(self, key: str, default=None):
        """读取系统设置项，缺失时返回默认值。"""
        return self.ctx.settings.get(key, default)

    def set_setting(self, key: str, value):
        """写入系统设置项。"""
        return self.ctx.settings.set(key, value)

    def call_plugin_api(self, target_plugin_id: str, api_name: str, *args, **kwargs):
        """同步调用目标插件声明的 plugin_api。"""
        return self.ctx.plugins.call_api(target_plugin_id, api_name, *args, **kwargs)

    def call_plugin_api_delegated(
        self,
        target_plugin_id: str,
        api_name: str,
        delegation_reference: str,
        expected_purpose: str,
        *args,
        **kwargs,
    ):
        """以委托凭据方式同步调用目标插件的 plugin_api。"""
        return self.ctx.plugins.call_api_delegated(
            target_plugin_id,
            api_name,
            delegation_reference,
            expected_purpose,
            *args,
            **kwargs,
        )

    def host_issue_invocation_delegation(
        self,
        *,
        caller_plugin_id: str,
        target_plugin_id: str,
        api_name: str,
        final_user_id: int,
        project_ids: tuple[str, ...],
        purpose: str,
        expires_at: int,
    ):
        """签发跨插件调用委托（要求显式授权 plugin.invocation.delegate）。"""
        self._require_exact_permission("plugin.invocation.delegate")
        from src.apps.plugin.core.sandbox import trusted_internal_imports

        with trusted_internal_imports():
            from src.apps.plugin.ports.invocation_delegation import (
                InvocationDelegationIssueRequest,
            )

        request = InvocationDelegationIssueRequest(
            issuer_plugin_id=self._runtime_plugin_id(),
            caller_plugin_id=caller_plugin_id,
            target_plugin_id=target_plugin_id,
            api_name=api_name,
            final_user_id=final_user_id,
            project_ids=project_ids,
            purpose=purpose,
            expires_at=expires_at,
        )
        return self._call_host_capability("invocation_delegation.issue", request)

    def host_register_scm_provider(self, operations: dict):
        """以当前插件身份注册 SCM 提供方及其操作集合。"""
        return self.ctx.scm.register_provider({
            "provider_id": self._runtime_plugin_id() or self.plugin_id,
            "operations": dict(operations or {}),
        })

    def host_unregister_scm_provider(self):
        """注销当前插件注册的 SCM 提供方。"""
        return self.ctx.scm.unregister_provider()

    def host_call_scm_provider(self, operation: str, payload: object):
        """调用已注册的 SCM 提供方操作。"""
        return self.ctx.scm.call(operation, payload)

    def host_resolve_runner(self, kind: str) -> str | None:
        """按类型解析可用的运行器标识。"""
        return self.ctx.runners.resolve(kind)

    async def call_plugin_api_async(self, target_plugin_id: str, api_name: str, *args, **kwargs):
        """异步调用目标插件声明的 plugin_api。"""
        return await self.ctx.plugins.call_api_async(target_plugin_id, api_name, *args, **kwargs)

    def trigger_plugin_hook(self, target_plugin_id: str, hook_name: str, *args, **kwargs):
        """同步触发目标插件的 Hook。"""
        return self.ctx.plugins.trigger_hook(target_plugin_id, hook_name, *args, **kwargs)

    async def trigger_plugin_hook_async(self, target_plugin_id: str, hook_name: str, *args, **kwargs):
        """异步触发目标插件的 Hook。"""
        return await self.ctx.plugins.trigger_hook_async(target_plugin_id, hook_name, *args, **kwargs)

    def publish_event(self, event_name: str, data=None):
        """发布事件（要求 event.publish 权限），兼容 modern 与旧版门面。"""
        self._require_permission("event.publish")
        event_name = _normalize_event_name(event_name)
        mode, events = self._get_event_facade()
        if mode == "modern":
            return events.publish(event_name, data)
        source_plugin = self._runtime_plugin_id() or self.plugin_id or "system"
        return events.publish_sync(event_name, data, source_plugin=source_plugin)

    async def publish_event_async(self, event_name: str, data=None, *, strict: bool = False):
        """异步发布事件，strict 时投递失败即抛错。"""
        self._require_permission("event.publish")
        return await self.ctx.events.publish_async(event_name, data, strict=strict)

    def publish_event_strict(self, event_name: str, data=None):
        """同步严格发布事件：无订阅者或投递失败时抛错。"""
        self._require_permission("event.publish")
        event_name = _normalize_event_name(event_name)
        mode, events = self._get_event_facade()
        if mode == "modern":
            return events.publish_strict(event_name, data)
        source_plugin = self._runtime_plugin_id() or self.plugin_id or "system"
        return events.publish_sync_strict(event_name, data, source_plugin=source_plugin)

    def _publish_internal_event(self, event_name: str, data=None):
        """内部事件发布入口（转发 publish_event）。"""
        return self.publish_event(event_name, data)

    def subscribe_event(self, event_name: str, handler=None):
        """订阅事件并要求 event.subscribe 权限，返回订阅句柄。"""
        self._ensure_internal_state()
        self._require_permission("event.subscribe")
        event_name = _normalize_event_name(event_name)
        wrapped = self._wrap_event_handler(handler, default_name=event_name) if handler is not None else None
        mode, events = self._get_event_facade()
        if mode == "modern":
            result = events.subscribe(event_name, wrapped)
        else:
            plugin_id = self._runtime_plugin_id() or self.plugin_id
            if not plugin_id:
                raise RuntimeError("plugin_id is required")
            legacy_handler = wrapped if wrapped is not None else self._wrap_event_handler(self._default_event_handler, default_name=event_name)
            events.subscribe(event_name, plugin_id, legacy_handler)
            result = EventSubscription(
                event_name=event_name,
                _close_callback=lambda: events.unsubscribe(event_name, plugin_id),
                handle=legacy_handler,
            )
        return self._coerce_event_subscription(event_name, result)

    def subscribe_once(self, event_name: str, handler=None):
        """订阅事件一次：首次触发后自动关闭订阅。"""
        self._ensure_internal_state()
        self._require_permission("event.subscribe")
        event_name = _normalize_event_name(event_name)
        wrapped = self._wrap_event_handler(handler, default_name=event_name) if handler is not None else None
        mode, events = self._get_event_facade()
        if mode == "modern":
            result = events.subscribe_once(event_name, wrapped)
        else:
            plugin_id = self._runtime_plugin_id() or self.plugin_id
            if not plugin_id:
                raise RuntimeError("plugin_id is required")
            subscription_ref: dict[str, EventSubscription | None] = {"subscription": None}

            async def once_handler(event, *args, **kwargs):
                """一次性事件回调：触发后立即关闭订阅再转发给原处理器。"""
                subscription = subscription_ref.get("subscription")
                if subscription is not None:
                    subscription.close()
                if wrapped is None:
                    return None
                result = wrapped(event, *args, **kwargs)
                if inspect.isawaitable(result):
                    return await result
                return result

            events.subscribe(event_name, plugin_id, once_handler)
            result = EventSubscription(
                event_name=event_name,
                _close_callback=lambda: events.unsubscribe(event_name, plugin_id),
                handle=once_handler,
            )
            subscription_ref["subscription"] = result
        return self._coerce_event_subscription(event_name, result)

    def unsubscribe_event(self, event_name: str):
        """取消事件订阅并从运行时事件名集合中移除。"""
        self._ensure_internal_state()
        event_name = _normalize_event_name(event_name)
        mode, events = self._get_event_facade()
        if event_name:
            self._runtime_event_names.discard(event_name)
        if mode == "modern":
            return events.unsubscribe(event_name)
        plugin_id = self._runtime_plugin_id() or self.plugin_id
        if not plugin_id:
            raise RuntimeError("plugin_id is required")
        return events.unsubscribe(event_name, plugin_id)

    def manage_resource(self, resource, cleanup: Callable | None = None):
        """登记资源或清理回调，卸载/禁用时自动释放。"""
        self._ensure_internal_state()
        if cleanup is not None:
            if not callable(cleanup):
                raise TypeError("cleanup must be callable")
            self._cleanup_stack.callback(cleanup)
            return resource

        if callable(resource):
            self._cleanup_stack.callback(resource)
            return resource

        if resource is None:
            raise TypeError("resource is required")

        if isinstance(resource, AbstractContextManager):
            return self._cleanup_stack.enter_context(resource)

        raise TypeError("resource must be a cleanup callable or context manager")

    def add_cleanup(self, cleanup: Callable):
        """登记清理回调（``manage_resource`` 的别名）。"""
        return self.manage_resource(cleanup)

    def register_cleanup(self, cleanup: Callable):
        """登记清理回调（``manage_resource`` 的别名）。"""
        return self.manage_resource(cleanup)

    def cleanup(self):
        """执行并重置清理栈，释放全部登记资源。"""
        self._ensure_internal_state()
        try:
            self._cleanup_stack.close()
        finally:
            self._cleanup_stack = ExitStack()

    async def acleanup(self):
        """异步清理入口（当前直接复用同步清理）。"""
        self.cleanup()

    def write_audit(self, user, action: str, module: str = "", content: str = ""):
        """写审计日志（要求 audit.write 权限）。"""
        self._require_permission('audit.write')
        return self.ctx.audit.write(user, action, module, content)

    def smtp_send(self, config: dict, message: dict):
        """按给定 SMTP 配置发送邮件。"""
        return self.ctx.smtp.send(config, message)

    def smtp_test_connection(self, config: dict, recipient: str):
        """测试 SMTP 连接并发送验证邮件。"""
        return self.ctx.smtp.test_connection(config, recipient)

    def read_file(self, filename: str, mode: str = "r"):
        """读取插件数据目录中的文件。"""
        return self.ctx.storage.read(filename, mode)

    def write_file(self, filename: str, content, mode: str = "w"):
        """写入插件数据目录中的文件。"""
        return self.ctx.storage.write(filename, content, mode)

    def data_file_exists(self, filename: str):
        """判断插件数据目录中文件是否存在。"""
        return self.ctx.storage.exists(filename)

    def ensure_data_dir(self, dirname: str = ""):
        """确保插件数据目录（或其子目录）存在并返回路径。"""
        return self.ctx.storage.ensure_dir(dirname)

    def data_path(self, filename: str = "") -> str:
        """返回插件数据目录内的安全路径，拒绝目录穿越。"""
        import os

        data_dir = self.ensure_data_dir()
        if not filename:
            return data_dir
        filepath = os.path.join(data_dir, filename)
        base_real = os.path.realpath(data_dir)
        target_real = os.path.realpath(filepath)
        try:
            if os.path.commonpath([base_real, target_real]) != base_real:
                raise PermissionError(f"插件 {self.plugin_id} 无权访问数据目录之外的路径: {filename}")
        except ValueError as exc:
            raise PermissionError(f"插件 {self.plugin_id} 无权访问数据目录之外的路径: {filename}") from exc
        return filepath

    def remove_data_file(self, filename: str) -> bool:
        """删除插件数据目录中的文件，返回是否实际删除。"""
        self._require_permission("file.write")
        import os

        filepath = self.data_path(filename)
        if os.path.exists(filepath):
            os.remove(filepath)
            return True
        return False

    def data_file_response(
        self,
        filename: str,
        file_name: str = None,
        chunk_size: int = 8192,
        content_type: str = None,
        as_attachment: bool = True,
    ):
        """把插件数据目录中的文件包装为分块下载响应。"""
        self._require_permission("file.read")
        from src.util.asgi_file import get_file_response

        return get_file_response(
            self.data_path(filename),
            file_name=file_name,
            chunk_size=chunk_size,
            content_type=content_type,
            as_attachment=as_attachment,
        )

    def calculate_data_file_hash(self, filename: str) -> str:
        """分块计算插件数据目录文件的 SHA-256。"""
        self._require_permission("file.read")
        import hashlib

        sha256 = hashlib.sha256()
        with open(self.data_path(filename), "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()

    async def host_realtime_group_send(self, group_name: str, event: dict):
        """向实时分组异步推送事件。"""
        self._require_permission("realtime.send")
        return await self.ctx.realtime.send_group(group_name, event)

    def host_realtime_group_send_sync(self, group_name: str, event: dict):
        """向实时分组同步推送事件。"""
        self._require_permission("realtime.send")
        return self.ctx.realtime.send_group_sync(group_name, event)

    def host_open_realtime_stream(
        self,
        stream_id: str,
        owner_actor_context,
        transport: str = "ws",
        metadata: dict | None = None,
        shared: bool = False,
    ):
        """注册宿主管理的实时流。

        ``shared=True`` 表示共享流：宿主签发订阅票据时不执行内置
        owner-only 门禁，订阅授权由插件在本调用之前完成（须自行
        校验最终用户的项目归属与权限）。默认 ``False`` 保持
        owner-only 语义。
        """
        self._require_permission("plugin.realtime.publish")
        from src.apps.plugin.ports.realtime import StreamSpec

        if type(shared) is not bool:
            raise ValueError('shared must be a boolean')
        owner_actor = _coerce_command_actor_context(owner_actor_context)
        plugin_id = self._runtime_plugin_id()
        full_id = self._plugin_stream_full_id(plugin_id, stream_id)
        meta_tuple: tuple[tuple[str, str], ...] = ()
        if metadata:
            meta_tuple = tuple((str(k), str(v)) for k, v in dict(metadata).items())
        spec = StreamSpec(
            stream_id=full_id,
            owner_actor_context=owner_actor,
            transport=transport,
            metadata=meta_tuple,
            shared=shared,
        )
        return self._get_realtime_port().open_stream(plugin_id, spec)

    def host_push_realtime_event(self, stream_id: str, event_type: str, data: dict, seq: int = 0, ts_ms: int | None = None):
        """向已打开的实时流推送一条事件。"""
        self._require_permission("plugin.realtime.publish")
        import time as _time
        from src.apps.plugin.ports.realtime import StreamEvent

        plugin_id = self._runtime_plugin_id()
        full_id = self._plugin_stream_full_id(plugin_id, stream_id)
        event = StreamEvent(
            seq=int(seq),
            event_type=str(event_type),
            data=dict(data or {}),
            ts=int(ts_ms if ts_ms is not None else _time.time() * 1000),
        )
        return self._get_realtime_port().push_event(plugin_id, full_id, event)

    def host_close_realtime_stream(self, stream_id: str):
        """关闭本插件打开的实时流。"""
        self._require_permission("plugin.realtime.publish")
        plugin_id = self._runtime_plugin_id()
        full_id = self._plugin_stream_full_id(plugin_id, stream_id)
        return self._get_realtime_port().close_stream(plugin_id, full_id)

    def host_issue_stream_subscription_ticket(self, stream_id: str, requester, *, workspace_binding=None):
        """为请求者签发实时流订阅票据（可携带工作区绑定）。"""
        self._require_permission("plugin.realtime.publish")
        requester_actor = _coerce_command_actor_context(requester)
        plugin_id = self._runtime_plugin_id()
        full_id = self._plugin_stream_full_id(plugin_id, stream_id)
        if workspace_binding is not None:
            return self._get_realtime_port().issue_subscription_ticket(plugin_id, full_id, requester_actor, workspace_binding=workspace_binding)
        return self._get_realtime_port().issue_subscription_ticket(plugin_id, full_id, requester_actor)

    def http_get(self, url: str, **kwargs):
        """经宿主网络端口发起 GET 请求（可指定命名出口）。"""
        egress = kwargs.pop("egress", "")
        network = self.ctx.network
        if _network_accepts_egress(network):
            return network.get(egress, url=url, **kwargs)
        return network.get(url, **kwargs)

    def http_post(self, url: str, data=None, json=None, **kwargs):
        """经宿主网络端口发起 POST 请求（可指定命名出口）。"""
        egress = kwargs.pop("egress", "")
        network = self.ctx.network
        if _network_accepts_egress(network):
            return network.post(egress, url=url, data=data, json=json, **kwargs)
        return network.post(url, data=data, json=json, **kwargs)

    def http_request(self, method: str, url: str, **kwargs):
        """经宿主网络端口发起任意方法的 HTTP 请求（可指定命名出口）。"""
        egress = kwargs.pop("egress", "")
        network = self.ctx.network
        if _network_accepts_egress(network):
            return network.request(method, egress, url=url, **kwargs)
        return network.request(method, url, **kwargs)

    async def send_to_node(self, node_uuid: str, action: str, data: dict | None = None):
        """经节点命令总线异步下发插件命名空间 action 到目标节点。"""
        self._require_permission("node.command")
        from src.apps.core.contracts.node_commands import NodeChannelMessage
        from src.apps.core.realtime.node_command_bus import default_node_command_bus

        plugin_id = self._runtime_plugin_id()
        full_action = f"plugin:{plugin_id}:{action}"
        await default_node_command_bus.send_channel_message(
            NodeChannelMessage(
                node_uuid=str(node_uuid),
                event_type="run_shell",
                payload={"action": full_action, "payload": dict(data or {})},
                payload_key="data",
            )
        )
        return {"node_uuid": str(node_uuid), "action": action, "status": "sent"}

    def send_to_node_sync(self, node_uuid: str, action: str, data: dict | None = None):
        """经节点命令总线下发插件命名空间 action 到目标节点（同步入口）。"""
        self._require_permission("node.command")
        from src.apps.core.contracts.node_commands import NodeChannelMessage
        from src.apps.core.realtime.node_command_bus import default_node_command_bus

        plugin_id = self._runtime_plugin_id()
        full_action = f"plugin:{plugin_id}:{action}"
        default_node_command_bus.send_channel_message_sync(
            NodeChannelMessage(
                node_uuid=str(node_uuid),
                event_type="run_shell",
                payload={"action": full_action, "payload": dict(data or {})},
                payload_key="data",
            )
        )
        return {"node_uuid": str(node_uuid), "action": action, "status": "sent"}

    def get_nodes(self, online_only: bool = False):
        """分页拉取可见节点列表（上限 5000 条安全阈值）。"""
        nodes = []
        page = 1
        while len(nodes) < 5000:
            response = self.ctx.nodes.list_visible(
                page=page,
                page_size=500,
                online_only=online_only,
            )
            nodes.extend(response.nodes)
            if len(nodes) >= response.total or not response.nodes:
                break
            page += 1
        return nodes

    def get_inventory_nodes(self):
        """分页拉取在线清单节点（上限 5000 条安全阈值）。"""
        nodes = []
        page = 1
        while len(nodes) < 5000:
            response = self.ctx.nodes.list_inventory_online(page=page, page_size=500)
            nodes.extend(response.nodes)
            if len(nodes) >= response.total or not response.nodes:
                break
            page += 1
        return nodes

    def get_node(self, uuid: str):
        """读取节点详情。"""
        return self.ctx.nodes.get_detail(node_id=uuid)

    def get_node_usage(self, node_uuid: str):
        """读取节点运行时用量信息。"""
        return self.ctx.nodes.get_runtime(node_id=node_uuid)

    def get_node_events(self, node_uuid: str, **kwargs):
        """读取节点事件列表（limit/page_size 控制条数）。"""
        limit = kwargs.get("limit", kwargs.get("page_size", 100))
        return self.ctx.nodes.get_events(node_id=node_uuid, limit=int(limit)).events

    def get_node_alarm(self, node_uuid: str):
        """读取节点告警设置。"""
        return self.ctx.nodes.alarm(node_uuid)

    def set_node_alarm(self, node_uuid: str, settings: dict):
        """更新节点告警设置。"""
        return self.ctx.nodes.set_alarm(node_uuid, settings)

    def get_node_performance(self, node_uuid: str, start_time: str, end_time: str, device: str = "cpu"):
        """读取节点性能历史（按设备指标与时间范围）。"""
        return self.ctx.nodes.get_performance(
            node_id=node_uuid,
            metric=device,
            start_time=start_time,
            end_time=end_time,
        )

    def get_node_processes(self, node_uuid: str):
        """读取节点进程列表。"""
        return self.ctx.nodes.get_runtime(node_id=node_uuid).processes

    def kill_node_process(self, node_uuid: str, pid: int, tree_mode: bool = False):
        """终止节点进程（tree_mode 时连同进程树）。"""
        return self.ctx.nodes.kill_process(node_uuid, pid, tree_mode)

    def get_group(self, group_id: str):
        """读取节点组详情。"""
        return self.ctx.groups.get(group_id)

    def get_groups(self, **kwargs):
        """列出节点组。"""
        return self.ctx.groups.list(**kwargs)

    def get_group_nodes(self, group_id: str):
        """读取节点组成员节点。"""
        return self.ctx.groups.nodes(group_id)

    def execute_command(self, group_id: str, shell: str, base_path: str = "/", user_id: int | None = None):
        """向节点组下发集群命令（要求 command.execute 权限）。"""
        self._require_permission("command.execute")
        return self.ctx.ops.execute_cluster_command(group_id, shell, base_path, user_id)

    def host_execute_command(self, actor_context: dict, group_id: int, shell: str, base_path: str = ""):
        """按执行身份向节点组下发命令。"""
        self._require_permission("command.execute")
        return self.ctx.ops.execute_command(actor_context, group_id, shell, base_path)

    def host_get_command_result(self, actor_context: dict, task_uuid: str, max_lines: int = 100):
        """读取集群命令执行结果。"""
        self._require_permission("command.read")
        return self.ctx.ops.get_command_result(actor_context, task_uuid, max_lines)

    def host_list_command_history(self, actor_context: dict, group_id: int | None = None, limit: int = 20):
        """列出命令执行历史。"""
        self._require_permission("command.read")
        return self.ctx.ops.list_command_history(actor_context, group_id, limit)

    def host_create_node(self, actor_context: dict, **kwargs):
        """创建节点。"""
        return self.ctx.ops.create_node(actor_context, **kwargs)

    def host_update_node(self, actor_context: dict, **kwargs):
        """更新节点信息。"""
        return self.ctx.ops.update_node(actor_context, **kwargs)

    def host_set_node_auth_restrictions(self, actor_context: dict, node_uuid: str, auth_restrictions: dict):
        """设置节点认证限制。"""
        return self.ctx.ops.set_node_auth_restrictions(actor_context, node_uuid, auth_restrictions)

    def host_reset_node_token(self, actor_context: dict, node_uuid: str):
        """重置节点凭证令牌。"""
        return self.ctx.ops.reset_node_token(actor_context, node_uuid)

    def host_delete_node(self, actor_context: dict, node_uuid: str):
        """删除节点。"""
        return self.ctx.ops.delete_node(actor_context, node_uuid)

    def host_execute_command_on_node(self, node_uuid: str, shell: str, **kwargs):
        """在单个节点上执行命令；缺省身份时按后台系统身份处理。"""
        self._require_permission("command.execute_node")

        actor_context = kwargs.pop("actor_context", None)
        actor = _coerce_command_actor_context(
            actor_context,
            allow_default=True,
            background_plugin_id=self._runtime_plugin_id(),
        )
        return self.ctx.command.execute_on_node(actor, node_uuid, shell, **kwargs)

    def host_get_command_handle(
        self,
        handle_id: str,
        owner_user_id: int | None = None,
        owner=None,
    ):
        """获取命令执行句柄（校验命令执行权限与归属）。"""
        self._require_permission("command.execute_node")
        return self.ctx.command.get_command_handle(
            handle_id,
            owner_user_id=owner_user_id,
            owner=owner,
        )

    async def host_stream_command_output(self, handle_id: str):
        """异步流式读取命令输出分块。"""
        self._require_permission("command.execute_node")
        async for chunk in self.ctx.command.stream_command_output(handle_id):
            yield chunk

    def host_read_command_output(
        self,
        handle_id: str,
        wait_seconds: int = 2,
        max_bytes: int = 65536,
        owner_user_id: int | None = None,
        owner=None,
    ):
        """读取命令输出（限时限量的单次拉取）。"""
        self._require_permission("command.execute_node")
        return self.ctx.command.read_command_output(
            handle_id,
            wait_seconds,
            max_bytes,
            owner_user_id=owner_user_id,
            owner=owner,
        )

    def host_create_file_distribution(self, actor_context: dict, group_id: int, object_name: str, remote_path: str):
        """创建集群文件分发任务。"""
        self._require_permission("file.distribute")
        return self.ctx.ops.create_file_distribution(actor_context, group_id, object_name, remote_path)

    def host_distribute_artifact(self, actor_context: dict, artifact: dict, remote_path: str, **kwargs):
        """分发制品到节点组。"""
        self._require_permission("file.distribute")
        return self.ctx.ops.distribute_artifact(actor_context, artifact, remote_path, **kwargs)

    def host_dispatch_node_file_action(self, actor_context: dict, node_uuid: str, operation: str, payload: dict):
        """派发节点文件操作。"""
        self._require_permission("node.command")
        return self.ctx.ops.dispatch_node_file_action(actor_context, node_uuid, operation, payload)

    def host_dispatch_docker_action(self, actor_context: dict, node_uuid: str, resource: str, operation: str, payload: dict):
        """派发节点 Docker 操作。"""
        self._require_permission("node.command")
        return self.ctx.ops.dispatch_docker_action(actor_context, node_uuid, resource, operation, payload)

    def host_dispatch_node_action(self, actor_context: dict, node_uuid: str, action: str, payload: dict):
        """派发通用节点操作。"""
        self._require_permission("node.command")
        return self.ctx.ops.dispatch_node_action(actor_context, node_uuid, action, payload)

    def host_get_node_operation_result(self, actor_context: dict, request_id: str):
        """查询节点操作派发结果。"""
        self._require_permission("node.command")
        return self.ctx.ops.get_node_operation_result(actor_context, request_id)

    def host_complete_node_operation(
        self,
        actor_context: dict,
        request_id: str,
        status: str,
        result: dict,
        error: str = "",
    ):
        """完成当前插件此前派发的节点 operation。"""
        self._require_permission("node.command")
        return self.ctx.ops.complete_node_operation(
            actor_context,
            request_id,
            status,
            result,
            error,
        )

    def host_enqueue_task(
        self,
        queue: str,
        task_type: str,
        payload: dict,
        idempotency_key: str | None = None,
        *,
        delay_seconds: int = 0,
        coalesce_key: str | None = None,
    ):
        """向宿主任务队列入队（支持幂等键、延迟与合并键）。"""
        self._require_permission("worker.enqueue")
        return self.ctx.workers.enqueue(
            queue,
            task_type,
            payload,
            idempotency_key,
            delay_seconds=delay_seconds,
            **({"coalesce_key": coalesce_key} if coalesce_key is not None else {}),
        )

    def host_register_worker_handler(
        self,
        task_type: str,
        handler: Callable[..., object],
        timeout_seconds: int | None = None,
        *,
        lane: str = "",
    ) -> object:
        """注册 Worker handler，并在插件生命周期结束时自动注销。

        ``timeout_seconds``：单次执行超时覆盖（60..3600 秒），用于分钟级
        长任务（wheelhouse 构建等）；缺省沿用沙箱默认超时。
        """
        self._require_permission("worker.handler")
        task_name = str(task_type or "").strip()
        if not task_name:
            raise ValueError("task_type 不能为空")
        workers = self.ctx.workers
        result = workers.register_handler(task_name, handler, timeout_seconds=timeout_seconds, **({"lane": lane} if lane else {}))
        self.register_cleanup(lambda: workers.unregister_handler(task_name))
        return result

    def host_register_worker_terminal_failure_handler(
        self,
        task_type: str,
        handler: Callable[..., object],
    ) -> object:
        """注册仅在宿主重试耗尽后执行的 Worker 终态回调。"""
        self._require_permission("worker.handler")
        task_name = str(task_type or "").strip()
        if not task_name:
            raise ValueError("task_type 不能为空")
        return self.ctx.workers.register_terminal_failure_handler(
            task_name,
            handler,
        )

    def host_start_local_service(
        self,
        service_id: str,
        *,
        entry_point: str,
        args: tuple[str, ...],
        cwd: str,
        env: tuple[tuple[str, str], ...] = (),
        health_path: str = '/',
        startup_timeout_seconds: float = 30.0,
        bind_host: str = '',
        registration_host: str = '',
    ):
        """启动插件隔离环境内的本地 HTTP 服务。

        ``args`` 支持 ``{port}`` / ``{host}`` 占位符。``bind_host`` 留空时
        由宿主按部署环境变量解析（跨容器部署由 worker 侧环境变量给出监听
        接口）。``registration_host`` 仅为兼容历史签名保留，宿主忽略其值
        （跨进程代理地址只由宿主环境变量或监听接口推导，插件不能注入对端）。
        """
        self._require_permission('plugin.local_service.manage')
        from src.apps.plugin.ports.local_service import LocalServiceStartSpec

        plugin_dir = str(self.ctx.plugin_dir or '')
        return self._get_local_service_port().start(
            self._runtime_plugin_id(),
            plugin_dir,
            self.data_path(),
            LocalServiceStartSpec(
                service_id=str(service_id),
                entry_point=str(entry_point),
                args=tuple(str(item) for item in args),
                cwd=str(cwd),
                env=tuple((str(key), str(value)) for key, value in env),
                health_path=str(health_path or '/'),
                startup_timeout_seconds=float(startup_timeout_seconds),
                bind_host=str(bind_host or ''),
                registration_host=str(registration_host or ''),
            ),
        )

    def host_proxy_local_service(
        self,
        service_id: str,
        *,
        method: str,
        path: str,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes = b'',
        timeout_seconds: float = 15.0,
    ):
        """代理到当前插件拥有的本地 HTTP 服务。"""
        self._require_permission('plugin.local_service.manage')
        return self._get_local_service_port().request(
            self._runtime_plugin_id(),
            str(service_id),
            method=str(method),
            path=str(path),
            headers=tuple((str(key), str(value)) for key, value in headers),
            body=bytes(body or b''),
            timeout_seconds=float(timeout_seconds),
        )

    def host_stop_local_service(self, service_id: str) -> bool:
        """幂等停止当前插件拥有的本地 HTTP 服务。"""
        self._require_permission('plugin.local_service.manage')
        return bool(
            self._get_local_service_port().stop(
                self._runtime_plugin_id(),
                str(service_id),
            )
        )

    def host_get_local_service_status(self, service_id: str):
        """查询当前插件拥有的本地 HTTP 服务状态。"""
        self._require_permission('plugin.local_service.manage')
        return self._get_local_service_port().status(
            self._runtime_plugin_id(),
            str(service_id),
        )

    def host_proxy_node_service(
        self,
        node_uuid: str,
        port: int,
        *,
        method: str,
        path: str,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes = b'',
        timeout_seconds: float = 15.0,
    ):
        """通过宿主代理到在线节点认证连接对端的指定端口。"""
        self._require_permission('node.service_proxy')
        return self._get_node_service_port().request(
            self._runtime_plugin_id(),
            str(node_uuid),
            int(port),
            method=str(method),
            path=str(path),
            headers=tuple((str(key), str(value)) for key, value in headers),
            body=bytes(body or b''),
            timeout_seconds=float(timeout_seconds),
        )

    def host_resolve_node_service_target(self, node_uuid: str, port: int):
        """为 WebSocket 等宿主 SDK 组件解析受控节点服务目标。"""
        self._require_permission('node.service_proxy')
        return self._get_node_service_port().resolve_target(
            self._runtime_plugin_id(),
            str(node_uuid),
            int(port),
        )

    def host_start_node_tcp_relay(
        self,
        relay_id: str,
        node_uuid: str,
        port: int,
    ) -> NodeTcpRelayHandle:
        """启动到在线节点公开端口的宿主管理 TCP relay。"""
        self._require_permission('node.service_proxy')
        return self._get_node_service_port().start_tcp_relay(
            self._runtime_plugin_id(),
            str(relay_id),
            str(node_uuid),
            int(port),
        )

    def host_stop_node_tcp_relay(self, relay_id: str) -> bool:
        """幂等停止当前插件拥有的节点 TCP relay。"""
        self._require_permission('node.service_proxy')
        return bool(
            self._get_node_service_port().stop_tcp_relay(
                self._runtime_plugin_id(),
                str(relay_id),
            )
        )

    def host_validate_webhook_url(self, url: str):
        """校验 Webhook 目标 URL 的合法性与出口策略。"""
        self._require_permission("webhook.deliver")
        return self.ctx.webhooks.validate_url(url)

    def host_deliver_webhook(self, url: str, payload: dict, **kwargs):
        """经宿主投递 Webhook 负载。"""
        self._require_permission("webhook.deliver")
        return self.ctx.webhooks.deliver(url, payload, **kwargs)

    def host_send_notification(
        self,
        user_ids: list[int],
        title: str = "",
        content: str = "",
        level: str = "info",
        *,
        category: str = "",
        template_key: str = "",
        variables: dict | None = None,
        idempotency_key: str = "",
        link_url: str = "",
        link_label: str = "",
    ):
        """向用户发送站内通知，支持自定义分类、模板与可选站内跳转地址。"""
        self._require_permission("notification.send")
        payload = {
            "user_ids": user_ids,
            "title": title,
            "content": content,
            "level": level,
            "idempotency_key": idempotency_key,
            "link_url": link_url,
            "link_label": link_label,
        }
        if category:
            payload["category"] = category
        if template_key:
            payload["template_key"] = template_key
        if variables is not None:
            payload["variables"] = dict(variables)
        return self.ctx.messages.send(payload)

    def host_store_secrets(self, namespace: str, key: str, items: tuple, *, expires_at=None):
        """批量存储 Secret 条目。"""
        self._require_permission('plugin.secret.write')
        return self.ctx.secrets.store_many(namespace, key, items, expires_at=expires_at)

    def host_resolve_secrets(self, namespace: str, key: str, keys: tuple[str, ...]):
        """批量解析 Secret 引用。"""
        self._require_permission('plugin.secret.read')
        return self.ctx.secrets.resolve_many(namespace, key, keys)

    def host_delete_secrets(self, namespace: str, key: str, keys: tuple[str, ...]):
        """批量删除 Secret 条目。"""
        self._require_permission('plugin.secret.write')
        return self.ctx.secrets.delete_many(namespace, key, keys)

    def host_store_secret(
        self,
        namespace: str,
        key: str,
        value: str,
        *,
        metadata: dict | None = None,
        expires_at=None,
    ):
        """存储单个 Secret 值（可带元数据与过期时间）。"""
        self._require_permission("plugin.secret.write")
        return self.ctx.secrets.store(
            namespace,
            key,
            value,
            metadata={} if metadata is None else metadata,
            expires_at=expires_at,
        )

    def host_claim_secret(
        self,
        namespace: str,
        key: str,
        value: str,
        claim_token: str,
        *,
        metadata: dict | None = None,
        expires_at=None,
        allow_reclaim: bool = True,
    ):
        """通过宿主认领密钥并声明撤销后是否允许重新使用位置。"""
        self._require_permission("plugin.secret.write")
        return self.ctx.secrets.claim(
            namespace,
            key,
            value,
            claim_token,
            metadata={} if metadata is None else metadata,
            expires_at=expires_at,
            allow_reclaim=allow_reclaim,
        )

    def host_describe_secret(self, namespace: str, key: str):
        """读取 Secret 的元数据描述（不含明文）。"""
        self._require_permission("plugin.secret.write")
        return self.ctx.secrets.describe(namespace, key)

    def host_resolve_secret(self, namespace: str, key: str):
        """解析单个 Secret 引用。"""
        self._require_permission("plugin.secret.read")
        return self.ctx.secrets.resolve(namespace, key)

    def host_issue_llm_relay_ticket(self, *, provider_key: str, session_key: str, purpose: str = "workspace_ai"):
        """签发宿主 LLM 中转会话票据（声明式系统服务 llm_relay.ticket.issue）。

        上游凭据明文不出宿主；插件拿到的是绑定 (provider, 最终用户,
        session) 的短期票据。manifest 需声明 system_services.llm_relay。
        """
        self._require_permission("llm.relay.ticket")
        return self.ctx.llm_relay.issue(
            provider_key=provider_key,
            session_key=session_key,
            purpose=purpose,
        )

    def host_delete_secret(self, namespace: str, key: str):
        """删除单个 Secret。"""
        self._require_permission("plugin.secret.write")
        return self.ctx.secrets.delete(namespace, key)

    def host_delete_claimed_secret(
        self,
        namespace: str,
        key: str,
        claim_token: str,
        claim_id: str,
        claim_generation: int,
    ):
        """按认领信息删除已认领的 Secret。"""
        self._require_permission("plugin.secret.write")
        return self.ctx.secrets.delete_claim(
            namespace,
            key,
            claim_token,
            claim_id,
            claim_generation,
        )

    def host_issue_secret_delegation(
        self,
        *,
        target_plugin_id: str,
        source_namespace: str,
        source_key: str,
        target_namespace: str,
        target_key: str,
        purpose: str,
        expires_at: int,
        retain_source: bool = False,
    ):
        """签发跨插件 Secret 委托（要求显式授权 plugin.secret.delegate）。"""
        self._require_exact_permission("plugin.secret.delegate")
        from src.apps.plugin.ports.secret_delegation import SecretDelegationIssueRequest

        request = SecretDelegationIssueRequest(
            issuer_plugin_id=self._runtime_plugin_id(),
            target_plugin_id=target_plugin_id,
            source_namespace=source_namespace,
            source_key=source_key,
            target_namespace=target_namespace,
            target_key=target_key,
            purpose=purpose,
            expires_at=expires_at,
            retain_source=retain_source,
        )
        return self._call_host_capability("secret_delegation.issue", request)

    def host_accept_secret_delegation(
        self,
        token: str,
        *,
        expected_target_namespace: str,
        expected_target_key: str,
        expected_purpose: str,
    ) -> SecretDelegationAcceptance:
        """接受 Secret 委托并把宿主返回统一为冻结的接受结果视图。"""
        self._require_exact_permission("plugin.secret.delegation.accept")
        from src.apps.plugin.ports.secret_delegation import SecretDelegationAcceptRequest
        from src.apps.plugin.ports.secrets import SecretReference, SecretClaimReference

        request = SecretDelegationAcceptRequest(
            target_plugin_id=self._runtime_plugin_id(),
            token=token,
            expected_target_namespace=expected_target_namespace,
            expected_target_key=expected_target_key,
            expected_purpose=expected_purpose,
        )
        accepted = self._call_host_capability("secret_delegation.accept", request)
        if type(accepted) is SecretClaimReference:
            reference = accepted.reference
            return SecretDelegationAcceptance(plugin_id=reference.plugin_id, namespace=reference.namespace,
                key=reference.key, secret_ref=reference.secret_ref, key_version=reference.key_version,
                masked_value=reference.masked_value, metadata=reference.metadata, expires_at=reference.expires_at,
                revoked=reference.revoked, claim_token=accepted.claim_token, claim_id=accepted.claim_id,
                claim_generation=accepted.claim_generation)
        if isinstance(accepted, SecretReference):
            return SecretDelegationAcceptance(
                plugin_id=str(accepted.plugin_id),
                namespace=str(accepted.namespace),
                key=str(accepted.key),
                secret_ref=str(accepted.secret_ref),
                key_version=int(accepted.key_version),
                masked_value=str(accepted.masked_value),
                metadata=accepted.metadata,
                expires_at=accepted.expires_at,
                revoked=bool(accepted.revoked),
            )
        if isinstance(accepted, Mapping):
            metadata = accepted.get("metadata", {})
            expires_at = accepted.get("expires_at")
            if expires_at is not None and not isinstance(expires_at, datetime):
                raise ValueError("Secret 委托 expires_at 必须是 datetime")
            return SecretDelegationAcceptance(
                plugin_id=str(accepted.get("plugin_id") or request.target_plugin_id),
                namespace=str(accepted.get("namespace") or request.expected_target_namespace),
                key=str(accepted.get("key") or request.expected_target_key),
                secret_ref=str(accepted.get("secret_ref") or ""),
                key_version=int(accepted.get("key_version") or 0),
                masked_value=str(accepted.get("masked_value") or "***ENCRYPTED***"),
                metadata=metadata if isinstance(metadata, Mapping) else {},
                expires_at=expires_at,
                revoked=bool(accepted.get("revoked", False)),
            )
        raise TypeError("Secret 委托宿主返回了未知类型")

    def host_build_pip_wheelhouse(self, **kwargs):
        """请求宿主构建 pip wheelhouse（要求 package.install 权限）。"""
        self._require_permission("package.install")
        return self.ctx.packages.build_wheelhouse(**kwargs)

    def host_get_redis_client(self, key: str | None = None, *, write: bool = False):
        """获取受控 Redis 客户端（按读写分别要求缓存权限）。"""
        self._require_permission("cache.write" if write else "cache.read")
        from src.util.redis_client import get_redis_client
        return get_redis_client(key=key, write=write)

    def host_storage_presigned_put(self, key: str, **kwargs):
        """签发对象存储上传预签名 URL。"""
        self._require_permission("plugin.storage.write")
        return self._get_object_storage_port().presigned_put(key, **kwargs)

    def host_storage_temporary_credentials(self, prefix: str, **kwargs):
        """签发对象前缀的临时存储凭据。"""
        self._require_permission("plugin.storage.write")
        return self._get_object_storage_port().temporary_credentials(prefix, **kwargs)

    def host_sftp_issue_upload(
        self,
        prefix: str,
        *,
        scope: Mapping[str, str],
        max_total_bytes: int = 0,
        max_files: int = 0,
        public_host: str = "",
        ttl_seconds: int = 0,
    ):
        """请求宿主为插件对象前缀签发短期 SFTP 上传凭据。"""
        from src.plugin_sdk.sftp import SftpUploadIssueRequest

        self._require_permission("host.sftp.upload")
        request = SftpUploadIssueRequest(
            prefix=prefix,
            scope=scope,
            max_total_bytes=int(max_total_bytes),
            max_files=int(max_files),
            public_host=public_host,
            ttl_seconds=int(ttl_seconds),
        )
        return self.ctx.sftp.issue_upload(request)

    def host_sftp_revoke_upload(self, prefix: str):
        """按插件对象前缀吊销当前活跃 SFTP 凭据。"""
        from src.plugin_sdk.sftp import SftpUploadRevokeRequest

        self._require_permission("host.sftp.upload")
        return self.ctx.sftp.revoke_upload(SftpUploadRevokeRequest(prefix=prefix))

    def host_sftp_status(self, *, public_host: str = ""):
        """查询宿主 SFTP 能力状态。"""
        from src.plugin_sdk.sftp import SftpUploadStatusRequest

        self._require_permission("host.sftp.upload")
        return self.ctx.sftp.status(SftpUploadStatusRequest(public_host=public_host))

    def host_git_push_issue(
        self,
        *,
        namespace: str,
        resource_id: str,
        repo: str,
        object_key: str,
        scope: Mapping[str, str],
        max_bytes: int = 0,
        ttl_seconds: int = 0,
    ) -> dict[str, object]:
        """请求宿主签发短期 Git 推送 Grant。"""
        from src.plugin_sdk.git_push import GitPushIssueRequest

        self._require_permission("host.git.push")
        return self.ctx.git_push.issue(GitPushIssueRequest(
            namespace=namespace,
            resource_id=resource_id,
            repo=repo,
            object_key=object_key,
            scope=scope,
            max_bytes=int(max_bytes),
            ttl_seconds=int(ttl_seconds),
        ))

    def host_git_push_status(
        self, *, namespace: str, resource_id: str, repo: str,
    ) -> dict[str, object]:
        """查询宿主 Git 推送状态与回执。"""
        from src.plugin_sdk.git_push import GitPushStatusRequest

        self._require_permission("host.git.push")
        return self.ctx.git_push.status(GitPushStatusRequest(
            namespace=namespace,
            resource_id=resource_id,
            repo=repo,
        ))

    def host_storage_presigned_get(self, key: str, **kwargs):
        """签发对象存储下载预签名 URL。"""
        self._require_permission("plugin.storage.read")
        return self._get_object_storage_port().presigned_get(key, **kwargs)

    def host_storage_head(self, key: str):
        """读取对象元信息（HEAD）。"""
        self._require_permission("plugin.storage.read")
        return self._get_object_storage_port().head(key)

    def host_storage_read(self, key: str, **kwargs):
        """读取对象内容。"""
        self._require_permission("plugin.storage.read")
        return self._get_object_storage_port().read(key, **kwargs)

    def host_storage_write(self, key: str, data: bytes, **kwargs):
        """写入对象内容。"""
        self._require_permission("plugin.storage.write")
        return self._get_object_storage_port().write(key, data, **kwargs)

    def host_storage_compose(self, destination_key: str, sources, **kwargs):
        """合并多个源对象为目标对象（需同时具备读写权限）。"""
        self._require_permission("plugin.storage.read")
        self._require_permission("plugin.storage.write")
        return self._get_object_storage_port().compose(destination_key, sources, **kwargs)

    def host_storage_sha256(self, key: str):
        """计算对象内容 SHA-256。"""
        self._require_permission("plugin.storage.read")
        return self._get_object_storage_port().sha256(key)

    def host_storage_delete(self, key: str):
        """删除对象。"""
        self._require_permission("plugin.storage.delete")
        return self._get_object_storage_port().delete(key)

    def host_storage_list(self, prefix: str = ""):
        """按前缀列出对象。"""
        self._require_permission("plugin.storage.read")
        return self._get_object_storage_port().list(prefix)

    def host_storage_list_page(self, prefix: str = "", *, cursor: str | None = None, limit: int = 1000):
        """分页列出对象；沿用宿主的命名空间及读取权限校验。"""
        self._require_permission("plugin.storage.read")
        return self._get_object_storage_port().list_page(prefix, cursor=cursor, limit=limit)

    def host_create_git_source_archive(
        self,
        *,
        object_prefix: str,
        repository_url: str,
        ref: str,
        egress: str,
        credential_namespace: str = '',
        credential_key: str = '',
    ):
        """请求宿主创建 Git 源码归档，不向插件暴露凭据明文或宿主文件系统。"""
        self._require_permission('plugin.source.archive.create')
        self._require_permission('plugin.storage.write')
        return self._call_host_capability('source_archive.create_git', {
            'object_prefix': object_prefix, 'repository_url': repository_url, 'ref': ref,
            'egress': egress,
            'credential_namespace': credential_namespace, 'credential_key': credential_key,
        })

    def host_commit_git_file(self, **values):
        """向指定的确切 Git 分支头提交单个文本文件。"""
        self._require_exact_permission('plugin.source.edit.commit')
        return self._call_host_capability('source_edit.commit_git', values)

    def host_commit_git_added_files(self, **values):
        """向一个确切引用提交一批有界的新普通文件。"""
        self._require_exact_permission('plugin.source.add.commit')
        return self._call_host_capability('source_add.commit_git', values)

    def host_authenticated_http_request(
        self,
        *,
        egress: str,
        method: str,
        url: str,
        secret_ref: str,
        authorization_scheme: str,
        headers: tuple[tuple[str, str], ...] = (),
        params: tuple[tuple[str, str], ...] = (),
        json_body: Mapping[str, object] | None = None,
    ):
        """让宿主注入本插件 Secret 并通过命名出口发起请求。"""
        self._require_exact_permission("plugin.authenticated_http.request")
        from src.plugin_sdk.authenticated_http import AuthenticatedHttpRequest

        request = AuthenticatedHttpRequest(
            plugin_id=self._runtime_plugin_id(),
            egress=egress,
            method=method,
            url=url,
            secret_ref=secret_ref,
            authorization_scheme=authorization_scheme,
            headers=tuple(headers or ()),
            params=tuple(params or ()),
            json_body=json_body,
        )
        return self._call_host_capability("authenticated_http.request", request)

    def host_transfer_download(
        self,
        *,
        egress: str,
        sources: list[dict[str, object]],
        secret_ref: str = '',
        authorization_scheme: str = 'Bearer',
        concurrency: int = 4,
        segment_bytes: int | None = None,
        max_retries: int = 5,
        resume: bool = True,
        deadline_seconds: int = 1800,
    ) -> dict[str, object]:
        """在宿主传输线程池内并行下载大文件到本插件对象命名空间。

        插件沙箱不提供线程与套接字能力，因此并行、断点续传、重试和摘要校验
        全部由宿主完成。分块对象已存在即跳过，重复提交同一请求即为续传。

        Args:
            egress: 命名出口名称，必须在插件清单中声明。
            sources: 来源列表，每项含 url / destination_key 与可选
                size_bytes / sha256 / expected_etag。
            secret_ref: 可选的宿主 Secret 引用，用于注入认证头。
            authorization_scheme: 与 secret_ref 配套的认证方案。
            concurrency: 并发下载的文件数上限。
            segment_bytes: 单文件分块并行粒度；为空时使用宿主默认值。
            max_retries: 单个分块的最大重试次数。
            resume: 是否跳过已存在的目标分块与已完成文件。
            deadline_seconds: 整体传输期限。

        Returns:
            含 outcomes / bytes_written / failed_count 的结果字典。
        """
        self._require_exact_permission('plugin.transfer.download')
        from src.plugin_sdk.transfer import DEFAULT_TRANSFER_SEGMENT_BYTES

        payload = {
            'egress': egress,
            'sources': list(sources or ()),
            'secret_ref': secret_ref,
            'authorization_scheme': authorization_scheme,
            'concurrency': concurrency,
            'segment_bytes': (
                DEFAULT_TRANSFER_SEGMENT_BYTES if segment_bytes is None else segment_bytes
            ),
            'max_retries': max_retries,
            'resume': resume,
            'deadline_seconds': deadline_seconds,
        }
        return self._call_host_capability('transfer.download', payload)

    def host_read_s3_inventory(
        self,
        *,
        egress: str,
        bucket: str,
        region: str,
        secret_ref: str,
        prefix: str = "",
        max_pages: int = 32,
        max_items: int = 10_000,
    ):
        """完整读取一个 S3 前缀清单，不暴露密钥或凭据。"""
        self._require_exact_permission("plugin.s3.inventory.read")
        from src.plugin_sdk.s3_inventory import S3InventoryReadRequest

        request = S3InventoryReadRequest(
            plugin_id=self._runtime_plugin_id(),
            egress=egress,
            bucket=bucket,
            region=region,
            secret_ref=secret_ref,
            prefix=prefix,
            max_pages=max_pages,
            max_items=max_items,
        )
        return self._call_host_capability("s3_inventory.read", request)

    def host_issue_external_archive_lease(
        self,
        *,
        caller_plugin_id: str,
        project_id: str,
        egress: str,
        target_prefix: str,
        expires_at: int,
        max_archive_bytes: int,
        max_files: int,
        max_single_file_bytes: int,
        max_uncompressed_bytes: int,
        max_compression_ratio: float,
        lease_id: str = "",
    ):
        """签发外部归档导入租约（限定大小/文件数/压缩比上限）。"""
        self._require_exact_permission("plugin.external_archive.lease.issue")
        from src.apps.plugin.ports.external_archive_import import ExternalArchiveLeaseRequest

        plugin_id = self._runtime_plugin_id()
        request = ExternalArchiveLeaseRequest(
            issuer_plugin_id=plugin_id,
            caller_plugin_id=caller_plugin_id,
            target_plugin_id=plugin_id,
            project_id=project_id,
            egress=egress,
            target_prefix=target_prefix,
            expires_at=expires_at,
            max_archive_bytes=max_archive_bytes,
            max_files=max_files,
            max_single_file_bytes=max_single_file_bytes,
            max_uncompressed_bytes=max_uncompressed_bytes,
            max_compression_ratio=max_compression_ratio,
            lease_id=lease_id,
        )
        return self._call_host_capability("external_archive.lease.issue", request)

    def host_import_external_archive(
        self,
        *,
        lease_token: str,
        download_url: str,
        secret_ref: str = "",
        authorization_scheme: str = "",
    ):
        """凭租约令牌导入外部归档到本插件命名空间。"""
        self._require_exact_permission("plugin.external_archive.import")
        from src.apps.plugin.ports.external_archive_import import ExternalArchiveImportRequest

        request = ExternalArchiveImportRequest(
            caller_plugin_id=self._runtime_plugin_id(),
            lease_token=lease_token,
            download_url=download_url,
            secret_ref=secret_ref,
            authorization_scheme=authorization_scheme,
        )
        return self._call_host_capability("external_archive.import", request)

    def host_verify_external_archive_result(self, *, receipt: str, caller_plugin_id: str,
        project_id: str, lease_id: str, entries_digest: str, created_hashes_digest: str):
        """核验外部归档导入结果回执与摘要。"""
        self._require_exact_permission('plugin.external_archive.lease.issue')
        from src.apps.plugin.ports.external_archive_import import ExternalArchiveResultVerification
        request = ExternalArchiveResultVerification(target_plugin_id=self._runtime_plugin_id(),
            caller_plugin_id=caller_plugin_id, project_id=project_id, lease_id=lease_id,
            receipt=receipt, entries_digest=entries_digest, created_hashes_digest=created_hashes_digest)
        return self._call_host_capability('external_archive.result.verify', request)

    def host_request_node_artifact_upload(self, actor_context, node_uuid: str, local_path: str, namespace_key: str, **kwargs):
        """请求把节点本地文件上传为插件制品。"""
        self._require_permission("plugin.artifact.upload")
        return self.ctx.artifacts.request_upload(actor_context, node_uuid, local_path, namespace_key, **kwargs)

    def host_get_artifact_upload_status(self, request_id: str, requesting_user_id: int):
        """查询制品上传请求的状态。"""
        return self.ctx.artifacts.get_upload_status(request_id, requesting_user_id)

    def host_register_scheduler_job(self, job_id: str, schedule, task_type: str, payload: dict, single_instance: bool = True):
        """注册本插件的周期任务。

        插件每次加载都会重新声明全部 ``scheduler_jobs``；同一次进程内的重新
        加载（禁用再启用、热重载、宿主恢复）必须能覆盖自身旧定义，否则会因
        "调度任务已存在" 失败并记录 ERROR。``replace=True`` 只允许替换同一
        插件命名空间下的 job，跨插件占用同名 job 仍被拒绝。
        """
        self._require_permission("plugin.scheduler.register")
        from src.apps.plugin.ports.scheduler import SchedulerJobSpec

        normalized_schedule = _normalize_scheduler_schedule(schedule)
        spec = SchedulerJobSpec(
            plugin_id=self._runtime_plugin_id(),
            job_id=job_id,
            schedule=normalized_schedule,
            task_type=task_type,
            payload=dict(payload or {}),
            single_instance=bool(single_instance),
        )
        return self._get_scheduler_port().register_job(spec, replace=True)

    def host_unregister_scheduler_job(self, job_id: str):
        """注销本插件的周期任务。"""
        self._require_permission("plugin.scheduler.manage")
        return self._get_scheduler_port().unregister_job(self._runtime_plugin_id(), job_id)

    def host_list_scheduler_jobs(self):
        """列出本插件注册的周期任务。"""
        self._require_permission("plugin.scheduler.manage")
        return self._get_scheduler_port().list_jobs(self._runtime_plugin_id())

    def host_query_telemetry(self, actor_context, super_table: str, filters: tuple = (), time_range=None, aggregation=None):
        """查询遥测超级表（按插件作用域与执行身份过滤）。"""
        self._require_permission("plugin.telemetry.read")
        return self._get_telemetry_port().query(
            plugin_id=self._runtime_plugin_id(),
            actor_context=actor_context,
            super_table=super_table,
            filters=tuple(filters or ()),
            time_range=time_range,
            aggregation=aggregation,
        )

    def host_write_telemetry_metrics(self, project_id: str, stream: str, samples: tuple):
        """向本插件已声明的通用高频指标流写入不可变样本。"""
        self._require_permission('plugin.telemetry.write')
        return self._get_telemetry_port().write_metrics(
            plugin_id=self._runtime_plugin_id(),
            project_id=str(project_id),
            stream=str(stream),
            samples=tuple(samples or ()),
        )

    def host_enable_per_process_gpu(self, actor_context, node_uuid: str, **kwargs):
        """启用节点按进程加速器采样（需要 plugin.gpu_process.enable 权限）。"""
        self._require_permission("plugin.gpu_process.enable")
        return self.ctx.gpu_process.enable(actor_context, node_uuid, **kwargs)

    def host_disable_per_process_gpu(self, actor_context, node_uuid: str):
        """停止节点按进程加速器采样（需要 plugin.gpu_process.enable 权限）。"""
        self._require_permission("plugin.gpu_process.enable")
        return self.ctx.gpu_process.disable(actor_context, node_uuid)

    def host_configure_per_process_gpu(self, actor_context, node_uuid: str, config):
        """改写节点按进程加速器采样配置（需要 plugin.gpu_process.enable 权限）。"""
        self._require_permission("plugin.gpu_process.enable")
        return self.ctx.gpu_process.configure(actor_context, node_uuid, config)

    def host_get_per_process_gpu_config(self, actor_context, node_uuid: str):
        """读取节点按进程加速器采样配置（需要 plugin.gpu_process.read 权限）。"""
        self._require_permission("plugin.gpu_process.read")
        return self.ctx.gpu_process.get_config(actor_context, node_uuid)

    def host_resolve_user_ids_by_permission(self, permission_code: str, exclude_user_id: int | None = None, fallback_role_key: str = ""):
        """按权限码解析持有用户 ID 列表（可排除指定用户并按角色回退）。"""
        return self.ctx.users.ids_by_permission(permission_code, exclude_user_id, fallback_role_key)

    def host_get_user_permission_codes(self, user_id: int):
        """读取用户的权限码集合。"""
        return self.ctx.users.permission_codes(user_id)

    def host_get_user_role_id(self, user_id: int):
        """读取用户的角色 ID。"""
        return self.ctx.users.role_id(user_id)

    def host_get_user_summary(self, user_id: int):
        """读取单个用户的最小摘要信息。"""
        return self.host_get_user_summaries((int(user_id),)).get(int(user_id), {})

    def host_get_user_summaries(self, user_ids, *, presentation_only=False):
        """批量读取宿主允许暴露的最小用户摘要。

        供列表 API 使用，避免插件逐行调用 ``host_get_user_summary``。返回值仍
        维持旧 helper 的字段形态，调用方不会因无权/已禁用用户而获得额外信息。
        """
        normalized_ids = tuple(dict.fromkeys(int(user_id) for user_id in user_ids))
        if any(user_id <= 0 for user_id in normalized_ids):
            raise ValueError("user_ids 必须为正整数")
        if not normalized_ids:
            return {}
        try:
            if presentation_only:
                response = self.ctx.users.get_summaries(user_ids=normalized_ids, presentation_only=True)
            else:
                response = self.ctx.users.get_summaries(user_ids=normalized_ids)
        except AttributeError:
            if presentation_only:
                return {}
            return {
                user_id: dict(self.ctx.users.summary(user_id) or {})
                for user_id in normalized_ids
            }
        return {
            int(user.user_id): {
                "id": user.user_id,
                "user_id": user.user_id,
                "userName": user.username,
                "username": user.username,
                "realName": user.real_name,
                "real_name": user.real_name,
                "email": "" if presentation_only else user.email,
                "avatar": user.avatar,
            }
            for user in response.users
        }

    def host_get_user_account_status(self, user_id: int):
        """读取用户账号状态（激活、邮箱等最小信息）。"""
        response = self.ctx.users.get_account_status(user_id=int(user_id))
        return {
            "user_id": response.user_id,
            "is_active": response.is_active,
            "email": response.email,
        }

    def host_search_help(
        self,
        user_id: int,
        query: str,
        *,
        language: str = "zh-CN",
        limit: int = 5,
    ):
        """按最终用户权限检索系统与已启用插件注册的文档。"""

        return self.ctx.help.search(
            user_id,
            query,
            language=language,
            limit=limit,
        )

    def host_list_active_users(self):
        """分页拉取可见用户的最小摘要（上限 5000 条安全阈值）。"""
        if isinstance(self.ctx.users, UsersClient):
            result: list[dict[str, object]] = []
            page = 1
            while len(result) < 5000:
                response = self.ctx.users.list_visible(page=page, page_size=500)
                result.extend({
                    "id": user.user_id,
                    "user_id": user.user_id,
                    "userName": user.username,
                    "username": user.username,
                    "realName": user.real_name,
                    "real_name": user.real_name,
                    "email": user.email,
                    "avatar": user.avatar,
                } for user in response.users)
                if len(result) >= response.total or not response.users:
                    return result
                page += 1
            raise RuntimeError("可见用户数量超过 5000 条安全上限")
        return self.ctx.users.active_users()

    def host_list_ready_container_images(
        self,
        *,
        search: str = "",
        architecture: str = "",
        limit: int = 100,
    ):
        """列出就绪可用的容器镜像（可按名称与架构过滤）。"""
        self._require_permission("container.image.read")
        return self.ctx.container_images.list_ready(
            search=search,
            architecture=architecture,
            limit=limit,
        )

    def host_list_roles(self):
        """列出宿主角色。"""
        return self.ctx.users.roles()

    def host_check_user_permission(self, user_id: int, permission_code: str):
        """检查用户是否具备指定权限。"""
        if isinstance(self.ctx.users, UsersClient):
            return self.ctx.users.check_permission(
                user_id=int(user_id),
                permissions=(str(permission_code),),
            ).allowed
        return self.ctx.users.check_permission(user_id, permission_code)

    def host_resolve_oauth2_user(self, provider_id: str, profile: dict, **kwargs):
        """解析 OAuth2 登录档案对应的宿主用户。"""
        return self.ctx.oauth2.resolve_user(provider_id, profile, **kwargs)

    def host_record_user_login(self, user_id: int, ip_address: str = ""):
        """记录用户登录信息。"""
        return self.ctx.oauth2.record_login(user_id, ip_address)

    def host_get_system_audit_user_id(self):
        """返回后台任务使用的稳定系统审计用户 ID。"""
        return SYSTEM_AUDIT_USER_ID

    def issue_user_tokens(self, user_id: int, username: str):
        """为指定用户签发访问/刷新令牌。"""
        return self.ctx.auth.issue_tokens(user_id, username)

    def host_user_has_two_factor(self, user_id: int):
        """检查用户是否已绑定两步验证。"""
        return self.ctx.auth.has_two_factor(user_id)

    def host_get_two_factor_state(self, user_id: int, purpose: str = "operation"):
        """读取用户两步验证状态（按用途）。"""
        return self.ctx.auth.two_factor_state(user_id, purpose)

    def host_verify_two_factor(self, user_id: int, code: str, purpose: str = "operation", method: str = ""):
        """校验用户两步验证码。"""
        return self.ctx.auth.verify_two_factor(user_id, code, purpose, method)

    def send_notification(
        self,
        user_ids: list[int],
        title: str = "",
        content: str = "",
        level: str = "info",
        *,
        category: str = "",
        template_key: str = "",
        variables: dict | None = None,
        idempotency_key: str = "",
        link_url: str = "",
        link_label: str = "",
    ):
        """发送站内通知（``host_send_notification`` 的兼容别名）。"""
        return self.host_send_notification(
            user_ids,
            title,
            content,
            level,
            category=category,
            template_key=template_key,
            variables=variables,
            idempotency_key=idempotency_key,
            link_url=link_url,
            link_label=link_label,
        )
