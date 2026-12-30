"""插件事件总线：进程内事件订阅、分发与同步投递。"""
import asyncio
import inspect
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from typing import Any, Callable, Dict, List

from src.util.logger import Log


# 单个事件处理器的执行超时（秒），防止插件卡住整条事件分发链路
_EVENT_HANDLER_TIMEOUT_SECONDS = 30
# 订阅时显式声明的处理器超时上限（与插件沙箱执行预算一致）
_EVENT_HANDLER_MAX_TIMEOUT_SECONDS = 3600.0
# publish_sync 在已有运行中事件循环内桥接时复用的有界线程池，避免每次事件临时起线程
_SYNC_PUBLISH_EXECUTOR_LOCK = threading.Lock()
_SYNC_PUBLISH_EXECUTOR: ThreadPoolExecutor | None = None


def _get_sync_publish_executor() -> ThreadPoolExecutor:
    """惰性创建并返回同步发布复用的有界线程池。"""
    global _SYNC_PUBLISH_EXECUTOR
    if _SYNC_PUBLISH_EXECUTOR is None:
        with _SYNC_PUBLISH_EXECUTOR_LOCK:
            if _SYNC_PUBLISH_EXECUTOR is None:
                _SYNC_PUBLISH_EXECUTOR = ThreadPoolExecutor(
                    max_workers=8,
                    thread_name_prefix="EventBusSync",
                )
    return _SYNC_PUBLISH_EXECUTOR

# 宿主内置事件名冻结契约（模块级常量，供宿主发布方与契约测试静态导入）。
# runtime 内的 ``EventBus._builtin_events`` 是它的可变副本（插件自定义
# 事件经 register_custom_event 追加仅作用于实例副本），宿主发布校验
# （apps/core/events/host_publish.py）一律与本常量比对，不受运行时注册
# 影响；契约锁定"声明名 == 映射名 == 发布名"见
# tests/domain/test_event_name_contract.py。
BUILTIN_PLUGIN_EVENTS = frozenset({
    'node.online', 'node.offline', 'node.alarm', 'node.alarm_resolved',
    'node.info_updated', 'node.usage_updated', 'node.accelerator_inventory.updated',
    'command.submitted', 'command.executed', 'command.output',
    'command.completed', 'command.failed',
    'file.download_success', 'file.download_failure',
    'task.started', 'task.completed', 'task.failed',
    'group_task.executed', 'group_task.completed', 'group_task.failed',
    'terminal.session_created', 'terminal.session_closed',
    'user.login', 'user.logout', 'user.created', 'user.updated', 'user.disabled',
    'identity.user_sessions_revoked',
    'system.setting_changed', 'system.plugin_loaded', 'system.plugin_unloaded',
    # 集群/组/分发域事件（plugin_bridge 桥接目标名，无 cluster. 前缀；
    # 与域事件名 cluster.group.* / cluster.file_distribution.created 区分，
    # 契约锁定见 tests/domain/test_event_name_contract.py）
    'group.created', 'group.updated', 'group.deleted',
    'file_distribution.created',
    'cluster.drift_run_started', 'cluster.federation_step_completed',
    'cluster.node.tags_changed',
    # Playbook 生命周期 hook
    'playbook.before_run', 'playbook.step_complete', 'playbook.complete',
    # 漂移检测生命周期 hook
    'drift.before_run', 'drift.finding', 'drift.complete',
    # 联邦执行生命周期 hook
    'federation.before_execute', 'federation.step_complete',
    # 文件分发生命周期 hook
    'file_distribution.before_deploy', 'file_distribution.complete',
})
# 兼容说明：
# - ``command.complete``（2026-11 前内置）是「命令执行完成」结构 Hook 的历史名，
#   与命令完成结果事件 ``command.completed``（宿主经域事件桥接发布）语义重复
#   但无任何宿主发布方，属遗弃名；已从契约移除。插件改用 ``on_command_start``
#   订阅 ``command.executed`` 或 ``command.completed``（命令完成）对齐宿主发布。


class Event:
    """一次事件分发携带的不可变消息载荷。"""

    __slots__ = ('name', 'data', 'source_plugin', 'timestamp')

    def __init__(self, name: str, data: Any = None, source_plugin: str = ''):
        """构造事件对象并记录当前时间戳。

        Args:
            name: 事件名称。
            data: 事件数据载荷。
            source_plugin: 发布方插件 ID，缺省为空串。
        """
        import time
        self.name = name
        self.data = data
        self.source_plugin = source_plugin
        self.timestamp = time.time()


class EventDeliveryError(RuntimeError):
    """严格进程内投递无法送达全部订阅者时抛出。"""

    def __init__(self, event_name: str, failed_plugins: tuple[str, ...]):
        """记录失败事件名与插件清单并构造异常消息。

        Args:
            event_name: 投递失败的事件名称。
            failed_plugins: 处理失败的插件 ID 元组。
        """
        self.event_name = event_name
        self.failed_plugins = failed_plugins
        super().__init__(
            f"事件 {event_name} 投递失败: {', '.join(failed_plugins)}"
        )


class EventBus:
    """进程内插件事件总线单例：管理订阅、超时隔离与同步桥接发布。"""

    _instance = None
    _instance_lock = threading.Lock()

    def __new__(cls):
        """双重检查加锁创建总线单例，并初始化订阅表与内置事件副本。"""
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._subscribers = defaultdict(list)
                    # 内置契约的运行时副本：插件自定义事件经
                    # register_custom_event 追加只作用于此处，
                    # 不影响模块级冻结常量 BUILTIN_PLUGIN_EVENTS。
                    cls._instance._builtin_events = set(BUILTIN_PLUGIN_EVENTS)
        return cls._instance

    @classmethod
    def reset(cls):
        """清除单例实例，供测试或重启场景重新构造总线。"""
        cls._instance = None

    def subscribe(
        self,
        event_name: str,
        plugin_id: str,
        handler: Callable,
        timeout_seconds: float | None = None,
    ):
        """注册事件订阅者。

        ``timeout_seconds`` 用于声明该插件处理事件时可用的执行预算；未声明时
        沿用全局默认的短超时。插件需要在订阅回调中等待分钟级外部任务（例如
        跨节点环境准备）时，应从 manifest 的执行预算传入，不能依赖默认 30s。
        """
        if timeout_seconds is not None:
            if (
                isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not 0 < float(timeout_seconds) <= _EVENT_HANDLER_MAX_TIMEOUT_SECONDS
            ):
                raise ValueError("timeout_seconds 必须在 (0, 3600] 秒内")
            timeout_seconds = float(timeout_seconds)
        self._subscribers[event_name].append({
            'plugin_id': plugin_id,
            'handler': handler,
            'timeout_seconds': timeout_seconds,
        })
        Log.debug(f"[EventBus] 插件 {plugin_id} 订阅事件: {event_name}")

    @staticmethod
    def _subscriber_timeout_seconds(sub: Dict) -> float:
        """解析订阅者的事件处理超时，未声明时回退全局默认值。"""
        value = sub.get('timeout_seconds')
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and 0 < float(value) <= _EVENT_HANDLER_MAX_TIMEOUT_SECONDS
        ):
            return float(value)
        return float(_EVENT_HANDLER_TIMEOUT_SECONDS)

    def unsubscribe(self, event_name: str, plugin_id: str):
        """移除指定插件对某事件的订阅。"""
        self._subscribers[event_name] = [
            s for s in self._subscribers[event_name]
            if s['plugin_id'] != plugin_id
        ]

    def unsubscribe_all(self, plugin_id: str):
        """移除指定插件的全部事件订阅，并清理空事件表。"""
        for event_name in list(self._subscribers.keys()):
            self._subscribers[event_name] = [
                s for s in self._subscribers[event_name]
                if s['plugin_id'] != plugin_id
            ]
            if not self._subscribers[event_name]:
                del self._subscribers[event_name]

    @staticmethod
    async def _invoke_handler(handler: Callable[[Event], object], event: Event) -> object:
        """调用事件处理器，并等待同步包装器返回的可等待对象。"""
        from src.apps.plugin.core.sandbox import host_runtime_context

        with host_runtime_context():
            if inspect.iscoroutinefunction(handler):
                result = handler(event)
            else:
                from channels.db import database_sync_to_async
                result = await database_sync_to_async(handler, thread_sensitive=False)(event)
            if inspect.isawaitable(result):
                return await result
            return result

    async def _dispatch_single_subscriber(
        self,
        sub: Dict,
        event: Event,
        event_name: str,
        source_plugin: str,
    ) -> str | None:
        """带超时地调用单个订阅者处理器，失败时落转储并记日志。

        Args:
            sub: 订阅者记录，含 plugin_id、handler 与超时声明。
            event: 待分发的事件对象。
            event_name: 事件名称，用于日志与转储上下文。
            source_plugin: 发布方插件 ID。

        Returns:
            处理失败时返回插件 ID，成功返回 None。
        """
        plugin_id = str(sub['plugin_id'])
        timeout_seconds = self._subscriber_timeout_seconds(sub)
        try:
            handler = sub['handler']
            await asyncio.wait_for(
                self._invoke_handler(handler, event),
                timeout=timeout_seconds,
            )
            return None
        except asyncio.TimeoutError as exc:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump_async

            await capture_plugin_error_dump_async(
                plugin_id,
                exc,
                context=PluginDumpContext(
                    phase="plugin.event",
                    callable_name=event_name,
                    caller_plugin_id=str(source_plugin or "system"),
                    extra={"timeout_seconds": timeout_seconds},
                ),
            )
            Log.bind(plugin_id=plugin_id).error(
                f"[EventBus] 插件 {plugin_id} 处理事件 {event_name} 超时（{timeout_seconds:g}s），已跳过"
            )
            return plugin_id
        except Exception as e:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump_async

            await capture_plugin_error_dump_async(
                plugin_id,
                e,
                context=PluginDumpContext(
                    phase="plugin.event",
                    callable_name=event_name,
                    caller_plugin_id=str(source_plugin or "system"),
                ),
            )
            # 异常文本可能带出插件内部细节，写日志前先脱敏
            from src.plugin_sdk.security import safe_error
            Log.bind(plugin_id=plugin_id).error(
                f"[EventBus] 插件 {plugin_id} 处理事件 {event_name} 时出错: {safe_error(e)}"
            )
            return plugin_id

    async def publish(
        self,
        event_name: str,
        data: Any = None,
        source_plugin: str = 'system',
        raise_on_error: bool = False,
    ):
        """异步发布事件：单订阅者直调，多订阅者并发分发。

        Args:
            event_name: 事件名称。
            data: 事件数据载荷。
            source_plugin: 发布方插件 ID。
            raise_on_error: 为 True 时存在失败订阅者则抛出 EventDeliveryError。

        Raises:
            EventDeliveryError: raise_on_error 为 True 且有订阅者处理失败。
        """
        event = Event(event_name, data, source_plugin)
        subscribers = list(self._subscribers.get(event_name, ()))
        if not subscribers:
            return

        if len(subscribers) == 1:
            failed_one = await self._dispatch_single_subscriber(
                subscribers[0], event, event_name, source_plugin
            )
            failed_plugins = [failed_one] if failed_one else []
        else:
            results = await asyncio.gather(
                *(
                    self._dispatch_single_subscriber(sub, event, event_name, source_plugin)
                    for sub in subscribers
                )
            )
            failed_plugins = [item for item in results if item]
        if failed_plugins and raise_on_error:
            raise EventDeliveryError(event_name, tuple(failed_plugins))

    def publish_sync(
        self,
        event_name: str,
        data: Any = None,
        source_plugin: str = 'system',
        raise_on_error: bool = False,
    ):
        """同步发布事件：无运行中循环时直接运行，否则桥接到线程池等待。

        Args:
            event_name: 事件名称。
            data: 事件数据载荷。
            source_plugin: 发布方插件 ID。
            raise_on_error: 为 True 时存在失败订阅者则抛出异常。
        """
        if not self._subscribers.get(event_name):
            return

        def publish_coro():
            """按 raise_on_error 开关构造发布协程。"""
            if raise_on_error:
                return self.publish(event_name, data, source_plugin, True)
            return self.publish(event_name, data, source_plugin)

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(publish_coro())
            return

        def _runner():
            """在共享线程池内运行发布协程，失败时记日志并上抛。"""
            try:
                asyncio.run(publish_coro())
            except BaseException as exc:  # pragma: no cover - 防御性分支
                Log.error(f"[EventBus] 事件 {event_name} 同步投递失败: {exc}")
                raise

        future = _get_sync_publish_executor().submit(copy_context().run, _runner)
        future.result()

    def publish_sync_strict(
        self, event_name: str, data: Any = None, source_plugin: str = 'system'
    ):
        """以严格模式同步发布：任一订阅者失败即抛异常。"""
        return self.publish_sync(event_name, data, source_plugin, raise_on_error=True)

    def get_subscribers(self, event_name: str) -> List[Dict]:
        """返回指定事件的订阅者记录列表。"""
        return self._subscribers.get(event_name, [])

    def is_valid_event_name(self, event_name: str) -> bool:
        """判断事件名是否为内置事件或合法的「命名空间:名称」格式。"""
        if event_name in self._builtin_events:
            return True
        if ':' in event_name or '.' in event_name:
            parts = event_name.replace(':', '.').split('.')
            if len(parts) >= 2 and parts[0] and parts[1]:
                return True
        return False

    def register_custom_event(self, event_name: str):
        """注册插件自定义事件名到实例级事件表。

        Args:
            event_name: 事件名称，须为内置事件或「命名空间:名称」格式。

        Raises:
            ValueError: 事件名不符合合法格式。
        """
        if not self.is_valid_event_name(event_name):
            raise ValueError(f"无效的事件名: {event_name}，格式应为 'namespace:name'")
        if event_name not in self._builtin_events:
            self._builtin_events.add(event_name)

    def get_all_events(self) -> List[str]:
        """返回全部事件名（内置 + 已注册自定义）的排序列表。"""
        return sorted(self._builtin_events)
