"""插件异步派发与调用上下文的安全测试。

覆盖跨插件调用的权限与启用校验、并发容量占用、事件发布的线程与身份保持、
节点回调的认证来源透传，以及路由缓存的共享边界。
"""
import asyncio
import threading
from types import SimpleNamespace

import pytest

from src.apps.plugin.core.invocation import get_current_invocation
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.core.sandbox import PluginSandbox, PluginExecutionError, PLUGIN_SYNC_CAPACITY_ERROR_TYPE
from src.apps.plugin.models import Plugin


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("kind", ["api", "hook"])
def test_dispatch_checks_enabled_once_and_enforces_scope(monkeypatch, django_assert_num_queries, kind):
    """跨插件调用只查一次启用状态，并强制校验调用方权限作用域。"""
    registry = PluginRegistry()
    monkeypatch.setattr(registry, "_is_enabled_plugin", PluginRegistry._is_enabled_plugin.__get__(registry))
    target = "dispatch-target"
    caller = "dispatch-source"
    row = Plugin.objects.create(name=target, version="1", status="enabled")
    permissions = {f"plugin.{kind}", f"plugin.{kind}:{target}.read"}
    monkeypatch.setitem(registry._plugin_dependencies, caller, [{"id": target}])
    monkeypatch.setitem(registry._plugins, target, object())
    monkeypatch.setitem(registry._plugin_contexts, caller, SimpleNamespace(has_permission=permissions.__contains__))
    monkeypatch.setitem(registry._plugin_contexts, target, SimpleNamespace(
        sandbox_disabled=False, plugin_dir=None, permissions=[], manifest={}, has_permission=lambda _: False,
    ))

    def handler():
        """返回当前调用上下文的调用方插件 id，用于验证身份透传。"""
        return get_current_invocation().caller_plugin_id

    if kind == "api":
        table = registry._plugin_apis
        sync, asynchronous = registry.call_plugin_api, registry.call_plugin_api_async
    else:
        table = registry._plugin_hooks
        sync, asynchronous = registry.trigger_plugin_hook, registry.trigger_plugin_hook_async
    monkeypatch.setitem(table, target, {"read": {"handler": handler}})
    assert asyncio.run(asynchronous(caller, target, "read")) == caller
    # 同步路径只允许一条查询完成启用状态检查。
    with django_assert_num_queries(1):
        assert sync(caller, target, "read") == caller
    permissions.remove(f"plugin.{kind}:{target}.read")
    with pytest.raises(PermissionError, match="审批"):
        asyncio.run(asynchronous(caller, target, "read"))
    row.status = "disabled"
    row.save(update_fields=["status"])
    with pytest.raises(PermissionError, match="未启用"):
        asyncio.run(asynchronous("system", target, "read"))


def test_cancelled_subscriber_retains_capacity_until_worker_exits(monkeypatch):
    """订阅者被取消后仍占用同步容量，直到工作线程真正退出。"""
    sandbox = PluginSandbox()
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(sandbox, "_sync_execution_slots", slots)
    started, finish = threading.Event(), threading.Event()

    def slow():
        """模拟耗时插件函数，等待外部释放。"""
        started.set()
        finish.wait(3)

    async def run():
        """执行取消场景并断言容量未被提前释放。"""
        task = asyncio.create_task(sandbox.execute_safe_async("dispatch-target", slow))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            # 工作线程仍在运行，新调用应因容量耗尽被拒。
            with pytest.raises(PluginExecutionError) as caught:
                await sandbox.execute_safe_async("dispatch-target", lambda: None)
            assert caught.value.error_type == PLUGIN_SYNC_CAPACITY_ERROR_TYPE
        finally:
            finish.set()

    asyncio.run(run())
    # 线程退出后容量必须归还。
    assert slots.acquire(timeout=2)
    slots.release()


def test_sdk_publish_waits_for_both_handler_types_and_keeps_identity(monkeypatch):
    """事件发布等待同步与异步订阅者，并保持调用身份正确。"""
    from src.apps.plugin.base import BasePlugin, PluginContext
    from src.apps.plugin.core.event_bus import EventBus, EventDeliveryError
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.plugin_sdk.context import PluginContext as SDKContext

    class Subscriber(BasePlugin):
        """仅用于事件订阅的最小插件实现。"""

        plugin_id = "dispatch-subscriber"

        def on_load(self):
            """加载时无需初始化。"""
            return None

    bus = EventBus()
    registry = PluginRegistry()
    event_name = "dispatch.updated"
    monkeypatch.setitem(bus._subscribers, event_name, [])
    plugin = Subscriber()
    context = PluginContext(plugin.plugin_id, bus, registry, ["event.subscribe"], "/tmp/dispatch")
    context.manifest = {"subscribed_events": [event_name]}
    plugin.set_context(context)
    monkeypatch.setitem(registry._plugin_contexts, plugin.plugin_id, context)
    source = SimpleNamespace(plugin_id="dispatch-source", plugin_dir="/tmp/source", context=PluginContext(
        "dispatch-source", bus, registry, ["event.publish"], "/tmp/source",
    ))
    sdk = SDKContext(source.plugin_id, PluginCapabilityGateway(source, {}))
    main_thread = threading.get_ident()
    release = threading.Event()
    observed = []

    def slow(event):
        """同步订阅者，必须在工作线程执行且等待释放。"""
        assert threading.get_ident() != main_thread
        assert release.wait(2)
        observed.append(get_current_invocation().caller_plugin_id)

    async def fast(event):
        """异步订阅者，必须留在主线程执行。"""
        assert threading.get_ident() == main_thread
        observed.append(get_current_invocation().target_plugin_id)
        release.set()

    plugin.subscribe_event(event_name, slow)
    plugin.subscribe_event(event_name, fast)
    asyncio.run(sdk.events.publish_async(event_name, {}, strict=True))
    # 先记录订阅方身份，再记录发布方身份，证明两类订阅者都被等待。
    assert observed == [plugin.plugin_id, source.plugin_id]
    assert get_current_invocation() is None

    async def fail(event):
        """构造投递失败的订阅者。"""
        raise ValueError("delivery failed")

    monkeypatch.setattr("src.apps.plugin.core.crash_dump.capture_plugin_error_dump", lambda *a, **kw: None)
    bus.subscribe(event_name, "failing-subscriber", fail)
    # 严格模式下投递失败必须上报具体插件。
    with pytest.raises(EventDeliveryError) as caught:
        asyncio.run(sdk.events.publish_async(event_name, strict=True))
    assert caught.value.failed_plugins == ("failing-subscriber",)
    source.context = PluginContext(source.plugin_id, bus, registry, [], "/tmp/source")
    # 缺少 event.publish 权限时发布必须被拒绝。
    with pytest.raises(PermissionError):
        asyncio.run(sdk.events.publish_async(event_name))


@pytest.mark.django_db(transaction=True)
def test_node_callback_yields_and_preserves_authenticated_origin(monkeypatch):
    """节点回调异步让出且保留已认证的节点来源，禁用后拒绝执行。"""
    from src.apps.plugin.core.invocation import get_authenticated_node_action_origin
    from src.apps.plugin.core.manager import plugin_manager

    name = "dispatch-node"
    action = f"plugin:{name}:progress"
    row = Plugin.objects.create(name=name, version="1", status="enabled")
    registry = plugin_manager.registry
    monkeypatch.setitem(registry._node_actions, name, {})
    monkeypatch.setitem(registry._plugin_contexts, name, SimpleNamespace(
        sandbox_disabled=False, permissions=[], plugin_dir=None,
    ))
    started, release = threading.Event(), threading.Event()

    def handler(payload):
        """阻塞式节点 action 处理器，用于观察认证来源上下文。"""
        started.set()
        assert release.wait(2)
        origin = get_authenticated_node_action_origin()
        return {"node": origin.node_uuid, "action": origin.action}

    registry.register_node_action(name, "progress", handler, protocol_version=8)

    async def run():
        """验证未认证被拒、已认证透传、结束后上下文清空。"""
        assert "error" in await plugin_manager.handle_plugin_action(action, {})
        assert not started.is_set()
        # 载荷里的 node_uuid 可伪造，认证来源必须覆盖它。
        task = asyncio.create_task(plugin_manager.handle_plugin_action(
            action, {"node_uuid": "forged"}, authenticated_node_uuid="actual",
        ))
        assert await asyncio.to_thread(started.wait, 2)
        release.set()
        assert await task == {"node": "actual", "action": action}
        assert get_authenticated_node_action_origin() is None

    asyncio.run(run())
    row.status = "disabled"
    row.save(update_fields=["status"])
    assert asyncio.run(plugin_manager.handle_plugin_action(
        action, {}, authenticated_node_uuid="actual",
    )) == {"error": "插件不可用"}


def test_route_cache_shares_only_the_template(monkeypatch):
    """路由缓存只共享模板，清单权限变更必须触发重新编译。"""
    from src.apps.plugin.api import plugin_api
    from src.apps.plugin.core.manager import plugin_manager

    template = "jobs/<int:job>/logs/<path:file>"
    routes = [{"path": template, "required_permission": "plugin.manage"}]
    monkeypatch.setitem(plugin_manager.registry._api_routes, "dispatch", routes)
    monkeypatch.setitem(plugin_manager.registry._plugins, "dispatch", object())
    info = {"manifest": {"api_routes": [{"path": template, "handler": "logs"}]}}
    monkeypatch.setattr(plugin_manager._loader, "get_loaded_plugin", lambda _: info)
    ensure = plugin_api._ensure_plugin_api_routes_registered
    assert ensure("dispatch", "missing") is routes
    assert plugin_api._match_plugin_route(template, "jobs/3/logs/a") == {"job": 3, "file": "a"}
    hits = plugin_api._compile_plugin_route.cache_info().hits
    routes[0]["required_permission"] = "logs.read"
    assert ensure("dispatch", "jobs/4/logs/b/c")[0]["required_permission"] == "logs.read"
    assert plugin_api._match_plugin_route(template, "jobs/4/logs/b/c") == {"job": 4, "file": "b/c"}
    assert plugin_api._compile_plugin_route.cache_info().hits > hits
