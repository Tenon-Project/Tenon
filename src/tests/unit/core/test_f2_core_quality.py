"""核心质量契约测试：审计发布、待处理结果存储、背压与插件事件桥接。"""
import asyncio
from datetime import datetime
import json
import time

import pytest


@pytest.mark.django_db
def test_audit_publisher_degrades_unregistered_action(monkeypatch):
    """未注册动作的审计写入应降级为告警级记录并保持敏感标记。"""
    from src.apps.core.audit import publisher
    from src.apps.core.contracts.audit import AuditRecord

    events = []
    monkeypatch.setattr(publisher.default_event_bus, "publish", lambda event: events.append(event))
    monkeypatch.setattr(publisher.transaction, "on_commit", lambda callback: callback())

    record = publisher.AuditPublisher.write(
        action_id="unknown.module.action",
        actor=None,
        content="fallback",
        payload={"ok": True},
    )

    assert isinstance(record, AuditRecord)
    assert record.action_id == "unknown.module.action"
    assert record.module_id == "unregistered"
    assert record.severity == "warn"
    assert record.sensitive is True
    assert len(events) == 1
    assert events[0].payload is record


def test_pending_result_store_uses_redis_adapter(monkeypatch):
    """待处理结果存储应经 Redis 适配器写入命令流。"""
    from src.apps.core.realtime import pending_result as module

    calls = []

    class FakeRedis:
        """记录 XADD 调用的 Redis 流客户端替身。"""

        def xadd(self, stream_key, payload, maxlen):
            """记录一次流写入参数。"""
            calls.append((stream_key, payload, maxlen))

    monkeypatch.setattr(module, "get_redis_client", lambda key, write=False: FakeRedis())
    store = module.PendingResultStore()
    store.resolve("req-1", {"ok": True})

    assert calls == [
        (
            "sm:command_stream:req-1",
            {"data": json.dumps({"ok": True})},
            10,
        )
    ]


def test_pending_result_store_discard_is_idempotent_and_cancels_future():
    """丢弃请求应幂等，并取消已创建的 future。"""
    from src.apps.core.realtime import pending_result as module

    async def run_case():
        """在事件循环中执行丢弃流程并断言状态。"""
        store = module.PendingResultStore()
        future = store.create_future("req-discard")

        store.discard("req-discard")
        store.discard("req-discard")

        assert future.cancelled()
        assert "req-discard" not in store._futures

    asyncio.run(run_case())


def test_pending_result_wait_races_cross_process_stream_without_future_timeout(monkeypatch):
    """等待应优先命中跨进程流结果，无需等满 future 超时。"""
    from src.apps.core.realtime import pending_result as module

    async def fake_stream_wait(request_id, timeout):
        """模拟流侧立即返回跨进程结果。"""
        assert request_id == "req-cross-process"
        return {"status_code": 0, "source": "stream"}

    monkeypatch.setattr(module, "_wait_stream_event", fake_stream_wait)

    async def run_case():
        """测量等待耗时并回收 store/future 状态。"""
        store = module.PendingResultStore()
        future = store.create_future("req-cross-process")
        started = time.monotonic()
        result = await store.wait(
            "req-cross-process",
            future,
            timeout=0.25,
        )
        elapsed = time.monotonic() - started
        return store, future, result, elapsed

    store, future, result, elapsed = asyncio.run(run_case())

    assert result == {"status_code": 0, "source": "stream"}
    assert elapsed < 0.1
    assert future.cancelled()
    assert "req-cross-process" not in store._futures


def test_pending_result_wait_reaps_losing_stream_task(monkeypatch):
    """本地 future 先完成时，落败的流等待任务应被回收。"""
    from src.apps.core.realtime import pending_result as module

    stream_finalized = False

    async def never_finishes(_request_id, timeout):
        """永不完成，用于验证落败任务被清理。"""
        nonlocal stream_finalized
        try:
            await asyncio.Future()
        finally:
            stream_finalized = True

    monkeypatch.setattr(module, "_wait_stream_event", never_finishes)

    async def run_case():
        """先由 future 侧给出结果，再观察等待返回值。"""
        store = module.PendingResultStore()
        future = store.create_future("req-local")
        asyncio.get_running_loop().call_soon(
            store.resolve,
            "req-local",
            {"status_code": 0, "source": "future"},
        )
        return await store.wait("req-local", future, timeout=0.25)

    result = asyncio.run(run_case())

    assert result == {"status_code": 0, "source": "future"}
    assert stream_finalized


@pytest.mark.django_db
def test_llm_registry_reads_plugin_settings_by_full_key():
    """LLM 注册表应按完整键名读取插件设置。"""
    from src.apps.core.llm.registry import _plugin_setting_values
    from src.apps.setting.models import Settings

    Settings.objects.create(key="plugin.demo.enabled", value="false")
    Settings.objects.create(key="plugin.demo.api_key", value="configured")

    values = _plugin_setting_values(
        "demo",
        [{"enabled_setting": "enabled", "required_settings": ["api_key"]}],
        {"enabled": "true", "api_key": ""},
    )

    assert values["enabled"] == "false"
    assert values["api_key"] == "configured"


def test_gateway_grpc_client_rejects_when_atomic_backpressure_gate_is_full(monkeypatch):
    """背压闸门占满时 gRPC 客户端应立即拒绝并给出背压错误码。"""
    from src.apps.core.realtime.gateway_client import GatewayGrpcClient, GatewayRpcError

    class BlockAllBackpressure:
        """始终拒绝准入的背压执行器替身。"""

        calls = []

        @staticmethod
        def try_acquire(node_uuid):
            """记录节点标识并恒返回拒绝。"""
            BlockAllBackpressure.calls.append(node_uuid)
            return False

    monkeypatch.setattr(
        "src.apps.core.realtime.gateway_client._read_gateway_route_from_redis",
        lambda node_uuid: {"internal_grpc_addr": "127.0.0.1:9091", "gateway_id": "gw-test"},
    )
    client = GatewayGrpcClient(backpressure_enforcer=BlockAllBackpressure)
    try:
        with pytest.raises(GatewayRpcError) as exc_info:
            client.invoke_unary_sync(
                "node-a",
                "/tenon.node.v1.DockerService/InspectContainer",
                b"",
                response_cls=lambda: None,
            )
    finally:
        pass

    assert exc_info.value.code == "NODE_BACKPRESSURE_LIMIT_EXCEEDED"
    assert BlockAllBackpressure.calls == ["node-a"]


def test_pending_result_stream_wait_uses_redis_adapter(monkeypatch):
    """流等待应经 Redis 适配器读取命令流并解析载荷。"""
    from src.apps.core.realtime import pending_result as module

    class FakeRedis:
        """返回固定流条目的 Redis 客户端替身。"""

        def xread(self, streams, count, block):
            """校验流键并返回一条已完成的结果。"""
            assert streams == {"sm:command_stream:req-2": "0"}
            return [("sm:command_stream:req-2", [("1-0", {"data": json.dumps({"done": True})})])]

    monkeypatch.setattr(module, "get_redis_client", lambda key, write=False: FakeRedis())

    result = asyncio.run(module._wait_stream_event("req-2", timeout=0.1))

    assert result == {"done": True}


def test_pending_result_stream_advances_cursor_and_bounds_cancelled_thread(monkeypatch):
    """流游标应随读取推进，且阻塞时长受取消边界约束。"""
    from src.apps.core.realtime import pending_result as module

    calls = []

    class FakeRedis:
        """首次返回残缺 JSON、后续返回完整结果的客户端替身。"""

        def xread(self, streams, count, block):
            """记录读取参数并按调用次序返回不同条目。"""
            calls.append((streams, block))
            if len(calls) == 1:
                return [("stream", [("1-0", {"data": "{"})])]
            return [("stream", [("2-0", {"data": json.dumps({"done": True})})])]

    monkeypatch.setattr(module, "get_redis_client", lambda key, write=False: FakeRedis())
    monkeypatch.setattr(module.cache, "get", lambda _key: None)

    result = asyncio.run(module._wait_stream_event("req-cursor", timeout=0.5))

    assert result == {"done": True}
    assert calls[0][0] == {"sm:command_stream:req-cursor": "0"}
    assert calls[1][0] == {"sm:command_stream:req-cursor": "1-0"}
    assert all(block <= 250 for _, block in calls)


def test_plugin_bridge_maps_cluster_command_and_group_task_events():
    """集群命令与定时任务事件应映射到插件总线事件名。"""
    from src.apps.core.events import plugin_bridge
    from src.apps.group.events import ClusterEventTypes

    assert not hasattr(ClusterEventTypes, "CLUSTER_COMMAND_COMPLETE")
    assert "cluster.command.complete" not in plugin_bridge._EVENT_MAP

    expected = {
        ClusterEventTypes.CLUSTER_COMMAND_SUBMITTED: "command.submitted",
        ClusterEventTypes.CLUSTER_COMMAND_COMPLETED: "command.completed",
        ClusterEventTypes.CLUSTER_COMMAND_FAILED: "command.failed",
        ClusterEventTypes.GROUP_TASK_EXECUTED: "group_task.executed",
        ClusterEventTypes.GROUP_TASK_COMPLETED: "group_task.completed",
        ClusterEventTypes.GROUP_TASK_FAILED: "group_task.failed",
    }

    for event_type, plugin_event_name in expected.items():
        assert plugin_bridge._EVENT_MAP[event_type] == plugin_event_name


def test_plugin_bridge_forwards_domain_event_payload(monkeypatch):
    """领域事件应带完整上下文转发到插件事件总线。"""
    from src.apps.core.contracts.events import DomainEvent
    from src.apps.core.events import plugin_bridge
    from src.apps.group.events import ClusterEventTypes

    published = []

    class FakePluginEventBus:
        """记录同步发布调用的插件事件总线替身。"""

        def publish_sync(self, event_name, payload):
            """记录事件名与载荷。"""
            published.append((event_name, payload))

    monkeypatch.setattr("src.apps.plugin.core.event_bus.EventBus", lambda: FakePluginEventBus())

    event = DomainEvent(
        event_id="event-1",
        event_type=ClusterEventTypes.GROUP_TASK_FAILED,
        occurred_at=datetime(2026, 7, 3, 0, 0, 0),
        actor=None,
        payload={"task_uuid": "task-1", "reason": "failed"},
        aggregate_type="GroupTask",
        aggregate_id="task-1",
    )

    plugin_bridge._bridge_to_plugin_bus(event)

    assert published == [
        (
            "group_task.failed",
            {
                "event_id": "event-1",
                "event_type": ClusterEventTypes.GROUP_TASK_FAILED,
                "payload": {"task_uuid": "task-1", "reason": "failed"},
                "aggregate_type": "GroupTask",
                "aggregate_id": "task-1",
            },
        )
    ]
