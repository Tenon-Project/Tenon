"""线程与事件循环隔离安全测试。

验证阻塞型操作不会拖垮事件循环或其他工作队列：诊断快照不泄漏帧变量、
旧环境变量不放宽嵌入式 worker 上限、单队列阻塞不影响其他队列消费、
事件循环停滞可从独立线程检出、签名缓存等待期间循环保持响应且拒绝重放、
认证线程池打满时 WebSocket/SSE 均按失败关闭策略隔离。
"""

import asyncio
import json
import secrets
import threading
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import pytest

from src.apps.performance.loop_watchdog import LoopWatchdog, thread_locations
from src.apps.performance import realtime_io
from src.apps.plugin.core.dedicated_queue import require_reserved_worker_queue_access
from src.apps.workers import task_queue
from src.apps.workers.runner import WorkerRunner
from src.apps.workers.runtime import DEFAULT_EMBEDDED_QUEUES, DEFAULT_STANDALONE_QUEUES


def test_diagnostic_has_no_frame_values_or_source():
    """诊断快照只含函数名，不泄漏帧局部变量值或源码。"""
    private_value = "token-" + uuid4().hex
    snapshot = str(thread_locations(threading.get_ident()))
    assert private_value not in snapshot
    assert "private_value" not in snapshot
    assert "test_diagnostic_has_no_frame_values_or_source" in snapshot


def test_embedded_old_limit_preserves_consumers(monkeypatch):
    """旧的队列数与并发上限环境变量不再放宽嵌入式 worker 配置。"""
    from src.apps.workers.runtime import get_worker_runtime_snapshot

    monkeypatch.setenv("TENON_EMBEDDED_WORKER_QUEUES", "default,plugin-scheduler,other")
    monkeypatch.setenv("TENON_EMBEDDED_WORKER_MAX_CONCURRENT", "2")
    snapshot = get_worker_runtime_snapshot()
    assert snapshot["embedded_queues"] == ["default", "plugin-scheduler", "plugin-execution", "plugin-cleanup", "plugin-materialization"]
    assert snapshot["embedded_max_concurrent"] == 5


@pytest.mark.django_db(transaction=True)
def test_blocked_execution_does_not_stop_other_queues(monkeypatch):
    """单个队列上的阻塞任务不会停止其他队列的消费。"""
    from concurrent.futures import ThreadPoolExecutor
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(name="sample", version="1", directory_name="sample", status="enabled")
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", "isolated-" + uuid4().hex)
    started, release = threading.Event(), threading.Event()

    def run(payload):
        """模拟任务处理器：block 载荷先挂起等待放行再完成。"""
        if payload["block"]:
            started.set()
            assert release.wait(10)
        return {"done": True}

    def consume(queue):
        """在指定队列上注册处理器并完整走一遍入队、认领与执行。"""
        name = "sample." + uuid4().hex
        lane = queue if queue in {"plugin-execution", "plugin-cleanup", "plugin-materialization"} else ""
        task_queue.register_handler(name, run, owner="sample", lane=lane)
        try:
            task_id = task_queue.TaskQueue.enqueue(queue, name, {"block": queue == "plugin-execution"})
            delivery = task_queue.TaskQueue.claim(queue, timeout=1)
            assert delivery.task["task_id"] == task_id
            WorkerRunner(queue, {})._process_delivery(delivery)
            assert task_queue.TaskQueue.get_result(task_id)["status"] == "ok"
        finally:
            task_queue.unregister_handler(name)

    with ThreadPoolExecutor(max_workers=2) as pool:
        slow = pool.submit(consume, "plugin-execution")
        try:
            assert started.wait(3)
            for queue in ("default", "plugin-scheduler", "plugin-cleanup", "plugin-materialization"):
                pool.submit(consume, queue).result(2)
            assert not slow.done()
        finally:
            release.set()
        slow.result(3)


def test_stall_detected_from_independent_thread(monkeypatch):
    """事件循环停滞后，独立看门狗线程能检出并记录告警。"""
    loop = asyncio.new_event_loop()
    probe = LoopWatchdog()
    stalled = threading.Event()
    resume = threading.Event()

    async def block():
        """占住事件循环：观察心跳后置位停滞标志并等待恢复。"""
        probe.observe()
        stalled.set()
        assert resume.wait(3)

    thread = threading.Thread(target=loop.run_until_complete, args=(block(),))
    thread.start()
    try:
        assert stalled.wait(2)
        with patch("src.apps.performance.loop_watchdog.Log.warning") as log:
            probe.check(probe.last_tick + 3)
            probe.check(probe.last_tick + 4)
            log.assert_called_once()
            assert "test_thread_isolation.py" in log.call_args.args[-1]
    finally:
        resume.set()
        thread.join(3)
        loop.close()


@pytest.mark.django_db(transaction=True)
async def test_signature_cache_wait_keeps_loop_responsive_and_rejects_replay(monkeypatch):
    """验签等待 Redis 时，其他协程仍能推进，同一消息只能执行一次。"""
    from django.core.cache import cache
    from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
    from src.util.signUtil import generate_signature

    secret = secrets.token_hex(32)
    events = []
    started, release = threading.Event(), threading.Event()
    original = cache.add

    def delayed_add(*args, **kwargs):
        """延迟版 cache.add：先挂起等待放行，再执行原始实现。"""
        started.set()
        if not release.wait(4):
            raise TimeoutError
        return original(*args, **kwargs)

    async def record(consumer, payload):
        """记录收到的 action 载荷供断言检查。"""
        events.append(payload)

    class Consumer(AsyncBaseConsumer):
        """验签流程测试替身：仅注册 task:add 一个 action。"""

        actions = {"task:add": record}

        async def connect(self):
            """连接钩子不应被触发，触发即断言失败。"""
            raise AssertionError("unexpected connect")

        async def disconnect(self, close_code):
            """断开钩子不应被触发，触发即断言失败。"""
            raise AssertionError("unexpected disconnect")

        async def close(self, code):
            """关闭时把关闭码记入事件列表。"""
            events.append(code)

        def _get_signature_secret(self):
            """返回本测试使用的验签密钥。"""
            return secret

        def _signature_nonce_scope(self):
            """返回 nonce 防重放作用域标识。"""
            return "isolation-test"

    consumer = Consumer()
    consumer.scope = {"client": ("127.0.0.1", 0)}
    payload = {"probe": 1}
    frame = json.dumps({"action": "task:add", "data": payload,
                        "_sign": generate_signature(secret, "task:add", payload)})
    monkeypatch.setattr(cache, "add", delayed_add)
    pending = asyncio.create_task(consumer._receive_authenticated(frame))
    try:
        assert await asyncio.to_thread(started.wait, 2)
        await asyncio.sleep(0)
        assert not pending.done() and not events
    finally:
        release.set()
        await pending
    await consumer._receive_authenticated(frame)
    assert events == [payload, 3001]


@pytest.mark.asyncio
async def test_busy_auth_fails_closed_and_sse_isolated(monkeypatch):
    """认证执行池被占满时 WebSocket 认证失败关闭，SSE 返回可重试的 503。"""
    from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
    from Tenon.sse_asgi import NativeSSEHttpRouter

    gate = threading.Event()
    started = threading.Event()
    def block():
        """占住执行池线程：置位开始标志后等待闸门放行。"""
        started.set()
        gate.wait(3)

    with realtime_io.RealtimeExecutor(1, 0, "auth-test") as pool:
        monkeypatch.setattr(realtime_io, "_ws_pool", pool)
        pending = pool.submit(block)
        try:
            assert await asyncio.to_thread(started.wait, 1)
            assert not pending.cancel()
            inner, send = AsyncMock(), AsyncMock()
            await JWTAuthMiddleware(inner)({"type": "websocket", "headers": [],
                "query_string": b"token=untrusted"}, AsyncMock(), send)
            inner.assert_not_awaited()
            send.assert_awaited_once_with({"type": "websocket.close", "code": 4013})
            assert await realtime_io.sse_lookup(lambda: 42)() == 42
            monkeypatch.setattr(realtime_io, "_sse_pool", pool)
            from src.apps.message.event_stream import MESSAGE_STREAM_PATH
            send.reset_mock()
            await NativeSSEHttpRouter(inner)({"type": "http", "path": MESSAGE_STREAM_PATH,
                "query_string": b"ws_ticket=untrusted"}, AsyncMock(), send)
            assert send.await_args_list[0].args[0]["status"] == 503
            assert (b"retry-after", b"5") in send.await_args_list[0].args[0]["headers"]
            inner.assert_not_awaited()
        finally:
            gate.set()
            pending.result(2)


def test_cold_plugin_request_does_not_load_or_grant_public_access(monkeypatch):
    """冷启动插件请求不触发运行时加载，也不被当作公开路由放行。"""
    from src.apps.plugin.api import plugin_api
    from src.middleware.AuthMiddleware import AuthMiddleware
    manager = plugin_api.plugin_manager
    load = Mock(side_effect=AssertionError("request loaded plugin"))
    monkeypatch.setattr(manager, "ensure_plugin_runtime_loaded", load)
    monkeypatch.setattr(plugin_api, "_plugin_is_enabled", lambda _: True)
    assert not AuthMiddleware._is_public_plugin_route("/api/plugins/cold/endpoint")
    plugin, response = plugin_api._get_enabled_plugin("cold")
    assert plugin is None and response.status_code == 503
    assert response["Retry-After"] == "5"
    load.assert_not_called()


@pytest.mark.parametrize("queue", ["plugin-execution", "plugin-cleanup", "plugin-materialization"])
def test_worker_lane_ownership(queue):
    """插件专用 lane 的处理器只允许所属插件访问，跨插件或跨 lane 访问被拒绝。"""
    assert queue in DEFAULT_STANDALONE_QUEUES and queue in DEFAULT_EMBEDDED_QUEUES
    name = "sample." + uuid4().hex
    task_queue.register_handler(name, lambda _: None, owner="sample", lane=queue)
    try:
        require_reserved_worker_queue_access("sample", queue, name)
        with pytest.raises(PermissionError):
            require_reserved_worker_queue_access("sample", "default", name)
        runner = WorkerRunner(queue, task_queue.get_all_handlers())
        with pytest.raises(PermissionError):
            require_reserved_worker_queue_access("other", "default", name)
        with pytest.raises(PermissionError):
            require_reserved_worker_queue_access("other", queue, name)
        with pytest.raises(PermissionError):
            require_reserved_worker_queue_access("sample", queue + ":claimed", name)
        with pytest.raises(PermissionError):
            require_reserved_worker_queue_access("sample", queue, name + ".missing")
    finally:
        task_queue.unregister_handler(name)
    assert runner._resolve_handler(name) is None
    with pytest.raises(PermissionError):
        require_reserved_worker_queue_access("other", "default", name)


def test_worker_defers_loading_handler_and_redirects_old_cleanup(monkeypatch):
    """插件加载中的处理器不被解析执行；投递到错误 lane 的任务按原 task_id 重定向。"""
    from src.apps.plugin.core.manager import plugin_manager

    name = "sample." + uuid4().hex
    handler = Mock()
    task_queue.register_handler(name, handler, owner="sample", lane="plugin-cleanup")
    try:
        runner = WorkerRunner("default", task_queue.get_all_handlers())
        monkeypatch.setattr(plugin_manager, "_loading_plugins", {"sample"})
        assert runner._resolve_handler(name) is None
        plugin_manager._loading_plugins.clear()
        task_id = str(uuid4())
        with patch.object(task_queue.TaskQueue, "enqueue") as enqueue:
            runner._process({"task_id": task_id, "task_type": name, "payload": {}})
        assert enqueue.call_args.args == ("plugin-cleanup", name, {})
        assert enqueue.call_args.kwargs["task_id"] == task_id
        handler.assert_not_called()
    finally:
        task_queue.unregister_handler(name)


def test_failed_idempotency_check_preserves_delivery(monkeypatch):
    """幂等锁检查失败（缓存不可用）时不执行处理器也不确认投递，投递保留待重试。"""
    runner = WorkerRunner("plugin-execution", {})
    handler = Mock()
    monkeypatch.setattr(task_queue, "handler_lane", lambda _: "plugin-execution")
    monkeypatch.setattr(runner, "_resolve_handler", lambda _: handler)
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    task_queue.TaskQueue.enqueue("plugin-execution", "sample.run", {})
    delivery = task_queue.TaskQueue.claim("plugin-execution", timeout=1)
    with patch("django.core.cache.cache.add", side_effect=ConnectionError), patch.object(
        task_queue.TaskQueue, "acknowledge"
    ) as ack:
        with pytest.raises(task_queue.WorkerQueueUnavailable):
            runner._process_delivery(delivery)
    handler.assert_not_called()
    ack.assert_not_called()


def test_foreign_handler_cannot_run_after_registration(monkeypatch):
    """其他插件入队的任务即使本地注册了同名处理器，也不会被错误执行。"""
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", "isolated-" + uuid4().hex)
    name = "sample." + uuid4().hex
    task_id = task_queue.TaskQueue.enqueue("custom", name, {}, producer_plugin_id="other")
    delivery = task_queue.TaskQueue.claim("custom", timeout=1)
    handler = Mock()
    task_queue.register_handler(name, handler, owner="sample")
    try:
        assert WorkerRunner._coalesce_retry_kwargs(delivery.task)["producer_plugin_id"] == "other"
        WorkerRunner("custom", {})._process_delivery(delivery)
        handler.assert_not_called()
        assert task_queue.TaskQueue.get_result(task_id)["reason"] == "owner_mismatch"
    finally:
        task_queue.unregister_handler(name)


@pytest.mark.django_db(transaction=True)
def test_disabled_plugin_cannot_consume_stale_registration():
    """插件被禁用后，其残留的处理器注册不再消费任务。"""
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(name="sample", version="1", directory_name="sample", status="disabled")
    name = "sample." + uuid4().hex
    handler = Mock()
    task_queue.register_handler(name, handler, owner="sample")
    try:
        task_id = str(uuid4())
        WorkerRunner("default", {})._process({"task_id": task_id, "task_type": name, "payload": {}})
        handler.assert_not_called()
        assert task_queue.TaskQueue.get_result(task_id)["reason"] == "plugin_disabled:sample"
    finally:
        task_queue.unregister_handler(name)


def test_unconfirmed_claim_expires_before_redelivery():
    """未确认的 claim 在租约到期前失效，锁按租约时长过期而非永久占住。"""
    from django.core.cache import cache
    from src.apps.workers.keys import worker_idempotency_key

    key, task = uuid4().hex, str(uuid4())
    add = cache.add

    def lost(*args, **kwargs):
        """模拟 add 成功但响应丢失：锁已写入后抛超时。"""
        assert 0 < kwargs["timeout"] < task_queue.CLAIM_LEASE_SECONDS
        assert add(*args, **kwargs)
        raise TimeoutError

    try:
        with patch.object(cache, "add", side_effect=lost), patch.object(cache, "get", side_effect=TimeoutError):
            with pytest.raises(task_queue.WorkerQueueUnavailable):
                WorkerRunner._acquire_idempotency_lock(key, task)
        assert cache.get(worker_idempotency_key(key))[0] == task
    finally:
        cache.delete(worker_idempotency_key(key))


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("different_id", [False, True])
@pytest.mark.parametrize("original_dlq", [False, True], ids=["settled", "dlq-replay"])
def test_running_duplicate_remains_claimed_and_failed_completion_replays_only_receipt(different_id, original_dlq, monkeypatch):
    """运行中的重复任务保持已认领状态；完成回执丢失后仅重放回执不重复执行。"""
    import hashlib
    from django.core.cache import cache
    from src.apps.workers.keys import worker_idempotency_key, worker_result_key
    from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY
    from src.util.redis_client import get_redis_client

    task_id, name = str(uuid4()), "example." + uuid4().hex
    handler = Mock(return_value={"done": True})
    runner = WorkerRunner("default", {name: handler})
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    task_queue.TaskQueue.enqueue("default", name, {}, task_id=task_id,
                                source_dlq_task_id=str(uuid4()) if original_dlq else None)
    delivery = task_queue.TaskQueue.claim("default", timeout=1)
    lock = runner._acquire_idempotency_lock(task_id, task_id)
    receipt = worker_result_key("completed:" + hashlib.sha256(lock[0].encode()).hexdigest())
    try:
        with patch.object(task_queue.TaskQueue, "acknowledge") as ack:
            runner._process_delivery(delivery)
            handler.assert_not_called()
            ack.assert_not_called()
            runner._release_idempotency_lock(task_id, lock[1])
            if original_dlq:
                with patch.object(WorkerRunner, "_update_owned_lock", return_value=False):
                    with pytest.raises(task_queue.WorkerQueueUnavailable):
                        runner._process_delivery(delivery)
            else:
                client = get_redis_client(write=True)
                execute = client.eval
                def lost_settlement(script, *args):
                    """模拟结算脚本响应丢失：成功结算回执丢失后抛连接错误。"""
                    result = execute(script, *args)
                    if script == task_queue._SETTLE_SUCCESS:
                        raise ConnectionError("lost completed settlement reply")
                    return result
                with patch.object(task_queue, "_redis", return_value=client), patch.object(client, "eval", side_effect=lost_settlement):
                    with pytest.raises(ConnectionError, match="lost completed settlement"):
                        runner._process_delivery(delivery)
            handler.assert_called_once()
            ack.assert_not_called()
            client = get_redis_client(write=True)
            assert client.ttl(cache.make_key(receipt)) >= CACHE_TTL_WORKER_IDEMPOTENCY - 2
            assert 0 < client.ttl(cache.make_key(worker_result_key(task_id))) <= task_queue.DEFAULT_TIMEOUT
            cache.delete(worker_idempotency_key(task_id))
            retry_id = str(uuid4()) if different_id else task_id
            task_queue.TaskQueue.enqueue("default", name, {}, task_id=retry_id, idempotency_key=task_id)
            retry = task_queue.TaskQueue.claim("default", timeout=1)
            if not different_id:
                runner.handlers.clear()
            with patch("src.apps.workers.degradation.get_circuit_breaker") as breaker:
                breaker.return_value.is_available.return_value = False
                runner._process_delivery(retry)
                breaker.assert_not_called()
            handler.assert_called_once()
            ack.assert_called_once_with(retry)
            assert task_queue.TaskQueue.get_result(task_id)["status"] == "ok"
            if different_id:
                assert task_queue.TaskQueue.get_result(retry_id)["status"] == "skipped"
    finally:
        cache.delete(worker_idempotency_key(task_id))
        cache.delete(receipt)
        task_queue.TaskQueue.delete_result(task_id)


def test_lost_add_response_recovers_only_same_invocation():
    """add 响应丢失时锁仍生效，且仅同一调用方可续期，他人无法抢占。"""
    from django.core.cache import cache
    from src.util.redis_client import get_redis_client
    from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY
    key = uuid4().hex
    task = str(uuid4())
    add = cache.add

    def lost(*args, **kwargs):
        """模拟 add 成功但响应丢失：锁已写入后抛超时。"""
        assert add(*args, **kwargs)
        raise TimeoutError

    with patch.object(cache, "add", side_effect=lost):
        lock = WorkerRunner._acquire_idempotency_lock(key, task)
    assert lock
    physical = cache.make_key(lock[0])
    redis = get_redis_client(write=True)
    try:
        assert 0 < redis.ttl(physical) < task_queue.CLAIM_LEASE_SECONDS
        WorkerRunner._release_idempotency_lock(key, (task, "expired-owner"))
        assert cache.get(lock[0]) == lock[1]
        WorkerRunner._extend_lock(lock, completed=True)
        WorkerRunner._extend_lock(lock, completed=False)
        assert redis.ttl(physical) >= CACHE_TTL_WORKER_IDEMPOTENCY - 2
        assert not WorkerRunner._acquire_idempotency_lock(key, task)
    finally:
        cache.delete(lock[0])
    assert cache.get(lock[0]) is None


def test_loading_runtime_does_not_expose_published_routes(monkeypatch):
    """运行时未就绪的插件不暴露其已声明的 API 路由，请求返回 503。"""
    from src.apps.plugin.api import plugin_api
    manager = plugin_api.plugin_manager
    monkeypatch.setitem(manager.registry._plugins, "pending", object())
    monkeypatch.setitem(manager.registry._api_routes, "pending", [{"path": "public"}])
    monkeypatch.setattr(manager._loader, "get_loaded_plugin", lambda _: {"ready": False})
    monkeypatch.setattr(plugin_api, "_plugin_is_enabled", lambda _: True)
    assert not plugin_api._ensure_plugin_api_routes_registered("pending")
    assert plugin_api._get_enabled_plugin("pending")[1].status_code == 503
