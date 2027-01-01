"""生命周期测试：验证投递运行时不随构造预加载启动，且 fork 后正确重置。"""
import asyncio

import pytest

from src.apps.audit.services import asgi, delivery


def test_preload_constructor_does_not_start_and_lifespan_stops_off_loop(monkeypatch):
    """验证构造 ASGI 包装器不启动运行时，lifespan 事件在循环外正确启停投递。"""
    calls = []

    async def app(scope, receive, send):
        """记录应用层被调用的占位 ASGI 应用。"""
        calls.append("app")

    monkeypatch.setattr(asgi, "start_if_enabled", lambda: calls.append("start"))
    monkeypatch.setattr(asgi, "stop_if_running", lambda: calls.append("stop"))
    wrapped = asgi.AuditDeliveryASGI(app)
    assert calls == []

    async def run():
        """驱动 lifespan 启停与一次 http 请求的完整时序。"""
        incoming = iter(({"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}))
        messages = []

        async def receive():
            """按序返回预置的 lifespan 消息。"""
            return next(incoming)

        async def send(message):
            """收集发出的消息类型。"""
            messages.append(message["type"])

        await wrapped({"type": "lifespan"}, receive, send)
        assert messages == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
        await wrapped({"type": "http"}, receive, send)

    asyncio.run(run())
    assert calls == ["start", "stop", "start", "app"]


def test_after_fork_resets_inherited_runtime_and_lock(monkeypatch):
    """验证 fork 后继承的运行时、PID 与锁被重置为新实例。"""
    import threading
    old_lock = threading.Lock()
    monkeypatch.setattr(delivery, "_lock", old_lock)
    monkeypatch.setattr(delivery, "_runtime", object())
    monkeypatch.setattr(delivery, "_pid", 123)
    delivery._reset_after_fork()
    assert delivery._runtime is None
    assert delivery._pid == 0
    assert delivery._lock is not old_lock


def test_scheduler_runtime_starts_and_stops_even_when_runner_fails(monkeypatch):
    """常驻调度器启动可靠审计运行时，主循环失败也会释放运行时。"""
    from src.apps.scheduler.management.commands import run_scheduler

    calls = []

    class BrokenRunner:
        def run_forever(self):
            calls.append("run")
            raise RuntimeError("runner failed")

    monkeypatch.setattr(run_scheduler, "ensure_preflight_passed", lambda: None)
    monkeypatch.setattr(run_scheduler, "initialize_runtime_state_once", lambda: None)
    monkeypatch.setattr(run_scheduler, "SchedulerRunner", BrokenRunner)
    monkeypatch.setattr(run_scheduler, "_load_enabled_plugins", lambda: None)
    monkeypatch.setattr(run_scheduler, "_start_plugin_scheduler_adapter", lambda command: True)
    monkeypatch.setattr(run_scheduler, "register_builtin_scheduler_jobs", lambda runner: None)
    monkeypatch.setattr(run_scheduler, "_stop_plugin_scheduler_adapter", lambda: calls.append("scheduler-stop"))
    monkeypatch.setattr(delivery, "start_if_enabled", lambda: calls.append("audit-start"))
    monkeypatch.setattr(delivery, "stop_if_running", lambda: calls.append("audit-stop"))

    with pytest.raises(RuntimeError, match="runner failed"):
        run_scheduler.Command().handle(once=False)
    assert calls == ["audit-start", "run", "scheduler-stop", "audit-stop"]
