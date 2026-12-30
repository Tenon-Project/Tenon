from types import SimpleNamespace
from uuid import uuid4
import time

import pytest

from src.apps.plugin.core import port_adapters, schedule_demand as gate
from src.apps.plugin.core.data_contracts import CacheKeyFieldGrant, CacheNamespaceGrant
from src.apps.plugin.core.plugin_cache import PluginCacheGateway
from src.apps.plugin.ports.scheduler import IntervalSchedule, SchedulerJobSpec
from src.apps.workers import task_queue
from src.apps.workers.runner import WorkerRunner
from src.plugin_sdk import schedule_demand as demand
from src.plugin_sdk.cache_namespace import CacheClient, CacheKey
from src.plugin_sdk.runtime import bind_context


@pytest.mark.django_db(transaction=True)
def test_idle_monitor_producer_real_redis_postgres_receipts(monkeypatch):
    from django.db import connection
    from src.apps.plugin.models import Plugin
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.workers.models import WorkerExecution

    if connection.vendor != "postgresql":
        pytest.skip("requires PostgreSQL")
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", "runner-monitor-test-" + uuid4().hex)
    owner = "sample-poller"
    task = "sample_poller.refresh"
    Plugin.objects.create(name=owner, directory_name=owner, version="1", status="enabled")
    grant = CacheNamespaceGrant(
        name=demand.NAMESPACE, operations=frozenset({"get", "set", "delete"}),
        key_fields=(CacheKeyFieldGrant("scope", "enum", enum_values=("wake", "idle")),),
        default_ttl_seconds=5, max_ttl_seconds=86400, max_value_bytes=512,
        loss_tolerance="acceptable", recovery="refresh", sensitive=False,
    )
    active_grant = CacheNamespaceGrant(
        name="pending", operations=frozenset({"get", "set", "delete"}),
        key_fields=(CacheKeyFieldGrant("scope", "enum", enum_values=("active",)),),
        default_ttl_seconds=604800, max_ttl_seconds=604800, max_value_bytes=262144,
        loss_tolerance="recoverable", recovery="refresh", sensitive=False,
    )
    gateway = PluginCacheGateway(plugin_id=owner, grants=(grant, active_grant))

    class Gateway:
        def call_cache(self, namespace, operation, request):
            return gateway.call(namespace, operation, request)

    runtime = SimpleNamespace(cache=CacheClient(Gateway()))
    registry = SimpleNamespace(context=SimpleNamespace(capability_set=SimpleNamespace(cache_namespaces=(grant, active_grant))))
    monkeypatch.setattr(plugin_manager.registry, "get_plugin", lambda pid: registry if pid == owner else None)
    ns = runtime.cache.namespace(demand.NAMESPACE)
    active_ns = runtime.cache.namespace("pending")
    active_key = CacheKey({"scope": "active"})
    wall = time.time()
    clock = SimpleNamespace(now=0.0)
    fake_time = SimpleNamespace(time=lambda: wall + clock.now, monotonic=lambda: clock.now)
    monkeypatch.setattr(port_adapters, "time", fake_time)
    monkeypatch.setattr(demand, "time", fake_time)
    spec = SchedulerJobSpec(owner, "refresh", IntervalSchedule(1), task, {})
    truth = {"active": False, "unknown": False}
    actual_runs = []
    def handler(_):
        with bind_context(runtime):
            epoch = demand.begin_observation()
            if not truth["unknown"]:
                active_ns.set(key=active_key, value='["test-handle"]' if truth["active"] else "[]",
                              ttl_seconds=604800)
            if not truth["active"] and not truth["unknown"]:
                demand.record_verified_idle(epoch, job_id=spec.job_id, index="pending")
        actual_runs.append(clock.now)
        return {"scanned": int(truth["active"]), "errors": int(truth["unknown"])}
    task_queue.register_handler(task, handler, owner=owner)
    adapter = port_adapters.SchedulerPortAdapter(task_queue_cls=task_queue.TaskQueue,
                                                queue_grant_resolver=lambda _: None)
    def tick(t, sched=adapter):
        clock.now = t
        prior = len(actual_runs)
        sched._tick(spec)
        delivery = task_queue.TaskQueue.claim("plugin-scheduler", timeout=0)
        if delivery:
            WorkerRunner("plugin-scheduler", {})._process_delivery(delivery)
            assert task_queue.TaskQueue.get_result(delivery.task["task_id"])["status"] == "ok"
        return len(actual_runs) - prior
    try:
        with bind_context(runtime):
            demand.wake_schedule_demand()
        for t in range(60):
            tick(t)
        assert len(actual_runs) == 12
        assert not gate.verified_idle(owner, "other", now_ms=int(fake_time.time() * 1000))
        assert not gate.verified_idle("other", spec.job_id, now_ms=int(fake_time.time() * 1000))
        assert WorkerExecution.objects.filter(plugin_id=owner, completed_at__isnull=False).count() == 12
        clock.now = 60
        with bind_context(runtime):
            stale = demand.begin_observation()
            assert demand.wake_schedule_demand()
            assert not demand.record_verified_idle(stale, job_id=spec.job_id, index="pending")
        truth["active"] = True
        for t in range(60, 120):
            assert tick(t) == 1
        assert len(actual_runs) == 72
        truth["active"] = False
        assert tick(120) == 1
        assert tick(121) == 0
        active_ns.delete(key=active_key)
        assert tick(122) == 1
        ns.delete(key=demand.EPOCH_KEY)
        assert tick(123) == 1
        ns.set(key=demand.PROOF_KEY, value={"epoch": True, "verified_at_ms": 1}, ttl_seconds=5)
        assert tick(124) == 1
        fresh = port_adapters.SchedulerPortAdapter(task_queue_cls=task_queue.TaskQueue,
                                                   queue_grant_resolver=lambda _: None)
        assert tick(125, fresh) == 1
        truth["unknown"] = True
        with bind_context(runtime):
            demand.wake_schedule_demand()
        assert tick(126, fresh) == 1
        assert tick(127, fresh) == 1
        assert WorkerExecution.objects.filter(plugin_id=owner, completed_at__isnull=False).count() == len(actual_runs)
        assert not WorkerExecution.objects.filter(plugin_id=owner, completed_at__isnull=True).exists()
    finally:
        task_queue.unregister_handler(task)

