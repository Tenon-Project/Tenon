"""中央 PyPI 专用队列并发消费者回归。"""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from uuid import uuid4

import pytest
from django.db import connections

from src.apps.workers import task_queue
from src.apps.workers.runner import WorkerRunner
from src.apps.workers.runtime import worker_queue_lanes


@pytest.mark.django_db(transaction=True)
def test_two_preheat_consumers_execute_independent_targets_concurrently(monkeypatch):
    """首目标尚在解析时第二目标可被独立认领并执行，普通队列仍为单槽。"""
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", "pypi-lanes-" + uuid4().hex)
    monkeypatch.setenv("TENON_PACKAGE_PROXY_WORKERS", "2")
    started, release = Event(), Event()
    kind = "tests.pypi.parallel." + uuid4().hex

    def handler(payload):
        if payload["platform"] == "linux":
            started.set()
            assert release.wait(10)
        return {"platform": payload["platform"]}

    task_queue.register_handler(kind, handler)

    def consume(queue, task_id):
        try:
            delivery = task_queue.TaskQueue.claim(queue, timeout=2)
            assert delivery is not None and delivery.task["task_id"] == task_id
            WorkerRunner(queue, {})._process_delivery(delivery)
            return task_queue.TaskQueue.get_result(task_id)
        finally:
            connections.close_all()

    try:
        lanes = worker_queue_lanes(("package_proxy", "default"))
        assert lanes == (("package_proxy", 1), ("default", 1), ("package_proxy", 2))
        first = task_queue.TaskQueue.enqueue("package_proxy", kind, {"platform": "linux"})
        with ThreadPoolExecutor(max_workers=2) as pool:
            slow = pool.submit(consume, lanes[0][0], first)
            try:
                assert started.wait(5)
                second = task_queue.TaskQueue.enqueue("package_proxy", kind, {"platform": "windows"})
                fast = pool.submit(consume, lanes[2][0], second)
                assert fast.result(timeout=5)["result"] == {"platform": "windows"}
                assert not slow.done()
            finally:
                release.set()
            assert slow.result(timeout=5)["result"] == {"platform": "linux"}
    finally:
        task_queue.unregister_handler(kind)
