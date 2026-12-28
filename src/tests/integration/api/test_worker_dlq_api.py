"""Worker 死信队列（DLQ）与运行统计 API 集成测试。"""
from unittest.mock import patch

from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}})
class WorkerDLQApiTest(BaseTestCase):
    """DLQ 列表/确认/重试与 stats 端点的认证、分页与行为回归。"""

    def setUp(self):
        """清空缓存与熔断器状态，隔离用例间干扰。"""
        super().setUp()
        from django.core.cache import cache
        from src.apps.workers import degradation
        cache.clear()
        degradation._breakers.clear()

    def test_dlq_list_requires_authentication(self):
        """未认证访问 DLQ 列表返回 401/403。"""
        resp = self.client.get("/api/workers/dlq/")

        self.assertIn(resp.status_code, [401, 403])

    def test_worker_stats_requires_authentication(self):
        """未认证访问 worker 统计返回 401/403。"""
        resp = self.client.get("/api/workers/stats/")

        self.assertIn(resp.status_code, [401, 403])

    def test_worker_stats_rejects_regular_user(self):
        """普通用户访问 worker 统计返回 403。"""
        self.auth_client(self.regular_token)

        resp = self.client.get("/api/workers/stats/")

        self.assertEqual(resp.status_code, 403)

    def test_dlq_list_returns_paginated_list(self):
        """DLQ 列表返回统一分页结构（无 items 键、含 maxPage 等）。"""
        from src.apps.workers.dead_letter import DeadLetterQueue

        DeadLetterQueue.push(
            "task-1",
            "default",
            "tests.boom",
            {"value": 1},
            "boom",
            attempts=2,
        )
        self.auth_client()

        resp = self.client.get("/api/workers/dlq/?page=1&pageSize=10")

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], 1)
        self.assertNotIn("items", data["data"])
        self.assertEqual(data["data"]["maxPage"], 1)
        self.assertEqual(data["data"]["currentPage"], 1)
        self.assertEqual(data["data"]["list"][0]["task_id"], "task-1")
        self.assertEqual(data["data"]["list"][0]["error"], "boom")

    def test_dlq_list_limit_is_validated(self):
        """pageSize 超上限返回 400（查询参数校验）。"""
        self.auth_client()

        resp = self.client.get("/api/workers/dlq/?pageSize=201")

        self.assertEqual(resp.status_code, 400)

    def test_worker_stats_returns_queue_handlers_and_dlq_summary(self):
        """stats 端点返回队列长度、handler、DLQ 摘要、运行时与降级信息。"""
        from src.apps.workers.dead_letter import DeadLetterQueue
        from src.apps.workers.degradation import get_circuit_breaker

        DeadLetterQueue.push("task-stats", "telemetry", "tests.boom", {}, "boom")
        breaker = get_circuit_breaker("tdengine", failure_threshold=1, recovery_timeout=60)
        breaker.record_failure()
        self.auth_client()

        with patch(
            "src.apps.workers.services.monitoring.TaskQueue.queue_length",
            side_effect=lambda queue: 7 if queue == "telemetry" else 0,
        ):
            resp = self.client.get("/api/workers/stats/")

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], 1)
        data = body["data"]
        telemetry = next(item for item in data["queues"] if item["name"] == "telemetry")
        self.assertEqual(telemetry["pending"], 7)
        self.assertIn("telemetry:ingest_per_process_gpu", data["handlers"])
        self.assertEqual(data["dlq"]["count"], 1)
        self.assertEqual(data["dlq"]["recent"][0]["task_id"], "task-stats")
        self.assertIn(data["runtime"]["mode"], ["standalone", "embedded", "disabled"])
        self.assertIn("telemetry", data["runtime"]["embedded_queues"])
        self.assertEqual(data["retry_policies"]["default"]["max_attempts"], 3)
        self.assertEqual(data["degradation"]["policy"]["queue_full_threshold"], 10000)
        self.assertEqual(data["degradation"]["circuit_breakers"][0]["name"], "tdengine")
        self.assertEqual(data["degradation"]["circuit_breakers"][0]["state"], "open")
        self.assertFalse(data["degradation"]["circuit_breakers"][0]["available"])

    def test_dlq_ack_removes_record(self):
        """确认（ack）死信后记录被删除。"""
        from src.apps.workers.dead_letter import DeadLetterQueue

        DeadLetterQueue.push("task-ack", "default", "tests.boom", {}, "boom")
        self.auth_client()

        resp = self.client.post("/api/workers/dlq/task-ack/ack/", {}, format="json")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], 1)
        self.assertIsNone(DeadLetterQueue.get("task-ack"))

    def test_dlq_retry_requeues_task_and_acks_after_success(self):
        """死信重试必须真正重新入队，并在新任务成功后删除原死信。"""
        from src.apps.workers.dead_letter import DeadLetterQueue

        DeadLetterQueue.push(
            "task-retry",
            "plugin-scheduler",
            "tests.recoverable",
            {"value": 7},
            "temporary failure",
            attempts=3,
        )
        self.auth_client()

        with patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="task-replayed") as enqueue:
            resp = self.client.post("/api/workers/dlq/task-retry/retry/", {}, format="json")

        self.assertEqual(resp.status_code, 200)
        body = resp.json()["data"]
        self.assertEqual(body["status"], "requeued")
        self.assertEqual(body["replayed_task_id"], "task-replayed")
        enqueue.assert_called_once_with(
            queue="plugin-scheduler",
            task_type="tests.recoverable",
            payload={"value": 7},
            idempotency_key="dlq-replay:task-retry",
            source_dlq_task_id="task-retry",
        )
        self.assertIsNotNone(DeadLetterQueue.get("task-retry"))

        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as duplicate_enqueue:
            duplicate_resp = self.client.post("/api/workers/dlq/task-retry/retry/", {}, format="json")

        self.assertEqual(duplicate_resp.status_code, 200)
        self.assertEqual(duplicate_resp.json()["data"]["replayed_task_id"], "task-replayed")
        duplicate_enqueue.assert_not_called()
