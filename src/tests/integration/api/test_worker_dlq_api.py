from unittest.mock import patch

from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}})
class WorkerDLQApiTest(BaseTestCase):
    def setUp(self):
        super().setUp()
        from django.core.cache import cache
        from src.apps.workers import degradation
        cache.clear()
        degradation._breakers.clear()

    def test_dlq_list_requires_authentication(self):
        resp = self.client.get("/api/workers/dlq/")

        self.assertIn(resp.status_code, [401, 403])

    def test_worker_stats_requires_authentication(self):
        resp = self.client.get("/api/workers/stats/")

        self.assertIn(resp.status_code, [401, 403])

    def test_worker_stats_rejects_regular_user(self):
        self.auth_client(self.regular_token)

        resp = self.client.get("/api/workers/stats/")

        self.assertEqual(resp.status_code, 403)

    def test_dlq_list_returns_paginated_list(self):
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
        self.auth_client()

        resp = self.client.get("/api/workers/dlq/?pageSize=201")

        self.assertEqual(resp.status_code, 400)

    def test_worker_stats_returns_queue_handlers_and_dlq_summary(self):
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
