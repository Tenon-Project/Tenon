from unittest.mock import patch
from uuid import uuid4

from django.core.cache import cache

from src.apps.plugin.services import enable_tasks
from src.tests.base import BaseTestCase
from src.util.response_serializers import api_success


class FeedAndEnableSecurityTests(BaseTestCase):
    def test_unauthenticated_routes(self):
        for path in ("audit/events", "audit/events/operation-1", f"plugins/sample/enable/{uuid4()}"):
            response = self.client.get("/api/" + path)
            self.assertIn(response.status_code, (401, 403))

    def test_task_is_scoped_and_single_flight(self):
        plugin = str(uuid4())
        with patch.object(enable_tasks._executor, "submit") as submit:
            first = enable_tasks.submit(10, plugin, False, False, api_success)
            second = enable_tasks.submit(10, plugin, False, False, api_success)
            self.assertEqual(first.data, second.data)
            submit.assert_called_once()
            task = first.data["data"]["task_id"]
            self.assertEqual(enable_tasks.result(11, plugin, task).status_code, 404)
            self.assertEqual(enable_tasks.result(10, "other", task).status_code, 404)
            self.assertEqual(enable_tasks.result(10, plugin, task).status_code, 202)
            with patch.object(enable_tasks.connections, "close_all"):
                run, key, lock, task_id, _, _ = submit.call_args.args
                run(key, lock, task_id, api_success, ())
            self.assertEqual(enable_tasks.result(10, plugin, task).data["status"], 1)
            cache.delete(key)
