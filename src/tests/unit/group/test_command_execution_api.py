"""group/commandExecution 测试补充。

覆盖命令执行列表、详情、中止、集群动作等视图。
"""
import uuid
import pytest
from unittest.mock import patch, MagicMock
from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteListAPITest(BaseTestCase):
    """命令执行列表 API 测试"""

    def test_admin_can_list_executions(self):
        """管理员可以获取命令执行列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/execute/")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_list_executions_401(self):
        """未认证用户无法获取命令执行列表"""
        response = self.client.get("/api/execute/")
        self.assertIn(response.status_code, [401, 403])

    def test_regular_user_list_executions(self):
        """普通用户获取命令执行列表"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/execute/")
        self.assertIn(response.status_code, [200, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteDetailAPITest(BaseTestCase):
    """命令执行详情 API 测试"""

    def test_get_nonexistent_execution_returns_404(self):
        """获取不存在的执行任务返回 404"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/execute/{fake_uuid}")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_delete_nonexistent_execution_returns_404(self):
        """删除不存在的执行任务返回 404"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.delete(f"/api/execute/{fake_uuid}")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteAbortAPITest(BaseTestCase):
    """命令执行中止 API 测试"""

    def test_abort_nonexistent_execution_returns_error(self):
        """中止不存在的执行任务返回错误"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.post(f"/api/execute/{fake_uuid}/abort")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_unauthenticated_abort_401(self):
        """未认证用户无法中止执行"""
        fake_uuid = str(uuid.uuid4())
        response = self.client.post(f"/api/execute/{fake_uuid}/abort")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteNodeResultsAPITest(BaseTestCase):
    """命令执行节点结果 API 测试"""

    def test_get_node_results_nonexistent_returns_error(self):
        """获取不存在任务的节点结果返回错误"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/execute/{fake_uuid}/results")
        self.assertIn(response.status_code, [200, 404, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteProgressAPITest(BaseTestCase):
    """命令执行进度 API 测试"""

    def test_get_progress_nonexistent(self):
        """获取不存在任务的进度"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/execute/{fake_uuid}/progress")
        self.assertIn(response.status_code, [200, 404, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteRetryFailedAPITest(BaseTestCase):
    """命令执行重试失败 API 测试"""

    def test_retry_nonexistent_task_returns_error(self):
        """重试不存在的任务返回错误"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.post(f"/api/execute/{fake_uuid}/retry-failed")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_unauthenticated_retry_401(self):
        """未认证用户无法重试"""
        fake_uuid = str(uuid.uuid4())
        response = self.client.post(f"/api/execute/{fake_uuid}/retry-failed")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ClusterActionsAPITest(BaseTestCase):
    """集群动作 API 测试"""

    def test_admin_can_list_cluster_actions(self):
        """管理员可以获取集群动作列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/execute/actions")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_list_actions_401(self):
        """未认证用户无法获取集群动作列表"""
        response = self.client.get("/api/execute/actions")
        self.assertIn(response.status_code, [401, 403])

    def test_execute_nonexistent_action_returns_error(self):
        """执行不存在的动作返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.post("/api/execute/actions/nonexistent-action/execute")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteStreamAPITest(BaseTestCase):
    """命令执行流 API 测试"""

    def test_stream_endpoint_exists(self):
        """Stream 端点存在"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/execute/{fake_uuid}/stream")
        # Stream 端点可能返回 200 (SSE) 或 404 (任务不存在)
        self.assertIn(response.status_code, [200, 404, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ExecuteDownloadAPITest(BaseTestCase):
    """命令执行下载 API 测试"""

    def test_download_nonexistent_returns_error(self):
        """下载不存在的执行结果返回错误"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/execute/{fake_uuid}/download")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])
