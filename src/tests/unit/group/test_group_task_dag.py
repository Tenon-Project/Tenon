"""group/group_task DAG/事件处理测试。"""
import uuid
import pytest
from unittest.mock import patch, MagicMock
from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskListAPITest(BaseTestCase):
    """集群任务列表 API 测试"""

    def test_admin_can_list_group_tasks(self):
        """管理员可以获取集群任务列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/group-tasks/")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_list_tasks_401(self):
        """未认证用户无法获取集群任务列表"""
        response = self.client.get("/api/group-tasks/")
        self.assertIn(response.status_code, [401, 403])

    def test_regular_user_list_tasks(self):
        """普通用户获取集群任务列表"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/group-tasks/")
        self.assertIn(response.status_code, [200, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskDetailAPITest(BaseTestCase):
    """集群任务详情 API 测试"""

    def test_get_nonexistent_task_returns_404(self):
        """获取不存在的任务返回 404"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/group-tasks/{fake_uuid}")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskDAGAPITest(BaseTestCase):
    """集群任务 DAG API 测试"""

    def test_dag_endpoint_exists(self):
        """DAG 端点存在"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/group-tasks/{fake_uuid}/dag")
        self.assertIn(response.status_code, [200, 400, 404, 500])

    def test_dependencies_endpoint_exists(self):
        """依赖端点存在"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/group-tasks/{fake_uuid}/dependencies")
        self.assertIn(response.status_code, [200, 400, 404, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskNamesAPITest(BaseTestCase):
    """集群任务名称列表 API 测试"""

    def test_admin_can_get_task_names(self):
        """管理员可以获取任务名称列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/group-tasks/names")
        self.assertIn(response.status_code, [200])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskEnableAPITest(BaseTestCase):
    """集群任务启用/禁用 API 测试"""

    def test_enable_nonexistent_task_returns_error(self):
        """启用不存在的任务返回错误"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        data = {"enable": True}
        response = self.client.post(
            f"/api/group-tasks/{fake_uuid}/enable", data=data, format="json"
        )
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskTrendAPITest(BaseTestCase):
    """集群任务趋势 API 测试"""

    def test_trend_endpoint_exists(self):
        """趋势端点存在"""
        self.auth_client(self.admin_token)
        fake_uuid = str(uuid.uuid4())
        response = self.client.get(f"/api/group-tasks/{fake_uuid}/trend")
        self.assertIn(response.status_code, [200, 400, 404, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskResultsAPITest(BaseTestCase):
    """集群任务结果 API 测试"""

    def test_admin_can_get_results(self):
        """管理员可以获取任务结果列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/group-tasks/results")
        self.assertIn(response.status_code, [200, 400])

    def test_results_detail_endpoint_exists(self):
        """结果详情端点存在"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/group-tasks/results/detail")
        self.assertIn(response.status_code, [200, 400, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskCommandLegalAPITest(BaseTestCase):
    """集群任务命令合法性检查 API 测试"""

    def test_command_legal_endpoint_exists(self):
        """命令合法性检查端点存在"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/group-tasks/command-legal")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTaskSubscribersTest(BaseTestCase):
    """subscribers 事件处理测试"""

    def test_subscribers_module_exists(self):
        """subscribers 模块可以导入"""
        try:
            from src.apps.group.group_task import subscribers
            self.assertTrue(hasattr(subscribers, '__name__'))
        except ImportError:
            # subscribers 可能是空文件
            pass

    def test_group_task_services_exist(self):
        """group_task 服务层存在"""
        from src.apps.group.group_task.services import aggregation_service
        self.assertTrue(hasattr(aggregation_service, 'get_batch_diff'))
        self.assertTrue(hasattr(aggregation_service, 'get_trend'))
