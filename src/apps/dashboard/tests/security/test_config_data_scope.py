import pytest

from src.apps.dashboard.models import DashboardConfig
from src.tests.base import BaseTestCase


@pytest.mark.security
class DashboardConfigDataScopeTests(BaseTestCase):
    """校验仪表盘配置数据访问仅限于配置所属用户的安全测试。"""

    def test_foreign_and_missing_ids_do_not_create_or_return_default_config(self):
        """确保访问他人或不存在的配置 ID 时返回 400 且不产生副作用。"""
        foreign = DashboardConfig.objects.create(user=self.admin_user, name='private-config', layout={'modules': []})
        self.auth_client(self.regular_token)
        for config_id in (foreign.id, foreign.id + 9999, 0):
            response = self.client.get(f'/api/dashboard/configs/{config_id}/data')
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json()['status'], 0)
        self.assertFalse(DashboardConfig.objects.filter(user=self.regular_user).exists())

    def test_owner_can_read_the_requested_config(self):
        """确保配置所有者可以正常读取自己配置的模块数据。"""
        config = DashboardConfig.objects.create(user=self.regular_user, name='own-config', layout={'modules': []})
        self.auth_client(self.regular_token)
        response = self.client.get(f'/api/dashboard/configs/{config.id}/data')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['data'], {'configId': config.id, 'modules': {}})
