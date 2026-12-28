"""验证已删除的旧业务 app（task、patrol）不再安装且路由未挂载。"""

from django.conf import settings
from django.test import SimpleTestCase
from django.urls import Resolver404, resolve


class LegacyBusinessAppsRemovedTests(SimpleTestCase):
    """旧业务 app 移除后的安装与路由守门测试。"""

    def test_legacy_task_and_patrol_apps_are_not_installed(self):
        """旧 task 与 patrol app 不在 INSTALLED_APPS 中。"""
        self.assertNotIn("src.apps.task", settings.INSTALLED_APPS)
        self.assertNotIn("src.apps.patrol", settings.INSTALLED_APPS)

    def test_legacy_task_and_patrol_api_routes_are_not_mounted(self):
        """旧业务相关 API 路径均解析为 404。"""
        for path in ("/api/tasks/", "/api/patrol/", "/duty/", "/patrol/"):
            with self.subTest(path=path):
                with self.assertRaises(Resolver404):
                    resolve(path)
