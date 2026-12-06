from django.conf import settings
from django.test import SimpleTestCase
from django.urls import Resolver404, resolve


class LegacyBusinessAppsRemovedTests(SimpleTestCase):
    def test_legacy_task_and_patrol_apps_are_not_installed(self):
        self.assertNotIn("src.apps.task", settings.INSTALLED_APPS)
        self.assertNotIn("src.apps.patrol", settings.INSTALLED_APPS)

    def test_legacy_task_and_patrol_api_routes_are_not_mounted(self):
        for path in ("/api/tasks/", "/api/patrol/", "/duty/", "/patrol/"):
            with self.subTest(path=path):
                with self.assertRaises(Resolver404):
                    resolve(path)
