"""模块 manifest 注册表与路由聚合方式的单元测试。"""
import unittest

from src.tests.unit.core.django_bootstrap import bootstrap_django

bootstrap_django()

from django.urls.resolvers import URLResolver

from src.apps.core.modules.registry import ModuleManifestRegistry
from Tenon import urls as project_urls


class ModuleRegistryTests(unittest.TestCase):
    """模块注册表加载校验与路由聚合测试。"""

    def test_module_registry_loads_and_validates_current_manifests(self):
        """注册表应能加载全部 manifest 且校验通过。"""
        registry = ModuleManifestRegistry()
        module_ids = {manifest.module_id for manifest in registry.manifests}
        self.assertIn("node_manager", module_ids)
        self.assertIn("permission_manager", module_ids)
        self.assertEqual(registry.validate(), [])

    def test_project_urls_use_manifest_aggregation_for_business_apps(self):
        """业务路由必须来自 manifest 聚合，不得在全局手写。"""
        business_prefixes = {
            "api/auth/",
            "api/users/",
            "api/permissions/",
            "api/nodes/",
            "api/groups/",
            "api/group-tasks/",
            "api/execute/",
            "api/files/",
            "api/container-images/",
            "api/audit/",
            "api/settings/",
            "api/dashboard/",
            "api/messages/",
            "api/screen/",
            "api/plugins/",
        }
        resolver_prefixes = {
            str(pattern.pattern)
            for pattern in project_urls.urlpatterns
            if isinstance(pattern, URLResolver)
        }
        self.assertTrue(business_prefixes.issubset(resolver_prefixes))
        self.assertIn("api/install/", resolver_prefixes)
        with open(project_urls.__file__, encoding="utf-8") as handle:
            source = handle.read()
        for prefix in business_prefixes:
            self.assertNotIn(f"path('{prefix}'", source)
            self.assertNotIn(f'path("{prefix}"', source)


if __name__ == "__main__":
    unittest.main()
