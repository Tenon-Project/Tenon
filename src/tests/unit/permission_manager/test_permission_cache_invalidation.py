"""权限缓存代际失效机制测试。"""
from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from src.apps.auth.service import permission_cache_key
from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService


class PermissionCacheInvalidationTests(TestCase):
    """验证权限缓存全量失效走代际切换而非逐键删除。"""

    def setUp(self):
        """清空缓存，保证用例起点干净。"""
        cache.clear()

    def tearDown(self):
        """清空缓存，避免影响其他测试。"""
        cache.clear()

    def test_invalidate_all_permission_cache_is_generation_based(self):
        """全量失效仅查代际表切换代际号，旧键保留但不再命中。"""
        user_id = 12345
        old_key = permission_cache_key(user_id)
        cache.set(old_key, ["viewAllNode"], timeout=300)
        service = PermissionSeedService()

        with CaptureQueriesContext(connection) as ctx:
            service.invalidate_all_permission_cache()

        self.assertLessEqual(len(ctx), 3)
        for q in ctx.captured_queries:
            self.assertIn("perm_cache_state", q["sql"].lower())

        new_key = permission_cache_key(user_id)
        self.assertNotEqual(old_key, new_key)
        self.assertEqual(cache.get(old_key), ["viewAllNode"])
        self.assertIsNone(cache.get(new_key))
