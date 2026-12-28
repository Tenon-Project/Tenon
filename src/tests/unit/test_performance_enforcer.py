"""请求预算背压执行器的中间件安装与节点待处理限制测试。"""

from django.conf import settings
from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

from src.apps.performance.backpressure import PER_NODE_PENDING_LIMIT
from src.apps.performance.enforcer import BackpressureEnforcer, _pending_key


class PerformanceEnforcerTests(SimpleTestCase):
    """HTTP 计时中间件安装守门测试。"""

    def test_http_timing_middleware_is_installed(self):
        """HTTP 计时中间件已注册到 MIDDLEWARE。"""
        self.assertIn(
            'src.apps.performance.enforcer.HttpTimingMiddleware',
            settings.MIDDLEWARE,
        )


@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        }
    },
)
class BackpressureEnforcerTests(SimpleTestCase):
    """节点待处理数量背压判定测试。"""

    def test_node_pending_limit_blocks_dispatch(self):
        """待处理数达到上限时拒绝继续派发。"""
        node_uuid = "node-a"
        cache.set(_pending_key(node_uuid), PER_NODE_PENDING_LIMIT, timeout=60)

        self.assertFalse(BackpressureEnforcer.check_node_pending(node_uuid))
        self.assertEqual(BackpressureEnforcer.get_pending_count(node_uuid), PER_NODE_PENDING_LIMIT)

    def test_node_pending_below_limit_allows_dispatch(self):
        """待处理数低于上限时允许派发。"""
        node_uuid = "node-b"
        cache.set(_pending_key(node_uuid), PER_NODE_PENDING_LIMIT - 1, timeout=60)

        self.assertTrue(BackpressureEnforcer.check_node_pending(node_uuid))
