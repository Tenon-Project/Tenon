from django.conf import settings
from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

from src.apps.performance.backpressure import PER_NODE_PENDING_LIMIT
from src.apps.performance.enforcer import BackpressureEnforcer, _pending_key


class PerformanceEnforcerTests(SimpleTestCase):
    def test_http_timing_middleware_is_installed(self):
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
    def test_node_pending_limit_blocks_dispatch(self):
        node_uuid = "node-a"
        cache.set(_pending_key(node_uuid), PER_NODE_PENDING_LIMIT, timeout=60)

        self.assertFalse(BackpressureEnforcer.check_node_pending(node_uuid))
        self.assertEqual(BackpressureEnforcer.get_pending_count(node_uuid), PER_NODE_PENDING_LIMIT)

    def test_node_pending_below_limit_allows_dispatch(self):
        node_uuid = "node-b"
        cache.set(_pending_key(node_uuid), PER_NODE_PENDING_LIMIT - 1, timeout=60)

        self.assertTrue(BackpressureEnforcer.check_node_pending(node_uuid))
