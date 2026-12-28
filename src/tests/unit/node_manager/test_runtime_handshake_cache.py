"""Go Gateway 节点上线握手元数据缓存 TTL 契约测试。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_online
from src.tests.base import BaseTestCase
from src.util.cache_keys import (
    CACHE_PREFIX_NODE_CAPABILITIES,
    CACHE_PREFIX_NODE_SAFE_FLAGS,
    CACHE_TTL_NODE_HANDSHAKE_METADATA,
)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class RuntimeHandshakeCacheTests(BaseTestCase):
    """验证节点上线握手元数据写入缓存并携带 TTL。"""

    def test_handshake_metadata_cache_has_ttl(self):
        """握手元数据落库并以约定 TTL 写入缓存。"""
        node = self.create_node("handshake-node")

        with patch("src.apps.node_manager.workers.gateway_presence_handlers.cache.set") as cache_set, \
                patch("src.apps.node_manager.utils.node_cache.sync_node_alarm_rule_cache"), \
                patch("src.apps.node_manager.utils.node_cache.sync_node_init_config_cache"):
            with self.captureOnCommitCallbacks(execute=True):
                handle_node_online(str(node.uuid), {
                    "protocol_version": 2,
                    "capabilities": ["process:list"],
                    "safe_flags": {"file_manager": True},
                })

        node.refresh_from_db()
        self.assertEqual(node.protocol_version, 2)
        self.assertEqual(node.capabilities, ["process:list"])
        self.assertEqual(node.safe_flags, {"file_manager": True})
        cache_set.assert_any_call(
            f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{node.uuid}",
            {"file_manager": True},
            timeout=CACHE_TTL_NODE_HANDSHAKE_METADATA,
        )
        cache_set.assert_any_call(
            f"{CACHE_PREFIX_NODE_CAPABILITIES}{node.uuid}",
            ["process:list"],
            timeout=CACHE_TTL_NODE_HANDSHAKE_METADATA,
        )
