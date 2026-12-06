import asyncio
import uuid
from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase

from src.apps.node_manager.node_client.runtime import handle_handshake
from src.util.cache_keys import (
    CACHE_PREFIX_NODE_CAPABILITIES,
    CACHE_PREFIX_NODE_SAFE_FLAGS,
    CACHE_TTL_NODE_HANDSHAKE_METADATA,
)


class _HandshakeNode:
    def __init__(self):
        self.uuid = uuid.uuid4()
        self.name = "handshake-node"
        self.protocol_version = 1
        self.capabilities = []
        self.safe_flags = {}
        self.saved_update_fields = None

    def save(self, *, update_fields):
        self.saved_update_fields = list(update_fields)


class RuntimeHandshakeCacheTests(SimpleTestCase):
    def test_handshake_metadata_cache_has_ttl(self):
        node = _HandshakeNode()
        consumer = SimpleNamespace(_node_client__node=node)

        with patch("src.apps.node_manager.node_client.runtime.cache.set") as cache_set:
            asyncio.run(handle_handshake(consumer, {
                "protocol_version": 2,
                "capabilities": ["process:list"],
                "safe_flags": {"file_manager": True},
            }))

        self.assertEqual(node.saved_update_fields, ["protocol_version", "capabilities", "safe_flags"])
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
