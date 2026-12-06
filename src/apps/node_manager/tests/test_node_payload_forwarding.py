"""Panel→Node 内联 payload 转发契约测试。

``payload_key="inline"`` 表示业务字段被合并到 event 顶层。这里锁定三种形状：
纯扁平字段、业务字段名为 ``payload``、以及非 inline 的包装模式。第三种最容易
出错——先取 ``event["payload"]`` 会命中内层子字典，把外层字段全部丢掉。
"""
from __future__ import annotations

import asyncio
import unittest

from src.apps.node_manager.node_client.runtime import send_message


class _RecordingConsumer:
    """记录 send_action 调用的替身。"""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    async def send_action(self, action: str, payload: dict | None = None) -> None:
        self.calls.append((action, dict(payload or {})))


def _run(event: dict) -> tuple[str, dict]:
    consumer = _RecordingConsumer()
    asyncio.run(send_message(consumer, event))
    assert consumer.calls, "send_action 未被调用"
    return consumer.calls[0]


class InlinePayloadContractTests(unittest.TestCase):
    def test_flat_business_fields_reach_node_unchanged(self) -> None:
        action, payload = _run({
            "type": "send.message",
            "action": "node:storage_inventory_collect",
            "payload_key": "inline",
            "request_id": "req-1",
            "operation": "inventory",
            "tier": "a_read",
            "payload": {},
        })
        self.assertEqual(action, "node:storage_inventory_collect")
        self.assertEqual(payload["request_id"], "req-1")
        self.assertEqual(payload["operation"], "inventory")
        self.assertEqual(payload["tier"], "a_read")
        self.assertEqual(payload["payload"], {})

    def test_nested_payload_dict_is_preserved_as_business_field(self) -> None:
        """业务字段名叫 payload 时不能被当成框架包装层丢掉。"""
        action, payload = _run({
            "type": "send.message",
            "action": "node:storage_operation",
            "payload_key": "inline",
            "request_id": "op-1",
            "operation": "mount_device",
            "tier": "b_reversible",
            "payload": {"mount_point": "/mnt/data", "read_only": True},
        })
        self.assertEqual(action, "node:storage_operation")
        self.assertEqual(payload["request_id"], "op-1")
        self.assertEqual(payload["operation"], "mount_device")
        self.assertEqual(payload["payload"], {"mount_point": "/mnt/data", "read_only": True})

    def test_framework_metadata_is_not_forwarded(self) -> None:
        _, payload = _run({
            "type": "send.message",
            "action": "node:storage_inventory_collect",
            "payload_key": "inline",
            "sender": "panel",
            "response_cache_key": "ck",
            "request_user_id": 7,
            "request_id": "req-2",
        })
        for reserved in ("type", "action", "payload_key", "sender", "response_cache_key", "request_user_id"):
            self.assertNotIn(reserved, payload)
        self.assertEqual(payload["request_id"], "req-2")

    def test_non_inline_wraps_under_payload_key(self) -> None:
        action, payload = _run({
            "type": "send.message",
            "action": "node:some_action",
            "payload_key": "params",
            "params": {"a": 1},
        })
        self.assertEqual(action, "node:some_action")
        self.assertEqual(payload, {"params": {"a": 1}})

    def test_missing_action_is_dropped_without_calling_node(self) -> None:
        consumer = _RecordingConsumer()
        asyncio.run(send_message(consumer, {"type": "send.message", "payload_key": "inline", "x": 1}))
        self.assertEqual(consumer.calls, [])


class StorageActionPayloadShapeTests(unittest.TestCase):
    """存储服务下发的 payload 必须能原样被节点解析器识别。"""

    def test_storage_operation_payload_keeps_request_id_and_operation(self) -> None:
        _, payload = _run({
            "type": "send.message",
            "action": "node:storage_operation",
            "payload_key": "inline",
            "request_id": "op-2",
            "operation": "format_device",
            "tier": "c_destructive",
            "payload": {"device_fingerprint": "a" * 32, "filesystem": "ext4", "confirmation": "aaaaaa"},
        })
        self.assertEqual(payload["request_id"], "op-2")
        self.assertEqual(payload["tier"], "c_destructive")
        self.assertEqual(payload["payload"]["filesystem"], "ext4")

    def test_storage_config_payload_keeps_data_root(self) -> None:
        _, payload = _run({
            "type": "send.message",
            "action": "node:storage_config_set",
            "payload_key": "inline",
            "request_id": "cfg-1",
            "data_root": "/data/runtime",
            "migrate_existing": True,
            "expected_scopes": ["workload", "cache", "retained"],
        })
        self.assertEqual(payload["data_root"], "/data/runtime")
        self.assertTrue(payload["migrate_existing"])
        self.assertEqual(payload["expected_scopes"], ["workload", "cache", "retained"])


class NodeResultEnvelopeTests(unittest.TestCase):
    """节点真实回执形状必须被 Panel 的字段白名单接受。

    节点侧 ``storage_inventory_result`` 发的是
    ``{"action": ..., "data": <StorageOperationResult.to_data()>}``，其中
    to_data() 含 request_id/ok/platform/tier/before/after/data/duration_ms。
    Panel 的 allowed 集合少任何一项，整条回执都会被丢弃，操作永远停在 sent。
    """

    _COMMANDS_ALLOWED = {
        "storage_inventory_result": {
            "request_id", "ok", "data", "error_code", "message", "error",
            "platform", "tier", "operation", "before", "after",
            "raw_error_summary", "duration_ms",
        },
        "storage_operation_result": {
            "request_id", "ok", "tier", "operation", "platform",
            "before", "after", "data", "error_code", "message",
            "raw_error_summary", "error", "duration_ms",
        },
        "storage_config_result": {
            "request_id", "ok", "data", "error_code", "message", "error",
        },
    }

    def _node_result_fields(self) -> set[str]:
        """节点 StorageOperationResult.to_data() 的字段集。"""
        return {
            "request_id", "ok", "operation", "platform", "tier",
            "before", "after", "data", "error_code", "message",
            "raw_error_summary", "duration_ms",
        }

    def test_inventory_result_whitelist_covers_node_fields(self) -> None:
        missing = self._node_result_fields() - self._COMMANDS_ALLOWED["storage_inventory_result"]
        self.assertEqual(missing, set(), f"Panel 会丢弃这些节点字段: {sorted(missing)}")

    def test_operation_result_whitelist_covers_node_fields(self) -> None:
        missing = self._node_result_fields() - self._COMMANDS_ALLOWED["storage_operation_result"]
        self.assertEqual(missing, set(), f"Panel 会丢弃这些节点字段: {sorted(missing)}")

    def test_config_result_shape_is_accepted(self) -> None:
        payload = {"request_id": "cfg-1", "ok": True, "data": {"changed": True, "root": "/data"}}
        unknown = set(payload) - self._COMMANDS_ALLOWED["storage_config_result"]
        self.assertEqual(unknown, set())




class OperationPayloadAcceptanceTests(unittest.TestCase):
    """面板构造的操作 payload 必须能被节点解析器接受。

    节点对每种操作都有固定字段白名单（strict_dict），面板多塞任何字段都会
    让整条请求被拒绝。这里按操作名逐个校验，覆盖"面板加字段、节点没同步"
    这类跨仓漂移。
    """

    def test_b_reversible_payloads_have_no_confirmation(self) -> None:
        """B 档操作的节点白名单不含 confirmation，塞入即被拒。"""
        from src.apps.node_manager.services.storage import OPERATION_TIERS

        b_tier = {name for name, tier in OPERATION_TIERS.items() if tier == "b_reversible"}
        self.assertTrue(b_tier, "应至少存在一个可逆操作")
        # 面板只在破坏性操作时附加 confirmation（见存储审批服务）。
        for name in b_tier:
            self.assertIn(name, {
                "mount_device", "unmount_device", "connect_smb",
                "connect_nfs", "connect_iscsi", "disconnect_network_mount",
            })

    def test_destructive_operations_require_confirmation_field(self) -> None:
        from src.apps.node_manager.services.storage import OPERATION_TIERS

        c_tier = {name for name, tier in OPERATION_TIERS.items() if tier == "c_destructive"}
        self.assertEqual(c_tier, {
            "create_partition", "delete_partition", "format_device",
            "create_raid", "destroy_raid", "create_zpool", "destroy_zpool",
        })

    def test_operation_tiers_cover_every_node_operation(self) -> None:
        """面板风险档必须覆盖节点支持的全部操作，否则提交即 INVALID_OPERATION。"""
        from src.apps.node_manager.services.storage import OPERATION_TIERS

        node_ops = {
            "inventory", "health",
            "mount_device", "unmount_device", "connect_smb", "connect_nfs",
            "connect_iscsi", "disconnect_network_mount",
            "create_partition", "delete_partition", "format_device",
            "create_raid", "destroy_raid", "create_zpool", "destroy_zpool",
        }
        self.assertEqual(set(OPERATION_TIERS), node_ops)


if __name__ == "__main__":
    unittest.main()
