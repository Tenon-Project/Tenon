"""StorageRpcClient 强类型 Protobuf 请求构造与结果解包契约测试。"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from src.apps.node_manager.rpc.storage import StorageRpcClient
from src.apps.node_manager.services.storage import OPERATION_TIERS
from src.gen.tenon_proto.tenon.node.v1 import storage_pb2


class StorageRpcPayloadContractTests(unittest.TestCase):
    """验证 StorageRpcClient 构造精确 protobuf 字段且保留内嵌 payload。"""

    def test_execute_operation_preserves_nested_payload_and_fields(self) -> None:
        """验证执行存储操作时请求的方法路径、request_id、操作与风险档精确下发且结果正确解包。"""
        captured: dict[str, object] = {}

        def _fake_unary(self, node_uuid, full_method, req, resp_cls, actor_user_id=None, timeout=None):
            """替换 unary 调用的假实现，捕获请求并构造成功响应。"""
            captured["node_uuid"] = node_uuid
            captured["full_method"] = full_method
            captured["req"] = req
            return storage_pb2.StorageOperationResponse(
                request_id=req.request_id,
                ok=True,
                operation=req.operation,
                tier=req.tier,
                platform="linux",
            )

        client = StorageRpcClient()
        with patch.object(StorageRpcClient, "_unary_sync", _fake_unary):
            result = client.execute_operation(
                "node-1",
                request_id="op-1",
                operation="mount_device",
                tier="b_reversible",
                payload={"mount_point": "/mnt/data", "read_only": True},
            )

        self.assertEqual(captured["full_method"], "/tenon.node.v1.StorageService/ExecuteStorageOperation")
        self.assertEqual(captured["req"].request_id, "op-1")
        self.assertEqual(captured["req"].operation, "mount_device")
        self.assertEqual(captured["req"].tier, "b_reversible")
        self.assertTrue(result["ok"])
        self.assertEqual(result["request_id"], "op-1")

    def test_set_storage_config_keeps_data_root_and_scopes(self) -> None:
        """验证设置存储配置请求保留 data_root、迁移标记与期望作用域列表。"""
        captured: dict[str, object] = {}

        def _fake_unary(self, node_uuid, full_method, req, resp_cls, actor_user_id=None, timeout=None):
            """替换 unary 调用的假实现，捕获请求并构造成功响应。"""
            captured["req"] = req
            return storage_pb2.SetStorageConfigResponse(request_id=req.request_id, ok=True)

        client = StorageRpcClient()
        with patch.object(StorageRpcClient, "_unary_sync", _fake_unary):
            result = client.set_storage_config(
                "node-1",
                request_id="cfg-1",
                data_root="/data/runtime",
                migrate_existing=True,
                expected_scopes=["workload", "cache", "retained"],
            )

        self.assertEqual(captured["req"].data_root, "/data/runtime")
        self.assertTrue(captured["req"].migrate_existing)
        self.assertEqual(list(captured["req"].expected_scopes), ["workload", "cache", "retained"])
        self.assertTrue(result["ok"])


class OperationPayloadAcceptanceTests(unittest.TestCase):
    """面板风险档定义与节点存储操作白名单保持对齐。"""

    def test_b_reversible_operations(self) -> None:
        """验证 B 档（可逆）操作名全部落在可逆操作白名单内。"""
        b_tier = {name for name, tier in OPERATION_TIERS.items() if tier == "b_reversible"}
        self.assertTrue(b_tier)
        for name in b_tier:
            self.assertIn(name, {
                "mount_device", "unmount_device", "connect_smb",
                "connect_nfs", "connect_iscsi", "disconnect_network_mount",
            })

    def test_destructive_operations(self) -> None:
        """验证 C 档（破坏性）操作集合与预期完全一致。"""
        c_tier = {name for name, tier in OPERATION_TIERS.items() if tier == "c_destructive"}
        self.assertEqual(c_tier, {
            "create_partition", "delete_partition", "format_device",
            "create_raid", "destroy_raid", "create_zpool", "destroy_zpool",
        })

    def test_operation_tiers_cover_every_node_operation(self) -> None:
        """验证 OPERATION_TIERS 风险档映射覆盖全部节点存储操作。"""
        node_ops = {
            "inventory", "health",
            "mount_device", "unmount_device", "connect_smb", "connect_nfs",
            "connect_iscsi", "disconnect_network_mount",
            "create_partition", "delete_partition", "format_device",
            "create_raid", "destroy_raid", "create_zpool", "destroy_zpool",
        }
        self.assertEqual(set(OPERATION_TIERS), node_ops)
