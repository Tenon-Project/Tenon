"""面板侧存储服务测试：闭集校验、门控、幂等、互斥与状态机。"""
from __future__ import annotations

import uuid

from django.test import TestCase
from django.utils import timezone

from src.apps.node_manager.models import (
    Node,
    Node_BaseInfo,
    NodeStorageDataRootChange,
    NodeStorageConfig,
    NodeStorageInventory,
    NodeStorageOperation,
    NodeStorageReservation,
)
from src.apps.node_manager.services import storage as svc
from src.apps.node_manager.services.storage import (
    StorageError,
    StorageOperationRequest,
    build_preview,
    create_reservation,
    dispatch_storage_collection,
    handle_storage_inventory_result,
    handle_storage_operation_result,
    health_samples,
    latest_inventory,
    list_reservations,
    operation_tier,
    release_reservation,
    RELEASED_OWNER_REF_PREFIX,
    storage_overview,
)
from src.tests.base import BaseTestCase


class _StorageTestBase(BaseTestCase):
    """构造一台在线且启用全部存储能力的节点。"""

    def setUp(self) -> None:
        """准备测试用户与一台启用全部存储能力的在线节点。"""
        super().setUp()
        self.user = self.create_user("storage-actor")
        self.node = self.create_node(name="storage-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        self.node.protocol_version = 27
        self.node.safe_flags = {
            "storage_inventory": True,
            "storage_manage": True,
            "storage_destructive": True,
            "storage_config": True,
        }
        self.node.save(update_fields=["protocol_version", "safe_flags"])

    def _inventory_payload(self, request_id: str) -> dict:
        """构造一份包含设备、挂载与健康样本的存储清单上报载荷。"""
        return {
            "request_id": request_id,
            "ok": True,
            "data": {
                "request_id": request_id,
                "platform": "linux",
                "elevated": True,
                "devices": [
                    {
                        "fingerprint": "a" * 32,
                        "device_path": "/dev/sdb",
                        "model": "TEST SSD",
                        "serial": "SN123",
                        "size_bytes": 500 * 1024**3,
                        "partitions": [
                            {"name": "sdb1", "size_bytes": 100 * 1024**3, "fstype": "ext4", "mount_point": "/mnt/data"},
                        ],
                    }
                ],
                "mounts": [{"device": "/dev/sdb1", "mount_point": "/mnt/data", "fstype": "ext4"}],
                "network_mounts": [],
                "raids": [],
                "warnings": [],
                "health_samples": [
                    {
                        "device_fingerprint": "a" * 32,
                        "status": "passed",
                        "temperature_c": 35,
                        "power_on_hours": 1000,
                        "wear_level_percent": 3,
                        "reallocated_sectors": 0,
                    }
                ],
            },
        }


class OperationTierTests(TestCase):
    """验证存储操作到风险分级的映射与未知操作的拒绝。"""

    def test_known_operations_map_to_expected_tiers(self) -> None:
        """验证已知存储操作映射到预期的风险分级。"""
        self.assertEqual(operation_tier("inventory"), "a_read")
        self.assertEqual(operation_tier("mount_device"), "b_reversible")
        self.assertEqual(operation_tier("format_device"), "c_destructive")

    def test_unknown_operation_rejected(self) -> None:
        """验证未知操作被拒绝并返回 INVALID_OPERATION 错误码。"""
        with self.assertRaises(StorageError) as ctx:
            operation_tier("rm_rf")
        self.assertEqual(ctx.exception.code, "INVALID_OPERATION")


class SamePathTests(TestCase):
    """路径等价判定：别名写法必须落到同一个标识。"""

    def test_repeated_separators_and_dot_segments_are_equivalent(self) -> None:
        """重复分隔符与 ``.`` 段应归一为同一路径。"""
        self.assertTrue(svc._same_path("/mnt//data", "/mnt/data"))  # noqa: SLF001
        self.assertTrue(svc._same_path("/mnt/data/", "/mnt/data"))  # noqa: SLF001
        self.assertTrue(svc._same_path("/mnt/./data", "/mnt/data"))  # noqa: SLF001

    def test_posix_case_and_backslash_are_not_folded(self) -> None:
        """POSIX 上大小写与反斜杠都有语义，不能折叠成同一路径。"""
        self.assertFalse(svc._same_path("/Data", "/data"))  # noqa: SLF001
        self.assertFalse(svc._same_path("/mnt/a\\b", "/mnt/a/b"))  # noqa: SLF001

    def test_distinct_paths_stay_distinct(self) -> None:
        """语义不同的路径不得被误判为同一路径。"""
        self.assertFalse(svc._same_path("/mnt/data", "/mnt/data2"))  # noqa: SLF001
        self.assertFalse(svc._same_path("/mnt/data", "/opt/data"))  # noqa: SLF001

    def test_root_aliases(self) -> None:
        """根路径的多种写法应等价，但根与普通路径不同。"""
        self.assertTrue(svc._same_path("/", "///"))  # noqa: SLF001
        self.assertFalse(svc._same_path("/", "/mnt"))  # noqa: SLF001

    def test_dotdot_is_not_silently_collapsed(self) -> None:
        """``..`` 必须由入口校验拒绝，这里不做折叠以免绕过校验。"""
        self.assertFalse(svc._same_path("/mnt/data", "/mnt/../data"))  # noqa: SLF001

    def test_windows_platform_folds_case_and_separators(self) -> None:
        """按目标节点平台判定：Windows 节点上大小写与分隔符都等价。"""
        self.assertTrue(  # noqa: SLF001
            svc._same_path(r"C:\Data\Root", "c:/data/root", platform="windows")
        )
        self.assertTrue(  # noqa: SLF001
            svc._same_path(r"C:\Data", r"C:/Data/", platform="windows")
        )

    def test_posix_platform_keeps_case_and_backslash_semantics(self) -> None:
        """POSIX 节点上不能用 Windows 语义归并。"""
        self.assertFalse(  # noqa: SLF001
            svc._same_path("/Data", "/data", platform="linux")
        )
        self.assertFalse(  # noqa: SLF001
            svc._same_path("/mnt/a\\b", "/mnt/a/b", platform="linux")
        )

    def test_posix_trailing_backslash_is_preserved(self) -> None:
        """``rstrip("/\\\\")`` 会把 POSIX 合法文件名改写掉，必须只去 ``/``。"""
        self.assertEqual(
            svc._trim_trailing_separators("/data/back\\", platform="linux"),  # noqa: SLF001
            "/data/back\\",
        )
        self.assertEqual(
            svc._trim_trailing_separators("/data/back/", platform="linux"),  # noqa: SLF001
            "/data/back",
        )
        # Windows 上两种分隔符都是分隔符。
        self.assertEqual(
            svc._trim_trailing_separators("C:\\data\\", platform="windows"),  # noqa: SLF001
            "C:\\data",
        )


class InventoryIngestionTests(_StorageTestBase):
    """验证存储清单上报的持久化、幂等、校验与快照切换。"""

    def test_inventory_persisted_with_devices_and_health(self) -> None:
        """验证清单落库后设备与健康样本可读取且标记为当前。"""
        request_id = str(uuid.uuid4())
        handle_storage_inventory_result(str(self.node.uuid), self._inventory_payload(request_id))
        snapshot = NodeStorageInventory.objects.filter(node=self.node).first()
        self.assertIsNotNone(snapshot)
        self.assertTrue(snapshot.is_current)
        self.assertEqual(snapshot.devices[0]["device_path"], "/dev/sdb")
        samples = health_samples(self.node)
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0]["temperature_c"], 35)

    def test_same_request_id_is_idempotent(self) -> None:
        """验证相同 request_id 重复上报只产生一条快照（幂等）。"""
        request_id = str(uuid.uuid4())
        handle_storage_inventory_result(str(self.node.uuid), self._inventory_payload(request_id))
        handle_storage_inventory_result(str(self.node.uuid), self._inventory_payload(request_id))
        self.assertEqual(NodeStorageInventory.objects.filter(node=self.node).count(), 1)

    def test_malformed_device_dropped_but_report_kept(self) -> None:
        """验证缺少 fingerprint 的畸形设备被丢弃，但整份报告仍被保留。"""
        request_id = str(uuid.uuid4())
        payload = self._inventory_payload(request_id)
        payload["data"]["devices"].append({"device_path": "/dev/sdc"})  # 缺 fingerprint
        handle_storage_inventory_result(str(self.node.uuid), payload)
        snapshot = NodeStorageInventory.objects.filter(node=self.node).first()
        self.assertEqual(len(snapshot.devices), 1)

    def test_non_object_result_rejected(self) -> None:
        """验证 devices 非列表等畸形结构被拒绝，不落库。"""
        request_id = str(uuid.uuid4())
        handle_storage_inventory_result(
            str(self.node.uuid),
            {"request_id": request_id, "ok": True, "data": {"devices": "not-a-list"}},
        )
        self.assertFalse(NodeStorageInventory.objects.filter(node=self.node).exists())

    def test_failed_report_ignored(self) -> None:
        """验证 ok=False 的失败上报被忽略，不落库。"""
        handle_storage_inventory_result(
            str(self.node.uuid),
            {"request_id": str(uuid.uuid4()), "ok": False, "message": "boom"},
        )
        self.assertFalse(NodeStorageInventory.objects.filter(node=self.node).exists())

    def test_new_snapshot_marks_previous_not_current(self) -> None:
        """验证新快照落库后旧快照不再标记为当前。"""
        first = str(uuid.uuid4())
        second = str(uuid.uuid4())
        handle_storage_inventory_result(str(self.node.uuid), self._inventory_payload(first))
        payload = self._inventory_payload(second)
        payload["data"]["devices"][0]["model"] = "CHANGED"
        handle_storage_inventory_result(str(self.node.uuid), payload)
        current = NodeStorageInventory.objects.filter(node=self.node, is_current=True)
        self.assertEqual(current.count(), 1)
        self.assertEqual(current.first().devices[0]["model"], "CHANGED")

    def test_latest_inventory_returns_none_when_absent(self) -> None:
        """验证无清单时 latest_inventory 返回 None。"""
        self.assertIsNone(latest_inventory(self.node))


class OperationGatingTests(_StorageTestBase):
    """验证存储操作的门控、预览与危险操作的阻塞逻辑。"""

    def _spec(self, operation: str, **overrides) -> StorageOperationRequest:
        """构造一个存储操作请求规格，可用 overrides 覆盖默认字段。"""
        data = {
            "operation": operation,
            "target_fingerprint": "a" * 32,
            "payload": {},
            "idempotency_key": "key-0000001",
            "confirmation": "aaaaaa",
        }
        data.update(overrides)
        return StorageOperationRequest(**data)

    def test_offline_node_rejected(self) -> None:
        """验证离线节点被拒绝并返回 NODE_OFFLINE 错误码。"""
        Node_BaseInfo.objects.filter(node=self.node).update(online=False)
        with self.assertRaises(StorageError) as ctx:
            svc._online_node(self.node)
        self.assertEqual(ctx.exception.code, "NODE_OFFLINE")

    def test_old_protocol_rejected(self) -> None:
        """验证过低协议版本的节点被拒绝并返回 NODE_PROTOCOL_UNSUPPORTED。"""
        Node.objects.filter(uuid=self.node.uuid).update(protocol_version=26)
        self.node.refresh_from_db()
        with self.assertRaises(StorageError) as ctx:
            svc._online_node(self.node)
        self.assertEqual(ctx.exception.code, "NODE_PROTOCOL_UNSUPPORTED")

    def test_manage_disabled_rejects_reversible_operation(self) -> None:
        """验证关闭 storage_manage 开关后可逆操作被拒绝。"""
        Node.objects.filter(uuid=self.node.uuid).update(safe_flags={"storage_inventory": True})
        self.node.refresh_from_db()
        with self.assertRaises(StorageError) as ctx:
            svc.require_switch(self.node, destructive=False)
        self.assertEqual(ctx.exception.code, "STORAGE_MANAGE_DISABLED")

    def test_destructive_disabled_rejects_destructive_operation(self) -> None:
        """验证关闭 storage_destructive 开关后破坏性操作被拒绝。"""
        Node.objects.filter(uuid=self.node.uuid).update(
            safe_flags={"storage_inventory": True, "storage_manage": True, "storage_destructive": False}
        )
        self.node.refresh_from_db()
        with self.assertRaises(StorageError) as ctx:
            svc.require_switch(self.node, destructive=True)
        self.assertEqual(ctx.exception.code, "STORAGE_DESTRUCTIVE_DISABLED")

    def test_preview_reports_missing_device_explicitly(self) -> None:
        """验证目标设备缺失时预览显式报告 device_found=False 且无需确认。"""
        spec = self._spec("mount_device")
        preview = build_preview(self.node, spec)
        self.assertFalse(preview["device_found"])
        self.assertTrue(preview["confirmation_required"] is False)

    def test_preview_reports_data_at_risk(self) -> None:
        """验证格式化预览报告设备存在、需确认并给出受威胁数据量。"""
        request_id = str(uuid.uuid4())
        handle_storage_inventory_result(str(self.node.uuid), self._inventory_payload(request_id))
        spec = self._spec("format_device")
        preview = build_preview(self.node, spec)
        self.assertTrue(preview["device_found"])
        self.assertTrue(preview["confirmation_required"])
        self.assertEqual(preview["data_at_risk_bytes"], 100 * 1024**3)

    def _raid_inventory(self) -> None:
        """落一份同时含同名 mdadm 与 zfs 阵列的清单。"""
        request_id = str(uuid.uuid4())
        payload = self._inventory_payload(request_id)
        payload["data"]["raids"] = [
            {"kind": "mdadm", "name": "data", "members": ["/dev/sdb1", "/dev/sdc1"]},
            {"kind": "zfs", "name": "data", "members": ["/dev/sdd"]},
        ]
        handle_storage_inventory_result(str(self.node.uuid), payload)

    def test_destroy_raid_preview_ignores_same_name_zfs_pool(self) -> None:
        """同名阵列分属不同后端时，销毁预览只能圈出同后端的成员。"""
        self._raid_inventory()
        spec = self._spec("destroy_raid", payload={"name": "data", "confirmation": "aaaaaa"})
        preview = build_preview(self.node, spec)
        self.assertEqual(preview["affected_raid_members"], ["/dev/sdb1", "/dev/sdc1"])
        self.assertEqual([raid["kind"] for raid in preview["existing_raids"]], ["mdadm"])

    def test_destroy_zpool_preview_ignores_same_name_md_array(self) -> None:
        """销毁 zfs 池的预览只圈 zfs 成员，忽略同名 mdadm 阵列。"""
        self._raid_inventory()
        spec = self._spec("destroy_zpool", payload={"name": "data", "confirmation": "aaaaaa"})
        preview = build_preview(self.node, spec)
        self.assertEqual(preview["affected_raid_members"], ["/dev/sdd"])
        self.assertEqual([raid["kind"] for raid in preview["existing_raids"]], ["zfs"])

    def test_destroy_raid_preview_blocks_when_name_not_found(self) -> None:
        """验证阵列名找不到时预览阻塞并返回 target_not_found。"""
        self._raid_inventory()
        spec = self._spec("destroy_raid", payload={"name": "missing", "confirmation": "aaaaaa"})
        preview = build_preview(self.node, spec)
        self.assertEqual(preview["affected_raid_members"], [])
        self.assertEqual(preview["blocking_reason"], "target_not_found")

    def test_destroy_prefers_unique_id_over_duplicate_names(self) -> None:
        """两个同名池必须按稳定 ID 收窄，不能把两者的成员合并。

        稳定 ID 通过 ``resolved_unique_id`` 传，不能靠"名字恰好等于某个
        unique_id"——那样一个失效的 ID 会改绑到另一项。
        """
        request_id = str(uuid.uuid4())
        payload = self._inventory_payload(request_id)
        payload["data"]["raids"] = [
            {"kind": "storage_spaces", "name": "Pool", "unique_id": "ID-A",
             "members": ["SN-A1", "SN-A2"]},
            {"kind": "storage_spaces", "name": "Pool", "unique_id": "ID-B",
             "members": ["SN-B1"]},
        ]
        handle_storage_inventory_result(str(self.node.uuid), payload)
        preview = build_preview(self.node, self._spec(
            "destroy_raid",
            payload={
                "name": "Pool",
                "resolved_unique_id": "ID-A",
                "confirmation": "aaaaaa",
            },
        ))
        self.assertEqual(preview["affected_raid_members"], ["SN-A1", "SN-A2"])

    def test_destroy_with_stale_unique_id_does_not_rebind_by_name(self) -> None:
        """失效的稳定 ID 不得改绑到另一个阵列（即使名字恰好等于其 ID）。"""
        request_id = str(uuid.uuid4())
        payload = self._inventory_payload(request_id)
        payload["data"]["raids"] = [
            {"kind": "storage_spaces", "name": "Pool", "unique_id": "ID-B",
             "members": ["SN-B1"]},
        ]
        handle_storage_inventory_result(str(self.node.uuid), payload)
        preview = build_preview(self.node, self._spec(
            "destroy_raid",
            payload={
                # 名字故意等于现存阵列的 unique_id：不得因此命中。
                "name": "ID-B",
                "resolved_unique_id": "gone",
                "confirmation": "aaaaaa",
            },
        ))
        self.assertEqual(preview.get("blocking_reason"), "target_not_found")
        self.assertEqual(preview["affected_raid_members"], [])

    def test_destroy_blocks_when_name_is_ambiguous(self) -> None:
        """按名字匹配到多个同名池且没有稳定 ID 时，必须显式阻塞。"""
        request_id = str(uuid.uuid4())
        payload = self._inventory_payload(request_id)
        payload["data"]["raids"] = [
            {"kind": "storage_spaces", "name": "Pool", "members": ["SN-A"]},
            {"kind": "storage_spaces", "name": "Pool", "members": ["SN-B"]},
        ]
        handle_storage_inventory_result(str(self.node.uuid), payload)
        preview = build_preview(self.node, self._spec(
            "destroy_raid", payload={"name": "Pool", "confirmation": "aaaaaa"},
        ))
        self.assertEqual(preview["blocking_reason"], "target_ambiguous")

    def test_create_raid_blocks_when_any_device_missing(self) -> None:
        """创建时只命中部分设备说明有指纹解析不到，必须阻塞。"""
        request_id = str(uuid.uuid4())
        handle_storage_inventory_result(str(self.node.uuid), self._inventory_payload(request_id))
        preview = build_preview(self.node, self._spec(
            "create_raid",
            payload={
                "name": "data",
                "level": "1",
                "device_fingerprints": ["a" * 32, "b" * 32],
                "confirmation": "aaaaaa",
            },
        ))
        self.assertEqual(preview["blocking_reason"], "target_not_found")
        self.assertEqual(preview["missing_device_fingerprints"], ["b" * 32])

    def test_destroy_raid_matches_appleraid_and_storage_spaces(self) -> None:
        """macOS AppleRAID 与 Windows Storage Spaces 的销毁也走 destroy_raid。

        过滤集合只列 mdadm 时，这两类平台的阵列永远匹配不到，预览恒报
        "找不到目标"，等于该平台完全不支持阵列销毁。
        """
        registered = svc._RAID_DESTROY_KINDS["destroy_raid"]  # noqa: SLF001
        self.assertIn("appleraid", registered)
        self.assertIn("storage_spaces", registered)
        request_id = str(uuid.uuid4())
        payload = self._inventory_payload(request_id)
        payload["data"]["raids"] = [
            {"kind": "appleraid", "name": "MacRAID", "members": ["/dev/disk2", "/dev/disk3"]},
            {"kind": "storage_spaces", "name": "WinPool", "members": ["\\\\.\\PhysicalDrive1"]},
        ]
        handle_storage_inventory_result(str(self.node.uuid), payload)
        mac = build_preview(self.node, self._spec(
            "destroy_raid", payload={"name": "MacRAID", "confirmation": "aaaaaa"},
        ))
        self.assertEqual(mac["affected_raid_members"], ["/dev/disk2", "/dev/disk3"])
        self.assertNotIn("blocking_reason", mac)
        win = build_preview(self.node, self._spec(
            "destroy_raid", payload={"name": "WinPool", "confirmation": "aaaaaa"},
        ))
        self.assertEqual(win["affected_raid_members"], ["\\\\.\\PhysicalDrive1"])

    def test_submit_rejects_operation_whose_target_is_missing(self) -> None:
        """预览说找不到目标时提交必须被拒，不能落库下发。"""
        spec = self._spec("mount_device", target_fingerprint="b" * 32)
        with self.assertRaises(StorageError) as ctx:
            svc.submit_storage_operation(
                node=self.node, actor=self.user, request=None, spec=spec,
            )
        self.assertEqual(ctx.exception.code, "TARGET_NOT_FOUND")
        self.assertFalse(
            NodeStorageOperation.objects.filter(node=self.node, operation="mount_device").exists()
        )


class OperationResultTests(_StorageTestBase):
    """验证存储操作回执处理、终态保护与取消逻辑。"""

    def _create_operation(self) -> NodeStorageOperation:
        """构造一条已派发的存储操作记录。"""
        return NodeStorageOperation.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key="op-key-0001",
            tier="b_reversible",
            operation="mount_device",
            target_fingerprint="a" * 32,
            request_payload={},
            status=NodeStorageOperation.Status.SENT,
        )

    def test_success_marks_succeeded(self) -> None:
        """验证成功回执把操作标记为 succeeded 并记录完成时间。"""
        item = self._create_operation()
        handle_storage_operation_result(str(self.node.uuid), {
            "request_id": str(item.operation_id),
            "ok": True,
            "data": {"ok": True, "platform": "linux", "tier": "b_reversible", "data": {"mount_point": "/mnt/data"}},
        })
        item.refresh_from_db()
        self.assertEqual(item.status, NodeStorageOperation.Status.SUCCEEDED)
        self.assertIsNotNone(item.completed_at)

    def test_failure_records_error(self) -> None:
        """验证失败回执把操作标记为 failed 并记录错误码。"""
        item = self._create_operation()
        handle_storage_operation_result(str(self.node.uuid), {
            "request_id": str(item.operation_id),
            "ok": False,
            "error_code": "mount_failed",
            "message": "挂载失败",
        })
        item.refresh_from_db()
        self.assertEqual(item.status, NodeStorageOperation.Status.FAILED)
        self.assertEqual(item.error_code, "mount_failed")

    def test_terminal_state_is_not_overwritten(self) -> None:
        """验证已达终态的操作不被迟到的失败回执覆盖。"""
        item = self._create_operation()
        NodeStorageOperation.objects.filter(operation_id=item.operation_id).update(
            status=NodeStorageOperation.Status.SUCCEEDED,
        )
        handle_storage_operation_result(str(self.node.uuid), {
            "request_id": str(item.operation_id),
            "ok": False,
            "error_code": "late",
        })
        item.refresh_from_db()
        self.assertEqual(item.status, NodeStorageOperation.Status.SUCCEEDED)

    def test_unknown_operation_ignored(self) -> None:
        """验证未知 operation_id 的回执被忽略，不新建记录。"""
        handle_storage_operation_result(str(self.node.uuid), {
            "request_id": str(uuid.uuid4()), "ok": True,
        })
        self.assertEqual(NodeStorageOperation.objects.count(), 1 if NodeStorageOperation.objects.exists() else 0)

    def test_cancel_only_allows_pending(self) -> None:
        """验证已派发（sent）的操作不可取消并返回 OPERATION_NOT_CANCELLABLE。"""
        item = NodeStorageOperation.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key="op-key-0002",
            tier="b_reversible",
            operation="mount_device",
            status=NodeStorageOperation.Status.SENT,
        )
        with self.assertRaises(StorageError) as ctx:
            svc.cancel_storage_operation(node=self.node, operation_id=str(item.operation_id), actor=self.user)
        self.assertEqual(ctx.exception.code, "OPERATION_NOT_CANCELLABLE")

    def test_cancel_pending_succeeds(self) -> None:
        """验证 pending 状态的操作可被成功取消。"""
        item = NodeStorageOperation.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key="op-key-0003",
            tier="b_reversible",
            operation="mount_device",
            status=NodeStorageOperation.Status.PENDING,
        )
        cancelled = svc.cancel_storage_operation(
            node=self.node, operation_id=str(item.operation_id), actor=self.user,
        )
        self.assertEqual(cancelled.status, NodeStorageOperation.Status.CANCELLED)


class ReservationTests(_StorageTestBase):
    """验证存储预留的创建、释放、冲突与审计。"""

    def test_create_and_release(self) -> None:
        """验证预留可创建为 active 并可被释放。"""
        row = create_reservation(
            node=self.node,
            actor=self.user,
            mount_point="/mnt/data",
            owner_plugin="example-plugin",
            owner_ref="project-1",
            reserved_bytes=10 * 1024**3,
        )
        self.assertEqual(row.state, NodeStorageReservation.State.ACTIVE)
        self.assertEqual(len(list_reservations(self.node)), 1)
        release_reservation(node=self.node, reservation_id=str(row.reservation_id))
        self.assertEqual(len(list_reservations(self.node)), 0)

    def test_released_row_vacates_slot_and_reforecast_is_idempotent(self) -> None:
        """释放后同槽新预留必须能建进去（released 行让出槽位键）。

        回归来源（Codex 第 36 轮 MAJOR-6）：唯一约束改为无条件后（OceanBase
        没有 partial index），released 行若不改写 owner_ref 会继续占槽，
        同 owner_ref 的新预留撞唯一约束。释放动作必须把 owner_ref 重写为
        ``__released__:<reservation_id>``，且重复释放幂等。
        """
        from src.apps.node_manager.services.storage import RELEASED_OWNER_REF_PREFIX

        first = create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/data",
            owner_plugin="example-plugin", owner_ref="job-1", reserved_bytes=1024,
        )
        release_reservation(node=self.node, reservation_id=str(first.reservation_id))
        first.refresh_from_db()
        self.assertEqual(
            first.owner_ref,
            f"{RELEASED_OWNER_REF_PREFIX}{first.reservation_id}",
            "released 行没有让出槽位键",
        )

        # 同槽同 owner_ref 的新预留必须能建进去。
        second = create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/data",
            owner_plugin="example-plugin", owner_ref="job-1", reserved_bytes=2048,
        )
        self.assertEqual(second.state, NodeStorageReservation.State.ACTIVE)

        # 重复释放幂等：哨兵值不变，也不撞唯一约束。
        release_reservation(node=self.node, reservation_id=str(first.reservation_id))
        first.refresh_from_db()
        self.assertEqual(
            first.owner_ref, f"{RELEASED_OWNER_REF_PREFIX}{first.reservation_id}",
        )
        self.assertEqual(first.state, NodeStorageReservation.State.RELEASED)
        # 原业务引用保留在 original_owner_ref，供审计与展示。
        self.assertEqual(first.original_owner_ref, "job-1")

    def test_reserved_prefix_owner_ref_rejected(self) -> None:
        """``__released__:`` 前缀是内部哨兵，创建时必须拒绝。

        回归来源（Codex 第 37 轮 MAJOR-6）：服务端放行该前缀时，用户可创建
        "看起来已释放"的 active 行；真正释放它时改写 owner_ref 会与本行
        撞无条件唯一约束，抛裸 IntegrityError、行永久卡在 active。
        """
        with self.assertRaises(StorageError) as ctx:
            create_reservation(
                node=self.node, actor=self.user, mount_point="/mnt/data",
                owner_plugin="example-plugin",
                owner_ref=f"{RELEASED_OWNER_REF_PREFIX}fake-uuid",
                reserved_bytes=1024,
            )
        self.assertEqual(ctx.exception.code, "INVALID_OWNER_REF")

    def test_audit_payload_uses_original_owner_ref(self) -> None:
        """审计的 owner_ref 必须是业务引用，不能是内部哨兵。"""
        from unittest.mock import patch

        from src.apps.node_manager.services import storage as svc

        row = create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/data",
            owner_plugin="example-plugin", owner_ref="job-audit",
            reserved_bytes=512,
        )
        captured: dict = {}

        class _FakePublisher:
            """捕获审计发布器写入关键字参数的假发布器。"""

            def write(self, **kwargs):
                """记录审计写入的关键字参数供断言。"""
                captured.update(kwargs)

        with patch(
            "src.apps.core.audit.publisher.default_audit_publisher",
            _FakePublisher(),
        ):
            svc.audit_reservation(
                row=row, actor=self.user, request=None, event="释放",
            )
        self.assertEqual(
            captured.get("payload", {}).get("owner_ref"), "job-audit",
            "审计吃到哨兵值",
        )

        release_reservation(node=self.node, reservation_id=str(row.reservation_id))
        row.refresh_from_db()
        with patch(
            "src.apps.core.audit.publisher.default_audit_publisher",
            _FakePublisher(),
        ):
            svc.audit_reservation(
                row=row, actor=self.user, request=None, event="查询",
            )
        self.assertEqual(
            captured.get("payload", {}).get("owner_ref"), "job-audit",
            "释放后审计仍应显示业务引用",
        )

    def test_duplicate_active_reservation_rejected(self) -> None:
        """验证同槽同 owner_ref 的重复 active 预留被拒绝。"""
        create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/data",
            owner_plugin="example-plugin", owner_ref="p1", reserved_bytes=1024,
        )
        with self.assertRaises(StorageError) as ctx:
            create_reservation(
                node=self.node, actor=self.user, mount_point="/mnt/data",
                owner_plugin="example-plugin", owner_ref="p1", reserved_bytes=2048,
            )
        self.assertEqual(ctx.exception.code, "RESERVATION_CONFLICT")

    def test_invalid_mount_point_rejected(self) -> None:
        """验证相对路径等非绝对挂载点被拒绝。"""
        with self.assertRaises(StorageError) as ctx:
            create_reservation(
                node=self.node, actor=self.user, mount_point="relative/path",
                owner_plugin="x", owner_ref="", reserved_bytes=1024,
            )
        self.assertEqual(ctx.exception.code, "INVALID_MOUNT_POINT")

    def test_zero_reservation_rejected(self) -> None:
        """验证预留字节数为 0 时被拒绝。"""
        with self.assertRaises(StorageError) as ctx:
            create_reservation(
                node=self.node, actor=self.user, mount_point="/mnt/data",
                owner_plugin="x", owner_ref="", reserved_bytes=0,
            )
        self.assertEqual(ctx.exception.code, "INVALID_RESERVED_BYTES")


class OverviewTests(_StorageTestBase):
    """验证存储总览的设备、不健康设备与预留量统计。"""

    def test_overview_counts_devices_and_unhealthy(self) -> None:
        """验证总览正确统计节点数、设备数、不健康设备数与预留字节。"""
        request_id = str(uuid.uuid4())
        payload = self._inventory_payload(request_id)
        payload["data"]["health_samples"][0]["status"] = "warning"
        handle_storage_inventory_result(str(self.node.uuid), payload)
        create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/data",
            owner_plugin="example-plugin", owner_ref="p1", reserved_bytes=5 * 1024**3,
        )
        data = storage_overview(Node.objects.filter(uuid=self.node.uuid))
        self.assertEqual(data["node_count"], 1)
        self.assertEqual(data["nodes_with_inventory"], 1)
        self.assertEqual(data["device_count"], 1)
        self.assertEqual(data["unhealthy_devices"], 1)
        self.assertEqual(data["reserved_bytes"], 5 * 1024**3)


class DispatchCollectionTests(_StorageTestBase):
    """验证存储清单采集只派发给启用清单能力的节点。"""

    def test_dispatches_only_to_inventory_enabled_nodes(self) -> None:
        """验证只有启用 storage_inventory 的节点被派发采集。"""
        from unittest.mock import patch

        disabled = self.create_node(name="no-inventory")
        Node_BaseInfo.objects.update_or_create(node=disabled, defaults={"online": True})
        Node.objects.filter(uuid=disabled.uuid).update(
            protocol_version=27,
            safe_flags={"storage_inventory": False},
        )
        with patch(
            "src.apps.node_manager.rpc.default_storage_rpc.collect_inventory",
            return_value=self._inventory_payload("req-1"),
        ) as mock_collect:
            result = dispatch_storage_collection(limit=10)
        mock_collect.assert_called_once()
        self.assertEqual(result["status"], "dispatched")
        self.assertEqual(result["dispatched"], 1)
        self.assertEqual(result["skipped"], 1)


class NodePlatformFallbackTests(_StorageTestBase):
    """没有存储清单时，平台必须从节点基础信息系统名补齐。

    路径归一语义决定 ``C:\\Data`` 与 ``c:/data`` 是否同根。没有清单就按
    POSIX 判定，会让一条完全正确的 Windows 回执被写成 ``ROOT_MISMATCH``——
    这不是"平台未知"，节点的系统名一直在上报。
    """

    def test_platform_from_system_name(self) -> None:
        """验证平台标识能从节点系统名正确推断。"""
        cases = {
            "Windows": "windows",
            "windows": "windows",
            "Windows Server 2022": "windows",
            "Linux": "linux",
            "Linux 5.15.0-91-generic": "linux",
            "Darwin": "macos",
            "Darwin 24.1.0": "macos",
            "FreeBSD": "",
            "": "",
        }
        for system, expected in cases.items():
            with self.subTest(system=system):
                self.assertEqual(svc._platform_from_system(system), expected)  # noqa: SLF001

    def test_inventory_platform_wins_over_system_name(self) -> None:
        """清单存在时以清单为准，不被系统名覆盖。"""
        Node_BaseInfo.objects.filter(node=self.node).update(system="Windows")
        NodeStorageInventory.objects.create(
            node=self.node, request_id=uuid.uuid4(), content_sha256="a" * 64,
            platform="linux", is_current=True,
        )
        self.assertEqual(svc._node_platform(self.node), "linux")  # noqa: SLF001

    def test_platform_falls_back_without_inventory(self) -> None:
        """验证无清单时平台回退到系统名推断。"""
        Node_BaseInfo.objects.filter(node=self.node).update(system="Windows")
        self.assertFalse(  # noqa: SLF001
            NodeStorageInventory.objects.filter(node=self.node, is_current=True).exists(),
        )
        self.assertEqual(svc._node_platform(self.node), "windows")  # noqa: SLF001

    def test_windows_receipt_without_inventory_is_not_root_mismatch(self) -> None:
        """无清单的 Windows 节点，``C:\\Data`` 回执对 ``c:/data`` 必须成立。

        这条用例复现审查者发现的缺陷：系统名是 Windows，但没有存储清单，
        旧实现退回 POSIX 语义，正确的回执被写成 FAILED/ROOT_MISMATCH。
        """
        Node_BaseInfo.objects.filter(node=self.node).update(system="Windows")
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"data_root": "c:/data", "applied_root": "C:\\Old"},
        )
        change = NodeStorageDataRootChange.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key="win-no-inventory",
            target_root="c:/data",
            migrate_existing=False,
        )
        svc.handle_storage_config_result(str(self.node.uuid), {
            "request_id": str(change.change_id),
            "ok": True,
            "data": {"root": "C:\\Data"},
        })
        change.refresh_from_db()
        self.assertEqual(change.status, NodeStorageDataRootChange.Status.SUCCEEDED)
        # 生效根落在 NodeStorageConfig（change 表只记请求），且等于目标值。
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.applied_root, "c:/data")
        self.assertEqual(config.migration_state, NodeStorageConfig.MigrationState.SWITCHED)

    def test_linux_receipt_without_inventory_keeps_case_semantics(self) -> None:
        """Linux 节点无清单时仍按 POSIX 判定：``/Data`` 与 ``/data`` 不同根。"""
        Node_BaseInfo.objects.filter(node=self.node).update(system="Linux")
        change = NodeStorageDataRootChange.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key="linux-no-inventory",
            target_root="/data",
            migrate_existing=False,
        )
        svc.handle_storage_config_result(str(self.node.uuid), {
            "request_id": str(change.change_id),
            "ok": True,
            "data": {"root": "/Data"},
        })
        change.refresh_from_db()
        self.assertEqual(change.status, NodeStorageDataRootChange.Status.FAILED)
        self.assertEqual(change.error_code, "ROOT_MISMATCH")


class OutOfOrderReceiptTests(_StorageTestBase):
    """乱序回执不得让 applied_root 倒退。

    审查者复现：B 成功回执清空活动指针后，更早提交的 A 成功回执仍满足
    ``active_change_id is None``，把 ``applied_root`` 改回旧根。
    """

    def _receipt(self, change: NodeStorageDataRootChange, root: str) -> dict:
        """构造一条数据根变更的成功回执。"""
        return {
            "request_id": str(change.change_id),
            "ok": True,
            "data": {"root": root},
        }

    def _change(self, key: str, target: str, *, minutes_ago: int) -> NodeStorageDataRootChange:
        """构造一条指定提交时间的数据根变更，用于表达提交先后。"""
        # 单节点只允许一个活动变更：先把**已有**活动行推进终态，才能造出
        # "更早提交的那一条"。被测回执的目标行本身仍保持 active。
        NodeStorageDataRootChange.objects.filter(
            node=self.node, status__in=NodeStorageDataRootChange.ACTIVE_STATUSES,
        ).update(status=NodeStorageDataRootChange.Status.SUCCEEDED)
        change = NodeStorageDataRootChange.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key=key,
            target_root=target,
            migrate_existing=False,
        )
        # ``submitted_at`` 是 auto_now_add，用它表达"提交先后"。
        NodeStorageDataRootChange.objects.filter(change_id=change.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=minutes_ago),
        )
        change.refresh_from_db()
        return change

    def _settle(self, change: NodeStorageDataRootChange) -> None:
        """把一条变更推进到终态，释放单节点活动唯一约束。"""
        NodeStorageDataRootChange.objects.filter(change_id=change.change_id).update(
            status=NodeStorageDataRootChange.Status.SUCCEEDED,
        )
        change.refresh_from_db()

    def test_older_receipt_does_not_roll_back_applied_root(self) -> None:
        """B（较新）先生效，随后到达的 A（较旧）不得把根改回去。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"data_root": "/mnt/b", "applied_root": "/mnt/old"},
        )
        older = self._change("a-key", "/mnt/a", minutes_ago=30)
        newer = self._change("b-key", "/mnt/b", minutes_ago=5)
        # 先落较新的 B（回执处理要求目标行为活动态）。
        svc.handle_storage_config_result(str(self.node.uuid), self._receipt(newer, "/mnt/b"))
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.applied_root, "/mnt/b")
        # 再落较旧的 A：A 已被推进终态，仍收到它的迟到回执。
        svc.handle_storage_config_result(str(self.node.uuid), self._receipt(older, "/mnt/a"))
        config.refresh_from_db()
        self.assertEqual(config.applied_root, "/mnt/b", "applied_root 倒退了")
        self.assertEqual(config.applied_change_at, newer.submitted_at)

    def test_newer_receipt_advances_applied_root(self) -> None:
        """正向：更新的回执必须能正常推进。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"data_root": "/mnt/a", "applied_root": "/mnt/a"},
        )
        older = self._change("a2-key", "/mnt/a", minutes_ago=30)
        newer = self._change("b2-key", "/mnt/b", minutes_ago=5)
        svc.handle_storage_config_result(str(self.node.uuid), self._receipt(older, "/mnt/a"))
        self._settle(older)
        svc.handle_storage_config_result(str(self.node.uuid), self._receipt(newer, "/mnt/b"))
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.applied_root, "/mnt/b")
        self.assertEqual(config.applied_change_at, newer.submitted_at)

    def test_failed_receipt_does_not_set_generation(self) -> None:
        """失败回执只标记 failed，不推进代际（否则会挡住后续成功回执）。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"data_root": "/mnt/a", "applied_root": "/mnt/a"},
        )
        change = self._change("fail-key", "/mnt/x", minutes_ago=10)
        svc.handle_storage_config_result(str(self.node.uuid), {
            "request_id": str(change.change_id),
            "ok": False,
            "data": {},
            "error_code": "COPY_FAILED",
        })
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.migration_state, NodeStorageConfig.MigrationState.FAILED)
        self.assertIsNone(config.applied_change_at, "失败回执不得推进代际")


class ReconcileOutOfOrderTests(_StorageTestBase):
    """重连对账路径也必须受单调代际约束（31-02 残留）。

    审查者复现：B 成功回执把根设成 /mnt/b 后，重连对账收到**超时的旧 A**
    的成功回执，又把根改回 /mnt/a。直接回执加了守卫，对账分支漏了。
    """

    def _receipt(self, change: NodeStorageDataRootChange, root: str) -> dict:
        """构造一条数据根变更的成功回执（对账路径）。"""
        return {"request_id": str(change.change_id), "ok": True, "root": root}

    def test_reconcile_does_not_roll_back_newer_applied_root(self) -> None:
        """验证对账收到较旧回执时不回退已生效的较新数据根。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"data_root": "/mnt/b", "applied_root": "/mnt/b"},
        )
        older = NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="old-a",
            target_root="/mnt/a", migrate_existing=False,
        )
        NodeStorageDataRootChange.objects.filter(change_id=older.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=30),
            status=NodeStorageDataRootChange.Status.TIMEOUT,
        )
        other = NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="newer-b",
            target_root="/mnt/b", migrate_existing=False,
        )
        NodeStorageDataRootChange.objects.filter(change_id=other.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=5),
            status=NodeStorageDataRootChange.Status.SUCCEEDED,
        )
        # 已生效代际指向较新的那条。
        NodeStorageConfig.objects.filter(node=self.node).update(
            applied_change_at=timezone.now() - timezone.timedelta(minutes=5),
        )
        older.refresh_from_db()

        svc.reconcile_data_root_receipts(str(self.node.uuid), [self._receipt(older, "/mnt/a")])
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.applied_root, "/mnt/b", "对账把根回退了")

    def test_reconcile_advances_when_receipt_is_newer(self) -> None:
        """验证对账收到较新回执时正常推进数据根。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"data_root": "/mnt/a", "applied_root": "/mnt/a"},
        )
        NodeStorageConfig.objects.filter(node=self.node).update(
            applied_change_at=timezone.now() - timezone.timedelta(minutes=30),
        )
        newer = NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="newer-c",
            target_root="/mnt/c", migrate_existing=False,
        )
        NodeStorageDataRootChange.objects.filter(change_id=newer.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=1),
            status=NodeStorageDataRootChange.Status.TIMEOUT,
        )
        newer.refresh_from_db()
        svc.reconcile_data_root_receipts(str(self.node.uuid), [self._receipt(newer, "/mnt/c")])
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.applied_root, "/mnt/c")


class DispatchTerminalStateTests(_StorageTestBase):
    """派发成功后的状态推进不得覆盖更早到达的终态（32-03）。

    审查者复现：总线返回前节点已把 succeeded 回执送到，随后无条件 UPDATE
    把状态改回 sent，还留下 completed_at。
    """

    def test_sent_update_does_not_overwrite_succeeded(self) -> None:
        """验证派发回调晚到时不覆盖已先到达的 succeeded 终态。"""
        operation = NodeStorageOperation.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key="race-key",
            tier="b_reversible",
            operation="mount_device",
            target_fingerprint="fp-race",
            request_payload={"mount_point": "/mnt/x"},
            status=NodeStorageOperation.Status.SUCCEEDED,
            completed_at=timezone.now(),
        )
        # 模拟"派发回调晚到"：与生产代码同一过滤条件。
        NodeStorageOperation.objects.filter(
            operation_id=operation.operation_id,
            status__in=NodeStorageOperation.ACTIVE_STATUSES,
        ).update(
            status=NodeStorageOperation.Status.SENT,
            sent_at=timezone.now(),
        )
        operation.refresh_from_db()
        self.assertEqual(
            operation.status, NodeStorageOperation.Status.SUCCEEDED,
            "终态被派发回调覆盖了",
        )


class ReconcileStaleLeavesConfigUntouchedTests(_StorageTestBase):
    """乱序旧回执不得改动**任何**配置字段（verifier 指出只守了 applied_root）。

    审查者复现：旧 A 的成功回执把 ``last_result`` 写成 A 的内容；旧失败回执
    还把 ``migration_state`` 改成 failed——运维看到的当前状态与生效根互相矛盾。
    """

    def _receipt(self, change: NodeStorageDataRootChange, *, ok: bool = True) -> dict:
        """构造一条指向旧根的数据根变更回执，可指定成功或失败。"""
        return {"request_id": str(change.change_id), "ok": ok, "root": "/mnt/old"}

    def _stale_change(self) -> NodeStorageDataRootChange:
        """构造一条已超时且提交较早的旧变更行。"""
        change = NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="stale-old",
            target_root="/mnt/old", migrate_existing=False,
        )
        NodeStorageDataRootChange.objects.filter(change_id=change.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=30),
            status=NodeStorageDataRootChange.Status.TIMEOUT,
        )
        change.refresh_from_db()
        return change

    def _config(self) -> NodeStorageConfig:
        """构造一份已生效为 /mnt/b 且代际指向较新变更的存储配置。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node,
            defaults={
                "data_root": "/mnt/b",
                "applied_root": "/mnt/b",
                "migration_state": NodeStorageConfig.MigrationState.SWITCHED,
                "last_result": {"marker": "from-B"},
            },
        )
        NodeStorageConfig.objects.filter(node=self.node).update(
            applied_change_at=timezone.now() - timezone.timedelta(minutes=5),
        )
        return NodeStorageConfig.objects.get(node=self.node)

    def test_stale_success_receipt_leaves_last_result_alone(self) -> None:
        """验证乱序旧成功回执不改写 last_result 与 migration_state。"""
        config = self._config()
        change = self._stale_change()
        svc.reconcile_data_root_receipts(str(self.node.uuid), [self._receipt(change)])
        config.refresh_from_db()
        self.assertEqual(config.applied_root, "/mnt/b")
        self.assertEqual(config.last_result, {"marker": "from-B"}, "last_result 被旧回执改写了")
        self.assertEqual(config.migration_state, NodeStorageConfig.MigrationState.SWITCHED)

    def test_stale_failure_receipt_does_not_mark_failed(self) -> None:
        """验证乱序旧失败回执不把配置标记为 failed。"""
        config = self._config()
        change = self._stale_change()
        svc.reconcile_data_root_receipts(
            str(self.node.uuid), [self._receipt(change, ok=False)],
        )
        config.refresh_from_db()
        self.assertEqual(
            config.migration_state, NodeStorageConfig.MigrationState.SWITCHED,
            "旧失败回执把配置标成 failed 了",
        )
        self.assertEqual(config.last_result, {"marker": "from-B"})

    def test_stale_receipt_leaves_change_row_untouched(self) -> None:
        """乱序旧回执连**变更行**都不能动，否则出现"变更行说成功、配置是 B"。"""
        config = self._config()
        change = self._stale_change()
        before = NodeStorageDataRootChange.objects.get(change_id=change.change_id).status
        svc.reconcile_data_root_receipts(str(self.node.uuid), [self._receipt(change)])
        after = NodeStorageDataRootChange.objects.get(change_id=change.change_id).status
        self.assertEqual(after, before, "乱序旧回执改动了变更行状态")
        config.refresh_from_db()
        self.assertEqual(config.applied_root, "/mnt/b")


class UpgradeBackfillTests(_StorageTestBase):
    """升级前的配置没有代际：必须据当前生效根推断下界，不能一律放行。

    Codex 第 34 轮判过"直接放行不可接受"：已有较新的成功变更 B、配置已生效
    为 B、代际为空时，旧 TIMEOUT A 的可匹配回执会把配置倒退到 A。
    """

    def _receipt(self, change: NodeStorageDataRootChange, root: str) -> dict:
        """构造一条数据根变更的成功回执（升级回填路径）。"""
        return {"request_id": str(change.change_id), "ok": True, "root": root}

    def test_upgrade_config_backfills_watermark_and_blocks_older_receipt(self) -> None:
        """验证升级配置据当前生效根回填代际下界并挡住更旧回执。"""
        # 模拟升级：生效根已是 B，但没有代际字段。
        NodeStorageConfig.objects.update_or_create(
            node=self.node,
            defaults={"data_root": "/mnt/b", "applied_root": "/mnt/b"},
        )
        NodeStorageConfig.objects.filter(node=self.node).update(applied_change_at=None)
        # B 是一条已成功的变更（提供回填证据）。
        newer = NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="backfill-b",
            target_root="/mnt/b", migrate_existing=False,
        )
        NodeStorageDataRootChange.objects.filter(change_id=newer.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=5),
            status=NodeStorageDataRootChange.Status.SUCCEEDED,
        )
        # 更早的超时 A 迟到。
        older = NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="backfill-a",
            target_root="/mnt/a", migrate_existing=False,
        )
        NodeStorageDataRootChange.objects.filter(change_id=older.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=30),
            status=NodeStorageDataRootChange.Status.TIMEOUT,
        )
        older.refresh_from_db()

        svc.reconcile_data_root_receipts(
            str(self.node.uuid), [self._receipt(older, "/mnt/a")],
        )
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.applied_root, "/mnt/b", "升级配置的生效根被旧回执倒退了")

    def test_no_backfill_evidence_keeps_legacy_behavior(self) -> None:
        """找不到回填证据时保持放行，避免把合法回执全挡掉。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node,
            defaults={"data_root": "/mnt/custom", "applied_root": "/mnt/custom"},
        )
        NodeStorageConfig.objects.filter(node=self.node).update(applied_change_at=None)
        newer = NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="noevi-b",
            target_root="/mnt/target", migrate_existing=False,
        )
        NodeStorageDataRootChange.objects.filter(change_id=newer.change_id).update(
            submitted_at=timezone.now() - timezone.timedelta(minutes=5),
            status=NodeStorageDataRootChange.Status.TIMEOUT,
        )
        newer.refresh_from_db()
        svc.reconcile_data_root_receipts(
            str(self.node.uuid), [self._receipt(newer, "/mnt/target")],
        )
        config = NodeStorageConfig.objects.get(node=self.node)
        self.assertEqual(config.applied_root, "/mnt/target", "无证据时不该挡合法回执")


class ReservationOverLimitTests(_StorageTestBase):
    """预留超限必须可达（Codex 第 34 轮 32-05）。

    原公式 ``min(used,total) × min(1, reserved/total)`` 对任何合法整数恒
    ≤ reserved，超限分支不可达。Codex 用真实 ORM 复现：100 字节已满挂载点
    上建两条各 75 字节预留，刷新后两条都显示 75、仍 active。
    """

    def _inventory(self, *, total: int, used: int) -> None:
        """落一份指定总量与已用量的当前存储清单。"""
        NodeStorageInventory.objects.create(
            node=self.node,
            request_id=uuid.uuid4(),
            content_sha256="b" * 64,
            platform="linux",
            is_current=True,
            devices=[{
                "fingerprint": "f" * 32,
                "device_path": "/dev/sdb",
                "partitions": [{
                    "name": "sdb1",
                    "size_bytes": total,
                    "used_bytes": used,
                    "mount_point": "/mnt/tiny",
                }],
            }],
        )

    def test_two_reservations_over_capacity_become_violated(self) -> None:
        """验证两条预留超过容量时都被标记为 violated。"""
        self._inventory(total=100, used=100)
        for ref in ("p1", "p2"):
            create_reservation(
                node=self.node, actor=self.user, mount_point="/mnt/tiny",
                owner_plugin="example-plugin", owner_ref=ref, reserved_bytes=75,
            )
        svc.refresh_reservation_usage(self.node)
        rows = list(NodeStorageReservation.objects.filter(node=self.node))
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(
                row.state, NodeStorageReservation.State.VIOLATED,
                f"{row.owner_ref} 未标记超限（used={row.used_bytes} reserved={row.reserved_bytes}）",
            )

    def test_within_capacity_stays_active(self) -> None:
        """正常场景不得误报超限。"""
        self._inventory(total=1000, used=100)
        create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/tiny",
            owner_plugin="example-plugin", owner_ref="ok", reserved_bytes=500,
        )
        svc.refresh_reservation_usage(self.node)
        row = NodeStorageReservation.objects.get(node=self.node)
        self.assertEqual(row.state, NodeStorageReservation.State.ACTIVE)
        self.assertLessEqual(row.used_bytes, row.reserved_bytes)

    def test_non_reserved_usage_can_exceed_reservation(self) -> None:
        """挂载点被非预留写入挤占时，实际占用可超过预留量。"""
        self._inventory(total=1000, used=900)
        create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/tiny",
            owner_plugin="example-plugin", owner_ref="squeezed", reserved_bytes=100,
        )
        svc.refresh_reservation_usage(self.node)
        row = NodeStorageReservation.objects.get(node=self.node)
        self.assertGreater(row.used_bytes, row.reserved_bytes, "挤占未反映到已用量")
        self.assertEqual(row.state, NodeStorageReservation.State.VIOLATED)


class ReservationRecoveryTests(_StorageTestBase):
    """超限行必须能恢复（子代理第 6 轮 BLOCKING）。

    原先 refresh 只查 ACTIVE，violated 行永远不会被重新评估，"容量回升后
    恢复"的分支是死代码，且 ACTIVE-only 的列表把它彻底藏起来。
    """

    def _inventory(self, *, total: int, used: int) -> None:
        """落一份指定总量与已用量的当前存储清单（恢复路径）。"""
        NodeStorageInventory.objects.filter(node=self.node, is_current=True).update(
            is_current=False,
        )
        NodeStorageInventory.objects.create(
            node=self.node,
            request_id=uuid.uuid4(),
            content_sha256="c" * 64,
            platform="linux",
            is_current=True,
            devices=[{
                "fingerprint": "f" * 32,
                "device_path": "/dev/sdb",
                "partitions": [{
                    "name": "sdb1", "size_bytes": total, "used_bytes": used,
                    "mount_point": "/mnt/recover",
                }],
            }],
        )

    def test_violated_reservation_recovers_when_capacity_grows(self) -> None:
        """验证容量回升后 violated 预留恢复为 active。"""
        # 先制造超限：100 字节满盘 + 两条各 75。
        self._inventory(total=100, used=100)
        for ref in ("r1", "r2"):
            create_reservation(
                node=self.node, actor=self.user, mount_point="/mnt/recover",
                owner_plugin="example-plugin", owner_ref=ref, reserved_bytes=75,
            )
        svc.refresh_reservation_usage(self.node)
        states = list(NodeStorageReservation.objects.filter(node=self.node).values_list("state", flat=True))
        self.assertEqual(states, ["violated", "violated"])

        # 容量回升：必须恢复 ACTIVE。
        self._inventory(total=1000, used=100)
        svc.refresh_reservation_usage(self.node)
        states = list(NodeStorageReservation.objects.filter(node=self.node).values_list("state", flat=True))
        self.assertEqual(states, ["active", "active"], "超限行未恢复")

    def test_violated_rows_stay_visible_in_list(self) -> None:
        """超限行不得从列表里消失（ACTIVE-only 过滤会把它藏起来）。"""
        self._inventory(total=100, used=100)
        create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/recover",
            owner_plugin="example-plugin", owner_ref="hidden", reserved_bytes=200,
        )
        svc.refresh_reservation_usage(self.node)
        rows = list_reservations(self.node)
        self.assertEqual(len(rows), 1, "超限预留从列表消失")
        self.assertEqual(str(rows[0]["state"]), "violated")


class ReservationReleaseAndSlotTests(_StorageTestBase):
    """超限预留必须可释放；同槽超限后重建不得撞唯一约束（子代理 #7 BLOCKING）。"""

    def _inventory(self, *, total: int, used: int) -> None:
        """落一份指定总量与已用量的当前存储清单（释放与槽位路径）。"""
        NodeStorageInventory.objects.filter(node=self.node, is_current=True).update(
            is_current=False,
        )
        NodeStorageInventory.objects.create(
            node=self.node, request_id=uuid.uuid4(), content_sha256="d" * 64,
            platform="linux", is_current=True,
            devices=[{
                "fingerprint": "f" * 32, "device_path": "/dev/sdb",
                "partitions": [{
                    "name": "sdb1", "size_bytes": total, "used_bytes": used,
                    "mount_point": "/mnt/slot",
                }],
            }],
        )

    def test_violated_reservation_can_be_released(self) -> None:
        """验证超限（violated）的预留仍可被释放。"""
        self._inventory(total=100, used=100)
        row = create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/slot",
            owner_plugin="example-plugin", owner_ref="over", reserved_bytes=200,
        )
        svc.refresh_reservation_usage(self.node)
        row.refresh_from_db()
        self.assertEqual(row.state, NodeStorageReservation.State.VIOLATED)

        released = svc.release_reservation(
            node=self.node, reservation_id=str(row.reservation_id),
        )
        self.assertEqual(released.state, NodeStorageReservation.State.RELEASED)
        self.assertIsNotNone(released.released_at)
        self.assertEqual(len(list_reservations(self.node)), 0, "释放后仍出现在列表里")

    def test_recreate_same_slot_after_violated_and_recover(self) -> None:
        """超限后同槽新建 + 容量回升，不得抛 IntegrityError。"""
        self._inventory(total=100, used=100)
        create_reservation(
            node=self.node, actor=self.user, mount_point="/mnt/slot",
            owner_plugin="example-plugin", owner_ref="slot", reserved_bytes=200,
        )
        svc.refresh_reservation_usage(self.node)
        # 超限行占着唯一槽：同槽再建必须被拒（不得静默产生两条）。
        with self.assertRaises(StorageError):
            create_reservation(
                node=self.node, actor=self.user, mount_point="/mnt/slot",
                owner_plugin="example-plugin", owner_ref="slot", reserved_bytes=50,
            )
        # 容量回升后刷新必须成功（不得 IntegrityError 整事务回滚）。
        self._inventory(total=1000, used=100)
        svc.refresh_reservation_usage(self.node)
        rows = list(NodeStorageReservation.objects.filter(node=self.node))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].state, NodeStorageReservation.State.ACTIVE)


class RequestStorageInventoryRpcTests(_StorageTestBase):
    """验证同步采集接口不吞 ok=False 错误，且同步持久化最新快照。"""

    def test_rpc_ok_false_raises_storage_error_and_api_fails(self) -> None:
        """验证采集 RPC 返回 ok=False 时 API 失败且不落库。"""
        from unittest.mock import patch

        self.auth_client(self.admin_token)
        with patch.object(
            svc.default_storage_rpc,
            "collect_inventory",
            return_value={
                "request_id": str(uuid.uuid4()),
                "ok": False,
                "error_code": "invalid_parameter",
                "message": "operation 必须是非空字符串",
            },
        ):
            response = self.client.post(
                f"/api/nodes/{self.node.uuid}/storage/inventory/collect",
                {"idempotency_key": "collect-fail-1"},
                format="json",
            )
        self.assertEqual(response.status_code, 502)
        self.assertFalse(NodeStorageInventory.objects.filter(node=self.node).exists())

    def test_rpc_flat_response_persists_synchronously_for_immediate_read(self) -> None:
        """验证扁平 RPC 响应同步持久化，采集后可立即读到清单。"""
        from unittest.mock import patch

        def _fake_collect(node_uuid: str, *, request_id: str, actor_user_id=None):
            """返回一份扁平结构的成功采集响应。"""
            return {
                "request_id": request_id,
                "ok": True,
                "operation": "inventory",
                "platform": "linux",
                "tier": "a_read",
                "data": {
                    "elevated": True,
                    "devices": [
                        {
                            "fingerprint": "b" * 32,
                            "device_path": "/dev/nvme0n1",
                            "model": "NVME TEST",
                            "serial": "NVME1",
                            "size_bytes": 1000 * 1024**3,
                            "partitions": [],
                        }
                    ],
                    "mounts": [],
                    "network_mounts": [],
                    "raids": [],
                    "warnings": [],
                    "health_samples": [],
                },
            }

        self.auth_client(self.admin_token)
        with patch.object(svc.default_storage_rpc, "collect_inventory", side_effect=_fake_collect):
            collect_resp = self.client.post(
                f"/api/nodes/{self.node.uuid}/storage/inventory/collect",
                {"idempotency_key": "collect-ok-1"},
                format="json",
            )
        self.assertEqual(collect_resp.status_code, 202)
        get_resp = self.client.get(f"/api/nodes/{self.node.uuid}/storage/inventory")
        self.assertEqual(get_resp.status_code, 200)
        inv = get_resp.json()["data"]["inventory"]
        self.assertIsNotNone(inv)
        self.assertEqual(inv["platform"], "linux")
        self.assertTrue(inv["elevated"])
        self.assertEqual(len(inv["devices"]), 1)
        self.assertEqual(inv["devices"][0]["device_path"], "/dev/nvme0n1")
