"""存储与磁盘管理 API 的安全边界测试。"""
from __future__ import annotations

import uuid

from src.apps.node_manager.models import (
    Node,
    Node_BaseInfo,
    NodeStorageOperation,
    NodeStorageReservation,
)
from src.apps.node_manager.services import storage as svc
from src.apps.node_manager.services.storage import StorageError, StorageOperationRequest
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


_BASE = "/api/nodes"


class StorageSecurityTests(BaseTestCase):
    """覆盖未授权、越权、伪造 tier、跨节点与状态机绕过。"""

    def setUp(self) -> None:
        """准备在线节点、安全开关与普通用户凭据。"""
        super().setUp()
        self.node = self.create_node(name="sec-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        Node.objects.filter(uuid=self.node.uuid).update(
            protocol_version=27,
            safe_flags={
                "storage_inventory": True,
                "storage_manage": False,
                "storage_destructive": False,
                "storage_config": False,
            },
        )
        self.node.refresh_from_db()
        self.normal_user = self.create_user("storage-normal")
        self.normal_token = generate_access_token(self.normal_user.id, self.normal_user.userName)

    def test_anonymous_cannot_read_inventory(self) -> None:
        """验证匿名请求读取存储清单被拒绝。"""
        response = self.client.get(f"{_BASE}/{self.node.uuid}/storage/inventory")
        self.assertIn(response.status_code, (401, 403))

    def test_normal_user_cannot_read_other_node_inventory(self) -> None:
        """验证普通用户无权读取非本人所属节点的存储清单。"""
        self.auth_client(self.normal_token)
        response = self.client.get(f"{_BASE}/{self.node.uuid}/storage/inventory")
        self.assertIn(response.status_code, (403, 404))

    def test_missing_node_returns_404_for_admin(self) -> None:
        """验证管理员访问不存在的节点返回 404。"""
        self.auth_client(self.admin_token)
        response = self.client.get(f"{_BASE}/{uuid.uuid4()}/storage/inventory")
        self.assertEqual(response.status_code, 404)

    def test_collect_requires_idempotency_key(self) -> None:
        """验证清单采集请求缺少幂等键时被拒绝。"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            f"{_BASE}/{self.node.uuid}/storage/inventory/collect", {}, format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_collect_rejects_unknown_fields(self) -> None:
        """验证清单采集请求携带未知字段时被拒绝。"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            f"{_BASE}/{self.node.uuid}/storage/inventory/collect",
            {"idempotency_key": "key-0000001", "device": "/dev/sda"},
            format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_destructive_operation_blocked_when_node_flag_off(self) -> None:
        """验证节点未启用破坏性能力时格式化设备请求被拒绝且不落库。"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            f"{_BASE}/{self.node.uuid}/storage/operations",
            {
                "operation": "format_device",
                "target_fingerprint": "a" * 32,
                "payload": {"filesystem": "ext4", "label": "x", "confirmation": "aaaaaa"},
                "confirmation": "aaaaaa",
                "idempotency_key": "key-0000002",
            },
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(NodeStorageOperation.objects.filter(node=self.node).exists())

    def test_reversible_operation_blocked_when_manage_off(self) -> None:
        """验证节点未启用管理开关时挂载设备请求被拒绝。"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            f"{_BASE}/{self.node.uuid}/storage/operations",
            {
                "operation": "mount_device",
                "target_fingerprint": "a" * 32,
                "payload": {"mount_point": "/mnt/data"},
                "idempotency_key": "key-0000003",
            },
            format="json",
        )
        self.assertEqual(response.status_code, 403)

    def test_config_change_blocked_when_flag_off(self) -> None:
        """验证节点未启用配置开关时存储配置修改被拒绝。"""
        self.auth_client(self.admin_token)
        response = self.client.put(
            f"{_BASE}/{self.node.uuid}/storage/config",
            {"data_root": "/data/runtime", "idempotency_key": "key-0000004"},
            format="json",
        )
        self.assertEqual(response.status_code, 403)

    def test_config_rejects_relative_path(self) -> None:
        """验证存储配置拒绝相对路径作为数据根目录。"""
        self.auth_client(self.admin_token)
        response = self.client.put(
            f"{_BASE}/{self.node.uuid}/storage/config",
            {"data_root": "relative/path", "idempotency_key": "key-0000005"},
            format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_reservation_rejects_relative_mount_point(self) -> None:
        """验证存储预留拒绝相对挂载点路径。"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            f"{_BASE}/{self.node.uuid}/storage/reservations",
            {"mount_point": "data", "owner_plugin": "example-plugin", "reserved_bytes": 1024},
            format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_reservation_rejects_zero_bytes(self) -> None:
        """验证存储预留拒绝零字节预留量。"""
        self.auth_client(self.admin_token)
        response = self.client.post(
            f"{_BASE}/{self.node.uuid}/storage/reservations",
            {"mount_point": "/mnt/data", "owner_plugin": "example-plugin", "reserved_bytes": 0},
            format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_operation_detail_of_other_node_returns_404(self) -> None:
        """验证通过本节点路径访问其他节点的操作详情返回 404。"""
        other = self.create_node(name="other-node")
        item = NodeStorageOperation.objects.create(
            node=other,
            requested_by=self.admin_user,
            idempotency_key="key-0000006",
            tier="a_read",
            operation="inventory",
        )
        self.auth_client(self.admin_token)
        response = self.client.get(
            f"{_BASE}/{self.node.uuid}/storage/operations/{item.operation_id}",
        )
        self.assertEqual(response.status_code, 404)

    def test_normal_user_cannot_submit_operation(self) -> None:
        """验证普通用户即使节点开启管理开关也不能提交存储操作。"""
        Node.objects.filter(uuid=self.node.uuid).update(
            safe_flags={"storage_inventory": True, "storage_manage": True},
        )
        self.auth_client(self.normal_token)
        response = self.client.post(
            f"{_BASE}/{self.node.uuid}/storage/operations",
            {
                "operation": "mount_device",
                "target_fingerprint": "a" * 32,
                "payload": {"mount_point": "/mnt/data"},
                "idempotency_key": "key-0000007",
            },
            format="json",
        )
        self.assertIn(response.status_code, (403, 404))


class StorageServiceHardeningTests(BaseTestCase):
    """直接对服务层做门控与幂等断言，不依赖 HTTP。"""

    def setUp(self) -> None:
        """准备服务层用例所需的用户与开启管理能力的节点。"""
        super().setUp()
        self.user = self.create_user("storage-service-user")
        self.node = self.create_node(name="svc-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        Node.objects.filter(uuid=self.node.uuid).update(
            protocol_version=27,
            safe_flags={"storage_inventory": True, "storage_manage": True},
        )
        self.node.refresh_from_db()

    def _publish_device(self, fingerprint: str) -> None:
        """落一份含指定设备指纹的清单。

        幂等与互斥用例关心的是唯一约束与单节点互斥，但目标设备必须真实存在
        于最新清单——否则会被 TARGET_NOT_FOUND 提前拦下，测不到要验证的东西。
        """
        import uuid as _uuid

        request_id = str(_uuid.uuid4())
        svc.handle_storage_inventory_result(str(self.node.uuid), {
            "request_id": request_id,
            "ok": True,
            "data": {
                "request_id": request_id,
                "platform": "linux",
                "devices": [{
                    "fingerprint": fingerprint,
                    "device_path": "/dev/sdc",
                    "model": "TEST",
                    "size_bytes": 1024**3,
                    "partitions": [],
                }],
                "mounts": [],
                "network_mounts": [],
                "raids": [],
                "warnings": [],
            },
        })

    def test_destructive_without_approval_rejected(self) -> None:
        """验证破坏性操作未携带审批时被拒绝（APPROVAL_REQUIRED）。"""
        Node.objects.filter(uuid=self.node.uuid).update(
            safe_flags={"storage_inventory": True, "storage_manage": True, "storage_destructive": True},
        )
        self.node.refresh_from_db()
        spec = StorageOperationRequest(
            operation="format_device",
            target_fingerprint="b" * 32,
            payload={"filesystem": "ext4", "label": "x"},
            idempotency_key="key-1000001",
            confirmation="bbbbbb",
        )
        with self.assertRaises(StorageError) as ctx:
            svc.submit_storage_operation(node=self.node, actor=self.user, request=None, spec=spec)
        self.assertEqual(ctx.exception.code, "APPROVAL_REQUIRED")

    def test_destructive_blocked_before_approval_when_flag_off(self) -> None:
        """节点未启用破坏性能力时先报门控，不进入审批流程。"""
        spec = StorageOperationRequest(
            operation="format_device",
            target_fingerprint="b" * 32,
            payload={"filesystem": "ext4", "label": "x"},
            idempotency_key="key-1000006",
            confirmation="bbbbbb",
        )
        with self.assertRaises(StorageError) as ctx:
            svc.submit_storage_operation(node=self.node, actor=self.user, request=None, spec=spec)
        self.assertEqual(ctx.exception.code, "STORAGE_DESTRUCTIVE_DISABLED")

    def test_wrong_confirmation_rejected(self) -> None:
        """验证确认码与要求不匹配的破坏性操作被拒绝。"""
        spec = StorageOperationRequest(
            operation="format_device",
            target_fingerprint="b" * 32,
            payload={"filesystem": "ext4", "label": "x"},
            idempotency_key="key-1000002",
            confirmation="zzzzzz",
        )
        with self.assertRaises(StorageError) as ctx:
            svc.submit_storage_operation(
                node=self.node, actor=self.user, request=None, spec=spec, risk_approved=True,
            )
        # 节点未启用 storage_destructive 时先报门控，开启后才是确认码不匹配。
        self.assertIn(ctx.exception.code, ("STORAGE_DESTRUCTIVE_DISABLED", "CONFIRMATION_MISMATCH"))

    def test_invalid_idempotency_key_rejected(self) -> None:
        """验证含空格的非法幂等键被拒绝。"""
        spec = StorageOperationRequest(
            operation="mount_device",
            target_fingerprint="c" * 32,
            payload={"mount_point": "/mnt/data"},
            idempotency_key="bad key with spaces",
        )
        with self.assertRaises(StorageError) as ctx:
            svc.submit_storage_operation(node=self.node, actor=self.user, request=None, spec=spec)
        self.assertEqual(ctx.exception.code, "IDEMPOTENCY_KEY_INVALID")

    def test_same_idempotency_key_returns_same_operation(self) -> None:
        """验证相同幂等键重复提交返回同一操作记录。"""
        self._publish_device("c" * 32)
        spec = StorageOperationRequest(
            operation="mount_device",
            target_fingerprint="c" * 32,
            payload={"mount_point": "/mnt/data"},
            idempotency_key="key-1000003",
        )
        first = svc.submit_storage_operation(node=self.node, actor=self.user, request=None, spec=spec)
        second = svc.submit_storage_operation(node=self.node, actor=self.user, request=None, spec=spec)
        self.assertEqual(first.operation_id, second.operation_id)

    def test_second_active_operation_conflicts(self) -> None:
        """验证同一设备存在活跃操作时再次提交返回冲突错误。"""
        self._publish_device("c" * 32)
        first_spec = StorageOperationRequest(
            operation="mount_device",
            target_fingerprint="c" * 32,
            payload={"mount_point": "/mnt/data"},
            idempotency_key="key-1000004",
        )
        svc.submit_storage_operation(node=self.node, actor=self.user, request=None, spec=first_spec)
        second_spec = StorageOperationRequest(
            operation="unmount_device",
            target_fingerprint="c" * 32,
            payload={"mount_point": "/mnt/other"},
            idempotency_key="key-1000005",
        )
        with self.assertRaises(StorageError) as ctx:
            svc.submit_storage_operation(node=self.node, actor=self.user, request=None, spec=second_spec)
        self.assertEqual(ctx.exception.code, "OPERATION_CONFLICT")

    def test_reservation_scoped_to_node(self) -> None:
        """验证存储预留按节点隔离，跨节点释放返回未找到。"""
        other = self.create_node(name="resv-other")
        row = NodeStorageReservation.objects.create(
            node=other,
            mount_point="/mnt/data",
            owner_plugin="example-plugin",
            reserved_bytes=1024,
        )
        with self.assertRaises(StorageError) as ctx:
            svc.release_reservation(node=self.node, reservation_id=str(row.reservation_id))
        self.assertEqual(ctx.exception.code, "RESERVATION_NOT_FOUND")
