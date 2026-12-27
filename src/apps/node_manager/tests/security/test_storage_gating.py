"""全局磁盘管理开关与审批后复核的门控测试。"""
from __future__ import annotations

from unittest.mock import patch

from django.utils import timezone

from src.apps.node_manager.models import (
    Node,
    Node_BaseInfo,
    NodeStorageConfig,
    NodeStorageDataRootChange,
    NodeStorageInventory,
    NodeStorageOperation,
)
from src.apps.node_manager.services import storage as svc
from src.apps.node_manager.services import storage_approval
from src.apps.node_manager.services.storage import StorageError, StorageOperationRequest
from src.tests.base import BaseTestCase

_SENT = {}


def _flags(**overrides: bool) -> dict[str, bool]:
    """构造磁盘管理全局开关标志字典，可用关键字参数覆盖默认值。"""
    base = {
        "enable_read": True,
        "enable_mutation": False,
        "enable_destructive": False,
        "require_otp": True,
    }
    base.update(overrides)
    return base


class GlobalSwitchTests(BaseTestCase):
    """全局开关必须独立于节点 safe_flag 生效。"""

    def setUp(self) -> None:
        """准备带完整 safe_flag 的用户与节点夹具。"""
        super().setUp()
        self.user = self.create_user("global-switch-user")
        self.node = self.create_node(name="global-switch-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        Node.objects.filter(uuid=self.node.uuid).update(
            protocol_version=27,
            safe_flags={
                "storage_inventory": True,
                "storage_manage": True,
                "storage_destructive": True,
                "storage_config": True,
            },
        )
        self.node.refresh_from_db()

    def test_mutation_disabled_blocks_reversible_operation(self) -> None:
        """全局变更开关关闭时，可逆存储操作在审批前即被阻断且不落操作行。"""
        with patch.object(svc, "require_global_switch", wraps=svc.require_global_switch):
            with patch(
                "src.apps.node_manager.services.storage_settings.disk_management_flags",
                return_value=_flags(),
            ):
                spec = StorageOperationRequest(
                    operation="mount_device",
                    target_fingerprint="a" * 32,
                    payload={"mount_point": "/mnt/data"},
                    idempotency_key="key-global-1",
                )
                with self.assertRaises(StorageError) as ctx:
                    storage_approval.ensure_operation_approval(
                        node=self.node, actor=self.user, request=None, spec=spec,
                    )
        self.assertEqual(ctx.exception.code, "STORAGE_MUTATION_DISABLED")
        self.assertFalse(NodeStorageOperation.objects.filter(node=self.node).exists())

    def test_destructive_disabled_blocks_even_when_node_flag_on(self) -> None:
        """节点 safe_flag 开启但全局破坏性开关关闭时，破坏性操作仍被阻断。"""
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=False),
        ):
            spec = StorageOperationRequest(
                operation="format_device",
                target_fingerprint="a" * 32,
                payload={"filesystem": "ext4", "label": "x"},
                idempotency_key="key-global-2",
                confirmation="aaaaaa",
            )
            with self.assertRaises(StorageError) as ctx:
                storage_approval.ensure_operation_approval(
                    node=self.node, actor=self.user, request=None, spec=spec,
                )
        self.assertEqual(ctx.exception.code, "STORAGE_DESTRUCTIVE_DISABLED")
        self.assertFalse(NodeStorageOperation.objects.filter(node=self.node).exists())

    def test_target_must_exist_in_inventory(self) -> None:
        """操作目标不在磁盘清单中时以 TARGET_NOT_FOUND 阻断。"""
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=True),
        ):
            spec = StorageOperationRequest(
                operation="format_device",
                target_fingerprint="b" * 32,
                payload={"filesystem": "ext4", "label": "x"},
                idempotency_key="key-global-3",
                confirmation="bbbbbb",
            )
            with self.assertRaises(StorageError) as ctx:
                storage_approval.ensure_operation_approval(
                    node=self.node, actor=self.user, request=None, spec=spec,
                )
        self.assertEqual(ctx.exception.code, "TARGET_NOT_FOUND")


class PostApprovalRecheckTests(BaseTestCase):
    """审批通过后必须复核门控，环境变化时拒绝下发。"""

    def setUp(self) -> None:
        """准备已获审批的破坏性操作夹具（含清单、Guard 审批与二次验证证据）。"""
        super().setUp()
        self.user = self.create_user("recheck-user")
        self.node = self.create_node(name="recheck-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        Node.objects.filter(uuid=self.node.uuid).update(
            protocol_version=27,
            safe_flags={
                "storage_inventory": True,
                "storage_manage": True,
                "storage_destructive": True,
            },
        )
        self.node.refresh_from_db()
        self.fingerprint = "c" * 32
        NodeStorageInventory.objects.create(
            node=self.node,
            request_id="11111111-1111-1111-1111-111111111111",
            content_sha256="x" * 64,
            devices=[{
                "fingerprint": self.fingerprint,
                "device_path": "/dev/sdb",
                "model": "TEST",
                "writable": True,
                "partitions": [],
            }],
            is_current=True,
        )
        # 破坏性操作下发前会核验"同一目标的已通过审批"，因此这里必须建出
        # 真实的 Guard 审批记录，否则被测的就不是门控顺序而是审批缺失。
        import uuid as _uuid

        from src.apps.core.guard.canonical import payload_hash
        from src.apps.core.guard.models import GuardRequest

        approval_id = _uuid.uuid4()
        operation_id = _uuid.uuid4()
        self.item = NodeStorageOperation.objects.create(
            operation_id=operation_id,
            node=self.node,
            requested_by=self.user,
            idempotency_key="key-recheck-1",
            tier="c_destructive",
            operation="format_device",
            target_fingerprint=self.fingerprint,
            request_payload={"filesystem": "ext4", "label": "x", "confirmation": self.fingerprint[-6:]},
            # 破坏性操作下发前会复核 strict 二次验证证据（申请人/时间/请求摘要），
            # 这里补上与真实提交一致的证据，否则测的是"缺证据"而非门控顺序。
            step_up_actor_id=self.user.id,
            step_up_verified_at=timezone.now(),
            step_up_request_digest=storage_approval._execution_digest(
                node_uuid=str(self.node.uuid),
                operation="format_device",
                tier="c_destructive",
                target=self.fingerprint,
                request_payload={"filesystem": "ext4", "label": "x", "confirmation": self.fingerprint[-6:]},
            ),
            status=NodeStorageOperation.Status.WAITING_APPROVAL,
        )
        guard_payload = storage_approval._storage_guard_payload(self.item)
        GuardRequest.objects.create(
            id=approval_id,
            kind_id="node.storage.operate",
            requester_kind="user",
            requester_user_id=self.user.id,
            risk=3,
            payload=guard_payload,
            payload_hash=payload_hash(guard_payload),
            policy_snapshot={},
            status="approved",
            summary="storage",
            idempotency_key="storage-gating-setup-1",
        )
        self.item.approval_request_id = approval_id
        self.item.save(update_fields=["approval_request_id"])

    def test_global_switch_turned_off_after_approval_blocks_dispatch(self) -> None:
        """审批通过后全局开关被关闭时，派发被复核阻断并标记失败。"""
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=False),
        ):
            storage_approval.dispatch_approved(str(self.item.operation_id))
        self.item.refresh_from_db()
        self.assertEqual(self.item.status, NodeStorageOperation.Status.FAILED)
        self.assertEqual(self.item.error_code, "STORAGE_MUTATION_DISABLED")

    def test_node_flag_turned_off_after_approval_blocks_dispatch(self) -> None:
        """审批通过后节点 safe_flag 被关闭时，派发被复核阻断并标记失败。"""
        Node.objects.filter(uuid=self.node.uuid).update(
            safe_flags={"storage_inventory": True, "storage_manage": True, "storage_destructive": False},
        )
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=True),
        ):
            storage_approval.dispatch_approved(str(self.item.operation_id))
        self.item.refresh_from_db()
        self.assertEqual(self.item.status, NodeStorageOperation.Status.FAILED)
        self.assertIn(self.item.error_code, {"STORAGE_DESTRUCTIVE_DISABLED", "STORAGE_MANAGE_DISABLED"})

    def test_device_gone_after_approval_blocks_dispatch(self) -> None:
        """审批通过后目标设备从清单消失时，派发以 TARGET_NOT_FOUND 阻断。"""
        NodeStorageInventory.objects.filter(node=self.node).update(
            devices=[{"fingerprint": "d" * 32, "device_path": "/dev/sdc", "writable": True}],
        )
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=True),
        ):
            storage_approval.dispatch_approved(str(self.item.operation_id))
        self.item.refresh_from_db()
        self.assertEqual(self.item.status, NodeStorageOperation.Status.FAILED)
        self.assertEqual(self.item.error_code, "TARGET_NOT_FOUND")

    def test_all_gates_intact_allows_dispatch(self) -> None:
        """全部门控完好时，已审批操作正常派发到节点。"""
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=True),
        ), patch.object(storage_approval.default_storage_rpc, "execute_operation", return_value=_SENT):
            storage_approval.dispatch_approved(str(self.item.operation_id))
        self.item.refresh_from_db()
        self.assertEqual(self.item.status, NodeStorageOperation.Status.SENT)

    def _dispatch_at_protocol(self, protocol_version: int) -> tuple[str, int]:
        """在指定节点协议版本下派发，返回（状态, RPC 调用次数）。"""
        Node.objects.filter(uuid=self.node.uuid).update(protocol_version=protocol_version)
        self.node.refresh_from_db()
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=True),
        ), patch.object(
            storage_approval.default_storage_rpc, "execute_operation",
            return_value=_SENT,
        ) as rpc_exec:
            storage_approval.dispatch_approved(str(self.item.operation_id))
        self.item.refresh_from_db()
        return str(self.item.status), rpc_exec.call_count

    def test_protocol_below_storage_minimum_blocks_dispatch(self) -> None:
        """26 及以下没有存储 action，审批必须作废且不得触碰总线。

        只校验"版本在注册表里"是不够的：注册表接受 1–28，而存储能力要到
        27 才有；派发出去节点只会收到未知 action。
        """
        status, calls = self._dispatch_at_protocol(26)
        self.assertEqual(status, NodeStorageOperation.Status.FAILED)
        self.assertEqual(calls, 0)
        self.assertEqual(self.item.error_code, "NODE_PROTOCOL_UNSUPPORTED")

    def test_protocol_at_storage_minimum_dispatches(self) -> None:
        """恰好达到最低协议（27）时必须正常派发。"""
        status, calls = self._dispatch_at_protocol(27)
        self.assertEqual(status, NodeStorageOperation.Status.SENT)
        self.assertEqual(calls, 1)

    def test_protocol_above_minimum_dispatches(self) -> None:
        """更高协议版本同样派发。"""
        status, calls = self._dispatch_at_protocol(28)
        self.assertEqual(status, NodeStorageOperation.Status.SENT)
        self.assertEqual(calls, 1)


class DataRootBusyGuardTests(BaseTestCase):
    """A 裁决：繁忙节点拒绝切根。"""

    def setUp(self) -> None:
        """准备繁忙判根门控测试所需的用户与节点夹具。"""
        super().setUp()
        self.user = self.create_user("busy-user")
        self.node = self.create_node(name="busy-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        Node.objects.filter(uuid=self.node.uuid).update(
            protocol_version=27,
            safe_flags={"storage_inventory": True, "storage_manage": True, "storage_config": True},
        )
        self.node.refresh_from_db()

    def test_active_operation_blocks_root_change(self) -> None:
        """存在进行中的存储操作时，切换数据根目录以 NODE_BUSY 拒绝。"""
        NodeStorageOperation.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="busy-op-1",
            tier="b_reversible", operation="mount_device",
            status=NodeStorageOperation.Status.SENT,
        )
        with self.assertRaises(StorageError) as ctx:
            svc.submit_data_root_change(
                node=self.node, actor=self.user, request=None,
                data_root="/data/new", migrate_existing=False, idempotency_key="busy-cfg-1",
            )
        self.assertEqual(ctx.exception.code, "NODE_BUSY")

    def test_idle_node_allows_root_change(self) -> None:
        """节点空闲时允许提交数据根切换并记录目标根。"""
        with patch.object(svc.default_storage_rpc, "set_storage_config", return_value=_SENT):
            change = svc.submit_data_root_change(
                node=self.node, actor=self.user, request=None,
                data_root="/data/new", migrate_existing=False, idempotency_key="busy-cfg-2",
            )
        self.assertEqual(change.target_root, "/data/new")

    def test_same_root_does_not_bypass_active_change(self) -> None:
        """已有活动变更时，提交"同根"不得短路成成功。

        节点正在 /data/old → /data/new 迁移时提交 /data//./old，若同根
        短路排在活动检查之前，会落一条 SUCCEEDED changed=False，让调用方
        以为"无事可做"，而磁盘上那次迁移仍在进行。
        """
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"applied_root": "/data/old"},
        )
        NodeStorageDataRootChange.objects.create(
            node=self.node, requested_by=self.user, idempotency_key="active-1",
            previous_root="/data/old", target_root="/data/new",
            status=NodeStorageDataRootChange.Status.RUNNING,
        )
        with self.assertRaises(StorageError) as ctx:
            svc.submit_data_root_change(
                node=self.node, actor=self.user, request=None,
                data_root="/data//./old", migrate_existing=False,
                idempotency_key="same-root-1",
            )
        self.assertEqual(ctx.exception.code, "CHANGE_CONFLICT")
        self.assertEqual(ctx.exception.http_status, 409)
        # 不得落任何新的变更行。
        self.assertFalse(
            NodeStorageDataRootChange.objects.filter(
                node=self.node, idempotency_key="same-root-1",
            ).exists()
        )

    def test_same_root_without_active_change_succeeds_without_dispatch(self) -> None:
        """确实无事可做时才短路成 SUCCEEDED，且不下发。"""
        NodeStorageConfig.objects.update_or_create(
            node=self.node, defaults={"applied_root": "/data/old"},
        )
        with patch.object(
            svc.default_storage_rpc, "set_storage_config", return_value=_SENT,
        ) as rpc_cfg:
            change = svc.submit_data_root_change(
                node=self.node, actor=self.user, request=None,
                data_root="/data//./old", migrate_existing=False,
                idempotency_key="same-root-2",
            )
        self.assertEqual(change.status, NodeStorageDataRootChange.Status.SUCCEEDED)
        self.assertFalse(change.result.get("changed"))
        self.assertEqual(rpc_cfg.call_count, 0)


class ApprovalEvidenceTests(BaseTestCase):
    """B 裁决：下发前必须核验同一目标的已通过审批。"""

    def setUp(self) -> None:
        """准备审批证据测试所需的用户、节点与磁盘清单夹具。"""
        super().setUp()
        self.user = self.create_user("evidence-user")
        self.node = self.create_node(name="evidence-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        Node.objects.filter(uuid=self.node.uuid).update(
            protocol_version=27,
            safe_flags={"storage_inventory": True, "storage_manage": True, "storage_destructive": True},
        )
        self.node.refresh_from_db()
        self.fingerprint = "e" * 32
        NodeStorageInventory.objects.create(
            node=self.node, request_id="22222222-2222-2222-2222-222222222222",
            content_sha256="y" * 64,
            devices=[{"fingerprint": self.fingerprint, "device_path": "/dev/sdb", "writable": True, "partitions": []}],
            is_current=True,
        )

    def _item(self, **overrides) -> NodeStorageOperation:
        """创建一条待审批的破坏性存储操作记录，可用关键字参数覆盖默认值。"""
        defaults = dict(
            node=self.node, requested_by=self.user, idempotency_key="ev-op-1",
            tier="c_destructive", operation="format_device",
            target_fingerprint=self.fingerprint,
            request_payload={"filesystem": "ext4", "confirmation": self.fingerprint[-6:]},
            status=NodeStorageOperation.Status.WAITING_APPROVAL,
        )
        defaults.update(overrides)
        return NodeStorageOperation.objects.create(**defaults)

    def test_guard_approved_request_satisfies_approval_evidence(self) -> None:
        """Guard 审批请求可作为破坏性存储操作的下发证据。"""
        import uuid

        from src.apps.core.guard.models import GuardRequest

        item = self._item()
        guard_id = uuid.uuid4()
        GuardRequest.objects.create(
            id=guard_id,
            kind_id="node.storage.operate",
            requester_kind="user",
            requester_user_id=self.user.id,
            risk=3,
            payload=storage_approval._storage_guard_payload(item),
            payload_hash="b" * 64,
            policy_snapshot={},
            status="approved",
            summary="storage",
            idempotency_key="storage-guard-evidence-1",
        )
        item.approval_request_id = guard_id
        item.save(update_fields=["approval_request_id"])

        storage_approval._require_approval_evidence(item)

    def test_missing_approval_blocks_dispatch(self) -> None:
        """缺少审批证据时，已创建操作派发被阻断并标记 APPROVAL_REQUIRED。"""
        item = self._item()
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=True),
        ):
            storage_approval.dispatch_approved(str(item.operation_id))
        item.refresh_from_db()
        self.assertEqual(item.status, NodeStorageOperation.Status.FAILED)
        self.assertEqual(item.error_code, "APPROVAL_REQUIRED")

    def test_target_mismatch_blocks_dispatch(self) -> None:
        """审批载荷目标指纹与操作目标不一致时，派发以 APPROVAL_MISMATCH 阻断。"""
        import uuid as _uuid

        from src.apps.core.guard.canonical import payload_hash
        from src.apps.core.guard.models import GuardRequest

        approval_id = _uuid.uuid4()
        item = self._item()
        guard_payload = storage_approval._storage_guard_payload(item)
        guard_payload["target_fingerprint"] = "f" * 32
        GuardRequest.objects.create(
            id=approval_id,
            kind_id="node.storage.operate",
            requester_kind="user",
            requester_user_id=self.user.id,
            risk=3,
            payload=guard_payload,
            payload_hash=payload_hash(guard_payload),
            policy_snapshot={},
            status="approved",
            summary="storage",
            idempotency_key="storage-gating-mismatch-1",
        )
        item.approval_request_id = approval_id
        item.save(update_fields=["approval_request_id"])
        with patch(
            "src.apps.node_manager.services.storage_settings.disk_management_flags",
            return_value=_flags(enable_mutation=True, enable_destructive=True),
        ):
            storage_approval.dispatch_approved(str(item.operation_id))
        item.refresh_from_db()
        self.assertEqual(item.status, NodeStorageOperation.Status.FAILED)
        self.assertEqual(item.error_code, "APPROVAL_MISMATCH")
