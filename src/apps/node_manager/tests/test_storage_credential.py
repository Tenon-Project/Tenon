"""凭据提交与回执的端到端测试。

上一轮审查发现的真实缺陷是：函数体里引用了未定义的 ``record``、审计包路径
写错（``src.apps.core.audit`` 不导出 publisher），而单元测试当时只覆盖了
路径校验，没有真正走一次下发。这里用替身覆盖真实调用链。
"""
from __future__ import annotations

from unittest.mock import patch

from src.apps.node_manager.models import Node, Node_BaseInfo, NodeStorageCredential
from src.apps.node_manager.services import storage as svc
from src.apps.node_manager.services.storage import StorageError
from src.tests.base import BaseTestCase


class CredentialSubmissionTests(BaseTestCase):
    """凭据提交链路端到端测试：记录创建、幂等、参数校验与下发失败。"""

    def setUp(self) -> None:
        """初始化测试用户、在线节点与存储安全开关。"""
        super().setUp()
        self.user = self.create_user("cred-user")
        self.node = self.create_node(name="cred-node")
        Node_BaseInfo.objects.update_or_create(node=self.node, defaults={"online": True})
        Node.objects.filter(uuid=self.node.uuid).update(
            protocol_version=27,
            safe_flags={"storage_inventory": True, "storage_manage": True},
        )
        self.node.refresh_from_db()

    def _submit(self, key: str = "cred-key-0001", **overrides):
        """以替身替换 RPC 与审计后提交凭据，返回提交结果记录。"""
        payload = {
            "node": self.node,
            "actor": self.user,
            "request": None,
            "kind": "smb",
            "username": "alice",
            "password": "s3cret-value",
            "domain": "WORKGROUP",
            "idempotency_key": key,
        }
        payload.update(overrides)
        with patch.object(svc.default_storage_rpc, "put_credential"), \
             patch.object(svc, "default_audit_publisher") if hasattr(svc, "default_audit_publisher") else patch(
                 "src.apps.core.audit.publisher.default_audit_publisher"
             ):
            return svc.submit_credential(**payload)

    def test_submission_creates_pending_record(self) -> None:
        """验证提交凭据创建 PENDING 记录且字段正确。"""
        record = self._submit()
        self.assertEqual(record.status, NodeStorageCredential.Status.PENDING)
        self.assertEqual(record.kind, "smb")
        self.assertEqual(record.username, "alice")

    def test_password_never_persisted(self) -> None:
        """验证密码明文绝不落库。"""
        self._submit()
        row = NodeStorageCredential.objects.get()
        serialized = f"{row.kind}{row.username}{row.domain}{row.credential_ref}{row.error_message}"
        self.assertNotIn("s3cret-value", serialized)

    def test_same_idempotency_key_returns_same_record(self) -> None:
        """验证相同幂等键返回同一条记录且不重复创建。"""
        first = self._submit("cred-key-0002")
        second = self._submit("cred-key-0002")
        self.assertEqual(first.credential_id, second.credential_id)
        self.assertEqual(NodeStorageCredential.objects.count(), 1)

    def test_unknown_kind_rejected(self) -> None:
        """验证未知凭据类型被拒绝且不创建记录。"""
        with self.assertRaises(StorageError) as ctx:
            self._submit("cred-key-0003", kind="ftp")
        self.assertEqual(ctx.exception.code, "INVALID_KIND")
        self.assertEqual(NodeStorageCredential.objects.count(), 0)

    def test_empty_password_rejected(self) -> None:
        """验证空密码被拒绝。"""
        with self.assertRaises(StorageError) as ctx:
            self._submit("cred-key-0004", password="")
        self.assertEqual(ctx.exception.code, "INVALID_PASSWORD")

    def test_dispatch_failure_marks_record_failed(self) -> None:
        """验证 RPC 下发失败时记录标记为 FAILED 并写错误码。"""
        with patch.object(
            svc.default_storage_rpc,
            "put_credential",
            side_effect=RuntimeError("node offline"),
        ), patch("src.apps.core.audit.publisher.default_audit_publisher"):
            with self.assertRaises(StorageError) as ctx:
                svc.submit_credential(
                    node=self.node, actor=self.user, request=None, kind="nfs",
                    username="", password="x", domain="", idempotency_key="cred-key-0005",
                )
        self.assertEqual(ctx.exception.code, "DISPATCH_FAILED")
        row = NodeStorageCredential.objects.get()
        self.assertEqual(row.status, NodeStorageCredential.Status.FAILED)
        self.assertEqual(row.error_code, "DISPATCH_FAILED")


class CredentialResultTests(BaseTestCase):
    """凭据回执处理端到端测试：成功/失败回执与 request_id 精确配对。"""

    def setUp(self) -> None:
        """初始化测试用户与目标节点。"""
        super().setUp()
        self.user = self.create_user("cred-result-user")
        self.node = self.create_node(name="cred-result-node")

    def _pending(self, request_id: str = "req-pending-1") -> NodeStorageCredential:
        """创建指定 request_id 的 PENDING 凭据记录。"""
        return NodeStorageCredential.objects.create(
            node=self.node,
            requested_by=self.user,
            idempotency_key="cred-result-0001",
            request_id=request_id,
            kind="smb",
            username="bob",
            status=NodeStorageCredential.Status.PENDING,
        )

    def test_success_stores_reference(self) -> None:
        """验证成功回执写入凭据引用并置为 STORED。"""
        record = self._pending()
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "request_id": "req-pending-1", "ok": True, "credential_ref": "ref-abcdef",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.STORED)
        self.assertEqual(record.credential_ref, "ref-abcdef")
        self.assertIsNotNone(record.completed_at)

    def test_failure_records_error(self) -> None:
        """验证失败回执置为 FAILED 并记录错误码。"""
        record = self._pending()
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "request_id": "req-pending-1", "ok": False, "error_code": "credential_unavailable",
            "message": "节点缺少本地令牌",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.FAILED)
        self.assertEqual(record.error_code, "credential_unavailable")

    def test_other_node_pending_untouched(self) -> None:
        """验证回执不影响其他节点的 PENDING 记录。"""
        other = self.create_node(name="cred-other")
        other_record = NodeStorageCredential.objects.create(
            node=other, requested_by=self.user, idempotency_key="cred-result-0002",
            kind="smb", status=NodeStorageCredential.Status.PENDING,
        )
        record = self._pending()
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "request_id": "req-pending-1", "ok": True, "credential_ref": "ref-xyz",
        })
        record.refresh_from_db()
        other_record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.STORED)
        self.assertEqual(other_record.status, NodeStorageCredential.Status.PENDING)

    def test_mismatched_request_id_does_not_touch_other_record(self) -> None:
        """验证 request_id 不匹配时不改动任何记录。"""
        record = self._pending("req-actual")
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "request_id": "req-other", "ok": True, "credential_ref": "ref-wrong",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.PENDING)
        self.assertEqual(record.credential_ref, "")

    def test_missing_request_id_is_ignored(self) -> None:
        """验证缺少 request_id 的回执被忽略。"""
        record = self._pending("req-actual")
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "ok": True, "credential_ref": "ref-noid",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.PENDING)
