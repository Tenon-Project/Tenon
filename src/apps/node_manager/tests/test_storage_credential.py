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
    def setUp(self) -> None:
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
        with patch.object(svc.default_node_command_bus, "send_channel_message_sync"), \
             patch.object(svc, "default_audit_publisher") if hasattr(svc, "default_audit_publisher") else patch(
                 "src.apps.core.audit.publisher.default_audit_publisher"
             ):
            return svc.submit_credential(**payload)

    def test_submission_creates_pending_record(self) -> None:
        record = self._submit()
        self.assertEqual(record.status, NodeStorageCredential.Status.PENDING)
        self.assertEqual(record.kind, "smb")
        self.assertEqual(record.username, "alice")

    def test_password_never_persisted(self) -> None:
        self._submit()
        row = NodeStorageCredential.objects.get()
        serialized = f"{row.kind}{row.username}{row.domain}{row.credential_ref}{row.error_message}"
        self.assertNotIn("s3cret-value", serialized)

    def test_same_idempotency_key_returns_same_record(self) -> None:
        first = self._submit("cred-key-0002")
        second = self._submit("cred-key-0002")
        self.assertEqual(first.credential_id, second.credential_id)
        self.assertEqual(NodeStorageCredential.objects.count(), 1)

    def test_unknown_kind_rejected(self) -> None:
        with self.assertRaises(StorageError) as ctx:
            self._submit("cred-key-0003", kind="ftp")
        self.assertEqual(ctx.exception.code, "INVALID_KIND")
        self.assertEqual(NodeStorageCredential.objects.count(), 0)

    def test_empty_password_rejected(self) -> None:
        with self.assertRaises(StorageError) as ctx:
            self._submit("cred-key-0004", password="")
        self.assertEqual(ctx.exception.code, "INVALID_PASSWORD")

    def test_dispatch_failure_marks_record_failed(self) -> None:
        with patch.object(
            svc.default_node_command_bus,
            "send_channel_message_sync",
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
    def setUp(self) -> None:
        super().setUp()
        self.user = self.create_user("cred-result-user")
        self.node = self.create_node(name="cred-result-node")

    def _pending(self, request_id: str = "req-pending-1") -> NodeStorageCredential:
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
        record = self._pending()
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "request_id": "req-pending-1", "ok": True, "credential_ref": "ref-abcdef",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.STORED)
        self.assertEqual(record.credential_ref, "ref-abcdef")
        self.assertIsNotNone(record.completed_at)

    def test_failure_records_error(self) -> None:
        record = self._pending()
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "request_id": "req-pending-1", "ok": False, "error_code": "credential_unavailable",
            "message": "节点缺少本地令牌",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.FAILED)
        self.assertEqual(record.error_code, "credential_unavailable")

    def test_other_node_pending_untouched(self) -> None:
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
        record = self._pending("req-actual")
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "request_id": "req-other", "ok": True, "credential_ref": "ref-wrong",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.PENDING)
        self.assertEqual(record.credential_ref, "")

    def test_missing_request_id_is_ignored(self) -> None:
        record = self._pending("req-actual")
        svc.handle_storage_credential_result(str(self.node.uuid), {
            "ok": True, "credential_ref": "ref-noid",
        })
        record.refresh_from_db()
        self.assertEqual(record.status, NodeStorageCredential.Status.PENDING)
