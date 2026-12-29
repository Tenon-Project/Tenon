"""节点生命周期 P0 级安全与功能测试。"""
from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from django.test import override_settings
from django.utils import timezone

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.node_manager.models import (
    ClusterMaintenanceBatch,
    ClusterMaintenanceNodeRun,
    ClusterMaintenanceRun,
    DiagnosticArtifact,
    Node,
    NodeAgentUpgradeOperation,
    NodeCertificate,
    NodeDiagnosticJob,
    NodeInstallTask,
    NodeMaintenanceOperation,
    NodeMaintenanceWindow,
    NodeSshCredential,
    NodeStorageReservation,
    Node_AlarmSetting,
    Node_BaseInfo,
    Node_DiskPartition,
    Node_Event,
    Node_TerminalRecord,
)
from src.apps.node_manager.pki.ca import ensure_active_ca
from src.apps.node_manager.pki.revocation import is_certificate_revoked_in_crl
from src.apps.node_manager.services.agent_upgrade import (
    AgentUpgradeError,
    AgentUpgradeRequest,
    AgentUpgradeService,
    _upgrade_url,
)
from src.apps.node_manager.services.node_installer.contracts import (
    InstallArtifact,
    InstallArtifactBundle,
    SshCredentialInput,
    TargetPlatform,
)
from src.apps.node_manager.services.node_installer.credential_store import upsert_credential
from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService
from src.apps.node_manager.services.node_installer.plugin_service import read_repair_context
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_online
from src.apps.node_manager.workers.s3_cleanup import cleanup_node_s3_objects
from src.apps.permission_manager.models import ResourceGrant
from src.plugin_sdk.system.node_install import RepairContextRequest
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


class NodeLifecycleP0Tests(BaseTestCase):
    """节点删除预检、卸载、凭据、升级与终端隔离的 P0 测试。"""

    def test_delete_preflight_and_conflict_soft_block_then_force_cleans_grants_certs_orphans_and_s3(self):
        """删除预检与冲突软阻断，强制删除清理授权、证书、孤儿与 S3。"""
        self.auth_client()
        node = self.create_node(name="p0-delete-node")

        # 1. ResourceGrant
        ResourceGrant.objects.create(
            scope_type="node",
            scope_id=str(node.uuid),
            principal_type="user",
            principal_id=self.admin_user.id,
            effect="allow",
            permission_codes=["node.view"],
        )

        # 2. Real NodeCertificate for real revocation check
        ca = ensure_active_ca()
        now = timezone.now()
        cert_serial = f"p0cert{uuid.uuid4().hex[:12]}"
        NodeCertificate.objects.create(
            serial_number=cert_serial,
            node=node,
            authority=ca,
            fingerprint_sha256="c" * 64,
            issued_at=now - timedelta(days=1),
            expires_at=now + timedelta(days=30),
        )

        # 3. Orphan Alarm Rules & EventPhase
        net_rule = Node_AlarmSetting.NetworkAlarmRule.objects.create(
            module="Network",
            send_threshold=100,
            receive_threshold=100,
        )
        gen_rule = Node_AlarmSetting.GeneralAlarmRule.objects.create(module="CPU", threshold=90)
        part = Node_DiskPartition.objects.create(node=node, device="/dev/sda1", mount_point="/")
        disk_rule = Node_AlarmSetting.DiskUsedAlarmRule.objects.create(module="Disk", device=part, threshold=85)
        alarm = Node_AlarmSetting.objects.create(node=node, network_rule=net_rule)
        alarm.general_rules.add(gen_rule)
        alarm.disk_used_rules.add(disk_rule)

        phase = Node_Event.EventPhase.objects.create(title="triggered", description="cpu spike")
        event = Node_Event.objects.create(node=node, type="cpu", description="high", level="Warning")
        event.phase.add(phase)

        # 4. Conflicts: maintenance_window + storage_reservation + cluster_maintenance
        NodeMaintenanceWindow.objects.create(
            node=node,
            requested_by=self.admin_user,
            idempotency_key="p0-win-1",
            reason="testing",
            status=NodeMaintenanceWindow.Status.ACTIVE,
            expires_at=now + timedelta(hours=1),
        )
        NodeStorageReservation.objects.create(
            node=node,
            mount_point="/data",
            owner_plugin="test-plugin",
            owner_ref="ws-1",
            reserved_bytes=1024,
            state=NodeStorageReservation.State.ACTIVE,
            created_by=self.admin_user,
        )
        cm_run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user,
            idempotency_key=f"cm-run-{uuid.uuid4().hex[:8]}",
            action_type="system_maintenance",
            status=ClusterMaintenanceRun.Status.EXECUTING,
            deadline_at=now + timedelta(hours=1),
        )
        cm_batch = ClusterMaintenanceBatch.objects.create(
            run=cm_run,
            ordinal=1,
            status=ClusterMaintenanceBatch.Status.EXECUTING,
        )
        ClusterMaintenanceNodeRun.objects.create(
            run=cm_run,
            batch=cm_batch,
            node=node,
            status=ClusterMaintenanceNodeRun.Status.EXECUTING,
        )

        NodeInstallTask.objects.create(node=node, action=NodeInstallTask.Action.INSTALL, status=NodeInstallTask.Status.RUNNING, target_host="192.0.2.8", initiator=self.admin_user)
        NodeAgentUpgradeOperation.objects.create(node=node, request_id=uuid.uuid4(), idempotency_key="p0-active-upgrade", requested_by=self.admin_user, status=NodeAgentUpgradeOperation.Status.RUNNING, deadline_at=now + timedelta(hours=1))
        NodeMaintenanceOperation.objects.create(node=node, requested_by=self.admin_user, operation="upgrade_all_packages", mutates_package_state=True, idempotency_key="p0-active-maintenance", risk_level="medium", status=NodeMaintenanceOperation.Status.RUNNING)

        # 5. S3 artifacts: DiagnosticArtifact + Node_TerminalRecord .cast
        diag_job = NodeDiagnosticJob.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            idempotency_key=f"diag-{uuid.uuid4().hex[:8]}",
            template="basic",
            cleanup_object_key=f"diagnostics/{node.uuid}/staging.tar.gz",
            expires_at=now + timedelta(days=1),
        )
        DiagnosticArtifact.objects.create(
            job=diag_job,
            object_key=f"diagnostics/{node.uuid}/bundle.tar.gz",
            checksum_sha256="d" * 64,
        )
        term_session_id = str(uuid.uuid4())
        Node_TerminalRecord.objects.create(
            user=self.admin_user,
            node=node,
            session_id=term_session_id,
        )

        preflight = self.client.get(f"/api/nodes/{node.uuid}/delete-preflight")
        self.assertEqual(preflight.status_code, 200)
        preflight_data = preflight.json()["data"]
        self.assertTrue(preflight_data["has_conflicts"])
        conflict_kinds = {c["kind"] for c in preflight_data["conflicts"]}
        self.assertTrue({"install_task", "agent_upgrade", "maintenance_operation", "maintenance_window", "storage_reservation", "cluster_maintenance"} <= conflict_kinds)

        enqueued_tasks: list[dict[str, object]] = []

        def _capture_enqueue(**kwargs):
            """捕获任务队列入队调用并记录参数，返回固定任务 id。"""
            enqueued_tasks.append(kwargs)
            return "worker-s3-cleanup-1"

        with patch("src.apps.node_manager.api.node_manager.verify_otp_for_request", return_value=True):
            blocked = self.client.delete(f"/api/nodes/{node.uuid}?code=123456")
            self.assertEqual(blocked.status_code, 409)
            self.assertEqual(blocked.json()["code"], "DELETE_CONFLICT")
            self.assertTrue(Node.objects.filter(uuid=node.uuid).exists())

            with patch(
                "src.apps.workers.task_queue.TaskQueue.enqueue",
                side_effect=_capture_enqueue,
            ), patch(
                "src.util.s3Utils.delete_file_from_s3",
            ) as sync_s3_delete, patch("src.apps.node_manager.pki.revocation._GATEWAY_DISCONNECT_HOOK") as kick_gateway, self.captureOnCommitCallbacks(execute=True):
                forced = self.client.delete(
                    f"/api/nodes/{node.uuid}",
                    {"code": "123456", "force": True},
                    format="json",
                )
            self.assertEqual(forced.status_code, 200)
            # S3 delete MUST NOT run synchronously on HTTP thread
            sync_s3_delete.assert_not_called()
            kick_gateway.assert_called_once_with(str(node.uuid), "node_deleted")

        self.assertFalse(Node.objects.filter(uuid=node.uuid).exists())
        self.assertFalse(ResourceGrant.objects.filter(scope_type="node", scope_id=str(node.uuid)).exists())
        self.assertFalse(Node_AlarmSetting.GeneralAlarmRule.objects.filter(id=gen_rule.id).exists())
        self.assertFalse(Node_AlarmSetting.DiskUsedAlarmRule.objects.filter(id=disk_rule.id).exists())
        self.assertFalse(Node_AlarmSetting.NetworkAlarmRule.objects.filter(id=net_rule.id).exists())
        self.assertFalse(Node_Event.EventPhase.objects.filter(id=phase.id).exists())
        self.assertFalse(NodeStorageReservation.objects.filter(node_id=node.uuid).exists())
        self.assertFalse(ClusterMaintenanceNodeRun.objects.filter(node_id=node.uuid).exists())
        # Real NodeCertificate revocation synced into CRL
        self.assertTrue(is_certificate_revoked_in_crl(cert_serial))

        # Async S3 cleanup task was enqueued with both diagnostics and terminal .cast keys
        cleanup_calls = [t for t in enqueued_tasks if t.get("task_type") == "node_manager.s3_objects.cleanup"]
        self.assertEqual(len(cleanup_calls), 1)
        keys = cleanup_calls[0]["payload"]["object_keys"]
        self.assertIn(f"diagnostics/{node.uuid}/bundle.tar.gz", keys)
        self.assertIn(f"diagnostics/{node.uuid}/staging.tar.gz", keys)
        self.assertIn(f"node_terminal_records/{node.uuid}/{term_session_id}.cast", keys)

        # Executing the worker handler cleans every object key
        deleted_keys: list[str] = []
        with patch("src.apps.node_manager.workers.s3_cleanup.delete_file_from_s3", side_effect=deleted_keys.append):
            worker_res = cleanup_node_s3_objects(cleanup_calls[0]["payload"])
        self.assertEqual(worker_res, {"deleted": 3, "failed": 0})
        self.assertEqual(set(deleted_keys), set(keys))

    def test_delete_with_uninstall_checks_conflicts_and_force_aborts_before_creating_task(self):
        """卸载删除检查冲突，强制模式在创建任务前中止。"""
        self.auth_client()
        node = self.create_node(name="p0-uninstall-node")
        upsert_credential(
            node,
            SshCredentialInput(host="192.0.2.50", port=22, username="root", auth_method="password", password="secret"),
        )
        # Active install task blocks non-forced uninstall-delete, and must be aborted on force=True
        stale_task = NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.RUNNING,
            initiator=self.admin_user,
        )
        with patch("src.apps.node_manager.api.node_manager.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="w-uninst"):
            blocked = self.client.delete(
                f"/api/nodes/{node.uuid}",
                {"code": "123456", "uninstall_agent": True, "use_saved_credential": True},
                format="json",
            )
            self.assertEqual(blocked.status_code, 409)
            self.assertEqual(blocked.json()["code"], "DELETE_CONFLICT")

            res = self.client.delete(
                f"/api/nodes/{node.uuid}",
                {"code": "123456", "uninstall_agent": True, "use_saved_credential": True, "force": True},
                format="json",
            )
        self.assertEqual(res.status_code, 202)
        stale_task.refresh_from_db()
        self.assertEqual(int(stale_task.status), int(NodeInstallTask.Status.CANCELED))
        data = res.json()["data"]
        self.assertEqual(data["delete_state"], "uninstalling")
        node.refresh_from_db()
        self.assertEqual(node.delete_state, Node.DeleteState.UNINSTALLING)
        task = NodeInstallTask.objects.get(task_id=data["task_id"])
        self.assertEqual(int(task.action), int(NodeInstallTask.Action.UNINSTALL))
        self.assertTrue(task.delete_node_on_success)

    def test_batch_delete_with_uninstall_checks_conflicts_and_force_aborts(self):
        """批量卸载删除检查冲突，强制模式中止。"""
        self.auth_client()
        node = self.create_node(name="p0-batch-uninstall-node")
        upsert_credential(
            node,
            SshCredentialInput(host="192.0.2.51", port=22, username="root", auth_method="password", password="secret"),
        )
        stale_task = NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.PENDING,
            initiator=self.admin_user,
        )
        with patch("src.apps.node_manager.api.node_manager.verify_otp_for_request", return_value=True), \
                patch("src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit", side_effect=lambda fn: fn()), \
                patch("src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue", return_value="w-batch-uninst"):
            blocked = self.client.post(
                "/api/nodes/batch-delete",
                {"node_uuids": [str(node.uuid)], "code": "123456", "uninstall_agent": True, "force": False},
                format="json",
            )
            self.assertEqual(blocked.status_code, 200)
            self.assertEqual(blocked.json()["data"]["items"][0]["status"], "conflict")

            forced = self.client.post(
                "/api/nodes/batch-delete",
                {"node_uuids": [str(node.uuid)], "code": "123456", "uninstall_agent": True, "force": True},
                format="json",
            )
        self.assertEqual(forced.status_code, 200)
        self.assertEqual(forced.json()["data"]["items"][0]["status"], "uninstalling")
        stale_task.refresh_from_db()
        self.assertEqual(int(stale_task.status), int(NodeInstallTask.Status.CANCELED))

    def test_delete_only_user_without_node_edit_blocked_from_uninstall_agent(self):
        """仅有删除权限的用户不得执行卸载代理操作。"""
        node = self.create_node(name="p0-del-only-node")
        upsert_credential(
            node,
            SshCredentialInput(host="192.0.2.55", port=22, username="root", auth_method="password", password="secret"),
        )
        role = self.create_role("del-only-role", permissions=["node.view", "node.delete"])
        user = self.create_user("del-only-user", permission_group=role)
        ResourceGrant.objects.create(
            scope_type="node",
            scope_id=str(node.uuid),
            principal_type="user",
            principal_id=user.id,
            effect="allow",
            permission_codes=["node.view", "node.delete"],
        )
        self.auth_client(generate_access_token(user.id, user.userName))

        with patch("src.apps.node_manager.api.node_manager.verify_otp_for_request", return_value=True):
            single = self.client.delete(
                f"/api/nodes/{node.uuid}",
                {"code": "123456", "uninstall_agent": True, "use_saved_credential": True},
                format="json",
            )
            batch = self.client.post(
                "/api/nodes/batch-delete",
                {"node_uuids": [str(node.uuid)], "code": "123456", "uninstall_agent": True},
                format="json",
            )
        self.assertEqual(single.status_code, 403)
        self.assertEqual(batch.status_code, 403)
        self.assertTrue(Node.objects.filter(uuid=node.uuid).exists())

    def test_terminal_user_cannot_access_ssh_credential_or_pass_legacy_ssh_fields(self):
        """终端用户不得访问 SSH 凭据或传递遗留 SSH 字段。"""
        node = self.create_node(name="p0-term-iso-node")
        upsert_credential(
            node,
            SshCredentialInput(host="192.0.2.60", port=22, username="root", auth_method="password", password="secret"),
        )
        role = self.create_role("term-iso-role", permissions=["node.view", "node.terminal.connect"])
        user = self.create_user("term-iso-user", permission_group=role)
        ResourceGrant.objects.create(
            scope_type="node",
            scope_id=str(node.uuid),
            principal_type="user",
            principal_id=user.id,
            effect="allow",
            permission_codes=["node.view", "node.terminal.connect"],
        )
        self.auth_client(generate_access_token(user.id, user.userName))

        # Cannot touch NodeSshCredential endpoints at all
        self.assertEqual(self.client.get(f"/api/nodes/{node.uuid}/install/credential").status_code, 403)
        self.assertEqual(
            self.client.put(
                f"/api/nodes/{node.uuid}/install/credential",
                {"ssh": {"host": "192.0.2.61", "port": 22, "username": "root", "auth_method": "password", "password": "x"}},
                format="json",
            ).status_code,
            403,
        )
        self.assertEqual(self.client.delete(f"/api/nodes/{node.uuid}/install/credential", {}, format="json").status_code, 403)
        self.assertEqual(self.client.post(f"/api/nodes/{node.uuid}/install/credential/test", {}, format="json").status_code, 403)

        # Cannot pass legacy SSH fields to ws-ticket
        for legacy_payload in (
            {"kind": "terminal", "host": "10.0.0.99", "cols": 100, "rows": 32},
            {"kind": "terminal", "port": 22},
            {"kind": "terminal", "encrypted_password": "secret"},
            {"kind": "terminal", "allow_pivot": True},
        ):
            res = self.client.post(f"/api/nodes/{node.uuid}/ws-ticket", legacy_payload, format="json")
            self.assertEqual(res.status_code, 400, msg=f"expected 400 for {legacy_payload}")

        # Pure local PTY ticket succeeds with os_user + shell
        ok = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "cols": 100, "rows": 32, "os_user": "root", "shell": "/bin/sh"},
            format="json",
        )
        self.assertEqual(ok.status_code, 200)

    def test_real_otp_enforcement_without_mocking_otp_true(self):
        """真实 OTP 强制校验，不 mock 验证函数。"""
        self.auth_client()
        node = self.create_node(name="p0-real-otp-node")
        # Simulate user with active 2FA bound (no mocking of verify_otp_for_request!)
        bound_state = {
            "enabled": True,
            "bound": True,
            "required": True,
            "methods": [{"id": "totp"}],
            "preferred_method": "totp",
            "available_methods": ["totp"],
        }
        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value=bound_state), patch(
            "src.apps.auth.services.two_factor._trigger_core_hook",
            return_value={"success": False},
        ):
            # 1. DELETE /api/nodes/<uuid>
            del_resp = self.client.delete(f"/api/nodes/{node.uuid}", {"code": "000000"}, format="json")
            self.assertEqual(del_resp.json().get("status"), 0)
            self.assertTrue(Node.objects.filter(uuid=node.uuid).exists())

            # 2. POST /api/nodes/batch-delete
            batch_del_resp = self.client.post(
                "/api/nodes/batch-delete",
                {"node_uuids": [str(node.uuid)], "code": "000000"},
                format="json",
            )
            self.assertEqual(batch_del_resp.json().get("status"), 0)
            self.assertTrue(Node.objects.filter(uuid=node.uuid).exists())

            # 3. PUT /api/nodes/<uuid>/install/credential
            cred_resp = self.client.put(
                f"/api/nodes/{node.uuid}/install/credential",
                {
                    "code": "000000",
                    "ssh": {
                        "host": "192.0.2.77",
                        "port": 22,
                        "username": "root",
                        "auth_method": "password",
                        "password": "secret",
                    },
                },
                format="json",
            )
            self.assertEqual(cred_resp.json().get("code"), "OTP_VERIFY_FAILED")
            self.assertFalse(NodeSshCredential.objects.filter(node=node).exists())

            # DELETE must independently enforce the same bound OTP.
            upsert_credential(node, SshCredentialInput(host="192.0.2.77", port=22, username="root", auth_method="password", password="fixture-secret"))
            denied_delete = self.client.delete(f"/api/nodes/{node.uuid}/install/credential", {"code": "000000"}, format="json")
            self.assertNotEqual(denied_delete.json().get("status"), 1)
            self.assertTrue(NodeSshCredential.objects.filter(node=node).exists())

            # 4. POST /api/nodes/<uuid>/agent/upgrade
            upg_resp = self.client.post(
                f"/api/nodes/{node.uuid}/agent/upgrade",
                {"code": "000000", "channel": "auto"},
                format="json",
            )
            self.assertEqual(upg_resp.json().get("code"), "OTP_VERIFY_FAILED")
            batch_upgrade = self.client.post("/api/nodes/agent/batch-upgrade", {"node_uuids": [str(node.uuid)], "code": "000000", "channel": "auto"}, format="json")
            self.assertNotEqual(batch_upgrade.json().get("status"), 1)
            maintenance_upgrade = self.client.post(f"/api/nodes/{node.uuid}/system-maintenance/agent-upgrades", {"code": "000000", "mode": "auto"}, format="json")
            self.assertNotEqual(maintenance_upgrade.json().get("status"), 1)
            self.assertFalse(NodeAgentUpgradeOperation.objects.filter(node_id=node.uuid).exists())

    def test_unknown_fields_rejected_on_all_p0_endpoints(self):
        """所有 P0 端点拒绝未知字段。"""
        self.auth_client()
        node = self.create_node(name="p0-unknown-fields-node")

        cases = [
            ("delete", f"/api/nodes/{node.uuid}", {"code": "123456", "bogus": 1}),
            ("post", "/api/nodes/batch-delete", {"node_uuids": [str(node.uuid)], "bogus": 1}),
            (
                "put",
                f"/api/nodes/{node.uuid}/install/credential",
                {
                    "ssh": {"host": "192.0.2.1", "port": 22, "username": "root", "auth_method": "password", "password": "x"},
                    "bogus": 1,
                },
            ),
            ("delete", f"/api/nodes/{node.uuid}/install/credential", {"code": "123456", "bogus": 1}),
            ("post", f"/api/nodes/{node.uuid}/install/credential/test", {"use_saved_credential": True, "bogus": 1}),
            ("post", f"/api/nodes/{node.uuid}/agent/upgrade", {"channel": "auto", "bogus": 1}),
            ("post", "/api/nodes/agent/batch-upgrade", {"node_uuids": [str(node.uuid)], "bogus": 1}),
            ("post", f"/api/nodes/{node.uuid}/system-maintenance/agent-upgrades", {"mode": "auto", "bogus": 1}),
            ("post", f"/api/nodes/{node.uuid}/ws-ticket", {"kind": "terminal", "bogus": 1}),
        ]
        for method, path, body in cases:
            resp = getattr(self.client, method)(path, body, format="json")
            self.assertEqual(resp.status_code, 400, msg=f"{method.upper()} {path} should reject unknown field")

    def test_upsert_credential_clears_stale_fingerprint_when_host_changes_and_put_endpoint_works(self):
        """主机变更时清除过期指纹，PUT 端点正常工作。"""
        self.auth_client()
        node = self.create_node(name="p0-cred-node")
        upsert_credential(
            node,
            SshCredentialInput(host="192.0.2.1", port=22, username="root", auth_method="password", password="p1"),
            host_key_sha256="SHA256:old-host-fp",
        )
        with patch("src.apps.node_manager.services.node_installer.installer_service.verify_otp_for_request", return_value=True):
            res = self.client.put(
                f"/api/nodes/{node.uuid}/install/credential",
                {
                    "code": "123456",
                    "ssh": {
                        "host": "192.0.2.2",
                        "port": 22,
                        "username": "ops",
                        "auth_method": "password",
                        "password": "p2",
                    },
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200)
        cred = NodeSshCredential.objects.get(node=node)
        self.assertEqual(cred.host, "192.0.2.2")
        self.assertEqual(cred.host_key_sha256, "")
        self.assertNotIn("p2", cred.secret_ciphertext)
        from src.apps.node_manager.services.node_installer.credential_store import read_plain_credential
        self.assertEqual(read_plain_credential(node).password, "p2")
        self.assertNotIn("password", res.json()["data"])
        self.assertNotIn("private_key", res.json()["data"])
        read = self.client.get(f"/api/nodes/{node.uuid}/install/credential")
        self.assertEqual(read.status_code, 200)
        self.assertNotIn("password", read.json()["data"])
        self.assertNotIn("private_key", read.json()["data"])

    def test_ssh_credential_probe_runs_in_bounded_executor_even_inside_active_event_loop(self):
        """SSH 凭据探测在有界执行器中运行，即使处于活跃事件循环。"""
        self.auth_client()
        node = self.create_node(name="p0-probe-node")
        upsert_credential(
            node,
            SshCredentialInput(host="192.0.2.70", port=22, username="root", auth_method="password", password="secret"),
        )

        class _FakeSession:
            """伪 SSH 会话对象，提供固定主机指纹。"""

            def host_fingerprint(self) -> str:
                """返回固定的测试主机指纹。"""
                return "SHA256:probe-fp"

            async def close(self) -> None:
                """关闭会话；伪实现不做任何事。"""
                return None

        async def _fake_connect(*_args, **_kwargs):
            """伪连接入口，返回伪 SSH 会话。"""
            return _FakeSession()

        async def _fake_detect(_session):
            """伪平台探测，返回固定的 linux/x86_64 平台信息。"""
            return TargetPlatform(os_name="linux", arch="x86_64")

        from src.apps.node_manager.services.node_installer.installer_service import _run_ssh_probe_bounded

        async def _call_bounded_inside_running_loop():
            """在活跃事件循环内调用有界执行器探测。"""
            # Previously asyncio.run() raised RuntimeError inside an active loop
            async def _inner():
                """简单探测协程，返回固定成功结果。"""
                return {"ok": True, "source": "active-loop"}

            return _run_ssh_probe_bounded(_inner)

        loop_result = asyncio.run(_call_bounded_inside_running_loop())
        self.assertEqual(loop_result, {"ok": True, "source": "active-loop"})

        with patch(
            "src.apps.node_manager.services.node_installer.installer_service._get_actor",
            return_value=self.admin_user,
        ), patch(
            "src.apps.node_manager.services.node_installer.installer_service.SshExecutor.connect",
            side_effect=_fake_connect,
        ), patch(
            "src.apps.node_manager.services.node_installer.installer_service.detect_target_platform",
            side_effect=_fake_detect,
        ):
            probe = NodeInstallerService.test_credential(
                str(node.uuid),
                use_saved_credential=True,
                request=SimpleNamespace(user=self.admin_user, META={}, user_id=self.admin_user.id),
            )

        self.assertTrue(probe["ok"])
        self.assertEqual(probe["os"], "linux")
        self.assertEqual(probe["arch"], "x86_64")
        self.assertEqual(probe["host_key_sha256"], "SHA256:probe-fp")

    def test_handle_node_online_persists_agent_version_and_ws_ticket_local_pty(self):
        """节点上线持久化代理版本，WebSocket 票据支持本地 PTY。"""
        self.auth_client()
        node = self.create_node(name="p0-ver-node")
        handle_node_online(str(node.uuid), {"node_uuid": str(node.uuid), "agent_version": "0.9.4", "remote_addr": "127.0.0.1:9999"})
        base = Node_BaseInfo.objects.get(node=node)
        self.assertEqual(base.node_version, "0.9.4")

        releases = self.client.get("/api/nodes/agent-releases")
        self.assertEqual(releases.status_code, 200)
        self.assertIn("latest_version", releases.json()["data"])

        # 纯本地 PTY 票据不再需要 SSH 密码，且拒绝遗留 SSH 跳板字段
        ticket_ok = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "cols": 100, "rows": 32, "os_user": "ops", "shell": "/bin/sh"},
            format="json",
        )
        self.assertEqual(ticket_ok.status_code, 200)
        self.assertIn("ticket", ticket_ok.json()["data"])

        ticket_pivot = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "host": "10.0.0.99", "cols": 100, "rows": 32},
            format="json",
        )
        self.assertEqual(ticket_pivot.status_code, 400)

    def test_unprivileged_user_blocked_on_p0_lifecycle_endpoints(self):
        """无权限用户在 P0 生命周期端点上被阻断。"""
        admin_node = self.create_node(name="p0-sec-node")
        self.auth_client(self.regular_token)

        self.assertEqual(self.client.get(f"/api/nodes/{admin_node.uuid}/delete-preflight").status_code, 403)
        self.assertEqual(
            self.client.put(
                f"/api/nodes/{admin_node.uuid}/install/credential",
                {"ssh": {"host": "192.0.2.9", "port": 22, "username": "root", "auth_method": "password", "password": "x"}},
                format="json",
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/nodes/{admin_node.uuid}/install/credential/test", {}, format="json").status_code,
            403,
        )
        self.assertEqual(
            self.client.post(f"/api/nodes/{admin_node.uuid}/agent/upgrade", {}, format="json").status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/nodes/batch-delete", {"node_uuids": [str(admin_node.uuid)]}, format="json").status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/nodes/agent/batch-upgrade", {"node_uuids": [str(admin_node.uuid)]}, format="json").status_code,
            403,
        )

    def test_smart_upgrade_dispatches_via_ssh_with_target_version_and_grpc_publishes_sse(self):
        """智能升级经 SSH 派发带目标版本，gRPC 发布 SSE 事件。"""
        self.auth_client()
        node = self.create_node(name="p0-upgrade-node")
        upsert_credential(
            node,
            SshCredentialInput(host="192.0.2.80", port=22, username="root", auth_method="password", password="secret"),
        )
        fake_bundle = InstallArtifactBundle(
            install_script=InstallArtifact(object_name="install.sh", url="http://127.0.0.1:8000/install.sh", sha256="1" * 64),
            source=InstallArtifact(object_name="source.tar.gz", url="http://127.0.0.1:8000/source.tar.gz", sha256="a" * 64),
            requirements=InstallArtifact(object_name="requirements.txt", url="http://127.0.0.1:8000/requirements.txt", sha256="b" * 64),
        )

        # 1. SSH fallback propagates exact target_version into worker payload
        captured_payloads: list[dict] = []

        def _capture_install_enqueue(**kwargs):
            """捕获安装任务入队调用，记录 payload 并返回固定任务 id。"""
            captured_payloads.append(kwargs["payload"])
            return "w-upg"

        with patch(
            "src.apps.node_manager.services.node_installer.installer_service.transaction.on_commit",
            side_effect=lambda fn: fn(),
        ), patch(
            "src.apps.node_manager.services.node_installer.installer_service.TaskQueue.enqueue",
            side_effect=_capture_install_enqueue,
        ):
            # Also verify POST /system-maintenance/agent-upgrades mode="auto" delegates to smart upgrade!
            auto_resp = self.client.post(
                f"/api/nodes/{node.uuid}/system-maintenance/agent-upgrades",
                {"mode": "auto", "target_version": "0.9.9", "code": "123456"},
                format="json",
            )
        self.assertEqual(auto_resp.status_code, 202)
        res = auto_resp.json()["data"]
        self.assertEqual(res["channel"], "ssh")
        self.assertTrue(res["task_id"])
        self.assertEqual(captured_payloads[-1]["target_version"], "0.9.9")

        # 2. Same-origin HTTP validation rejects external HTTP URLs even when allow_http=True
        with override_settings(S3={"PUBLIC_BASE": "http://127.0.0.1:8000", "ENDPOINT": "", "PUBLIC_ENDPOINT": "", "SECURE": False, "PUBLIC_SECURE": False}):
            self.assertEqual(
                _upgrade_url("http://127.0.0.1:8000/api/s3/storage/object/t1", "source_url", allow_http=True),
                "http://127.0.0.1:8000/api/s3/storage/object/t1",
            )
            with self.assertRaises(AgentUpgradeError):
                _upgrade_url("http://evil.example.com/source.tar.gz", "source_url", allow_http=True)

        # 3. gRPC sync failure & status transitions publish SSE events
        node.safe_flags = {"node_upgrade": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.update_or_create(
            node=node,
            defaults={"system": "Linux", "architecture": "x86_64", "online": True, "node_version": "0.9.0"},
        )
        sse_events: list[tuple[str, str]] = []

        def _record_sse(op, *, phase: str):
            """记录 SSE 事件回调，追加阶段与操作状态。"""
            sse_events.append((phase, op.status))

        with patch(
            "src.apps.node_manager.utils.node_cache.is_node_gateway_online",
            return_value=True,
        ), patch(
            "src.apps.node_manager.services.node_installer.artifacts.resolve_install_artifact_version",
            return_value="0.9.9",
        ), patch(
            "src.apps.node_manager.services.node_installer.artifacts.resolve_artifacts",
            return_value=fake_bundle,
        ), patch(
            "src.apps.node_manager.services.agent_upgrade.transaction.on_commit",
            side_effect=lambda fn: fn(),
        ), patch(
            "src.apps.node_manager.services.agent_upgrade.publish_agent_upgrade_event",
            side_effect=_record_sse,
        ), patch(
            "src.apps.node_manager.services.agent_upgrade.default_lifecycle_control_rpc.trigger_agent_upgrade",
            return_value={"ok": False, "error": "upgrade_disabled"},
        ):
            grpc_res = AgentUpgradeService.create_smart_upgrade(
                node_uuid=str(node.uuid),
                target_version="0.9.9",
                channel="grpc",
                idempotency_key="p0-upg-grpc-1",
                actor=self.admin_user,
                request=None,
            )
        self.assertEqual(grpc_res["channel"], "grpc")
        self.assertIn("sse_path", grpc_res)
        op = NodeAgentUpgradeOperation.objects.get(operation_id=grpc_res["operation_id"])
        self.assertEqual(op.status, NodeAgentUpgradeOperation.Status.FAILED)
        self.assertEqual(op.error_code, "NODE_UPGRADE_REJECTED")
        self.assertIn(("sent", NodeAgentUpgradeOperation.Status.SENT), sse_events)
        self.assertIn(("failed", NodeAgentUpgradeOperation.Status.FAILED), sse_events)

        # 4. Manual mode on /system-maintenance/agent-upgrades still works + handle_node_event pushes running/succeeded SSE
        sse_events.clear()
        with patch(
            "src.apps.node_manager.services.agent_upgrade.transaction.on_commit",
            side_effect=lambda fn: fn(),
        ), patch(
            "src.apps.node_manager.services.agent_upgrade.publish_agent_upgrade_event",
            side_effect=_record_sse,
        ), patch(
            "src.apps.node_manager.services.agent_upgrade.default_lifecycle_control_rpc.trigger_agent_upgrade",
            return_value={"ok": True, "status": "accepted"},
        ):
            manual_resp = self.client.post(
                f"/api/nodes/{node.uuid}/system-maintenance/agent-upgrades",
                {
                    "mode": "manual",
                    "target_version": "0.9.9",
                    "source_url": "https://updates.example.test/source.tar.gz",
                    "source_sha256": "a" * 64,
                    "requirements_url": "https://updates.example.test/requirements.txt",
                    "requirements_sha256": "b" * 64,
                    "idempotency_key": "p0-upg-manual-1",
                },
                format="json",
            )
            self.assertEqual(manual_resp.status_code, 202)
            req_id = manual_resp.json()["data"]["request_id"]
            AgentUpgradeService.handle_node_event(str(node.uuid), {"request_id": req_id, "version": "0.9.9"}, "started")
            AgentUpgradeService.handle_node_event(str(node.uuid), {"request_id": req_id, "version": "0.9.9"}, "completed")

        self.assertEqual(
            sse_events,
            [
                ("sent", NodeAgentUpgradeOperation.Status.SENT),
                ("running", NodeAgentUpgradeOperation.Status.RUNNING),
                ("succeeded", NodeAgentUpgradeOperation.Status.SUCCEEDED),
            ],
        )

    def test_expired_agent_upgrade_publishes_timeout_only_after_commit(self):
        """过期代理升级仅在事务提交后发布超时事件。"""
        node = self.create_node(name="p0-expired-upgrade")
        op = NodeAgentUpgradeOperation.objects.create(
            node=node, request_id=uuid.uuid4(), idempotency_key="p0-upgrade-expiry",
            target_version="0.9.9", requested_by=self.admin_user,
            status=NodeAgentUpgradeOperation.Status.RUNNING,
            deadline_at=timezone.now() - timedelta(seconds=2),
        )
        with patch("src.apps.node_manager.services.agent_upgrade.publish_agent_upgrade_event") as publish:
            with self.captureOnCommitCallbacks(execute=True):
                self.assertEqual(AgentUpgradeService.expire_overdue(), 1)
                op.refresh_from_db()
                self.assertEqual(op.status, NodeAgentUpgradeOperation.Status.TIMEOUT)
                self.assertEqual(op.error_code, "AGENT_UPGRADE_TIMEOUT")
                publish.assert_not_called()
            publish.assert_called_once()
            self.assertEqual(publish.call_args.args[0].operation_id, op.operation_id)
            self.assertEqual(publish.call_args.kwargs["phase"], "timeout")
            with self.captureOnCommitCallbacks(execute=True):
                self.assertEqual(AgentUpgradeService.expire_overdue(), 0)
            publish.assert_called_once()

    def test_plugin_repair_context_uses_node_client_service_name(self):
        """插件修复上下文使用节点客户端服务名。"""
        node = self.create_node(name="p0-repair-svc-node")
        failed_task = NodeInstallTask.objects.create(
            node=node,
            action=NodeInstallTask.Action.INSTALL,
            status=NodeInstallTask.Status.FAILED,
            initiator=self.admin_user,
        )
        identity = PluginInvocationIdentity(
            caller_plugin_id="install-repair-agent",
            final_user_id=self.admin_user.id,
            project_ids=(),
            invocation_id="repair-ctx-1",
            source="plugin_api",
        )
        ctx = read_repair_context(identity, RepairContextRequest(task_id=failed_task.task_id))
        self.assertEqual(
            ctx.allowed_commands,
            (
                "systemctl restart node-client",
                "journalctl -u node-client -n 100",
                "pip3 install --force-reinstall --no-deps node-client",
            ),
        )

    def test_linux_uninstall_script_preserves_config_and_data(self):
        """Linux 卸载脚本保留配置与数据。"""
        from src.apps.node_manager.services.node_installer import platform_linux
        from src.apps.node_manager.services.node_installer.contracts import (
            InstallPlan,
            InstallStepResult,
            PlainSshCredential,
        )

        executed: list[tuple[str, str]] = []

        class FakeSession:
            """伪 SSH 执行会话，记录已执行的步骤与命令。"""

            async def run(self, step: str, command: str, timeout: int = 60) -> InstallStepResult:
                """记录执行步骤与命令，返回固定成功结果。"""
                executed.append((step, command))
                return InstallStepResult(step=step, success=True, log="ok")

        async def _emit(_res: InstallStepResult) -> None:
            """伪步骤结果发射器，不做任何事。"""
            return None

        plan = InstallPlan(
            task_id="t-uninst",
            node_uuid="00000000-0000-0000-0000-000000000001",
            node_name="test-node",
            action=int(NodeInstallTask.Action.UNINSTALL),
            website_url="http://127.0.0.1:8000",
            node_token="",
            credential=PlainSshCredential(host="192.0.2.1", port=22, username="root", auth_method=1),
            allow_unknown_host=True,
            use_saved_credential=True,
            enable_docker=False,
            python_version="3.11",
            platform=TargetPlatform(os_name="linux", arch="amd64"),
            artifacts=InstallArtifactBundle(),
            config_toml="",
            install_dir="/opt/node-client",
            service_name="node-client",
        )
        asyncio.run(platform_linux.uninstall(plan, FakeSession(), _emit))
        self.assertEqual([step for step, _ in executed], ["stop_service", "cleanup_program_files"])
        cleanup_cmd = executed[1][1]
        self.assertIn("! -name 'config.toml' ! -name 'data'", cleanup_cmd)
        self.assertNotIn("rm -rf /opt/node-client", cleanup_cmd)
