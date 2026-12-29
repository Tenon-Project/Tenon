"""节点系统维护安全边界测试：注入拒绝、确认令牌一次性、权限隔离、日志脱敏与 SSE 票据路径绑定。"""
import json
import uuid
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.utils import timezone

from src.apps.node_manager.models import NodeAgentUpgradeOperation, Node_BaseInfo, NodeMaintenanceOperation, NodePackageSnapshot, NodeSystemProfile
from src.util.permissions import PERM_MANAGE_NODE_SYSTEM_MAINTENANCE, PERM_VIEW_NODE_SYSTEM_MAINTENANCE
from src.tests.base import BaseTestCase


@pytest.mark.security
class NodeSystemMaintenanceSecurityTests(BaseTestCase):
    """节点系统维护安全测试：授权、注入防护、审计脱敏与跨节点资源隔离。"""

    def _ready_node(self):
        """创建启用 system_maintenance 且具备完整 Ubuntu 包管理 profile 的测试节点。"""
        node = self.create_node(name="security-maintenance-node")
        node.safe_flags = {"system_maintenance": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemProfile.objects.create(
            node=node, os_family="linux", product_name="Ubuntu", support_state="supported",
            package_manager="apt-get", elevated=True, capabilities=["search_packages", "install_packages", "remove_packages"],
        )
        return node

    def test_unknown_and_shell_fields_are_rejected_before_task_creation(self):
        """未知字段与 shell 命令在请求层被拒绝，不创建任何维护操作。"""
        self.auth_client()
        node = self._ready_node()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-maintenance/operations",
            data=json.dumps({
                "operation": "install_packages", "packages": ["curl"],
                "idempotency_key": "maintenance-injection-20260715", "shell": "rm -rf /",
            }), content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeMaintenanceOperation.objects.filter(node=node).exists())

    def test_package_injection_is_rejected_before_dispatch(self):
        """包名携带 shell 元字符时在预检阶段被拒绝，不会派发执行。"""
        self.auth_client()
        node = self._ready_node()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-maintenance/preflight",
            data=json.dumps({
                "operation": "install_packages", "packages": ["curl;id"],
                "idempotency_key": "maintenance-package-20260715",
            }), content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeMaintenanceOperation.objects.filter(node=node).exists())

    def test_confirmation_token_is_single_use(self):
        """确认令牌仅可使用一次，重放 confirm 请求返回 409。"""
        self.auth_client()
        node = self._ready_node()
        with patch("src.apps.node_manager.services.system_maintenance.NodeMaintenanceService.dispatch"):
            created = self.client.post(
                f"/api/nodes/{node.uuid}/system-maintenance/operations",
                data=json.dumps({
                    "operation": "remove_packages", "packages": ["curl"],
                    "idempotency_key": "maintenance-confirm-20260715",
                }), content_type="application/json",
            )
            self.assertEqual(created.status_code, 202)
            data = created.json()["data"]
            confirmed = self.client.post(
                f"/api/nodes/{node.uuid}/system-maintenance/operations/{data['operation_id']}/confirm",
                data=json.dumps({"confirmation_token": data["confirmation_token"]}), content_type="application/json",
            )
            self.assertEqual(confirmed.status_code, 202)
            replay = self.client.post(
                f"/api/nodes/{node.uuid}/system-maintenance/operations/{data['operation_id']}/confirm",
                data=json.dumps({"confirmation_token": data["confirmation_token"]}), content_type="application/json",
            )
        self.assertEqual(replay.status_code, 409)

    def test_mutating_operation_is_blocked_when_agent_is_not_elevated(self):
        """节点无提权 profile 时变更类操作被预检以权限不足阻断。"""
        self.auth_client()
        node = self._ready_node()
        NodeSystemProfile.objects.filter(node=node).update(elevated=False)
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-maintenance/preflight",
            data=json.dumps({
                "operation": "install_packages", "packages": ["curl"],
                "idempotency_key": "maintenance-privilege-20260715",
            }), content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()["data"]
        self.assertFalse(data["ok"])
        self.assertIn("INSUFFICIENT_PRIVILEGE", {item["code"] for item in data["blockers"]})

    def test_homebrew_refresh_is_serialized_without_requiring_sudo(self):
        """brew 元数据刷新无需提权，并发同类刷新以冲突串行化。"""
        from src.apps.node_manager.services.system_maintenance import MaintenanceError, NodeMaintenanceService

        node = self._ready_node()
        NodeSystemProfile.objects.filter(node=node).update(
            os_family="macos", product_name="macOS", package_manager="brew", elevated=False,
            capabilities=["refresh_package_metadata"],
        )
        first_command = NodeMaintenanceService.validate_request({
            "operation": "refresh_package_metadata", "idempotency_key": "brew-refresh-first-20260717",
        })
        second_command = NodeMaintenanceService.validate_request({
            "operation": "refresh_package_metadata", "idempotency_key": "brew-refresh-second-20260717",
        })
        with patch.object(NodeMaintenanceService, "dispatch"):
            first, _ = NodeMaintenanceService.create(node=node, actor=self.admin_user, command=first_command)
            self.assertTrue(first.mutates_package_state)
            with self.assertRaises(MaintenanceError) as exc:
                NodeMaintenanceService.create(node=node, actor=self.admin_user, command=second_command)
        self.assertEqual(exc.exception.code, "MAINTENANCE_CONFLICT")

    def test_maintenance_audit_contains_redacted_structured_summary(self):
        """审计载荷只保留结构化摘要，query/URL 中的敏感凭据自动脱敏。"""
        from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

        node = self._ready_node()
        operation = NodeMaintenanceOperation.objects.create(
            node=node, requested_by=self.admin_user, operation="remove_packages", packages=["curl"],
            update_ids=["KB5030001"], query="token=must-not-leak", package_kind="formula",
            idempotency_key="maintenance-audit-summary-20260717", risk_level="high",
            profile_snapshot={"os_family": "linux", "product_name": "Ubuntu", "package_manager": "apt-get"},
            preflight={"ok": True, "repository": "https://user:secret@example.test/?token=abc"},
            result={"result": {"message": "password=do-not-log"}},
            mutates_package_state=True,
        )
        with patch("src.apps.core.audit.publisher.default_audit_publisher.write") as write:
            NodeMaintenanceService._audit(operation, self.admin_user.id, "完成", "成功")
        payload = write.call_args.kwargs["payload"]
        self.assertEqual(payload["request"]["packages"], ["curl"])
        self.assertEqual(payload["request"]["update_ids"], ["KB5030001"])
        self.assertEqual(payload["system"]["package_manager"], "apt-get")
        self.assertEqual(payload["raw_log_reference"], f"node_maintenance_operations/{operation.operation_id}")
        self.assertIn("confirmation", payload)
        self.assertIn("approval_request_id", payload)
        self.assertNotIn("must-not-leak", str(payload))
        self.assertNotIn("secret@example", str(payload))
        self.assertNotIn("do-not-log", str(payload))

    def test_preflight_blocks_when_node_did_not_enable_system_maintenance(self):
        """节点未开启 system_maintenance 时预检以 SYSTEM_MAINTENANCE_DISABLED 阻断。"""
        self.auth_client()
        node = self._ready_node()
        node.safe_flags = {}
        node.save(update_fields=["safe_flags"])
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-maintenance/preflight",
            data=json.dumps({"operation": "install_packages", "packages": ["curl"], "idempotency_key": "maintenance-safe-flag-20260717"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("SYSTEM_MAINTENANCE_DISABLED", {item["code"] for item in response.json()["data"]["blockers"]})

    def test_profile_exposes_only_supported_feature_switches_to_authorized_users(self):
        """profile 端点仅向授权用户返回白名单功能开关，普通用户 403。"""
        self.auth_client()
        node = self._ready_node()
        node.safe_flags = {"system_maintenance": False, "docker_manager": True, "node_upgrade": False, "unrelated_internal_flag": True}
        node.save(update_fields=["safe_flags"])
        response = self.client.get(f"/api/nodes/{node.uuid}/system-maintenance/profile")
        self.assertEqual(response.status_code, 200)
        data = response.json()["data"]
        self.assertFalse(data["system_maintenance_enabled"])
        self.assertEqual(data["enabled_features"], {"docker_manager": True, "node_upgrade": False})
        self.assertNotIn("safe_flags", data)
        self.auth_client(self.regular_token)
        response = self.client.get(f"/api/nodes/{node.uuid}/system-maintenance/profile")
        self.assertEqual(response.status_code, 403)

    def test_preflight_blocks_during_a_task_blocking_maintenance_window(self):
        """阻断新任务的维护窗口激活期间预检被阻断。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow

        self.auth_client()
        node = self._ready_node()
        NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="security test", task_strategy="block_only",
            idempotency_key="maintenance-window-block-20260717", status=NodeMaintenanceWindow.Status.ACTIVE,
            expires_at=timezone.now() + timedelta(hours=1), block_new_tasks=True,
        )
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-maintenance/preflight",
            data=json.dumps({"operation": "install_packages", "packages": ["curl"], "idempotency_key": "maintenance-window-request-20260717"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("MAINTENANCE_WINDOW_ACTIVE", {item["code"] for item in response.json()["data"]["blockers"]})

    def test_maintenance_log_redacts_credential_url_and_authorization(self):
        """_redact 剥离 URL 凭据、query 令牌与 Authorization 头。"""
        from src.apps.node_manager.services.system_maintenance import _redact

        redacted = _redact("https://admin:super-secret@example.test/repo?token=abc Authorization: Bearer abc")
        self.assertNotIn("admin:super-secret", redacted)
        self.assertNotIn("token=abc", redacted)
        self.assertNotIn("Bearer abc", redacted)

    def test_node_maintenance_event_rejects_unbounded_profile_and_preflight(self):
        """事件解析拒绝超大 profile/preflight 载荷。"""
        from src.apps.node_manager.services.maintenance_schemas import parse_system_maintenance_event

        request_id = str(uuid.uuid4())
        payload, errors = parse_system_maintenance_event(
            {"request_id": request_id, "phase": "running", "profile": {"unexpected": "x"}}, result=False,
        )
        self.assertIsNone(payload)
        self.assertTrue(errors)
        payload, errors = parse_system_maintenance_event(
            {"request_id": request_id, "status": "failed", "error_code": "x", "error_message": "x", "preflight": {"ok": True, "blockers": [{"code": "x", "message": "x" * 513}]}}, result=True,
        )
        self.assertIsNone(payload)
        self.assertTrue(errors)

    def test_maintenance_sse_ticket_path_is_strictly_allowed(self):
        """SSE 票据路径仅接受 UUID 形式的运维 stream 路径。"""
        from src.apps.auth.api.auth.user_auth_drf import is_allowed_ws_ticket_path

        self.assertTrue(is_allowed_ws_ticket_path("/api/nodes/system-maintenance/operations/b4fa4c27-7b07-4e49-a6f1-bd2f21d55d72/stream"))
        self.assertFalse(is_allowed_ws_ticket_path("/api/nodes/system-maintenance/operations/not-a-uuid/stream"))

    def test_confirmation_and_cancel_are_bound_to_url_node(self):
        """confirm 与 cancel 绑定 URL 中的节点，跨节点访问返回 404。"""
        self.auth_client()
        first = self._ready_node()
        second = self.create_node(name="security-maintenance-second-node")
        second.safe_flags = {"system_maintenance": True}
        second.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=second, online=True)
        NodeSystemProfile.objects.create(node=second, os_family="linux", product_name="Ubuntu", support_state="supported", package_manager="apt-get", elevated=True, capabilities=["remove_packages"])
        created = self.client.post(
            f"/api/nodes/{first.uuid}/system-maintenance/operations",
            data=json.dumps({"operation": "remove_packages", "packages": ["curl"], "idempotency_key": "maintenance-node-scope-20260717"}), content_type="application/json",
        )
        self.assertEqual(created.status_code, 202)
        data = created.json()["data"]
        wrong_confirm = self.client.post(f"/api/nodes/{second.uuid}/system-maintenance/operations/{data['operation_id']}/confirm", data=json.dumps({"confirmation_token": data["confirmation_token"]}), content_type="application/json")
        wrong_cancel = self.client.post(f"/api/nodes/{second.uuid}/system-maintenance/operations/{data['operation_id']}/cancel", data="{}", content_type="application/json")
        self.assertEqual(wrong_confirm.status_code, 404)
        self.assertEqual(wrong_cancel.status_code, 404)

    def test_regular_user_cannot_start_maintenance_diagnostics_or_inventory_collection(self):
        """基础节点权限不应隐式授予任何运维写权限。"""
        node = self._ready_node()
        self.auth_client(self.regular_token)
        requests = (
            (
                f"/api/nodes/{node.uuid}/maintenance-mode",
                {
                    "reason": "security test",
                    "duration_minutes": 60,
                    "task_strategy": "drain",
                    "idempotency_key": "maintenance-regular-user-20260716-001",
                },
            ),
            (
                f"/api/nodes/{node.uuid}/network-diagnostics",
                {
                    "kind": "time",
                    "target": "",
                    "port": 0,
                    "timeout_seconds": 5,
                    "idempotency_key": "network-regular-user-20260716-001",
                },
            ),
            (
                f"/api/nodes/{node.uuid}/diagnostics",
                {
                    "template": "network",
                    "idempotency_key": "diagnostic-regular-user-20260716-001",
                },
            ),
            (f"/api/nodes/{node.uuid}/inventory", {"idempotency_key": "inventory-regular-user-20260716-001"}),
            (f"/api/nodes/{node.uuid}/inventory/packages", {"idempotency_key": "package-inventory-regular-user-20260716-001"}),
        )

        for path, payload in requests:
            response = self.client.post(path, data=json.dumps(payload), content_type="application/json")
            self.assertEqual(response.status_code, 403, path)
            self.assertEqual(response.json()["code"], "PERMISSION_DENIED")

        self.assertFalse(NodeMaintenanceOperation.objects.filter(node=node).exists())

    def test_agent_upgrade_requires_node_maintenance_permission_and_rejects_unknown_fields(self):
        """Agent 升级提交需要管理权限，未知字段被 400 拒绝。"""
        node = self._ready_node()
        node.safe_flags = {"node_upgrade": True}
        node.save(update_fields=["safe_flags"])
        payload = {
            "target_version": "2.4.0",
            "source_url": "https://updates.example.test/agent.whl",
            "source_sha256": "a" * 64,
            "requirements_url": "https://updates.example.test/requirements.txt",
            "requirements_sha256": "b" * 64,
            "idempotency_key": "agent-upgrade-security-20260716-001",
        }
        path = f"/api/nodes/{node.uuid}/system-maintenance/agent-upgrades"

        self.auth_client(self.regular_token)
        denied = self.client.post(path, data=json.dumps(payload), content_type="application/json")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json()["code"], "PERMISSION_DENIED")
        self.assertFalse(NodeAgentUpgradeOperation.objects.filter(node=node).exists())

        self.auth_client()
        invalid = self.client.post(path, data=json.dumps({**payload, "shell": "curl | sh"}), content_type="application/json")
        self.assertEqual(invalid.status_code, 400)
        self.assertFalse(NodeAgentUpgradeOperation.objects.filter(node=node).exists())

    def test_agent_upgrade_stream_is_path_bound_single_use_and_node_authorized(self):
        """升级 SSE 流校验节点可见性、票据路径绑定与一次性使用。"""
        from django.http import HttpResponse
        from django.test import RequestFactory
        from src.apps.node_manager.services.system_maintenance_events import (
            NodeSystemMaintenanceStreamSSEView, STREAM_PURPOSE, stream_path, stream_channel,
        )
        from src.util.ticketUtils import issue_ws_ticket
        node = self._ready_node()
        op = NodeAgentUpgradeOperation.objects.create(node=node, request_id=uuid.uuid4(),
            idempotency_key="upgrade-stream-acl", target_version="2.4.0", requested_by=self.admin_user,
            deadline_at=timezone.now()+timedelta(minutes=5))
        op_id = str(op.operation_id)
        path = stream_path(op_id)
        def ticket(user, target_path=path):
            """为指定用户与路径签发 SSE 票据。"""
            return issue_ws_ticket(payload={"user_id": user.id, "is_node": False}, purpose=STREAM_PURPOSE, path=target_path, session_id=op_id)
        def request(token):
            """构造携带 ws_ticket 参数的 GET 请求。"""
            return RequestFactory().get(path, {"ws_ticket": token})
        view = NodeSystemMaintenanceStreamSSEView.as_view()
        module = "src.apps.node_manager.services.system_maintenance_events"
        with patch(module+".supports_grip_response", return_value=False), patch(module+".streaming_sse_response", return_value=HttpResponse("fixture-stream")) as stream:
            self.assertEqual(view(request(ticket(self.regular_user)), operation_id=op_id).status_code, 404)
            self.assertEqual(view(request(ticket(self.admin_user, stream_path(str(uuid.uuid4())))), operation_id=op_id).status_code, 403)
            stream.assert_not_called()
            allowed = ticket(self.admin_user)
            self.assertEqual(view(request(allowed), operation_id=op_id).status_code, 200)
            self.assertEqual(stream.call_args.args[0], stream_channel(op_id))
            self.assertEqual(view(request(allowed), operation_id=op_id).status_code, 403)
            stream.assert_called_once()

    def test_agent_upgrade_history_uses_view_permission_but_submission_requires_manage(self):
        """历史查询只需查看权限，提交升级需要管理权限。"""
        node = self._ready_node()
        path = f"/api/nodes/{node.uuid}/system-maintenance/agent-upgrades"
        payload = {
            "target_version": "2.4.0",
            "source_url": "https://updates.example.test/agent.whl",
            "source_sha256": "a" * 64,
            "requirements_url": "https://updates.example.test/requirements.txt",
            "requirements_sha256": "b" * 64,
            "idempotency_key": "agent-upgrade-view-only-20260716-001",
        }
        self.auth_client()

        with patch(
            "src.apps.node_manager.api.agent_upgrade.is_node_available_for_user",
            side_effect=lambda _user, _node, *, permission_code: permission_code
            == PERM_VIEW_NODE_SYSTEM_MAINTENANCE,
        ) as availability:
            listed = self.client.get(path)
            denied = self.client.post(path, data=json.dumps(payload), content_type="application/json")

        self.assertEqual(listed.status_code, 200)
        self.assertEqual(denied.status_code, 403)
        requested_codes = [call.kwargs["permission_code"] for call in availability.call_args_list]
        self.assertEqual(
            requested_codes,
            [PERM_VIEW_NODE_SYSTEM_MAINTENANCE, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE],
            "历史查询必须只要求查看权限，提交升级必须要求管理权限",
        )

    def test_regular_user_cannot_read_package_inventory_history_or_snapshot_detail(self):
        """普通用户无法读取包清单历史与快照详情。"""
        node = self._ready_node()
        snapshot = NodePackageSnapshot.objects.create(
            node=node,
            request_id=uuid.uuid4(),
            platform="linux",
            package_manager="apt-get",
            content_sha256="a" * 64,
            packages=[],
        )
        self.auth_client(self.regular_token)

        history = self.client.get(f"/api/nodes/{node.uuid}/inventory/packages/history")
        detail = self.client.get(f"/api/nodes/{node.uuid}/inventory/packages/history/{snapshot.snapshot_id}")

        self.assertEqual(history.status_code, 403)
        self.assertEqual(detail.status_code, 403)
        self.assertEqual(history.json()["code"], "PERMISSION_DENIED")
        self.assertEqual(detail.json()["code"], "PERMISSION_DENIED")

    def test_regular_user_cannot_view_or_mutate_maintenance_protection_rules(self):
        """普通用户无法查看或修改维护保护规则。"""
        node = self._ready_node()
        self.auth_client(self.regular_token)
        payload = {
            "scope": "node", "resource_type": "image",
            "selector": {"resource_ids": ["sha256:protected"]}, "enabled": True,
        }

        listed = self.client.get(f"/api/nodes/{node.uuid}/maintenance-protection-rules")
        created = self.client.post(f"/api/nodes/{node.uuid}/maintenance-protection-rules", data=json.dumps(payload), content_type="application/json")

        self.assertEqual(listed.status_code, 403)
        self.assertEqual(created.status_code, 403)

    def test_node_maintenance_manager_cannot_mutate_global_protection_rules(self):
        """节点维护权限不能扩大为影响其他节点的全局保护策略权限。"""
        from src.apps.node_manager.models import MaintenanceProtectionRule

        node = self._ready_node()
        global_rule = MaintenanceProtectionRule.objects.create(
            scope="global", resource_type="image", selector={"resource_ids": ["sha256:protected"]}, enabled=True,
        )
        node_payload = {
            "scope": "node", "resource_type": "image",
            "selector": {"resource_ids": ["sha256:node-only"]}, "enabled": True,
        }
        global_payload = {**node_payload, "scope": "global"}
        self.auth_client()

        def permission_for_node_maintenance(_user, permission):
            """仅授予 manageNodeSystemMaintenance 权限。"""
            return permission == "manageNodeSystemMaintenance"

        with patch(
            "src.apps.node_manager.api.maintenance_protection_rules.authz.check_user_permission",
            side_effect=permission_for_node_maintenance,
        ):
            node_created = self.client.post(
                f"/api/nodes/{node.uuid}/maintenance-protection-rules",
                data=json.dumps(node_payload), content_type="application/json",
            )
            global_created = self.client.post(
                f"/api/nodes/{node.uuid}/maintenance-protection-rules",
                data=json.dumps(global_payload), content_type="application/json",
            )
            global_updated = self.client.put(
                f"/api/nodes/{node.uuid}/maintenance-protection-rules/{global_rule.pk}",
                data=json.dumps(global_payload), content_type="application/json",
            )
            global_deleted = self.client.delete(
                f"/api/nodes/{node.uuid}/maintenance-protection-rules/{global_rule.pk}",
                data=json.dumps({}), content_type="application/json",
            )

        self.assertEqual(node_created.status_code, 201)
        self.assertEqual(global_created.status_code, 403)
        self.assertEqual(global_updated.status_code, 403)
        self.assertEqual(global_deleted.status_code, 403)
        self.assertTrue(MaintenanceProtectionRule.objects.filter(pk=global_rule.pk).exists())
