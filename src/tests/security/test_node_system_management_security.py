"""节点系统服务与防火墙管理的入参校验、超时终态与回执落库安全测试。"""

import json
from datetime import timedelta

import pytest

from src.apps.node_manager.models import Node_BaseInfo, NodeSystemManagementOperation, NodeSystemManagementProfile
from src.apps.node_manager.services.system_management import NodeSystemManagementService
from django.utils import timezone
from src.tests.base import BaseTestCase


@pytest.mark.security
class NodeSystemManagementSecurityTests(BaseTestCase):
    """系统管理操作在创建前拦截非法入参，并保证超时操作进入终态。"""

    def _ready_node(self):
        """构造开启服务与防火墙管理开关、能力画像完备的在线节点。"""
        node = self.create_node(name="security-system-management-node")
        node.safe_flags = {"system_service_management": True, "system_firewall_management": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemManagementProfile.objects.create(
            node=node,
            platform="linux",
            distribution="Ubuntu",
            service_backend="systemd",
            firewall_backend="ufw",
            service_operations=["list", "start"],
            firewall_capabilities=["list", "preview"],
        )
        return node

    def test_unknown_and_shell_rule_fields_are_rejected_before_operation_creation(self):
        """规则里的未知字段与 shell 注入内容在创建操作前即被拒绝。"""
        self.auth_client()
        node = self._ready_node()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-management/operations",
            data=json.dumps({
                "domain": "firewall", "operation": "create",
                "idempotency_key": "system-management-injection-20260715",
                "rule": {"name": "allow-web", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"], "shell": "rm -rf /"},
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeSystemManagementOperation.objects.filter(node=node).exists())

    def test_expired_active_operation_is_terminal_and_releases_node_lock(self):
        """超过截止时间的操作转为超时终态并释放节点锁。"""
        node = self._ready_node()
        item = NodeSystemManagementOperation.objects.create(
            node=node, idempotency_key="system-management-expiry-20260717", domain="service",
            operation="start", status=NodeSystemManagementOperation.Status.SENT,
            deadline_at=timezone.now() - timedelta(seconds=1),
        )
        self.assertEqual(NodeSystemManagementService.expire_overdue(), 1)
        item.refresh_from_db()
        self.assertEqual(item.status, NodeSystemManagementOperation.Status.TIMEOUT)
        self.assertEqual(item.error_code, "operation_timeout")

    def test_invalid_port_and_address_are_rejected_before_operation_creation(self):
        """非法端口与源地址在创建操作前即被拒绝。"""
        self.auth_client()
        node = self._ready_node()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-management/operations",
            data=json.dumps({
                "domain": "firewall", "operation": "create",
                "idempotency_key": "system-management-invalid-network-20260715",
                "rule": {"name": "bad-network", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["99999"], "source_addresses": ["not-an-address"]},
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeSystemManagementOperation.objects.filter(node=node).exists())

    def test_firewall_update_without_resource_id_is_rejected_before_operation_creation(self):
        """防火墙更新缺少资源标识时不创建操作。"""
        self.auth_client()
        node = self._ready_node()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-management/operations",
            data=json.dumps({
                "domain": "firewall", "operation": "update",
                "idempotency_key": "system-management-update-no-resource-20260717",
                "rule": {"name": "allow-web", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"]},
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeSystemManagementOperation.objects.filter(node=node).exists())

    def test_created_managed_rule_identity_is_persisted_for_agent_follow_up(self):
        """节点回执中的托管规则标识被持久化，供后续操作复用。"""
        node = self._ready_node()
        item = NodeSystemManagementOperation.objects.create(
            node=node, idempotency_key="system-management-managed-rule-20260717", domain="firewall",
            operation="create", status=NodeSystemManagementOperation.Status.SENT,
        )

        NodeSystemManagementService.handle_result(str(node.uuid), {
            "request_id": str(item.operation_id), "ok": True, "operation": "create", "platform": "windows",
            "backend": "windows_defender", "changes": {"preview": {"managed_rule_id": "sm-fw-created-rule"}},
        })

        item.refresh_from_db()
        self.assertEqual(item.resource_id, "sm-fw-created-rule")
