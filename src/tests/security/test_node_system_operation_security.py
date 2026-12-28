"""节点系统操作接口的入参校验与认证边界测试。"""

import json

import pytest

from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
from src.tests.base import BaseTestCase


@pytest.mark.security
class NodeSystemOperationSecurityTests(BaseTestCase):
    """系统操作在派发前拦截未知字段，未认证调用不得创建操作。"""

    def test_unknown_system_operation_fields_are_rejected_before_dispatch(self):
        """携带未知 shell 字段的系统操作请求返回 400 且不落库。"""
        self.auth_client()
        node = self.create_node(name="security-system-operation-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-operations",
            data=json.dumps({
                "operation": "reboot",
                "idempotency_key": "security-reboot-20260715",
                "shell": "shutdown -h now",
            }),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeSystemOperation.objects.filter(node=node).exists())

    def test_unauthenticated_caller_cannot_create_system_operation(self):
        """未认证调用创建系统操作被拒且不落库。"""
        node = self.create_node(name="security-system-operation-auth-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-operations",
            data=json.dumps({"operation": "shutdown", "idempotency_key": "security-shutdown-20260715"}),
            content_type="application/json",
        )

        self.assertIn(response.status_code, (401, 403))
        self.assertFalse(NodeSystemOperation.objects.filter(node=node).exists())
