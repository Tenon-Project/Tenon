import json

import pytest

from src.apps.node_manager.models import Node_BaseInfo, NodeSystemOperation
from src.tests.base import BaseTestCase


@pytest.mark.security
class NodeSystemOperationSecurityTests(BaseTestCase):
    def test_unknown_system_operation_fields_are_rejected_before_dispatch(self):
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
        node = self.create_node(name="security-system-operation-auth-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-operations",
            data=json.dumps({"operation": "shutdown", "idempotency_key": "security-shutdown-20260715"}),
            content_type="application/json",
        )

        self.assertIn(response.status_code, (401, 403))
        self.assertFalse(NodeSystemOperation.objects.filter(node=node).exists())
