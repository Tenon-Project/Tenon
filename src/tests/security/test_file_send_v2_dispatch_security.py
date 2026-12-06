from unittest.mock import AsyncMock, patch

import pytest

from src.apps.core.contracts.node_commands import NodeCommandResult
from src.apps.group.file_send.models import (
    DistributionNodeProgress,
    DistributionTaskV2,
    FileBundle,
)
from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
from src.apps.group.file_send.services.bundle_manifest import PreparedBundleManifest
from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.node_client.runtime import send_message
from src.apps.node_manager.protocol import (
    Direction,
    FILE_DEPLOY_BUNDLE,
    SecurityLevel,
    get_action,
)
from src.tests.base import BaseTestCase


@pytest.mark.security
class FileSendV2DispatchSecurityTests(BaseTestCase):
    def test_dispatch_uses_the_registered_signed_protocol_action(self):
        """V2 分发不得绕过唯一的签名协议 action。"""
        group = self.create_group("secure-file-dispatch-group")
        node = self.create_node("secure-file-dispatch-node")
        node.capabilities = [FILE_DEPLOY_BUNDLE]
        node.save(update_fields=["capabilities"])
        Node_BaseInfo.objects.create(node=node, online=True)
        bundle = FileBundle.objects.create(
            name="secure-file-dispatch-bundle",
            creator=self.admin_user,
        )
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory="/tmp/deploy/secure-file-dispatch",
            creator=self.admin_user,
        )
        DistributionNodeProgress.objects.create(task=task, node=node)

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
            return_value=PreparedBundleManifest(
                manifest_url="https://objects.example.test/security-manifest.json",
                manifest_hash="c" * 64,
                object_name="file-distribution/v2/manifests/security.json",
            ),
        ), patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_node_command_bus.send_channel_message_sync",
            return_value=NodeCommandResult(request_id="", status="sent"),
        ) as dispatch:
            FileSendServiceV2.dispatch_task(
                str(task.uuid),
                task.dispatch_generation,
            )

        message = dispatch.call_args.args[0]
        action_spec = get_action(message.action)
        self.assertEqual(message.action, FILE_DEPLOY_BUNDLE)
        self.assertEqual(
            set(message.payload),
            {
                "task_uuid",
                "bundle_type",
                "manifest_url",
                "manifest_hash",
                "target_dir",
                "backup",
                "rollback_on_fail",
            },
        )
        self.assertTrue(message.payload["manifest_url"].startswith("https://"))
        self.assertIsNotNone(action_spec)
        self.assertEqual(action_spec.direction, Direction.SERVER_TO_NODE)
        self.assertEqual(action_spec.security, SecurityLevel.SIGNED)


@pytest.mark.asyncio
async def test_v2_inline_channel_event_reaches_signed_node_sender_with_exact_payload():
    """Channels 的 dict event 必须能穿过薄 consumer，不能在属性访问处静默丢失。"""

    class Consumer:
        send_action = AsyncMock()

    consumer = Consumer()
    payload = {
        "task_uuid": "00000000-0000-0000-0000-000000000001",
        "bundle_type": "file",
        "manifest_url": "https://objects.example.test/manifest.json",
        "manifest_hash": "a" * 64,
        "target_dir": "/tmp/deploy/app",
        "backup": True,
        "rollback_on_fail": False,
    }
    await send_message(
        consumer,
        {
            "type": "send.message",
            "action": FILE_DEPLOY_BUNDLE,
            "payload_key": "inline",
            **payload,
        },
    )

    consumer.send_action.assert_awaited_once_with(FILE_DEPLOY_BUNDLE, payload)
