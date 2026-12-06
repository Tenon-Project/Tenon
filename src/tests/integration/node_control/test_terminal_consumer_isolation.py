from __future__ import annotations

import asyncio
import hashlib
import uuid

from channels.layers import get_channel_layer
from channels.routing import URLRouter
from channels.testing import WebsocketCommunicator
from django.test import TransactionTestCase, override_settings
from django.urls import path

from src.apps.node_manager.control.terminal_consumer import terminal_control
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User
from src.util.cache_keys import CHANNEL_NODE_CONTROL


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class TerminalConsumerIsolationIntegrationTests(TransactionTestCase):
    reset_sequences = True

    def setUp(self):
        admin_group = PermissionGroup.objects.create(
            key="super_admin",
            name="超级管理员(super_admin)",
            disable=False,
            builtin=True,
            weight=1000,
        )
        GroupPermissionNode.objects.create(
            group=admin_group,
            node="*",
            context_hash="global",
            value=True,
            contexts={},
        )
        self.user = User.objects.create(
            userName="terminal-integration-admin",
            realName="Terminal Integration Admin",
            email="terminal-integration-admin@example.com",
            password=hashlib.md5(b"Admin@123456").hexdigest(),
            passwordSalt="terminal-integration-salt",
            disable=False,
            isNewUser=False,
        )
        UserGroupMembership.objects.create(
            user=self.user, group=admin_group, context_hash="global", contexts={}
        )
        self.node = Node.objects.create(
            uuid=uuid.uuid4(),
            name="terminal-integration-node",
            token_hash="terminal-integration-token-hash",
            token_salt="terminal-integration-token-salt",
            creator=self.user,
        )
        Node_BaseInfo.objects.create(
            node=self.node,
            online=True,
            hostname="terminal-integration-node",
            system="Linux",
        )

    def _application(self, consumer_class):
        router = URLRouter([
            path("ws/node/terminal/<str:node_uuid>/", consumer_class.as_asgi()),
        ])

        async def authenticated_application(scope, receive, send):
            authenticated_scope = dict(scope)
            authenticated_scope["user_id"] = self.user.id
            await router(authenticated_scope, receive, send)

        return authenticated_application

    def test_control_group_telemetry_does_not_kill_terminal_and_terminal_event_still_arrives(self):
        class RecordingTerminalControl(terminal_control):
            connected_channel: str | None = None

            async def connect(self):
                await super().connect()
                type(self).connected_channel = self.channel_name

        async def scenario():
            communicator = WebsocketCommunicator(
                self._application(RecordingTerminalControl),
                f"/ws/node/terminal/{self.node.uuid}/",
            )
            connected, _ = await communicator.connect(timeout=3)
            self.assertTrue(connected)
            signing_session = await communicator.receive_json_from(timeout=3)
            self.assertEqual(signing_session["action"], "security:signing_session")

            channel_name = RecordingTerminalControl.connected_channel
            self.assertIsNotNone(channel_name)
            channel_layer = get_channel_layer()
            control_group = f"{CHANNEL_NODE_CONTROL}_{self.node.uuid}"
            self.assertNotIn(channel_name, channel_layer.groups.get(control_group, {}))

            await channel_layer.group_send(
                control_group,
                {
                    "type": "update_node_usage_data",
                    "usage_data": {"cpu": {"usage": 47.5}},
                },
            )
            self.assertTrue(await communicator.receive_nothing(timeout=0.1))

            await channel_layer.send(
                channel_name,
                {"type": "terminal_output", "output": "terminal-still-alive"},
            )
            terminal_output = await communicator.receive_json_from(timeout=3)
            self.assertEqual(terminal_output, {
                "action": "terminal:output",
                "data": "terminal-still-alive",
            })
            await communicator.disconnect(timeout=3)

        asyncio.run(scenario())
