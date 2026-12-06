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
from src.apps.user_manager.models import User
from src.tests.security.fixtures import make_user_super_admin


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class TerminalConsumerIsolationSecurityTests(TransactionTestCase):
    reset_sequences = True

    def setUp(self):
        self.user = User.objects.create(
            userName="terminal-security-admin",
            realName="Terminal Security Admin",
            email="terminal-security-admin@example.com",
            password=hashlib.md5(b"Admin@123456").hexdigest(),
            passwordSalt="terminal-security-salt",
            disable=False,
            isNewUser=False,
        )
        make_user_super_admin(self.user)
        self.node = Node.objects.create(
            uuid=uuid.uuid4(),
            name="terminal-isolation-node",
            token_hash="terminal-isolation-token-hash",
            token_salt="terminal-isolation-token-salt",
            creator=self.user,
        )
        Node_BaseInfo.objects.create(
            node=self.node,
            online=True,
            hostname="terminal-isolation-node",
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

    def test_unknown_cross_consumer_event_fails_closed(self):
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
            await communicator.receive_json_from(timeout=3)

            await get_channel_layer().send(
                RecordingTerminalControl.connected_channel,
                {"type": "unexpected_control_event", "secret": "must-not-be-forwarded"},
            )
            close_event = await communicator.receive_output(timeout=3)
            self.assertEqual(close_event, {"type": "websocket.close", "code": 3002})
            await communicator.wait(timeout=3)

        asyncio.run(scenario())
