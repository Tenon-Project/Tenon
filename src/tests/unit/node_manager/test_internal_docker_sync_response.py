from unittest.mock import AsyncMock, patch

import pytest

from src.apps.node_manager.services import docker_bridge
from src.apps.node_manager.services.docker_bridge import DockerBridge


@pytest.mark.asyncio
async def test_internal_docker_request_response_is_not_broadcast_to_node_control_group():
    bridge = DockerBridge(consumer=None, node_uuid="node-1")
    bridge.register_request(
        "registry-sync-1",
        sender_channel=None,
        suppress_control_response=True,
    )

    with patch.object(docker_bridge, "default_node_command_bus") as command_bus:
        command_bus.send_channel_event = AsyncMock()
        command_bus.send_control_message = AsyncMock()
        await bridge.handle_result({"request_id": "registry-sync-1", "ok": False, "error": "write failed"})

    command_bus.send_channel_event.assert_not_awaited()
    command_bus.send_control_message.assert_not_awaited()
