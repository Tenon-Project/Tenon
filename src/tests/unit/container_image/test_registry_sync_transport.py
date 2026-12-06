from unittest.mock import patch

from src.apps.container_image.api import registry_account_manager
from src.apps.core.contracts.node_commands import NodeCommandResult


def test_registry_sync_sends_direct_data_with_a_unique_request_id():
    sent_messages = []

    def record_sent_message(message):
        sent_messages.append(message)
        return NodeCommandResult(request_id=message.request_id, status="sent")

    with (
        patch.object(registry_account_manager, "get_node_by_uuid", return_value=object()),
        patch.object(
            registry_account_manager,
            "_build_registry_sync_payload",
            return_value=[{"registry_url": "registry.example.com"}],
        ),
        patch.object(
            registry_account_manager.default_node_command_bus,
            "send_channel_message_sync",
            side_effect=record_sent_message,
        ),
    ):
        assert registry_account_manager.sync_registry_accounts_to_node("node-1")
        assert registry_account_manager.sync_registry_accounts_to_node("node-1")

    first, second = sent_messages
    assert first.event_type == "docker_action"
    assert first.payload_key == "data"
    assert first.payload["accounts"] == [{"registry_url": "registry.example.com"}]
    assert first.payload["request_id"] == first.request_id
    assert first.extra == (("suppress_control_response", True),)
    assert first.request_id != second.request_id


def test_registry_sync_reports_backpressure_rejection():
    with (
        patch.object(registry_account_manager, "get_node_by_uuid", return_value=object()),
        patch.object(registry_account_manager, "_build_registry_sync_payload", return_value=[]),
        patch.object(
            registry_account_manager.default_node_command_bus,
            "send_channel_message_sync",
            return_value=NodeCommandResult(
                request_id="registry-sync-node-1",
                status="failed",
                message="NODE_BACKPRESSURE_LIMIT_EXCEEDED",
            ),
        ),
    ):
        assert not registry_account_manager.sync_registry_accounts_to_node("node-1")
