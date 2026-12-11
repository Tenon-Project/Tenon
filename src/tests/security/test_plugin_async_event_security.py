from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

from src.apps.node_manager.workers.gateway_async_handlers import dispatch_async_node_event


class TestPluginAsyncEventSecurity:
    def test_plugin_node_event_rejects_invalid_and_cross_node_payloads(self) -> None:
        with patch(
            "src.apps.plugin.core.manager.plugin_manager.handle_plugin_action",
            new=AsyncMock(return_value={"ok": True}),
        ) as handler:
            assert dispatch_async_node_event("node-1", {
                "plugin_node_action": {
                    "action": "plugin:example-runner:state_changed",
                    "payload_json": json.dumps({"job_id": "job-1", "state": "running"}),
                },
            })
            handler.assert_awaited_once()

            invalid_payloads = (
                {"action": "plugin:example-runner:output", "payload_json": "[]"},
                {"action": "plugin:example-runner:output", "payload_json": "{"},
                {
                    "action": "plugin:example-runner:output",
                    "payload_json": json.dumps({"node_uuid": "node-2"}),
                },
                {
                    "action": "plugin:example-runner:output",
                    "payload_json": json.dumps({"output": "x" * (1024 * 1024)}),
                },
                {"action": "plugin:example-runner:" + "x" * 201, "payload_json": "{}"},
            )
            for payload in invalid_payloads:
                assert dispatch_async_node_event("node-1", {"plugin_node_action": payload})

        handler.assert_awaited_once()
