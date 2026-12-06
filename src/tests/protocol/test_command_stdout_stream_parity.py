from __future__ import annotations

import json
import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

from src.apps.node_manager.protocol import EXECUTE_STDOUT_CHUNK, export_action_specs
from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS


CONTRACT_PATH = Path(__file__).resolve().parents[3] / "src" / "protocol-contract" / "actions.json"


def test_stdout_chunk_action_declared_in_contract_and_panel_registry():
    contract = {row["action"]: row for row in json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))["actions"]}
    runtime = {row["action"]: row for row in export_action_specs()}

    assert contract[EXECUTE_STDOUT_CHUNK]["direction"] == "node_to_panel"
    assert contract[EXECUTE_STDOUT_CHUNK]["critical"] is False
    assert runtime[EXECUTE_STDOUT_CHUNK]["direction"] == "node_to_panel"
    assert runtime[EXECUTE_STDOUT_CHUNK]["critical"] is False
    assert EXECUTE_STDOUT_CHUNK in WEBSOCKET_ACTIONS


def test_stdout_chunk_handler_publishes_cache_chunk():
    from src.apps.group.commandExecution.utils.group_command_manager import GroupCommandManager

    saved = {}

    async def fake_check(self, data):
        return True

    async def fake_get(key):
        return saved.get(key)

    async def fake_set(key, value, timeout=0):
        saved[key] = value

    original_check = GroupCommandManager._check
    import src.apps.group.commandExecution.utils.group_command_manager as manager_module
    original_get = manager_module._cache_get
    original_set = manager_module._cache_set
    GroupCommandManager._check = fake_check
    manager_module._cache_get = fake_get
    manager_module._cache_set = fake_set
    try:
        manager = GroupCommandManager("node-1")
        asyncio.run(manager.stdout_chunk({"uuid": "task-1", "line": "hello", "seq": 1}))
    finally:
        GroupCommandManager._check = original_check
        manager_module._cache_get = original_get
        manager_module._cache_set = original_set

    assert saved["sm:command_stream:task-1"][0]["line"] == "hello"
    assert saved["sm:command_stream:task-1"][0]["node_uuid"] == "node-1"


def test_command_bridge_delegates_stdout_chunk_to_manager():
    from src.apps.node_manager.services.command_bridge import CommandBridge

    payload = {"uuid": "task-bridge", "line": "live", "seq": 2}
    bridge = CommandBridge(None, "node-bridge")
    manager = AsyncMock()
    bridge._manager = manager

    asyncio.run(bridge.stdout_chunk(payload))

    manager.stdout_chunk.assert_awaited_once_with(payload)
