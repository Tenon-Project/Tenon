"""Protocol-contract parity for the SingleNodeCommandPort actions.

Asserts the three new actions are declared identically across:
- panel runtime registry (apps.node_manager.protocol)
- panel canonical contract (protocol-contract/actions.json)
- AsyncBaseConsumer / signUtil signature policy (must be 'critical')
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.apps.node_manager.protocol import (
    NODE_EXEC_SHELL_SINGLE,
    PANEL_EXEC_SHELL_SINGLE_COMPLETED,
    PANEL_EXEC_SHELL_SINGLE_OUTPUT,
    export_action_specs,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACT_PATH = REPO_ROOT / "src" / "protocol-contract" / "actions.json"


def _load_contract() -> dict[str, dict]:
    payload = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    return {row["action"]: row for row in payload["actions"]}


def _load_runtime() -> dict[str, dict]:
    return {row["action"]: row for row in export_action_specs()}


@pytest.mark.parametrize("action,direction,critical", [
    (NODE_EXEC_SHELL_SINGLE,             "panel_to_node", True),
    (PANEL_EXEC_SHELL_SINGLE_OUTPUT,     "node_to_panel", True),
    (PANEL_EXEC_SHELL_SINGLE_COMPLETED,  "node_to_panel", True),
])
def test_contract_declares_single_node_action(action, direction, critical):
    contract = _load_contract()
    assert action in contract, f"protocol-contract/actions.json 缺少 {action}"
    row = contract[action]
    assert row["direction"] == direction
    assert bool(row["critical"]) is critical


@pytest.mark.parametrize("action", [
    NODE_EXEC_SHELL_SINGLE,
    PANEL_EXEC_SHELL_SINGLE_OUTPUT,
    PANEL_EXEC_SHELL_SINGLE_COMPLETED,
])
def test_runtime_registry_matches_contract(action):
    contract = _load_contract()
    runtime = _load_runtime()
    assert action in runtime, f"runtime registry 缺少 {action}"
    assert action in contract, f"contract 缺少 {action}"
    r = runtime[action]
    c = contract[action]
    assert r["direction"] == c["direction"], f"{action} direction 漂移: runtime={r['direction']} contract={c['direction']}"
    assert bool(r["critical"]) == bool(c["critical"]), f"{action} critical 漂移"


def test_contract_protocol_version_bumped():
    payload = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    assert payload["protocol_version"] >= 2, "添加 P0-4 actions 后必须 bump protocol_version 至 ≥2"


def test_panel_response_handlers_registered_in_node_client():
    from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS

    assert PANEL_EXEC_SHELL_SINGLE_OUTPUT in WEBSOCKET_ACTIONS, "node_client 必须注册输出 chunk 处理器"
    assert PANEL_EXEC_SHELL_SINGLE_COMPLETED in WEBSOCKET_ACTIONS, "node_client 必须注册终结处理器"


def test_panel_runtime_handler_names_resolve():
    from src.apps.node_manager.node_client import commands

    assert callable(commands.exec_shell_single_output)
    assert callable(commands.exec_shell_single_completed)
