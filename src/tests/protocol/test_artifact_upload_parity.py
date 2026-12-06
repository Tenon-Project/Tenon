"""Protocol-contract parity for the NodeArtifactUploadPort actions.

Asserts both new actions are declared identically across:
- panel runtime registry (apps.node_manager.protocol)
- canonical contract (protocol-contract/actions.json)
- panel handler registration (node_client.registry.WEBSOCKET_ACTIONS)
- panel signUtil signature policy (must be 'critical')
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.apps.node_manager.protocol import (
    NODE_ARTIFACT_UPLOAD,
    PANEL_ARTIFACT_UPLOAD_RESULT,
    export_action_specs,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACT_PATH = REPO_ROOT / "src" / "protocol-contract" / "actions.json"


def _load_contract():
    payload = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    return payload, {row["action"]: row for row in payload["actions"]}


def _load_runtime():
    return {row["action"]: row for row in export_action_specs()}


@pytest.mark.parametrize("action,direction,critical", [
    (NODE_ARTIFACT_UPLOAD, "panel_to_node", True),
    (PANEL_ARTIFACT_UPLOAD_RESULT, "node_to_panel", True),
])
def test_contract_declares_artifact_action(action, direction, critical):
    _, contract = _load_contract()
    assert action in contract, f"protocol-contract/actions.json missing {action}"
    row = contract[action]
    assert row["direction"] == direction
    assert bool(row["critical"]) is critical


@pytest.mark.parametrize("action", [NODE_ARTIFACT_UPLOAD, PANEL_ARTIFACT_UPLOAD_RESULT])
def test_runtime_registry_matches_contract(action):
    _, contract = _load_contract()
    runtime = _load_runtime()
    assert action in runtime, f"runtime registry missing {action}"
    assert action in contract, f"contract missing {action}"
    assert runtime[action]["direction"] == contract[action]["direction"]
    assert bool(runtime[action]["critical"]) == bool(contract[action]["critical"])


def test_contract_protocol_version_bumped_to_3():
    payload, _ = _load_contract()
    assert payload["protocol_version"] >= 3, (
        "protocol_version must be >= 3 after P0-5 NodeArtifactUploadPort actions are added"
    )


def test_panel_response_handler_registered():
    from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS
    assert PANEL_ARTIFACT_UPLOAD_RESULT in WEBSOCKET_ACTIONS


def test_panel_runtime_handler_resolves():
    from src.apps.node_manager.node_client import commands
    assert callable(commands.artifact_upload_result)


def test_panel_supports_protocol_version_3():
    from src.apps.node_manager.protocol import SUPPORTED_PROTOCOL_VERSIONS
    assert 3 in SUPPORTED_PROTOCOL_VERSIONS


def test_request_schema_file_exists_and_forbids_additional_properties():
    schema_path = REPO_ROOT / "src" / "protocol-contract" / "schemas" / "artifact_upload_request.json"
    assert schema_path.exists()
    payload = json.loads(schema_path.read_text(encoding="utf-8"))
    assert payload.get("additionalProperties") is False
    required = set(payload.get("required") or [])
    assert {"request_id", "local_path", "presigned_url", "max_size_bytes", "checksum_algo"}.issubset(required)


def test_result_schema_file_exists_and_forbids_additional_properties():
    schema_path = REPO_ROOT / "src" / "protocol-contract" / "schemas" / "artifact_upload_result.json"
    assert schema_path.exists()
    payload = json.loads(schema_path.read_text(encoding="utf-8"))
    assert payload.get("additionalProperties") is False
    required = set(payload.get("required") or [])
    assert {"request_id", "status"}.issubset(required)
