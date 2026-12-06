"""Protocol-contract parity for PerProcessGpuTelemetryPort actions.

Asserts all 4 actions are declared identically across:
- panel runtime registry (apps.node_manager.protocol)
- canonical contract (protocol-contract/actions.json) at version >= 4
- panel handler registration (node_client.registry.WEBSOCKET_ACTIONS)
- json schemas exist with additionalProperties: false
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.apps.node_manager.protocol import (
    NODE_PER_PROC_GPU_CONFIGURE,
    NODE_PER_PROC_GPU_DISABLE,
    NODE_PER_PROC_GPU_ENABLE,
    PANEL_PER_PROC_GPU_BATCH,
    export_action_specs,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACT_PATH = REPO_ROOT / "src" / "protocol-contract" / "actions.json"
SCHEMA_DIR = REPO_ROOT / "src" / "protocol-contract" / "schemas"


def _load_contract():
    payload = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    return payload, {row["action"]: row for row in payload["actions"]}


def _load_runtime():
    return {row["action"]: row for row in export_action_specs()}


def test_contract_protocol_version_at_least_4():
    payload, _ = _load_contract()
    assert payload["protocol_version"] >= 4


@pytest.mark.parametrize("action,direction", [
    (NODE_PER_PROC_GPU_ENABLE, "panel_to_node"),
    (NODE_PER_PROC_GPU_DISABLE, "panel_to_node"),
    (NODE_PER_PROC_GPU_CONFIGURE, "panel_to_node"),
    (PANEL_PER_PROC_GPU_BATCH, "node_to_panel"),
])
def test_contract_declares_action_as_signed(action, direction):
    _, contract = _load_contract()
    assert action in contract, f"{action} missing from protocol-contract/actions.json"
    row = contract[action]
    assert row["direction"] == direction
    assert bool(row["critical"]) is True, f"{action} must be critical (SIGNED)"


@pytest.mark.parametrize("action", [
    NODE_PER_PROC_GPU_ENABLE,
    NODE_PER_PROC_GPU_DISABLE,
    NODE_PER_PROC_GPU_CONFIGURE,
    PANEL_PER_PROC_GPU_BATCH,
])
def test_runtime_registry_matches_contract(action):
    _, contract = _load_contract()
    runtime = _load_runtime()
    assert action in runtime
    assert action in contract
    assert runtime[action]["direction"] == contract[action]["direction"]
    assert bool(runtime[action]["critical"]) is bool(contract[action]["critical"])


def test_panel_ingest_handler_registered():
    from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS
    assert PANEL_PER_PROC_GPU_BATCH in WEBSOCKET_ACTIONS


@pytest.mark.parametrize("schema_file,required", [
    ("per_proc_gpu_enable.json", {"node_uuid", "sample_interval_seconds", "batch_seconds", "max_samples_per_batch"}),
    ("per_proc_gpu_disable.json", {"node_uuid"}),
    ("per_proc_gpu_configure.json", {"node_uuid", "enabled", "sample_interval_seconds", "batch_seconds", "max_samples_per_batch"}),
    ("per_proc_gpu_batch.json", {"samples"}),
])
def test_schema_exists_and_forbids_additional_properties(schema_file, required):
    schema_path = SCHEMA_DIR / schema_file
    assert schema_path.exists(), f"{schema_file} missing"
    payload = json.loads(schema_path.read_text(encoding="utf-8"))
    assert payload.get("additionalProperties") is False
    assert required.issubset(set(payload.get("required") or []))


def test_batch_sample_requires_process_start_time_ns():
    """Critical PID-reuse defence: per-sample required field."""
    payload = json.loads((SCHEMA_DIR / "per_proc_gpu_batch.json").read_text(encoding="utf-8"))
    sample_schema = payload["properties"]["samples"]["items"]
    assert sample_schema.get("additionalProperties") is False
    assert "process_start_time_ns" in (sample_schema.get("required") or [])


def test_panel_supports_protocol_version_4():
    from src.apps.node_manager.protocol import SUPPORTED_PROTOCOL_VERSIONS
    assert 4 in SUPPORTED_PROTOCOL_VERSIONS
