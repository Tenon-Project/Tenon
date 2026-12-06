"""Master three-way parity test for the node protocol action registry.

RUN IN CI: this test is MANDATORY pre-merge for any change to:
  * apps/node_manager/protocol/__init__.py        (panel runtime registry)
  * node/node_agent/protocol/actions.py           (node runtime registry)
  * protocol-contract/actions.json                (canonical contract)

The existing per-port parity tests in this directory provide fast feedback for
each individual port; THIS test is the broader safety net that detects:

  1. Actions present in only one or two of the three registries
  2. Direction divergence between any two sides
  3. Critical / SIGNED status divergence between any two sides
  4. per-action protocol_version drift between any two sides
  5. protocol_version drift between contract and node handshake

It is intentionally implementation-light: a single helper builds a unified view
and every test exercises that view through its public surface. When this test
fails it always points at one of the four real causes above — never at test
infrastructure.

The node-side registry lives in the companion repo `Tenon-Node`, checked
out as this repo's `node/` git submodule. Path resolution order:
  1. Env var ``TENON_NODE_REPO``
  2. The in-repo ``node/`` submodule

If the submodule is not initialised, every test is skipped with a clear reason so
that CI on environments without the companion repo stays informative instead of red.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACT_PATH = REPO_ROOT / "src" / "protocol-contract" / "actions.json"

# Make `scripts/` importable for the shared loaders.
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from check_action_registry_parity import (  # noqa: E402  (path setup required)
    _parse_handshake_version,
    _resolve_node_repo,
    compute_report,
    load_contract,
    load_node_actions,
    load_panel_actions,
)


def _node_repo_or_skip() -> Path:
    try:
        return _resolve_node_repo(None)
    except FileNotFoundError as exc:
        pytest.skip(f"Tenon-Node companion repo not reachable: {exc}")


@pytest.fixture(scope="module")
def parity():
    """Single source of truth used by every parity assertion in this module."""
    node_repo = _node_repo_or_skip()
    panel = load_panel_actions()
    node = load_node_actions(node_repo)
    contract, contract_version = load_contract(CONTRACT_PATH)
    handshake_version = _parse_handshake_version(node_repo)
    report = compute_report(panel, node, contract, contract_version, handshake_version)
    return {
        "panel": panel,
        "node": node,
        "contract": contract,
        "contract_version": contract_version,
        "handshake_version": handshake_version,
        "report": report,
    }


def test_all_actions_present_on_all_three_sides(parity):
    report = parity["report"]
    diagnostic = {
        "missing_on_panel": report.missing_on_panel,
        "missing_on_node": report.missing_on_node,
        "missing_on_contract": report.missing_on_contract,
    }
    assert (
        not report.missing_on_panel
        and not report.missing_on_node
        and not report.missing_on_contract
    ), f"three-way drift detected: {diagnostic}"


def test_unknown_actions_not_in_contract(parity):
    """Catch new panel/node actions added without updating the canonical contract."""
    report = parity["report"]
    assert report.missing_on_contract == [], (
        "These actions exist on panel/node but are missing from "
        f"protocol-contract/actions.json: {report.missing_on_contract}"
    )


def test_orphaned_contract_entries(parity):
    """Catch contract bloat: entries present in contract but neither registry."""
    contract = set(parity["contract"])
    panel = set(parity["panel"])
    node = set(parity["node"])
    orphans = sorted(contract - panel - node)
    assert orphans == [], f"orphaned contract entries (no runtime implementation): {orphans}"


def test_direction_matches_three_way(parity):
    mismatches = parity["report"].direction_mismatch
    assert mismatches == [], f"direction drift: {mismatches}"


def test_critical_flag_matches(parity):
    """Panel SIGNED ↔ contract critical ↔ node critical must agree."""
    mismatches = parity["report"].critical_mismatch
    assert mismatches == [], f"critical drift: {mismatches}"


def test_action_protocol_version_matches_three_way(parity):
    mismatches = parity["report"].action_protocol_mismatch
    assert mismatches == [], f"action protocol_version drift: {mismatches}"


def test_node_critical_flag_matches_contract(parity):
    """Targeted check: node SecurityLevel.SIGNED → contract critical=True (and vice versa)."""
    node = parity["node"]
    contract = parity["contract"]
    mismatches = [
        {"action": action, "node": node[action].critical, "contract": contract[action].critical}
        for action in sorted(set(node) & set(contract))
        if node[action].critical != contract[action].critical
    ]
    assert mismatches == [], f"node↔contract critical drift: {mismatches}"


def test_protocol_version_consistent(parity):
    """Contract protocol_version must match the version the node sends in its handshake."""
    contract_version = parity["contract_version"]
    handshake_version = parity["handshake_version"]
    assert handshake_version is not None, (
        "Could not locate `protocol_version` literal in node websocket_client.py; "
        "update the handshake parser or restore the integer literal."
    )
    assert contract_version == handshake_version, (
        f"protocol_version drift: contract={contract_version} handshake={handshake_version}"
    )


def test_protocol_version_at_least_p09_baseline(parity):
    """After the accumulated protocol extensions the protocol_version must be ≥ 9."""
    assert parity["contract_version"] >= 9


# 各阶段动作的回归覆盖，确保已发布的动作不会丢失

P04_ACTIONS = (
    "node:exec_shell_single",
    "panel:exec_shell_single_output",
    "panel:exec_shell_single_completed",
)
P05_ACTIONS = (
    "node:artifact_upload",
    "panel:artifact_upload_result",
)
P08_ACTIONS = (
    "node:per_proc_gpu_enable",
    "node:per_proc_gpu_disable",
    "node:per_proc_gpu_configure",
    "panel:per_proc_gpu_batch",
    "node:upload_mig_inventory",
)
COMMAND_STREAM_ACTIONS = (
    "execute:stdout_chunk",
)


@pytest.mark.parametrize("expected", [P04_ACTIONS, P05_ACTIONS, P08_ACTIONS, COMMAND_STREAM_ACTIONS], ids=["P0-4", "P0-5", "P0-8", "command-stream"])
def test_each_wave_actions_present_on_all_sides(parity, expected):
    panel = parity["panel"]
    node = parity["node"]
    contract = parity["contract"]
    missing = {
        "panel": [a for a in expected if a not in panel],
        "node": [a for a in expected if a not in node],
        "contract": [a for a in expected if a not in contract],
    }
    assert all(v == [] for v in missing.values()), f"wave coverage gap: {missing}"


def test_all_p04_actions_present(parity):
    panel = parity["panel"]
    for action in P04_ACTIONS:
        assert action in panel, f"P0-4 action missing from panel registry: {action}"


def test_all_p05_actions_present(parity):
    panel = parity["panel"]
    for action in P05_ACTIONS:
        assert action in panel, f"P0-5 action missing from panel registry: {action}"


def test_all_p08_actions_present(parity):
    panel = parity["panel"]
    for action in P08_ACTIONS:
        assert action in panel, f"P0-8 action missing from panel registry: {action}"


def test_aggregate_report_clean(parity):
    """Bottom-line gate: ParityReport.has_drift() must be False."""
    report = parity["report"]
    assert not report.has_drift(), report.as_dict()


def test_script_helper_path_resolution_uses_env_override(monkeypatch, tmp_path):
    """Operational: ``TENON_NODE_REPO`` must beat the fallback."""
    fake_repo = tmp_path / "fake-node"
    fake_repo.mkdir()
    monkeypatch.setenv("TENON_NODE_REPO", str(fake_repo))
    assert _resolve_node_repo(None) == fake_repo.resolve()


def test_script_helper_default_resolution_is_the_in_repo_node_submodule(monkeypatch):
    """无显式覆盖时必须解析到仓内 ``node/`` 子模块，不得依赖同级检出。"""
    monkeypatch.delenv("TENON_NODE_REPO", raising=False)
    resolved = _resolve_node_repo(None)

    assert resolved == (REPO_ROOT / "node").resolve()
    assert (resolved / "node_agent" / "protocol" / "actions.py").is_file()


def _write_handshake_client(path: Path, *, literal: int | None) -> None:
    """合成一个通道客户端源文件；``literal=None`` 表示引用共享常量。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    if literal is None:
        body = 'HANDSHAKE = {"protocol_version": PROTOCOL_VERSION}\n'
    else:
        body = f'HANDSHAKE = {{"protocol_version": {literal}}}\n'
    path.write_text(body, encoding="utf-8")


def test_handshake_missing_client_file_is_a_conflict(tmp_path):
    """缺一份通道客户端必须报冲突，不能只凭剩下的那份单独通过。

    只校验存在的文件会让"另一条通道仍发旧版本"完全漏检。
    """
    from check_action_registry_parity import _HANDSHAKE_CONFLICT

    transport = tmp_path / "node_agent" / "transport"
    _write_handshake_client(transport / "websocket_client.py", literal=28)

    assert _parse_handshake_version(tmp_path) == _HANDSHAKE_CONFLICT


def test_handshake_unparsable_client_without_shared_constant_is_a_conflict(tmp_path):
    """引用常量但共享文件缺失：同样是未解析，必须报冲突。"""
    from check_action_registry_parity import _HANDSHAKE_CONFLICT

    transport = tmp_path / "node_agent" / "transport"
    _write_handshake_client(transport / "websocket_client.py", literal=None)
    _write_handshake_client(transport / "multi_channel_client.py", literal=None)

    assert _parse_handshake_version(tmp_path) == _HANDSHAKE_CONFLICT


def test_handshake_both_channels_consistent_returns_version(tmp_path):
    """两份都解析出同一版本时正常返回该版本。"""
    transport = tmp_path / "node_agent" / "transport"
    _write_handshake_client(transport / "websocket_client.py", literal=29)
    _write_handshake_client(transport / "multi_channel_client.py", literal=29)

    assert _parse_handshake_version(tmp_path) == 29


def test_handshake_channel_version_drift_is_a_conflict(tmp_path):
    """两条通道版本不一致必须报冲突。"""
    from check_action_registry_parity import _HANDSHAKE_CONFLICT

    transport = tmp_path / "node_agent" / "transport"
    _write_handshake_client(transport / "websocket_client.py", literal=28)
    _write_handshake_client(transport / "multi_channel_client.py", literal=29)

    assert _parse_handshake_version(tmp_path) == _HANDSHAKE_CONFLICT
