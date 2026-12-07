"""Proto 契约三端（Proto / Go Gateway / Panel / Node）一致性回归测试。"""
from __future__ import annotations

from pathlib import Path

from scripts.check_proto_contract import DEFAULT_DESCRIPTOR, _resolve_node_repo, run_check

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_proto_contract_three_way_parity_and_legacy_cleanup() -> None:
    assert not (REPO_ROOT / "src" / "protocol-contract").exists(), "legacy protocol-contract must stay deleted"
    assert not (REPO_ROOT / "scripts" / "check_action_registry_parity.py").exists(), (
        "legacy check_action_registry_parity.py must stay deleted"
    )
    report = run_check(
        descriptor=DEFAULT_DESCRIPTOR,
        node_repo=_resolve_node_repo(None),
        contract_only=False,
    )
    assert report["ok"] is True, f"proto contract drift detected: {report}"
    assert report["missing_security"] == []
    assert report["invalid_security"] == []
    assert report["artifact_errors"] == []
