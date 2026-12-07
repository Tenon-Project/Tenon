"""Proto 契约三端（Proto / Go Gateway / Panel / Node）一致性回归测试。"""
from __future__ import annotations

from pathlib import Path

from scripts.check_proto_contract import (
    DEFAULT_DESCRIPTOR,
    DEFAULT_GO_POLICY,
    _check_go_policy,
    _resolve_node_repo,
    run_check,
)
from scripts.gen_proto_artifacts import extract_method_policies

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


def test_go_policy_gate_rejects_security_metadata_drift(tmp_path: Path) -> None:
    policies = {item.full_method: item for item in extract_method_policies(DEFAULT_DESCRIPTOR)}
    go_text = DEFAULT_GO_POLICY.read_text(encoding="utf-8")
    changed_go_text = go_text.replace("Critical:         true,", "Critical:         false,", 1)
    assert changed_go_text != go_text

    go_policy_path = tmp_path / "method_policy.gen.go"
    go_policy_path.write_text(changed_go_text, encoding="utf-8")

    errors = _check_go_policy(go_policy_path, policies)

    assert any("go policy mismatch" in error and ".Critical" in error for error in errors)
