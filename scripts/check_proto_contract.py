#!/usr/bin/env python3
"""Proto 契约一致性与安全策略门禁校验器。

解析 proto/.build/descriptor.pb（FileDescriptorSet）：
1. 验证每个 RPC 方法均显式声明了 (tenon.options.v1.security) 扩展（field 51001）；
2. 验证 permission_code 与 audit_category 非空；
3. 验证生成的三端冻结策略表（Go / Panel / Node）与 descriptor.pb 完全一致；
4. 当 --node-repo 下的 node_agent.rpc.bootstrap 存在时，校验双向 100% 匹配
   （未提供或尚未实现时可通过 --contract-only / 默认探测模式安全运行）。
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.gen_proto_artifacts import ExtractedMethodPolicy, extract_method_policies

DEFAULT_DESCRIPTOR = REPO_ROOT / "proto" / ".build" / "descriptor.pb"
DEFAULT_NODE_REPO = REPO_ROOT / "node"
DEFAULT_GO_POLICY = REPO_ROOT / "gateway" / "internal" / "contract" / "method_policy.gen.go"
DEFAULT_PANEL_POLICY = REPO_ROOT / "src" / "gen" / "tenon_proto" / "method_policy.py"
DEFAULT_NODE_POLICY = REPO_ROOT / "node" / "node_agent" / "gen" / "tenon_proto" / "method_policy.py"


def _resolve_node_repo(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    env_path = os.environ.get("TENON_NODE_REPO")
    if env_path:
        return Path(env_path).resolve()
    return DEFAULT_NODE_REPO.resolve()


def _check_python_policy(policy_path: Path, expected: dict[str, ExtractedMethodPolicy], label: str) -> list[str]:
    if not policy_path.exists():
        return [f"missing generated {label} policy file: {policy_path}"]
    text = policy_path.read_text(encoding="utf-8")
    ns: dict[str, Any] = {}
    exec(compile(text, str(policy_path), "exec"), ns)
    table = ns.get("METHOD_POLICIES")
    if table is None:
        return [f"{label} policy missing METHOD_POLICIES"]
    errors: list[str] = []
    found = set(table.keys())
    exp = set(expected.keys())
    if found != exp:
        missing = sorted(exp - found)
        extra = sorted(found - exp)
        if missing:
            errors.append(f"{label} policy missing methods: {missing}")
        if extra:
            errors.append(f"{label} policy has extra methods: {extra}")
    for full_method in sorted(found & exp):
        got = table[full_method]
        want = expected[full_method]
        for attr in ("critical", "permission_code", "safe_flag", "default_timeout_ms", "audit_category"):
            if getattr(got, attr) != getattr(want, attr):
                errors.append(f"{label} policy mismatch on {full_method}.{attr}: {getattr(got, attr)!r} != {getattr(want, attr)!r}")
    return errors


def _check_go_policy(go_path: Path, expected: dict[str, ExtractedMethodPolicy]) -> list[str]:
    if not go_path.exists():
        return [f"missing generated go policy file: {go_path}"]
    text = go_path.read_text(encoding="utf-8")
    methods_in_go = set(re.findall(r'"(/[a-zA-Z0-9_.]+/[a-zA-Z0-9_]+)":\s*\{', text))
    exp = set(expected.keys())
    errors: list[str] = []
    if methods_in_go != exp:
        missing = sorted(exp - methods_in_go)
        extra = sorted(methods_in_go - exp)
        if missing:
            errors.append(f"go policy missing methods: {missing}")
        if extra:
            errors.append(f"go policy has extra methods: {extra}")
    return errors


def _load_node_bootstrap_methods(node_repo: Path) -> tuple[bool, set[str], list[str]]:
    bootstrap_py = node_repo / "node_agent" / "rpc" / "bootstrap.py"
    bootstrap_pkg = node_repo / "node_agent" / "rpc" / "bootstrap" / "__init__.py"
    if not bootstrap_py.exists() and not bootstrap_pkg.exists():
        return False, set(), []

    node_str = str(node_repo)
    if node_str not in sys.path:
        sys.path.insert(0, node_str)
    try:
        mod = importlib.import_module("node_agent.rpc.bootstrap")
    except Exception as exc:
        return True, set(), [f"failed to import node_agent.rpc.bootstrap: {exc}"]

    if hasattr(mod, "get_registered_methods"):
        raw = mod.get_registered_methods()
    elif hasattr(mod, "REGISTERED_METHODS"):
        raw = mod.REGISTERED_METHODS
    elif hasattr(mod, "RPC_METHOD_REGISTRY"):
        raw = mod.RPC_METHOD_REGISTRY
    else:
        return True, set(), [
            "node_agent.rpc.bootstrap exists but exposes none of get_registered_methods/REGISTERED_METHODS/RPC_METHOD_REGISTRY"
        ]

    if isinstance(raw, dict):
        return True, set(raw.keys()), []
    return True, {str(item) for item in raw}, []


def run_check(*, descriptor: Path, node_repo: Path, contract_only: bool) -> dict[str, Any]:
    if not descriptor.exists():
        raise FileNotFoundError(f"descriptor file not found: {descriptor}")

    policies = extract_method_policies(descriptor)
    by_method = {p.full_method: p for p in policies}

    missing_security = [p.full_method for p in policies if not p.has_security]
    invalid_security: list[dict[str, str]] = []
    for p in policies:
        if not p.has_security:
            continue
        if not p.permission_code.strip():
            invalid_security.append({"method": p.full_method, "reason": "empty permission_code"})
        if not p.audit_category.strip():
            invalid_security.append({"method": p.full_method, "reason": "empty audit_category"})

    artifact_errors: list[str] = []
    artifact_errors.extend(_check_go_policy(DEFAULT_GO_POLICY, by_method))
    artifact_errors.extend(_check_python_policy(DEFAULT_PANEL_POLICY, by_method, "panel"))
    artifact_errors.extend(_check_python_policy(DEFAULT_NODE_POLICY, by_method, "node"))

    node_bootstrap_present = False
    node_missing_methods: list[str] = []
    node_extra_methods: list[str] = []
    node_bootstrap_errors: list[str] = []

    if not contract_only:
        node_bootstrap_present, node_methods, node_bootstrap_errors = _load_node_bootstrap_methods(node_repo)
        if node_bootstrap_present and not node_bootstrap_errors:
            expected_node_methods = {
                p.full_method for p in policies if p.service_full_name.startswith("tenon.node.v1.")
            }
            node_missing_methods = sorted(expected_node_methods - node_methods)
            node_extra_methods = sorted(node_methods - expected_node_methods)

    services = sorted({p.service_full_name for p in policies})
    passed = (
        len(policies) > 0
        and not missing_security
        and not invalid_security
        and not artifact_errors
        and not node_bootstrap_errors
        and not node_missing_methods
        and not node_extra_methods
    )

    return {
        "ok": passed,
        "descriptor": str(descriptor),
        "service_count": len(services),
        "services": services,
        "method_count": len(policies),
        "missing_security": missing_security,
        "invalid_security": invalid_security,
        "artifact_errors": artifact_errors,
        "contract_only": contract_only,
        "node_repo": str(node_repo),
        "node_bootstrap_present": node_bootstrap_present,
        "node_bootstrap_errors": node_bootstrap_errors,
        "node_missing_methods": node_missing_methods,
        "node_extra_methods": node_extra_methods,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Tenon Protobuf contract & security options.")
    parser.add_argument("--descriptor", type=Path, default=DEFAULT_DESCRIPTOR)
    parser.add_argument("--node-repo", type=str, default=None)
    parser.add_argument("--contract-only", action="store_true", help="Only validate proto contract and generated artifacts")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output")
    args = parser.parse_args()

    node_repo = _resolve_node_repo(args.node_repo)
    try:
        report = run_check(
            descriptor=args.descriptor,
            node_repo=node_repo,
            contract_only=args.contract_only,
        )
    except FileNotFoundError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"[{status}] services={report['service_count']} methods={report['method_count']} "
            f"missing_security={len(report['missing_security'])} "
            f"invalid_security={len(report['invalid_security'])} "
            f"artifact_errors={len(report['artifact_errors'])} "
            f"node_bootstrap_present={report['node_bootstrap_present']}"
        )
        for err in (*report["artifact_errors"], *report["node_bootstrap_errors"]):
            print(f"  - {err}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
