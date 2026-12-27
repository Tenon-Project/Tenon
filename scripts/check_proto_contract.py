#!/usr/bin/env python3
"""Proto 契约一致性与安全策略门禁校验器。

解析 ``proto/.build/descriptor.pb``（``FileDescriptorSet``）：
1. 验证每个 RPC 方法均显式声明了 ``(tenon.options.v1.security)`` 扩展（field 51001）；
2. 验证 ``permission_code`` 与 ``audit_category`` 非空；
3. 验证生成的三端冻结策略表（Go / Panel / Node）与 descriptor 一致；
4. 当 ``--node-repo`` 下存在 ``node_agent.rpc.bootstrap`` 时校验双向方法完全匹配
   （可通过 ``--contract-only`` 跳过）。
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
    """按 CLI 参数、环境变量与默认路径的优先级解析伴生 Node 仓库目录。

    Args:
        explicit: 通过 ``--node-repo`` 显式传入的路径。

    Returns:
        解析后的 Node 仓库绝对路径。
    """
    if explicit:
        return Path(explicit).resolve()
    env_path = os.environ.get("TENON_NODE_REPO")
    if env_path:
        return Path(env_path).resolve()
    return DEFAULT_NODE_REPO.resolve()


def _check_python_policy(policy_path: Path, expected: dict[str, ExtractedMethodPolicy], label: str) -> list[str]:
    """比对生成的 Python 方法策略表与 proto 预期结果。

    Args:
        policy_path: 生成的 ``method_policy.py`` 文件路径。
        expected: 完整 RPC 方法名到已提取 proto 策略的映射。
        label: 目标端标识（``panel`` 或 ``node``）。

    Returns:
        缺失文件或字段不匹配的错误列表。
    """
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
    """比对生成的 Go 网关方法策略文件与 proto 预期结果。

    Args:
        go_path: ``method_policy.gen.go`` 文件路径。
        expected: 完整 RPC 方法名到已提取 proto 策略的映射。

    Returns:
        缺失文件或字段不匹配的错误列表。
    """
    if not go_path.exists():
        return [f"missing generated go policy file: {go_path}"]
    text = go_path.read_text(encoding="utf-8")
    entries = {
        match.group("method"): match.group("body")
        for match in re.finditer(
            r'(?m)^\s*"(?P<method>/[a-zA-Z0-9_.]+/[a-zA-Z0-9_]+)":\s*\{\n'
            r'(?P<body>.*?)^\s*\},',
            text,
            re.DOTALL,
        )
    }
    methods_in_go = set(entries)
    exp = set(expected.keys())
    errors: list[str] = []
    if methods_in_go != exp:
        missing = sorted(exp - methods_in_go)
        extra = sorted(methods_in_go - exp)
        if missing:
            errors.append(f"go policy missing methods: {missing}")
        if extra:
            errors.append(f"go policy has extra methods: {extra}")

    go_fields = (
        ("FullMethod", "full_method", str),
        ("Service", "service_full_name", str),
        ("Method", "method_name", str),
        ("Critical", "critical", lambda value: str(value).lower()),
        ("PermissionCode", "permission_code", str),
        ("SafeFlag", "safe_flag", str),
        ("DefaultTimeoutMs", "default_timeout_ms", str),
        ("AuditCategory", "audit_category", str),
        ("ClientStreaming", "client_streaming", lambda value: str(value).lower()),
        ("ServerStreaming", "server_streaming", lambda value: str(value).lower()),
    )
    for full_method in sorted(methods_in_go & exp):
        body = entries[full_method]
        policy = expected[full_method]
        source_values = {
            "full_method": policy.full_method,
            "service_full_name": policy.service_full_name,
            "method_name": policy.method_name,
            "critical": policy.critical,
            "permission_code": policy.permission_code,
            "safe_flag": policy.safe_flag,
            "default_timeout_ms": policy.default_timeout_ms,
            "audit_category": policy.audit_category,
            "client_streaming": policy.client_streaming,
            "server_streaming": policy.server_streaming,
        }
        for go_name, policy_name, render in go_fields:
            match = re.search(rf"(?m)^\s*{go_name}:\s*(.+),\s*$", body)
            if match is None:
                errors.append(f"go policy missing {full_method}.{go_name}")
                continue
            actual = match.group(1).strip()
            source_value = source_values[policy_name]
            expected_value = json.dumps(source_value, ensure_ascii=False) if render is str else render(source_value)
            if actual != expected_value:
                errors.append(
                    f"go policy mismatch on {full_method}.{go_name}: "
                    f"{actual!r} != {expected_value!r}"
                )
    return errors


def _load_node_bootstrap_methods(node_repo: Path) -> tuple[bool, set[str], list[str]]:
    """从伴生 Node 仓库的引导模块加载已注册的 gRPC 方法名集合。

    Args:
        node_repo: 伴生 Node 仓库根目录路径。

    Returns:
        三元组 ``(bootstrap_present, method_names, errors)``。
    """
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
    """执行完整的 proto 契约与三端策略一致性检查。

    Args:
        descriptor: 编译生成的 ``FileDescriptorSet`` 二进制文件路径。
        node_repo: 伴生 Node 仓库根目录路径。
        contract_only: 为 True 时跳过 ``node_agent.rpc.bootstrap`` 校验。

    Returns:
        结构化的校验报告字典。

    Raises:
        FileNotFoundError: 显式传入的非默认 ``descriptor`` 路径不存在时抛出。
    """
    if not descriptor.exists() and descriptor != DEFAULT_DESCRIPTOR:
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
    """解析命令行参数、执行 proto 校验并输出文本或 JSON 报告。

    Returns:
        通过返回 ``0``，校验失败返回 ``1``，descriptor 缺失返回 ``2``。
    """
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
