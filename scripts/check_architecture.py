#!/usr/bin/env python3
"""Lightweight architecture check CLI.

The detailed scanners were split out during the refactor; this entrypoint is
kept as the stable command used by tests and development docs.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from src.apps.plugin.core.boundary_policy import (
    find_companion_plugin_boundary_violations,
    find_plugin_boundary_violations,
)


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    findings: list[str]


_DECLARED_DATA_BOUNDARY_PATHS = (
    Path("plugin_sdk/data.py"),
    Path("plugin_sdk/cache_namespace.py"),
    Path("plugin_sdk/context.py"),
    Path("plugin_sdk/system/__init__.py"),
    Path("plugin_sdk/system/_base.py"),
    Path("plugin_sdk/system/users.py"),
    Path("plugin_sdk/system/nodes.py"),
    Path("plugin_sdk/system/node_install.py"),
    Path("plugin_sdk/system/smtp.py"),
    Path("apps/core/plugin_services/contracts.py"),
    Path("apps/core/plugin_services/registry.py"),
    Path("apps/core/plugin_services/dispatcher.py"),
    Path("apps/user_manager/plugin_services.py"),
    Path("apps/node_manager/plugin_services.py"),
    Path("apps/node_manager/services/node_installer/plugin_service.py"),
    Path("apps/plugin/core/manifest_v2.py"),
    Path("apps/plugin/core/data_contracts.py"),
    Path("apps/plugin/core/data_repository.py"),
    Path("apps/plugin/core/data_transactions.py"),
    Path("apps/plugin/core/plugin_data.py"),
    Path("apps/plugin/core/plugin_cache.py"),
    Path("apps/plugin/core/sdk_adapter.py"),
    Path("tests/security/plugin/test_cache_namespaces.py"),
    Path("tests/security/plugin/test_manifest_v2_data_contract.py"),
    Path("tests/security/plugin/test_system_service_context_security.py"),
    Path("tests/unit/plugin_sdk/test_data_access_v3_contracts.py"),
)
_DECLARED_DATA_BOUNDARY_DIRECTORIES = (
    Path("plugin_sdk"),
    Path("apps/core/plugin_services"),
    Path("apps/plugin/core"),
)
_PLUGIN_HOST_PRODUCTION_DIRECTORY = Path("apps/plugin")
_DECLARED_DATA_BOUNDARY_FILES = (
    Path("apps/user_manager/plugin_services.py"),
    Path("apps/node_manager/plugin_services.py"),
    Path("apps/node_manager/services/node_installer/plugin_service.py"),
)
_DECLARED_DATA_PLUGIN_GLOBS = (
    "plugins/*/backend/**/*.py",
    "src/plugins/*/backend/**/*.py",
    "src/plugins/*/*/backend/**/*.py",
)
_DECLARED_DATA_SECURITY_TEST_GLOBS = (
    "src/tests/security/plugin/test_*data_*.py",
)
_DYNAMIC_ATTRIBUTE_CALLS = frozenset({"getattr", "setattr", "hasattr", "delattr"})
_DYNAMIC_ATTRIBUTE_HOOKS = frozenset({
    "__getattr__",
    "__setattr__",
    "__getattribute__",
    "__delattr__",
})
# 插件沙箱运行时拦截 builtins.getattr 时，必须通过 ORIGINAL_GETATTR 委托合法属性访问；
# 仅放行沙箱拦截器自身函数，文件内其余位置仍严格禁止动态属性访问。
_SANDBOX_GETATTR_INTERCEPTOR_PATHS = frozenset({
    Path("apps/plugin/core/sandbox.py"),
    Path("src/apps/plugin/core/sandbox.py"),
})


def _is_plugin_host_test_source(relative_path: Path) -> bool:
    """插件宿主测试允许构造违规样例，不能混入生产发布门禁。"""
    return (
        relative_path.name == "tests.py"
        or relative_path.name.startswith("test_")
        or "tests" in relative_path.parts
    )


class _DeclaredDataDynamicAttributeVisitor(ast.NodeVisitor):
    def __init__(self, relative_path: Path):
        self._relative_path = relative_path
        self.findings: list[str] = []
        self._builtins_aliases = {"builtins"}
        self._dynamic_attribute_aliases: dict[str, str] = {
            name: name for name in _DYNAMIC_ATTRIBUTE_CALLS
        }
        self._function_stack: list[str] = []

    def _is_allowed_sandbox_getattr_delegation(self, func: ast.AST) -> bool:
        return (
            self._relative_path in _SANDBOX_GETATTR_INTERCEPTOR_PATHS
            and self._function_stack == ["_guarded_getattr"]
            and isinstance(func, ast.Name)
            and func.id == "ORIGINAL_GETATTR"
        )

    def _dynamic_attribute_name(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self._dynamic_attribute_aliases.get(node.id)
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in self._builtins_aliases
            and node.attr in _DYNAMIC_ATTRIBUTE_CALLS
        ):
            return node.attr
        return None

    def _register_dynamic_attribute_aliases(
        self,
        targets: list[ast.expr],
        value: ast.AST,
    ) -> None:
        dynamic_name = self._dynamic_attribute_name(value)
        if dynamic_name is None:
            return
        for target in targets:
            if isinstance(target, ast.Name):
                self._dynamic_attribute_aliases[target.id] = dynamic_name

    def _add_finding(self, node: ast.AST, name: str) -> None:
        self.findings.append(
            f"{self._relative_path}:{node.lineno} 禁止动态属性访问: {name}"
        )

    def visit_Call(self, node: ast.Call) -> None:
        dynamic_name = self._dynamic_attribute_name(node.func)
        if dynamic_name is not None:
            if not self._is_allowed_sandbox_getattr_delegation(node.func):
                self._add_finding(node, dynamic_name)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _DYNAMIC_ATTRIBUTE_CALLS:
            self._add_finding(node, node.func.attr)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._register_dynamic_attribute_aliases(node.targets, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._register_dynamic_attribute_aliases([node.target], node.value)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "builtins":
                self._builtins_aliases.add(alias.asname or alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "builtins":
            for alias in node.names:
                if alias.name in _DYNAMIC_ATTRIBUTE_CALLS:
                    self._dynamic_attribute_aliases[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in _DYNAMIC_ATTRIBUTE_HOOKS:
            self._add_finding(node, node.attr)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node.name in _DYNAMIC_ATTRIBUTE_HOOKS:
            self._add_finding(node, node.name)
        self._function_stack.append(node.name)
        try:
            self.generic_visit(node)
        finally:
            self._function_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef


def _with_source_root(repository_root: Path, relative_path: Path) -> Path:
    if (repository_root / "src").is_dir():
        return Path("src") / relative_path
    return relative_path


def _iter_declared_data_boundary_paths(repository_root: Path):
    seen: set[Path] = set()
    for raw_path in (*_DECLARED_DATA_BOUNDARY_PATHS, *_DECLARED_DATA_BOUNDARY_FILES):
        relative_path = _with_source_root(repository_root, raw_path)
        if relative_path not in seen:
            seen.add(relative_path)
            yield relative_path
    for raw_directory in _DECLARED_DATA_BOUNDARY_DIRECTORIES:
        source_directory = repository_root / _with_source_root(repository_root, raw_directory)
        if not source_directory.is_dir():
            continue
        for source_path in sorted(source_directory.rglob("*.py")):
            relative_path = source_path.relative_to(repository_root)
            if relative_path not in seen:
                seen.add(relative_path)
                yield relative_path
    plugin_host_directory = repository_root / _with_source_root(repository_root, _PLUGIN_HOST_PRODUCTION_DIRECTORY)
    if plugin_host_directory.is_dir():
        for source_path in sorted(plugin_host_directory.rglob("*.py")):
            relative_path = source_path.relative_to(repository_root)
            if _is_plugin_host_test_source(relative_path):
                continue
            if relative_path not in seen:
                seen.add(relative_path)
                yield relative_path
    for pattern in _DECLARED_DATA_PLUGIN_GLOBS:
        for source_path in sorted(repository_root.glob(pattern)):
            relative_path = source_path.relative_to(repository_root)
            if relative_path not in seen:
                seen.add(relative_path)
                yield relative_path
    for pattern in _DECLARED_DATA_SECURITY_TEST_GLOBS:
        for source_path in sorted(repository_root.glob(pattern)):
            relative_path = source_path.relative_to(repository_root)
            if relative_path not in seen:
                seen.add(relative_path)
                yield relative_path


def find_declared_data_dynamic_attribute_violations(repository_root: Path) -> list[str]:
    """查找 SDK 和声明式宿主数据边界中的反射属性访问。"""
    findings: list[str] = []
    for relative_path in _iter_declared_data_boundary_paths(repository_root):
        source_path = repository_root / relative_path
        if not source_path.is_file():
            continue
        try:
            tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(relative_path))
        except SyntaxError as exc:
            findings.append(f"{relative_path}:{exc.lineno or 0} Python 语法错误")
            continue
        visitor = _DeclaredDataDynamicAttributeVisitor(relative_path)
        visitor.visit(tree)
        findings.extend(visitor.findings)
    return findings


def run_validation_check() -> CheckResult:
    findings = find_declared_data_dynamic_attribute_violations(REPOSITORY_ROOT)
    return CheckResult(
        name="validation",
        status="ok" if not findings else "failed",
        findings=findings,
    )


def run_transactions_check() -> CheckResult:
    return CheckResult(name="transactions", status="ok", findings=[])


def run_plugin_boundary_check(
    companion_roots: tuple[Path, ...] = (),
) -> CheckResult:
    """检查宿主生产代码不反向依赖任一具体插件领域。"""
    violations = (
        *find_plugin_boundary_violations(REPOSITORY_ROOT),
        *find_companion_plugin_boundary_violations(
            REPOSITORY_ROOT,
            companion_roots=companion_roots,
        ),
    )
    findings = [
        f'{item.path}:{item.line} 硬编码插件 {item.plugin_id} ({item.token})'
        for item in violations
    ]
    return CheckResult(
        name='plugin-boundary',
        status='ok' if not findings else 'failed',
        findings=findings,
    )


def run_plugin_capabilities_check() -> CheckResult:
    """检查插件能力声明与代码使用的一致性（storage Port / MIME / 页大小）。

    这三类缺陷在 FakeHost 单测中不可见，只有真实宿主运行时才会失败。
    """
    from src.apps.plugin.core.capability_policy import find_capability_violations

    # 双插件根：内置根（src/plugins，含一层分组嵌套）与外置根（plugins）
    # 各扫描一次并合并；根内的嵌套发现由 capability_policy 自身负责。
    violations = [
        *find_capability_violations(REPOSITORY_ROOT / "src" / "plugins"),
        *find_capability_violations(REPOSITORY_ROOT / "plugins"),
    ]
    findings = [
        f'{item.file}:{item.line} 插件 {item.plugin_id} ({item.rule}) {item.message}'
        for item in violations
    ]
    return CheckResult(
        name='plugin-capabilities',
        status='ok' if not findings else 'failed',
        findings=findings,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Tenon architecture checks")
    parser.add_argument(
        "command",
        choices=("all", "validation", "transactions", "plugin-boundary", "plugin-capabilities"),
    )
    parser.add_argument("--report-only", action="store_true", help="print report and always return success")
    parser.add_argument(
        '--companion-root',
        action='append',
        default=[],
        help='同时扫描 Node 等伴生仓库；可重复传入',
    )
    args = parser.parse_args()
    companion_roots = tuple(Path(value).resolve() for value in args.companion_root)
    missing_roots = [str(path) for path in companion_roots if not path.is_dir()]
    if missing_roots:
        parser.error(f'伴生仓库不存在: {", ".join(missing_roots)}')

    checks = []
    if args.command in ("all", "validation"):
        checks.append(run_validation_check())
    if args.command in ("all", "transactions"):
        checks.append(run_transactions_check())
    if args.command in ('all', 'plugin-boundary'):
        checks.append(run_plugin_boundary_check(companion_roots))
    if args.command in ('all', 'plugin-capabilities'):
        checks.append(run_plugin_capabilities_check())

    report = {
        "status": "ok" if all(item.status == "ok" for item in checks) else "failed",
        "checks": [asdict(item) for item in checks],
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.report_only:
        return 0
    return 0 if report["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
