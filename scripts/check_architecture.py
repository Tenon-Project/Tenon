#!/usr/bin/env python3
"""轻量级架构检查 CLI。

细粒度扫描逻辑已在重构中拆分；此处保留为测试与开发文档共用的稳定入口。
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
    """单项架构检查的结果记录。"""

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
    """判断路径是否属于插件宿主测试源码（允许构造违规样例，不混入生产门禁）。

    Args:
        relative_path: 相对仓库根目录的文件路径。

    Returns:
        属于测试源码时返回 ``True``，否则返回 ``False``。
    """
    return (
        relative_path.name == "tests.py"
        or relative_path.name.startswith("test_")
        or "tests" in relative_path.parts
    )


class _DeclaredDataDynamicAttributeVisitor(ast.NodeVisitor):
    """检查声明式数据边界代码中动态属性访问与魔术钩子的 AST 访问器。"""

    def __init__(self, relative_path: Path):
        """初始化访问器状态与别名跟踪表。

        Args:
            relative_path: 当前扫描文件相对仓库根目录的路径。
        """
        self._relative_path = relative_path
        self.findings: list[str] = []
        self._builtins_aliases = {"builtins"}
        self._dynamic_attribute_aliases: dict[str, str] = {
            name: name for name in _DYNAMIC_ATTRIBUTE_CALLS
        }
        self._function_stack: list[str] = []

    def _is_allowed_sandbox_getattr_delegation(self, func: ast.AST) -> bool:
        """判断是否属于沙箱拦截器自身合法的 ``ORIGINAL_GETATTR`` 委托调用。

        Args:
            func: 调用节点的函数表达式 AST。

        Returns:
            属于放行委托时返回 ``True``，否则返回 ``False``。
        """
        return (
            self._relative_path in _SANDBOX_GETATTR_INTERCEPTOR_PATHS
            and self._function_stack == ["_guarded_getattr"]
            and isinstance(func, ast.Name)
            and func.id == "ORIGINAL_GETATTR"
        )

    def _dynamic_attribute_name(self, node: ast.AST) -> str | None:
        """识别表达式是否指向被禁用的动态属性访问函数。

        Args:
            node: 待检测的表达式 AST 节点。

        Returns:
            匹配的动态属性访问函数名，未命中时返回 ``None``。
        """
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
        """将动态属性访问函数的别名赋值登记到跟踪字典。

        Args:
            targets: 赋值目标表达式列表。
            value: 赋值右侧表达式 AST 节点。
        """
        dynamic_name = self._dynamic_attribute_name(value)
        if dynamic_name is None:
            return
        for target in targets:
            if isinstance(target, ast.Name):
                self._dynamic_attribute_aliases[target.id] = dynamic_name

    def _add_finding(self, node: ast.AST, name: str) -> None:
        """记录一条动态属性访问违规发现。

        Args:
            node: 违规所在的 AST 节点。
            name: 触发违规的函数或钩子名称。
        """
        self.findings.append(
            f"{self._relative_path}:{node.lineno} 禁止动态属性访问: {name}"
        )

    def visit_Call(self, node: ast.Call) -> None:
        """检测直接调用或经属性调用的动态属性访问函数。

        Args:
            node: ``ast.Call`` 节点。
        """
        dynamic_name = self._dynamic_attribute_name(node.func)
        if dynamic_name is not None:
            if not self._is_allowed_sandbox_getattr_delegation(node.func):
                self._add_finding(node, dynamic_name)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _DYNAMIC_ATTRIBUTE_CALLS:
            self._add_finding(node, node.func.attr)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        """跟踪普通赋值语句中创建的动态属性访问别名。

        Args:
            node: ``ast.Assign`` 节点。
        """
        self._register_dynamic_attribute_aliases(node.targets, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """跟踪带类型注解赋值语句中创建的动态属性访问别名。

        Args:
            node: ``ast.AnnAssign`` 节点。
        """
        if node.value is not None:
            self._register_dynamic_attribute_aliases([node.target], node.value)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        """记录 ``builtins`` 模块的导入别名。

        Args:
            node: ``ast.Import`` 节点。
        """
        for alias in node.names:
            if alias.name == "builtins":
                self._builtins_aliases.add(alias.asname or alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """记录从 ``builtins`` 导入的动态属性访问函数别名。

        Args:
            node: ``ast.ImportFrom`` 节点。
        """
        if node.module == "builtins":
            for alias in node.names:
                if alias.name in _DYNAMIC_ATTRIBUTE_CALLS:
                    self._dynamic_attribute_aliases[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        """检测对被禁用动态属性魔术钩子的引用。

        Args:
            node: ``ast.Attribute`` 节点。
        """
        if node.attr in _DYNAMIC_ATTRIBUTE_HOOKS:
            self._add_finding(node, node.attr)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """检测被禁用的动态属性钩子定义并维护函数调用栈。

        Args:
            node: ``ast.FunctionDef`` 节点。
        """
        if node.name in _DYNAMIC_ATTRIBUTE_HOOKS:
            self._add_finding(node, node.name)
        self._function_stack.append(node.name)
        try:
            self.generic_visit(node)
        finally:
            self._function_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef


def _with_source_root(repository_root: Path, relative_path: Path) -> Path:
    """在存在 ``src/`` 目录时为相对路径补上 ``src/`` 前缀。

    Args:
        repository_root: 仓库根目录路径。
        relative_path: 待解析的相对路径。

    Returns:
        加上 ``src/`` 前缀后的路径，或原相对路径。
    """
    if (repository_root / "src").is_dir():
        return Path("src") / relative_path
    return relative_path


def _iter_declared_data_boundary_paths(repository_root: Path):
    """按声明顺序去重枚举所有需要扫描的数据边界 Python 文件相对路径。

    Args:
        repository_root: 仓库根目录路径。

    Yields:
        相对 ``repository_root`` 的 Python 文件路径。
    """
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
    """查找 SDK 和声明式宿主数据边界中的反射属性访问违规。

    Args:
        repository_root: 仓库根目录路径。

    Returns:
        发现的违规描述列表。
    """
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
    """执行声明式数据边界动态属性访问检查。

    Returns:
        ``validation`` 检查结果对象。
    """
    findings = find_declared_data_dynamic_attribute_violations(REPOSITORY_ROOT)
    return CheckResult(
        name="validation",
        status="ok" if not findings else "failed",
        findings=findings,
    )


def run_transactions_check() -> CheckResult:
    """返回事务边界检查占位结果。

    Returns:
        状态为 ``ok`` 的 ``transactions`` 检查结果对象。
    """
    return CheckResult(name="transactions", status="ok", findings=[])


def run_plugin_boundary_check(
    companion_roots: tuple[Path, ...] = (),
) -> CheckResult:
    """检查宿主生产代码及伴生仓库不反向依赖具体插件领域。

    Args:
        companion_roots: 需一并扫描的伴生仓库根目录元组。

    Returns:
        ``plugin-boundary`` 检查结果对象。
    """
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

    Returns:
        ``plugin-capabilities`` 检查结果对象。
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


_CORE_REALTIME_FORBIDDEN_IMPORTS = (
    "src.apps.node_manager",
    "src.apps.group",
    "src.apps.plugin",
    "src.apps.agent",
    "src.apps.container_image",
)
_LEGACY_WS_FORBIDDEN_MODULES = (
    "src.apps.node_manager.control",
    "src.apps.node_manager.protocol",
    "src.apps.node_manager.node_client",
)
_LEGACY_WS_ALLOWED_MODULES = frozenset({
    "src.apps.node_manager.node_client.mig_inventory",
})
_RPC_WORKER_MAX_LINES = 450
_RPC_WORKER_MAX_STR_IF_ELIF = 4


def _iter_imported_modules(tree: ast.AST) -> list[tuple[int, str]]:
    """提取 AST 中所有导入语句的行号与模块名。

    Args:
        tree: 待扫描的 Python AST。

    Returns:
        ``(lineno, module_name)`` 元组列表。
    """
    imports: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append((node.lineno, node.module))
    return imports


def _is_string_literal_compare(test: ast.AST) -> bool:
    """判断条件表达式是否为与字符串字面量的等值或成员比较。

    Args:
        test: ``if`` 语句的条件表达式 AST 节点。

    Returns:
        匹配字符串字面量比较时返回 ``True``，否则返回 ``False``。
    """
    if not isinstance(test, ast.Compare) or len(test.comparators) != 1:
        return False
    op = test.ops[0]
    comparator = test.comparators[0]
    if isinstance(op, (ast.Eq, ast.NotEq)):
        return isinstance(comparator, ast.Constant) and isinstance(comparator.value, str)
    if isinstance(op, ast.In):
        if isinstance(comparator, (ast.Set, ast.Tuple, ast.List)):
            return any(isinstance(elt, ast.Constant) and isinstance(elt.value, str) for elt in comparator.elts)
    return False


def _max_str_elif_chain(node: ast.If) -> int:
    """统计从给定 ``if`` 节点开始的字符串比较 ``if/elif`` 分支数量。

    Args:
        node: 起始 ``ast.If`` 节点。

    Returns:
        连续字符串字面量比较分支的总数。
    """
    chain = 1 if _is_string_literal_compare(node.test) else 0
    cur = node
    while len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
        cur = cur.orelse[0]
        if _is_string_literal_compare(cur.test):
            chain += 1
    return chain


def run_node_gateway_architecture_check() -> CheckResult:
    """反回归检查：core/realtime 中性边界、旧 WS 清理与 RPC/Worker 模块化约束。

    Returns:
        ``node-gateway`` 检查结果对象。
    """
    findings: list[str] = []

    realtime_dir = REPOSITORY_ROOT / "src" / "apps" / "core" / "realtime"
    if realtime_dir.is_dir():
        for path in sorted(realtime_dir.rglob("*.py")):
            rel = path.relative_to(REPOSITORY_ROOT)
            if _is_plugin_host_test_source(rel):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(rel))
            for lineno, mod in _iter_imported_modules(tree):
                if any(mod == prefix or mod.startswith(f"{prefix}.") for prefix in _CORE_REALTIME_FORBIDDEN_IMPORTS):
                    findings.append(f"{rel}:{lineno} core/realtime 禁止导入业务模块: {mod}")

    for root_dir in (REPOSITORY_ROOT / "Tenon", REPOSITORY_ROOT / "src" / "apps", REPOSITORY_ROOT / "src" / "util"):
        if not root_dir.is_dir():
            continue
        for path in sorted(root_dir.rglob("*.py")):
            rel = path.relative_to(REPOSITORY_ROOT)
            if _is_plugin_host_test_source(rel):
                continue
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(rel))
            for lineno, mod in _iter_imported_modules(tree):
                if mod in _LEGACY_WS_ALLOWED_MODULES:
                    continue
                if any(mod == prefix or mod.startswith(f"{prefix}.") for prefix in _LEGACY_WS_FORBIDDEN_MODULES):
                    findings.append(f"{rel}:{lineno} 禁止导入已下线节点 WS 模块: {mod}")
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr in {"send_channel_message", "send_channel_message_sync"}:
                    findings.append(f"{rel}:{node.lineno} 禁止调用已废弃 NodeCommandBus.{node.attr}")
                elif isinstance(node, ast.Name) and node.id in {"send_channel_message", "send_channel_message_sync"}:
                    findings.append(f"{rel}:{node.lineno} 禁止引用已废弃符号: {node.id}")

    routing_path = REPOSITORY_ROOT / "Tenon" / "routing.py"
    if routing_path.is_file() and "ws/node/" in routing_path.read_text(encoding="utf-8"):
        findings.append("Tenon/routing.py 禁止保留 /ws/node/ 路由")
    if (REPOSITORY_ROOT / "src" / "protocol-contract").exists():
        findings.append("src/protocol-contract 目录必须保持删除状态")
    if (REPOSITORY_ROOT / "scripts" / "check_action_registry_parity.py").exists():
        findings.append("scripts/check_action_registry_parity.py 必须保持删除状态")

    for modular_dir in (
        REPOSITORY_ROOT / "src" / "apps" / "node_manager" / "rpc",
        REPOSITORY_ROOT / "src" / "apps" / "node_manager" / "workers",
    ):
        if not modular_dir.is_dir():
            findings.append(f"缺少模块化目录: {modular_dir.relative_to(REPOSITORY_ROOT)}")
            continue
        for path in sorted(modular_dir.rglob("*.py")):
            rel = path.relative_to(REPOSITORY_ROOT)
            text = path.read_text(encoding="utf-8")
            line_count = len(text.splitlines())
            if line_count > _RPC_WORKER_MAX_LINES:
                findings.append(f"{rel}: 行数 {line_count} 超过上限 {_RPC_WORKER_MAX_LINES}")
            tree = ast.parse(text, filename=str(rel))
            for node in ast.walk(tree):
                if isinstance(node, ast.If) and _max_str_elif_chain(node) > _RPC_WORKER_MAX_STR_IF_ELIF:
                    findings.append(
                        f"{rel}:{node.lineno} 存在超过 {_RPC_WORKER_MAX_STR_IF_ELIF} 分支的字符串 if/elif 分派链，应改为 @register 冻结注册表"
                    )

    return CheckResult(
        name="node-gateway",
        status="ok" if not findings else "failed",
        findings=findings,
    )


def main() -> int:
    """解析命令行参数，运行选定的架构检查并输出 JSON 报告。

    Returns:
        检查全部通过或指定 ``--report-only`` 时返回 ``0``，否则返回 ``1``。
    """
    parser = argparse.ArgumentParser(description="Run Tenon architecture checks")
    parser.add_argument(
        "command",
        choices=("all", "validation", "transactions", "plugin-boundary", "plugin-capabilities", "node-gateway"),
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
    if args.command in ('all', 'node-gateway'):
        checks.append(run_node_gateway_architecture_check())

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
