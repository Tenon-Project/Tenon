"""Guard Preview 架构回归测试：禁止业务 handler 回退到 v1 RiskNote / ResourceList 或 risk= 拼接。"""
from __future__ import annotations

import ast
from pathlib import Path


def _business_guard_handler_files() -> list[Path]:
    """扫描 src/apps 下的业务 guard_handlers.py（排除 tests 目录与 guard 核心文件）。"""
    root = Path("src/apps")
    excluded_parts = {"tests"}
    excluded_files = {
        Path("src/apps/core/guard/contracts.py"),
        Path("src/apps/core/guard/presentation.py"),
        Path("src/apps/core/guard/preview_schema.py"),
    }
    files: list[Path] = []
    for path in sorted(root.rglob("guard_handlers.py")):
        if path in excluded_files:
            continue
        if any(part in excluded_parts for part in path.parts):
            continue
        files.append(path)
    return files


def _collect_string_literals(node: ast.AST) -> list[str]:
    """递归收集 AST 节点中的全部字符串字面量值。"""
    literals: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            literals.append(child.value)
    return literals


def test_business_guard_handlers_do_not_use_legacy_preview_blocks_or_risk_strings() -> None:
    """所有业务 guard_handlers.py 不得构造 RiskNote/ResourceList 或拼接 risk= 文本。"""
    handler_files = _business_guard_handler_files()
    assert handler_files, "未扫描到任何业务 guard_handlers.py"

    for path in handler_files:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = (
                    func.id
                    if isinstance(func, ast.Name)
                    else (func.attr if isinstance(func, ast.Attribute) else "")
                )
                assert name not in {"RiskNote", "ResourceList"}, (
                    f"{path}:{getattr(node, 'lineno', 0)} 不允许使用已废弃区块 {name}()"
                )
        for literal in _collect_string_literals(tree):
            assert "risk=" not in literal, (
                f"{path} 不允许拼接 legacy 'risk=' 文本: {literal!r}"
            )
