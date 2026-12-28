"""插件源码迁移工具：将旧版 ``pluginsdk`` 导入改写为现代 SDK 导入。

本工具通过 AST 分析定位 ``from pluginsdk...`` / ``import pluginsdk...`` 语句，
按内置的符号映射表将旧导入路径改写为 ``src.plugin_sdk.*``。改写只在
"安全等价"的范围内进行：

- ``logger``、``request``、``response``、``messages``、``request_utils``、``cache``
  等"纯函数/纯常量"模块在两套 SDK 中语义等价，可以安全替换。
- ``services.llm`` 的实现在现代 SDK 中，旧路径只是兼容 shim；``services.approval``
  已随 SDK 4.0 删除，审批改用 ``ctx.approval_execution`` 或插件自有 Guard 类型。
- ``runtime.get_plugin`` / ``runtime.bind_plugin`` 已在新 SDK 中暴露等价符号，且共享
  同一 ``ContextVar``，因此可安全迁移。
- ``database.*`` 字段声明在新 SDK 中是超集（包含 ``DecimalField`` 等新字段），迁移安全。

未覆盖的复杂结构（例如直接引用 ``pluginsdk`` 作为模块对象的 ``import pluginsdk``）
仅作报告，由开发者手工处理。

使用方式::

    python -m src.plugin_sdk.tools.cli migrate plugins/sample_extension
    python -m src.plugin_sdk.tools.cli migrate plugins/ --dry-run
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


# 旧 SDK 子模块到新 SDK 子模块的映射。键/值均为子模块路径（不含顶层包名）。
_SUBMODULE_MAP: dict[str, str] = {
    "logger": "logger",
    "cache": "cache",
    "request": "request",
    "response": "response",
    "messages": "messages",
    "request_utils": "request_utils",
    "runtime": "runtime",
    "database": "database",
    "database.expressions": "database.expressions",
    "database.fields": "database.fields",
    "database.model": "database.model",
    "database.transaction": "database.transaction",
    "services": "services",
    "services.llm": "services.llm",
}

_LEGACY_ROOT = "pluginsdk"
_MODERN_ROOT = "src.plugin_sdk"
_V3_MANUAL_MIGRATION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bdb_model\s*\("), "改用 ctx.data.repository(\"已声明模型\")"),
    (re.compile(r"\bcontext\.models\b|\bctx\.models\b"), "改用 ctx.data.repository(...) 返回冻结 DTO"),
    (re.compile(r"\bget_database\s*\("), "改用 ctx.data.transaction() 或 ctx.data.repository(...)"),
    (re.compile(r"\b(?:cache_get|cache_set|cache_add|cache_delete)\s*\("), "改用 ctx.cache.namespace(\"已声明命名空间\")"),
    (re.compile(r"\b(?:db_query_sql|db_execute_sql)\s*\("), "改用声明式 repository 查询、命名查询或原子更新"),
    (re.compile(r"\bfrom\s+django\.db\b|\bimport\s+django\.db\b"), "插件不得导入 django.db；改用 ctx.data"),
    (re.compile(r"\bctx\.approval\b|\bservices\.approval\b"), "审批改为 ctx.approval_execution 或插件自有 Guard 类型"),
    (re.compile(r"\bfrom\s+django\.core\.cache\b|\bimport\s+redis\b"), "插件不得访问缓存客户端；改用 ctx.cache.namespace"),
    (re.compile(r"(?:tenon_plugin_sdk|src\.plugin_sdk)\.database\.(?:transaction|expressions|functions|registry)"), "移除 Django ORM SDK 导入，改用声明式数据 API"),
)


@dataclass(frozen=True)
class MigrationFile:
    """单个文件的迁移结果。"""

    path: str
    rewritten: bool
    changes: tuple[str, ...] = field(default_factory=tuple)
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """转为可序列化字典。"""
        return {
            "path": self.path,
            "rewritten": self.rewritten,
            "changes": list(self.changes),
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class MigrationReport:
    """批量迁移汇总结果。"""

    plugin_dirs: tuple[str, ...]
    files: tuple[MigrationFile, ...] = field(default_factory=tuple)
    dry_run: bool = False

    @property
    def rewritten_count(self) -> int:
        """实际改写的文件数量。"""
        return sum(1 for item in self.files if item.rewritten)

    def to_dict(self) -> dict[str, Any]:
        """转为可序列化字典，含逐文件结果与改写计数。"""
        return {
            "plugin_dirs": list(self.plugin_dirs),
            "dry_run": self.dry_run,
            "files": [item.to_dict() for item in self.files],
            "rewritten_count": self.rewritten_count,
        }


def _iter_python_files(plugin_dir: Path) -> Iterable[Path]:
    """遍历插件目录下需要迁移的 Python 源码文件。

    默认扫描 ``backend/`` 和 ``tests/`` 子目录下的全部 ``*.py`` 文件；
    当二者都不存在时退化为扫描插件目录根。``__pycache__`` 等缓存目录会被跳过。
    """
    scanned = False
    for sub in ("backend", "tests"):
        sub_dir = plugin_dir / sub
        if sub_dir.is_dir():
            scanned = True
            for path in sorted(sub_dir.rglob("*.py")):
                if path.is_file() and "__pycache__" not in path.parts:
                    yield path
    if not scanned:
        for path in sorted(plugin_dir.rglob("*.py")):
            if path.is_file() and "__pycache__" not in path.parts:
                yield path


def _rewrite_import(module_name: str) -> tuple[str, bool]:
    """将旧模块名映射为新模块名，返回 (新名, 是否改写)。"""
    if module_name == _LEGACY_ROOT:
        return _MODERN_ROOT, True
    if not module_name.startswith(f"{_LEGACY_ROOT}."):
        return module_name, False
    remainder = module_name[len(_LEGACY_ROOT) + 1:]
    mapped = _SUBMODULE_MAP.get(remainder)
    if mapped is None:
        # 未登记的子模块不自动改写，保留原样供人工处理。
        return module_name, False
    return f"{_MODERN_ROOT}.{mapped}", True


def _build_from_import_line(
    new_module: str, names: list[ast.alias], level: int, indent: str = ""
) -> str:
    """重建 ``from x import a, b`` 语句，保留原始缩进。"""
    alias_text = ", ".join(
        alias.name + (f" as {alias.asname}" if alias.asname else "")
        for alias in names
    )
    dot_prefix = "." * level
    return f"{indent}from {dot_prefix}{new_module} import {alias_text}\n"


def _build_import_line(names: list[ast.alias], indent: str = "") -> str:
    """重建 ``import x as y`` 语句，保留原始缩进。"""
    alias_text = ", ".join(
        alias.name + (f" as {alias.asname}" if alias.asname else "")
        for alias in names
    )
    return f"{indent}import {alias_text}\n"


def _leading_indent(line: str) -> str:
    """提取一行的前导空白字符（空格或制表符）。"""
    return line[: len(line) - len(line.lstrip(" \t"))]


def _migrate_file(path: Path, *, dry_run: bool) -> MigrationFile:
    """对单个 Python 文件执行 AST 级别的导入改写。"""
    try:
        source = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return MigrationFile(path=str(path), rewritten=False, notes=("文件不是 UTF-8 编码，跳过",))

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return MigrationFile(path=str(path), rewritten=False, notes=(f"语法错误: {exc}",))

    lines = source.splitlines(keepends=True)
    changes: list[str] = []
    notes: list[str] = []
    rewrite_offsets: list[tuple[int, str]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module is None:
                continue
            new_module, rewritten = _rewrite_import(node.module)
            if not rewritten:
                continue
            indent = _leading_indent(lines[node.lineno - 1]) if node.lineno - 1 < len(lines) else ""
            new_line = _build_from_import_line(new_module, node.names, node.level, indent=indent)
            rewrite_offsets.append((node.lineno - 1, new_line))
            changes.append(
                f"第 {node.lineno} 行: from {node.module} -> {new_module}"
            )
        elif isinstance(node, ast.Import):
            new_names: list[ast.alias] = []
            changed = False
            for alias in node.names:
                new_name, rewritten = _rewrite_import(alias.name)
                if rewritten:
                    changed = True
                    new_names.append(
                        ast.alias(name=new_name, asname=alias.asname)
                    )
                else:
                    new_names.append(alias)
            if not changed:
                continue
            indent = _leading_indent(lines[node.lineno - 1]) if node.lineno - 1 < len(lines) else ""
            new_line = _build_import_line(new_names, indent=indent)
            rewrite_offsets.append((node.lineno - 1, new_line))
            changes.append(
                f"第 {node.lineno} 行: import pluginsdk -> src.plugin_sdk"
            )

    for lineno, line in enumerate(lines, start=1):
        for pattern, suggestion in _V3_MANUAL_MIGRATION_PATTERNS:
            if pattern.search(line):
                notes.append(f"第 {lineno} 行: 检测到旧数据/缓存接口；建议：{suggestion}")

    if not rewrite_offsets:
        return MigrationFile(path=str(path), rewritten=False, notes=tuple(notes))

    # 按行号倒序替换，避免行号偏移。
    for lineno, new_line in sorted(rewrite_offsets, key=lambda item: item[0], reverse=True):
        lines[lineno] = new_line

    if not dry_run:
        path.write_text("".join(lines), encoding="utf-8")

    return MigrationFile(
        path=str(path),
        rewritten=True,
        changes=tuple(changes),
        notes=tuple(notes),
    )


def _manifest_migration_findings(plugin_dir: Path) -> MigrationFile | None:
    """检查 ``plugin.yaml`` 中需手工迁移的旧字段，返回发现报告。"""
    manifest_path = plugin_dir / "plugin.yaml"
    if not manifest_path.is_file():
        return None
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return MigrationFile(path=str(manifest_path), rewritten=False, notes=("plugin.yaml 不是 UTF-8 编码",))
    notes: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        field = line.split(":", 1)[0].strip()
        if field == "database_access":
            notes.append(f"第 {lineno} 行: database_access 必须迁移为 database_models[].access")
        if field == "cache_keys":
            notes.append(f"第 {lineno} 行: cache_keys 必须迁移为 cache_namespaces")
    return MigrationFile(path=str(manifest_path), rewritten=False, notes=tuple(notes)) if notes else None


def migrate_plugin_dir(
    plugin_dir: str | os.PathLike[str],
    *,
    dry_run: bool = False,
) -> MigrationReport:
    """迁移单个插件目录下的 Python 源码导入路径。"""
    plugin_path = Path(plugin_dir).resolve()
    if not plugin_path.is_dir():
        raise NotADirectoryError(f"插件目录不存在: {plugin_path}")
    files = list(_migrate_file(path, dry_run=dry_run) for path in _iter_python_files(plugin_path))
    manifest_findings = _manifest_migration_findings(plugin_path)
    if manifest_findings is not None:
        files.append(manifest_findings)
    return MigrationReport(plugin_dirs=(str(plugin_path),), files=tuple(files), dry_run=dry_run)


def migrate_directory(
    target_dir: str | os.PathLike[str],
    *,
    dry_run: bool = False,
) -> MigrationReport:
    """迁移目录下所有插件。

    如果 ``target_dir`` 自身就是插件目录（包含 ``backend/`` 或 ``plugin.yaml``），
    则只迁移该插件；否则视为包含多个插件子目录的父目录。
    """
    target = Path(target_dir).resolve()
    if not target.is_dir():
        raise NotADirectoryError(f"目录不存在: {target}")

    if (target / "plugin.yaml").exists() or (target / "backend").is_dir():
        return migrate_plugin_dir(target, dry_run=dry_run)

    plugin_dirs: list[str] = []
    files: list[MigrationFile] = []
    for child in sorted(target.iterdir()):
        if not child.is_dir():
            continue
        if child.name.startswith(".") or child.name.startswith("_"):
            continue
        if not (child / "backend").is_dir() and not (child / "plugin.yaml").exists():
            continue
        plugin_dirs.append(str(child))
        report = migrate_plugin_dir(child, dry_run=dry_run)
        files.extend(report.files)

    return MigrationReport(
        plugin_dirs=tuple(plugin_dirs),
        files=tuple(files),
        dry_run=dry_run,
    )


__all__ = [
    "MigrationFile",
    "MigrationReport",
    "migrate_directory",
    "migrate_plugin_dir",
]
