"""插件能力声明一致性静态检查。

背景：FakeHost 与真实宿主的语义分歧曾连续放行三类「上线即 500」的缺陷——
manifest 缺 storage 能力块导致 ``ctx.object_storage`` 为 None、预签名
``content_type`` 用通配 MIME 被白名单精确匹配拒绝、list 请求页大小超过
模型声明 ``max_page_size``。这些缺陷在 FakeHost 单测里全部「正常工作」，
只有真实宿主才会拒绝。

本模块在发布前做纯静态判定（AST + manifest 解析），把三类缺陷挡在
构建阶段。检查规则刻意保守：只对**可静态确证**的形态报违规，无法归属
的表达式跳过，避免误报淹没信号。
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class CapabilityViolation:
    """一条能力声明一致性的违规记录。"""

    plugin_id: str
    rule: str
    file: str
    line: int
    message: str

    def to_dict(self) -> dict[str, object]:
        """转为可序列化的字典结构，供报告输出使用。"""
        return {
            "plugin_id": self.plugin_id,
            "rule": self.rule,
            "file": self.file,
            "line": self.line,
            "message": self.message,
        }


def _nested_plugin_dirs(plugins_root: Path) -> list[Path]:
    """嵌套感知的插件目录本地扫描（与 PluginLoader.discover_plugin_dirs 同语义）。

    独立架构检查脚本运行在无 Django 环境下，无法导入加载器；此时使用该
    本地回退实现，保证平铺（``根/<plugin-id>/plugin.yaml``）与一层分组
    （``根/<group>/<plugin-id>/plugin.yaml``）两种布局的发现结果一致。
    """
    if not plugins_root.is_dir():
        return []
    dirs: list[Path] = []
    for entry in sorted(plugins_root.iterdir()):
        if not entry.is_dir() or "." in entry.name:
            continue
        if (entry / "plugin.yaml").is_file():
            dirs.append(entry)
            continue
        # 一层分组目录：组内再扫一层
        for sub_entry in sorted(entry.iterdir()):
            if (
                sub_entry.is_dir()
                and "." not in sub_entry.name
                and (sub_entry / "plugin.yaml").is_file()
            ):
                dirs.append(sub_entry)
    return dirs


def _iter_plugin_dirs(plugins_root: Path) -> list[tuple[str, Path]]:
    """返回 (plugin_id, 插件目录) 列表；无 plugin.yaml 的目录跳过。

    优先复用加载器的嵌套感知发现（平铺与一层分组布局都会枚举）；
    独立脚本无 Django 环境时回退到同语义的本地扫描。plugin_id 仍取
    插件目录 basename。
    """
    try:
        from src.apps.plugin.core.loader import PluginLoader

        discovered = [Path(path) for path in PluginLoader().discover_plugin_dirs(str(plugins_root))]
    except Exception:
        discovered = _nested_plugin_dirs(plugins_root)
    return [(path.name, path) for path in sorted(discovered)]


def _load_manifest(plugin_dir: Path) -> dict | None:
    """安全解析插件目录下的 plugin.yaml，失败或结构非字典时返回 None。"""
    manifest_path = plugin_dir / "plugin.yaml"
    try:
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    return manifest if isinstance(manifest, dict) else None


def _declared_max_page_sizes(manifest: dict) -> list[int]:
    """收集 database_models 里声明的全部 max_page_size。"""
    sizes: list[int] = []
    for model in manifest.get("database_models") or []:
        if not isinstance(model, dict):
            continue
        access = model.get("access")
        if isinstance(access, dict) and access.get("max_page_size"):
            try:
                sizes.append(int(access["max_page_size"]))
            except (TypeError, ValueError):
                continue
    return sizes


def _uses_object_storage(backend_dir: Path) -> tuple[bool, list[tuple[Path, int]]]:
    """判定插件 backend 是否引用对象存储 Port；返回 (是否使用, 引用位置)。"""
    uses = False
    references: list[tuple[Path, int]] = []
    for py_file in sorted(backend_dir.rglob("*.py")):
        try:
            source = py_file.read_text(encoding="utf-8")
        except OSError:
            continue
        if "object_storage" not in source:
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            uses = True
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "object_storage":
                uses = True
                references.append((py_file, node.lineno))
    return uses, references


def find_storage_capability_violations(plugins_root: Path) -> list[CapabilityViolation]:
    """代码引用对象存储 Port 但 manifest 未声明顶层 storage 块。

    宿主只在 manifest 声明 ``storage:`` 时注入 ``context.storage``；
    未声明时 Port 为 None，上传/下载/清理全部在运行时失败。
    """
    violations: list[CapabilityViolation] = []
    for plugin_id, plugin_dir in _iter_plugin_dirs(plugins_root):
        backend_dir = plugin_dir / "backend"
        if not backend_dir.is_dir():
            continue
        uses, references = _uses_object_storage(backend_dir)
        if not uses:
            continue
        manifest = _load_manifest(plugin_dir)
        if manifest is None:
            violations.append(CapabilityViolation(
                plugin_id=plugin_id, rule="storage-capability-missing",
                file=str(plugin_dir / "plugin.yaml"), line=0,
                message="plugin.yaml 无法解析，无法确认 storage 能力声明",
            ))
            continue
        if not manifest.get("storage"):
            first_ref = references[0] if references else (backend_dir, 0)
            violations.append(CapabilityViolation(
                plugin_id=plugin_id, rule="storage-capability-missing",
                file=str(first_ref[0]), line=first_ref[1],
                message=(
                    "代码引用 object_storage Port，但 plugin.yaml 未声明顶层 "
                    "storage 能力块；宿主不会注入 context.storage，运行时为 None"
                ),
            ))
    return violations


_MIME_PATTERN_RULE = "presigned-content-type-wildcard"


def _literal_string(node: ast.AST) -> str | None:
    """提取字符串字面量节点的值；非字面量返回 None。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def find_presigned_content_type_violations(plugins_root: Path) -> list[CapabilityViolation]:
    """预签名上传的 content_type 字面量必须是具体 MIME，不允许通配。

    宿主按 manifest 白名单**精确匹配** content_type；``image/*`` 之类的
    通配值必然被拒，且与浏览器 PUT 实际携带的类型不一致。
    """
    violations: list[CapabilityViolation] = []
    for plugin_id, plugin_dir in _iter_plugin_dirs(plugins_root):
        backend_dir = plugin_dir / "backend"
        if not backend_dir.is_dir():
            continue
        for py_file in sorted(backend_dir.rglob("*.py")):
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"))
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                if node.func.attr != "presigned_put":
                    continue
                for keyword in node.keywords:
                    if keyword.arg != "content_type":
                        continue
                    literal = _literal_string(keyword.value)
                    if literal is None:
                        continue
                    normalized = literal.split(";", 1)[0].strip().lower()
                    main_type, _, sub_type = normalized.partition("/")
                    if not sub_type or "*" in main_type or "*" in sub_type:
                        violations.append(CapabilityViolation(
                            plugin_id=plugin_id, rule=_MIME_PATTERN_RULE,
                            file=str(py_file), line=node.lineno,
                            message=(
                                f"presigned_put 的 content_type 字面量 {literal!r} "
                                "是通配 MIME；宿主白名单按具体类型精确匹配，必须使用真实类型"
                            ),
                        ))
    return violations


_PAGE_SIZE_RULE = "page-size-exceeds-declaration"


def _page_size_literal(node: ast.AST) -> int | None:
    """解析 page_size 关键字参数的字面量；仅接受正整数常量。"""
    if not isinstance(node, ast.Constant) or isinstance(node.value, bool):
        return None
    if not isinstance(node.value, int) or node.value <= 0:
        return None
    return node.value


def find_page_size_violations(plugins_root: Path) -> list[CapabilityViolation]:
    """插件代码里 DataQuery 的页大小字面量不得超过声明的最大 max_page_size。

    只检查 ``DataQuery(page_size=...)`` 构造——数据网关的模型 list 才受
    模型声明 ``max_page_size`` 约束；``ctx.users.list_visible`` 等宿主系统
    服务有自己的分页契约（如用户目录 1..500），不适用该规则。字面量大于
    该插件全部声明的最大值才判违规（此时无论落在哪个模型上都必然越界）；
    精确归属的等式由插件守护单测覆盖。
    """
    violations: list[CapabilityViolation] = []
    for plugin_id, plugin_dir in _iter_plugin_dirs(plugins_root):
        backend_dir = plugin_dir / "backend"
        if not backend_dir.is_dir():
            continue
        manifest = _load_manifest(plugin_dir)
        if manifest is None:
            continue
        declared = _declared_max_page_sizes(manifest)
        if not declared:
            continue
        ceiling = max(declared)
        for py_file in sorted(backend_dir.rglob("*.py")):
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"))
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if not (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "DataQuery"
                ):
                    continue
                for keyword in node.keywords:
                    if keyword.arg != "page_size":
                        continue
                    literal = _page_size_literal(keyword.value)
                    if literal is not None and literal > ceiling:
                        violations.append(CapabilityViolation(
                            plugin_id=plugin_id, rule=_PAGE_SIZE_RULE,
                            file=str(py_file), line=node.lineno,
                            message=(
                                f"DataQuery page_size={literal} 超过该插件声明的最大 "
                                f"max_page_size={ceiling}，宿主会以 PluginQuotaError 拒绝"
                            ),
                        ))
    return violations


def find_capability_violations(plugins_root: Path) -> list[CapabilityViolation]:
    """聚合全部能力声明一致性检查。"""
    return [
        *find_storage_capability_violations(plugins_root),
        *find_presigned_content_type_violations(plugins_root),
        *find_page_size_violations(plugins_root),
    ]
