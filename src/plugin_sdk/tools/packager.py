"""构建可分发的插件归档包。"""

from __future__ import annotations

import os
import re
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.plugin_sdk.tools.manifest import load_manifest, validate_plugin_directory


EXCLUDE_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".vscode",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "data",
    "logs",
    "dist",
})
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".sqlite3", ".db")
EXCLUDE_FILENAMES = frozenset({
    "pyrightconfig.json",
    "tenon-plugin-env.d.ts",
    "tsconfig.plugin.json",
})
LOCKFILE_NAMES = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "requirements.lock",
    "poetry.lock",
    "uv.lock",
})
MAX_ZIP_COMPRESSION_RATIO = 100
MIN_RATIO_CHECK_BYTES = 1024 * 1024
TEXT_SOURCE_SUFFIXES = frozenset({
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".vue",
    ".mjs",
    ".cjs",
    ".sh",
    ".bash",
})
RUNTIME_DOWNLOAD_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE | re.DOTALL)
    for pattern in (
        r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sh|bash|python|python3|node|perl|php)\b",
        r"\b(?:pip|pip3|uv|npm|pnpm|yarn|bun)\s+(?:install|add)\s+https?://",
        r"\bimportScripts\s*\(\s*['\"]https?://",
        r"\beval\s*\([^)]*\bfetch\s*\(",
        r"\bnew\s+Function\s*\([^)]*\bfetch\s*\(",
        r"\bos\.system\s*\([^)]*\b(?:curl|wget)\b[^)]*\|\s*(?:sh|bash|python|python3|node)\b",
        r"\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]*\b(?:curl|wget)\b[^)]*\|\s*(?:sh|bash|python|python3|node)\b",
    )
)


@dataclass(frozen=True)
class PackageResult:
    """打包结果：插件 ID、归档路径、文件清单与供应链摘要。"""

    plugin_id: str
    archive_path: str
    files: tuple[str, ...]
    sha256: str = ""
    supply_chain: dict[str, Any] | None = None

    def to_dict(self) -> dict:
        """转为可序列化字典。"""
        return {
            "plugin_id": self.plugin_id,
            "archive_path": self.archive_path,
            "files": list(self.files),
            "sha256": self.sha256,
            "supply_chain": self.supply_chain or {},
        }


def _should_exclude(path: Path, plugin_dir: Path) -> bool:
    """判断文件是否应从打包中排除（排除目录、编辑器配置、缓存后缀等）。"""
    rel_parts = path.relative_to(plugin_dir).parts
    if any(part in EXCLUDE_DIRS for part in rel_parts):
        return True
    if path.name in EXCLUDE_FILENAMES:
        return True
    if path.name.startswith(".DS_Store"):
        return True
    return path.suffix in EXCLUDE_SUFFIXES


def _sha256_file(path: Path) -> str:
    """分块计算文件的 SHA-256 摘要。"""
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_regular_file(path: Path) -> bool:
    """判断路径是否为普通文件（排除设备、FIFO 等特殊文件）。"""
    mode = os.lstat(path).st_mode
    return stat.S_ISREG(mode)


def _assert_safe_archive_name(arcname: str) -> None:
    """校验归档成员名安全：禁止绝对路径、``..`` 穿越与反斜杠分隔符。

    Args:
        arcname: 归档内成员路径。

    Raises:
        ValueError: 路径非法时抛出。
    """
    normalized = Path(arcname)
    if normalized.is_absolute() or ".." in normalized.parts:
        raise ValueError(f"插件包包含非法路径: {arcname}")
    if "\\" in arcname:
        raise ValueError(f"插件包路径必须使用 POSIX 分隔符: {arcname}")


def _package_supply_chain_scan(plugin_path: Path, manifest: dict[str, Any]) -> tuple[list[str], list[str], dict[str, Any]]:
    """供应链扫描：拒绝软链接/特殊文件/运行时下载模式，核对 lockfile 声明。

    Args:
        plugin_path: 插件根目录。
        manifest: 已解析的清单对象。

    Returns:
        三元组 ``(错误列表, 警告列表, 扫描摘要)``。
    """
    errors: list[str] = []
    warnings: list[str] = []
    lockfiles: list[str] = []
    file_count = 0
    total_bytes = 0
    for path in sorted(plugin_path.rglob("*")):
        if _should_exclude(path, plugin_path):
            continue
        rel = path.relative_to(plugin_path).as_posix()
        if path.is_symlink():
            errors.append(f"禁止打包软链接: {rel}")
            continue
        if path.is_file() and not _is_regular_file(path):
            errors.append(f"禁止打包特殊文件: {rel}")
            continue
        if path.is_file():
            file_count += 1
            total_bytes += path.stat().st_size
            if path.name in LOCKFILE_NAMES:
                lockfiles.append(rel)
            if path.suffix in TEXT_SOURCE_SUFFIXES:
                try:
                    text = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                for pattern in RUNTIME_DOWNLOAD_PATTERNS:
                    if pattern.search(text):
                        errors.append(f"禁止隐藏运行时代码下载逻辑: {rel}")
                        break

    package_format = int(manifest.get("package_format") or 1)
    frontend_dir = plugin_path / ((manifest.get("frontend") or {}).get("root") or "frontend" if isinstance(manifest.get("frontend"), dict) else "frontend")
    if package_format >= 2:
        if frontend_dir.exists() and (frontend_dir / "package.json").exists() and not any(item.startswith(f"{frontend_dir.name}/") and Path(item).name in LOCKFILE_NAMES for item in lockfiles):
            warnings.append("package_format 2 前端插件应提交 lockfile，确保可复现构建")
        build = manifest.get("build") if isinstance(manifest.get("build"), dict) else {}
        declared_lockfiles = build.get("lockfiles") if isinstance(build, dict) else None
        if declared_lockfiles and isinstance(declared_lockfiles, list):
            missing = [str(item) for item in declared_lockfiles if not (plugin_path / str(item)).is_file()]
            for item in missing:
                errors.append(f"manifest build.lockfiles 声明的文件不存在: {item}")

    return errors, warnings, {
        "file_count": file_count,
        "total_bytes": total_bytes,
        "lockfiles": lockfiles,
        "path_policy": "no-absolute-no-traversal",
        "symlink_policy": "reject",
        "runtime_download_policy": "reject-high-confidence",
    }


def _audit_zip_archive(archive_path: Path) -> dict[str, Any]:
    """审计已生成 zip：校验成员名安全并检测压缩炸弹。

    Args:
        archive_path: zip 归档路径。

    Returns:
        审计摘要字典。

    Raises:
        ValueError: 成员路径非法或压缩比异常时抛出。
    """
    entries: list[dict[str, Any]] = []
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            _assert_safe_archive_name(info.filename)
            ratio = 0.0
            if info.compress_size:
                ratio = info.file_size / max(info.compress_size, 1)
            if info.file_size >= MIN_RATIO_CHECK_BYTES and ratio > MAX_ZIP_COMPRESSION_RATIO:
                raise ValueError(
                    f"插件包条目压缩比异常，疑似压缩炸弹: {info.filename} ratio={ratio:.1f}"
                )
            entries.append({
                "path": info.filename,
                "bytes": info.file_size,
                "compressed_bytes": info.compress_size,
                "compression_ratio": round(ratio, 2),
            })
    return {
        "zip_entry_count": len(entries),
        "max_compression_ratio": max((entry["compression_ratio"] for entry in entries), default=0),
        "zip_policy": {
            "max_ratio": MAX_ZIP_COMPRESSION_RATIO,
            "min_ratio_check_bytes": MIN_RATIO_CHECK_BYTES,
        },
    }


def package_plugin(
    plugin_dir: str | os.PathLike[str],
    *,
    output_dir: str | os.PathLike[str] | None = None,
    filename: str = "",
    validate: bool = True,
    allow_warnings: bool = True,
) -> PackageResult:
    """校验并打包插件为可分发 zip 归档。

    Args:
        plugin_dir: 插件根目录。
        output_dir: 输出目录；缺省为插件目录旁的 ``dist/``。
        filename: 归档文件名；缺省为 ``<plugin_id>.zip``。
        validate: 是否先执行 manifest/源码校验。
        allow_warnings: 是否允许带 warning 级问题继续打包。

    Returns:
        打包结果，含归档路径、文件清单、SHA-256 与供应链摘要。

    Raises:
        ValueError: 校验或供应链扫描未通过、路径非法时抛出。
    """
    plugin_path = Path(plugin_dir).resolve()
    if validate:
        report = validate_plugin_directory(plugin_path)
        errors = [issue for issue in report.issues if issue.severity == "error"]
        warnings = [issue for issue in report.issues if issue.severity == "warning"]
        if errors or (warnings and not allow_warnings):
            rendered = "; ".join(f"{issue.code}: {issue.message}" for issue in [*errors, *warnings])
            raise ValueError(f"插件校验未通过: {rendered}")
        plugin_id = report.plugin_id
    else:
        plugin_id = plugin_path.name
    manifest_path = plugin_path / "plugin.yaml"
    manifest = load_manifest(manifest_path) if manifest_path.exists() else {}
    scan_errors, scan_warnings, scan_summary = _package_supply_chain_scan(plugin_path, manifest)
    if scan_errors or (scan_warnings and not allow_warnings):
        rendered = "; ".join([*scan_errors, *scan_warnings])
        raise ValueError(f"插件供应链扫描未通过: {rendered}")

    out_dir = Path(output_dir).resolve() if output_dir else plugin_path.parent / "dist"
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_name = filename or f"{plugin_id}.zip"
    if not archive_name.endswith(".zip"):
        archive_name = f"{archive_name}.zip"
    archive_path = out_dir / archive_name

    files: list[str] = []
    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(plugin_path.rglob("*")):
            if not path.is_file() or _should_exclude(path, plugin_path):
                continue
            if path.is_symlink() or not _is_regular_file(path):
                rel = path.relative_to(plugin_path).as_posix()
                raise ValueError(f"禁止打包软链接或特殊文件: {rel}")
            rel = path.relative_to(plugin_path)
            arcname = Path(plugin_id) / rel
            arcname_text = arcname.as_posix()
            _assert_safe_archive_name(arcname_text)
            zf.write(path, arcname_text)
            files.append(rel.as_posix())
    zip_audit = _audit_zip_archive(archive_path)
    archive_hash = _sha256_file(archive_path)

    return PackageResult(
        plugin_id=plugin_id,
        archive_path=str(archive_path),
        files=tuple(files),
        sha256=archive_hash,
        supply_chain={
            "status": "passed",
            "warnings": scan_warnings,
            **scan_summary,
            **zip_audit,
        },
    )
