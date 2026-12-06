"""运行时包（tar.gz + manifest.json）校验与安全解压。"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import tarfile
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .config import (
    MAX_ARCHIVE_BYTES,
    MAX_ARCHIVE_FILES,
    MAX_EXTRACTED_FILE_BYTES,
    MAX_EXTRACTED_TOTAL_BYTES,
)
from .contracts import (
    PACKAGE_ARCH_RE,
    PACKAGE_NAME_RE,
    PACKAGE_VERSION_RE,
    PLUGIN_ID_RE,
    validate_relative_path,
    validate_sha256_hex,
    validate_slug,
)


_ALLOWED_MANIFEST_KEYS = frozenset({
    "schema_version",
    "name",
    "version",
    "arch",
    "archive_sha256",
    "files",
    "executables",
})
_ALLOWED_FILE_ENTRY_KEYS = frozenset({"sha256", "executable", "size"})
_CHUNK_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class VerifiedManifestFile:
    """清单中声明的单个文件条目。"""

    relpath: str
    sha256: str
    executable: bool = False
    size: int | None = None


@dataclass(frozen=True, slots=True)
class VerifiedRuntimeManifest:
    """校验后的运行时包清单。"""

    name: str
    version: str
    arch: str
    archive_sha256: str
    manifest_sha256: str
    files: Mapping[str, VerifiedManifestFile]
    executables: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ExtractedRuntimePackage:
    """安全解压并逐文件完成摘要核验的结果。"""

    install_dir: Path
    archive_sha256: str
    manifest_sha256: str
    file_hashes: dict[str, str]
    executables: tuple[str, ...]


def resolve_source_file_within_roots(
    raw_path: str,
    allowed_roots: tuple[Path, ...],
    *,
    field_name: str,
) -> Path:
    """确认源文件位于允许的插件根目录/数据目录内，且非逃逸符号链接。"""
    if type(raw_path) is not str or not raw_path.strip() or "\x00" in raw_path:
        raise ValueError(f"{field_name} 路径非法")
    if not allowed_roots:
        raise PermissionError(f"缺少允许读取 {field_name} 的根目录")

    candidate = Path(raw_path.strip())
    if not candidate.is_absolute():
        raise ValueError(f"{field_name} 必须是绝对路径")
    resolved = candidate.resolve()
    inside = False
    for root in allowed_roots:
        resolved_root = root.resolve()
        try:
            resolved.relative_to(resolved_root)
            inside = True
            break
        except ValueError:
            continue
    if not inside:
        raise PermissionError(f"{field_name} 超出调用插件允许的目录范围")
    if not resolved.is_file():
        raise FileNotFoundError(f"{field_name} 文件不存在: {resolved}")
    return resolved


def parse_runtime_manifest(
    raw_manifest: Mapping[str, object],
    *,
    expected_name: str,
    expected_version: str,
    expected_arch: str,
    manifest_sha256: str,
) -> VerifiedRuntimeManifest:
    """严格解析并校验运行时包 manifest.json，拒绝未知字段。"""
    if not isinstance(raw_manifest, Mapping):
        raise ValueError("manifest 必须是 JSON 对象")
    unknown_keys = set(raw_manifest.keys()) - _ALLOWED_MANIFEST_KEYS
    if unknown_keys:
        raise ValueError(f"manifest 包含未知字段: {', '.join(sorted(unknown_keys))}")

    schema_version = raw_manifest.get("schema_version", 1)
    if type(schema_version) is not int or schema_version != 1:
        raise ValueError("manifest.schema_version 必须为 1")

    name = validate_slug(raw_manifest.get("name"), field_name="manifest.name", pattern=PACKAGE_NAME_RE)
    version = validate_slug(
        raw_manifest.get("version"),
        field_name="manifest.version",
        pattern=PACKAGE_VERSION_RE,
    )
    arch = validate_slug(raw_manifest.get("arch"), field_name="manifest.arch", pattern=PACKAGE_ARCH_RE)
    if name != expected_name or version != expected_version or arch != expected_arch:
        raise ValueError("manifest 的 name/version/arch 与注册请求不一致")

    archive_sha256_raw = raw_manifest.get("archive_sha256", "")
    archive_sha256 = validate_sha256_hex(
        archive_sha256_raw if archive_sha256_raw is not None else "",
        field_name="manifest.archive_sha256",
        allow_empty=True,
    )

    raw_files = raw_manifest.get("files")
    if not isinstance(raw_files, Mapping) or not raw_files:
        raise ValueError("manifest.files 必须是非空映射")
    if len(raw_files) > MAX_ARCHIVE_FILES:
        raise ValueError(f"manifest.files 数量超过上限 {MAX_ARCHIVE_FILES}")

    raw_executables = raw_manifest.get("executables", ())
    if type(raw_executables) not in {list, tuple}:
        raise ValueError("manifest.executables 必须是列表")
    declared_executables: list[str] = []
    for item in raw_executables:
        rel_exe = validate_relative_path(item, field_name="manifest.executables[]")
        if rel_exe not in declared_executables:
            declared_executables.append(rel_exe)

    files: dict[str, VerifiedManifestFile] = {}
    for raw_relpath, entry in raw_files.items():
        relpath = validate_relative_path(raw_relpath, field_name="manifest.files key")
        if relpath in files:
            raise ValueError(f"manifest.files 存在重复路径: {relpath}")
        if type(entry) is str:
            digest = validate_sha256_hex(entry, field_name=f"manifest.files[{relpath}]")
            is_exec = relpath in declared_executables
            expected_size = None
        elif isinstance(entry, Mapping):
            unknown_entry_keys = set(entry.keys()) - _ALLOWED_FILE_ENTRY_KEYS
            if unknown_entry_keys:
                raise ValueError(
                    f"manifest.files[{relpath}] 包含未知字段: {', '.join(sorted(unknown_entry_keys))}"
                )
            digest = validate_sha256_hex(
                entry.get("sha256"),
                field_name=f"manifest.files[{relpath}].sha256",
            )
            exec_flag = entry.get("executable", False)
            if type(exec_flag) is not bool:
                raise ValueError(f"manifest.files[{relpath}].executable 必须是布尔值")
            is_exec = exec_flag or (relpath in declared_executables)
            raw_size = entry.get("size")
            if raw_size is not None:
                if type(raw_size) is not int or raw_size < 0 or raw_size > MAX_EXTRACTED_FILE_BYTES:
                    raise ValueError(f"manifest.files[{relpath}].size 非法")
                expected_size = raw_size
            else:
                expected_size = None
        else:
            raise ValueError(f"manifest.files[{relpath}] 类型非法")

        if is_exec and relpath not in declared_executables:
            declared_executables.append(relpath)
        files[relpath] = VerifiedManifestFile(
            relpath=relpath,
            sha256=digest,
            executable=is_exec,
            size=expected_size,
        )

    for rel_exe in declared_executables:
        if rel_exe not in files:
            raise ValueError(f"manifest.executables 声明的文件不在 manifest.files 中: {rel_exe}")
    if not declared_executables:
        raise ValueError("manifest 必须至少声明一个可执行文件")

    return VerifiedRuntimeManifest(
        name=name,
        version=version,
        arch=arch,
        archive_sha256=archive_sha256,
        manifest_sha256=manifest_sha256,
        files=files,
        executables=tuple(declared_executables),
    )


def compute_file_sha256(path: Path, *, max_bytes: int | None = None) -> tuple[str, int]:
    """流式计算文件 SHA-256 与字节长度。"""
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f"文件大小超过上限 {max_bytes} 字节")
            digest.update(chunk)
    return digest.hexdigest(), total


def _normalize_tar_member_name(name: str, *, is_dir: bool) -> str | None:
    """规范化并严格校验 tar 成员路径；顶层 '.' 返回 None。"""
    if type(name) is not str or "\x00" in name or "\\" in name:
        raise ValueError(f"归档成员名包含非法字符: {name!r}")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise ValueError(f"归档禁止绝对路径成员: {name!r}")
    stripped = name
    while stripped.startswith("./"):
        stripped = stripped[2:]
    stripped = stripped.rstrip("/")
    if stripped in {"", "."}:
        if is_dir:
            return None
        raise ValueError(f"归档成员路径非法: {name!r}")
    return validate_relative_path(stripped, field_name="archive_member")


def _safe_target_install_dir(
    runtime_root: Path,
    plugin_id: str,
    name: str,
    version: str,
    arch: str,
) -> tuple[Path, Path]:
    """构造位于 runtime_root/<plugin_id>/<name>/<version>/<arch> 内的安全目标目录。"""
    safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
    safe_name = validate_slug(name, field_name="name", pattern=PACKAGE_NAME_RE)
    safe_version = validate_slug(version, field_name="version", pattern=PACKAGE_VERSION_RE)
    safe_arch = validate_slug(arch, field_name="arch", pattern=PACKAGE_ARCH_RE)

    resolved_root = runtime_root.resolve()
    plugin_root = (resolved_root / safe_plugin_id).resolve()
    try:
        plugin_root.relative_to(resolved_root)
    except ValueError as exc:
        raise PermissionError("插件运行时根目录越界") from exc

    target_dir = (plugin_root / safe_name / safe_version / safe_arch).resolve()
    try:
        target_dir.relative_to(plugin_root)
    except ValueError as exc:
        raise PermissionError("运行时包安装路径越界") from exc
    return plugin_root, target_dir


def verify_and_extract_runtime_package(
    *,
    runtime_root: Path,
    plugin_id: str,
    name: str,
    version: str,
    arch: str,
    archive_path: Path,
    raw_manifest: Mapping[str, object],
    manifest_sha256: str,
    expected_archive_sha256: str = "",
) -> ExtractedRuntimePackage:
    """校验 tar.gz 与 manifest.json 并将包原子解压到宿主托管运行时目录。"""
    archive_size = archive_path.stat().st_size
    if archive_size > MAX_ARCHIVE_BYTES:
        raise ValueError(f"运行时归档超过大小上限 {MAX_ARCHIVE_BYTES} 字节")

    actual_archive_sha256, _ = compute_file_sha256(archive_path, max_bytes=MAX_ARCHIVE_BYTES)
    manifest = parse_runtime_manifest(
        raw_manifest,
        expected_name=name,
        expected_version=version,
        expected_arch=arch,
        manifest_sha256=manifest_sha256,
    )

    if expected_archive_sha256 and not hmac.compare_digest(actual_archive_sha256, expected_archive_sha256):
        raise ValueError("运行时归档 SHA-256 与预期不符")
    if manifest.archive_sha256 and not hmac.compare_digest(actual_archive_sha256, manifest.archive_sha256):
        raise ValueError("运行时归档 SHA-256 与 manifest.archive_sha256 不符")

    plugin_root, target_dir = _safe_target_install_dir(runtime_root, plugin_id, name, version, arch)
    plugin_root.mkdir(parents=True, exist_ok=True)
    staging_dir = plugin_root / f".staging-{uuid.uuid4().hex}"
    staging_dir.mkdir(parents=True, exist_ok=False)

    seen_files: dict[str, str] = {}
    total_extracted_bytes = 0
    member_count = 0

    try:
        try:
            with tarfile.open(archive_path, mode="r:gz") as tf:
                for member in tf:
                    member_count += 1
                    if member_count > MAX_ARCHIVE_FILES:
                        raise ValueError(f"归档成员数超过上限 {MAX_ARCHIVE_FILES}")

                    if member.issym() or member.islnk():
                        raise ValueError(f"归档禁止符号链接或硬链接: {member.name!r}")
                    if not (member.isreg() or member.isdir()):
                        raise ValueError(f"归档禁止特殊文件类型: {member.name!r}")

                    relpath = _normalize_tar_member_name(member.name, is_dir=member.isdir())
                    if relpath is None:
                        continue

                    dest_path = (staging_dir / relpath).resolve()
                    try:
                        dest_path.relative_to(staging_dir.resolve())
                    except ValueError as exc:
                        raise ValueError(f"归档成员路径穿越: {member.name!r}") from exc

                    if member.isdir():
                        dest_path.mkdir(parents=True, exist_ok=True)
                        os.chmod(dest_path, 0o755)
                        continue

                    manifest_entry = manifest.files.get(relpath)
                    if manifest_entry is None:
                        raise ValueError(f"归档包含 manifest 未声明的文件: {relpath}")
                    if relpath in seen_files:
                        raise ValueError(f"归档包含重复文件: {relpath}")
                    if member.size < 0 or member.size > MAX_EXTRACTED_FILE_BYTES:
                        raise ValueError(f"归档文件大小越界: {relpath}")

                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    reader = tf.extractfile(member)
                    if reader is None:
                        raise ValueError(f"无法读取归档文件内容: {relpath}")

                    file_digest = hashlib.sha256()
                    file_written = 0
                    with reader, open(dest_path, "wb") as out_handle:
                        while True:
                            chunk = reader.read(_CHUNK_BYTES)
                            if not chunk:
                                break
                            file_written += len(chunk)
                            total_extracted_bytes += len(chunk)
                            if file_written > MAX_EXTRACTED_FILE_BYTES:
                                raise ValueError(f"解压文件超过单文件大小上限: {relpath}")
                            if total_extracted_bytes > MAX_EXTRACTED_TOTAL_BYTES:
                                raise ValueError(f"解压总大小超过上限 {MAX_EXTRACTED_TOTAL_BYTES} 字节")
                            file_digest.update(chunk)
                            out_handle.write(chunk)

                    if file_written != member.size:
                        raise ValueError(f"文件实际字节数与归档头不一致: {relpath}")
                    if manifest_entry.size is not None and file_written != manifest_entry.size:
                        raise ValueError(f"文件大小与 manifest 声明不一致: {relpath}")

                    actual_file_sha256 = file_digest.hexdigest()
                    if not hmac.compare_digest(actual_file_sha256, manifest_entry.sha256):
                        raise ValueError(f"文件 SHA-256 校验失败: {relpath}")

                    os.chmod(dest_path, 0o755 if manifest_entry.executable else 0o644)
                    seen_files[relpath] = actual_file_sha256
        except (tarfile.TarError, EOFError, OSError) as exc:
            if isinstance(exc, ValueError):
                raise
            raise ValueError(f"运行时归档解析失败: {exc}") from exc

        missing = set(manifest.files.keys()) - set(seen_files.keys())
        if missing:
            raise ValueError(f"归档缺少 manifest 声明的文件: {', '.join(sorted(missing))}")

        target_dir.parent.mkdir(parents=True, exist_ok=True)
        backup_dir: Path | None = None
        if target_dir.exists():
            backup_dir = target_dir.parent / f".backup-{uuid.uuid4().hex}"
            target_dir.rename(backup_dir)
        try:
            staging_dir.rename(target_dir)
        except Exception:
            if backup_dir is not None and backup_dir.exists() and not target_dir.exists():
                backup_dir.rename(target_dir)
            raise
        if backup_dir is not None and backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

    return ExtractedRuntimePackage(
        install_dir=target_dir,
        archive_sha256=actual_archive_sha256,
        manifest_sha256=manifest.manifest_sha256,
        file_hashes=seen_files,
        executables=manifest.executables,
    )


def load_manifest_json_file(manifest_path: Path) -> tuple[dict[str, object], str]:
    """读取并计算 manifest.json 内容及 SHA-256。"""
    raw_bytes = manifest_path.read_bytes()
    if len(raw_bytes) > 8 * 1024 * 1024:
        raise ValueError("manifest.json 文件过大")
    manifest_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"manifest.json 解析失败: {exc}") from exc
    if type(parsed) is not dict:
        raise ValueError("manifest.json 顶层必须是 JSON 对象")
    return parsed, manifest_sha256


def canonical_manifest_sha256(raw_manifest: Mapping[str, object]) -> str:
    """为内联 manifest 对象计算确定性 SHA-256。"""
    serialized = json.dumps(
        dict(raw_manifest),
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()
