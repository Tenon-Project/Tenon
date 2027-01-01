"""节点安装制品解析：版本目录发现、S3 上传与预签名 URL 生成。"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings

from src.apps.node_manager.services.node_installer.contracts import InstallArtifact, InstallArtifactBundle
from src.util.s3Utils import file_exists_in_s3, get_presigned_url, upload_file_to_s3


def _base_artifact_root() -> Path:
    """返回本地安装制品根目录（data/node_artifacts）。"""
    base_dir = Path(settings.BASE_DIR)
    return base_dir / "data" / "node_artifacts"


def resolve_install_artifact_version(explicit_version: str | None = None) -> str:
    """解析要使用的安装包版本：显式参数/环境变量优先，否则取目录中最新版。

    Raises:
        FileNotFoundError: 指定版本不存在、制品目录缺失或无可用版本。
    """
    configured = str(explicit_version or os.getenv("TENON_NODE_INSTALLER_VERSION", "") or "").strip()
    root = _base_artifact_root()
    if configured:
        if not (root / configured).exists():
            raise FileNotFoundError(f"节点安装包版本不存在: {configured}")
        return configured
    if not root.exists():
        raise FileNotFoundError(f"节点安装包目录不存在: {root}")
    versions = sorted((item.name for item in root.iterdir() if item.is_dir()), key=_version_sort_key)
    if not versions:
        raise FileNotFoundError("没有可用的节点安装包版本")
    return versions[-1]


def _version_sort_key(raw: str) -> tuple:
    """把版本号拆成数字/文本混合的排序键，供自然序比较。"""
    text = str(raw or "").strip().lstrip("vV")
    parts: list[tuple[int, int | str]] = []
    token = ""
    is_num = None
    for ch in text:
        ch_num = ch.isdigit()
        if ch in ".-_+":
            if token:
                parts.append((0, int(token)) if is_num else (1, token.lower()))
                token = ""
                is_num = None
            continue
        if is_num is None or ch_num == is_num:
            token += ch
            is_num = ch_num
        else:
            parts.append((0, int(token)) if is_num else (1, token.lower()))
            token = ch
            is_num = ch_num
    if token:
        parts.append((0, int(token)) if is_num else (1, token.lower()))
    return tuple(parts)


def list_available_agent_releases() -> list[dict[str, object]]:
    """列出本地制品目录中可用的节点客户端版本及支持的 OS/架构矩阵。"""
    root = _base_artifact_root()
    if not root.exists():
        return []
    releases: list[dict[str, object]] = []
    for ver_dir in sorted((item for item in root.iterdir() if item.is_dir()), key=lambda p: _version_sort_key(p.name), reverse=True):
        targets: list[dict[str, str]] = []
        for os_dir in sorted(item for item in ver_dir.iterdir() if item.is_dir()):
            for arch_dir in sorted(item for item in os_dir.iterdir() if item.is_dir()):
                targets.append({"os": os_dir.name, "arch": arch_dir.name})
        releases.append({"version": ver_dir.name, "targets": targets})
    return releases


def latest_available_agent_version() -> str:
    """返回本地制品目录中最新版本（目录不存在或为空时返回空串）。"""
    configured = str(os.getenv("TENON_NODE_INSTALLER_VERSION", "") or "").strip()
    root = _base_artifact_root()
    if configured and (root / configured).is_dir():
        return configured
    releases = list_available_agent_releases()
    return str(releases[0]["version"]) if releases else ""


def _is_unknown_version(raw: str) -> bool:
    """判断版本串是否为空或字面量 unknown。"""
    normalized = str(raw or "").strip().lstrip("vV").strip().lower()
    return not normalized or normalized == "unknown"


def is_upgrade_available(current_version: str | None, latest_version: str | None = None) -> bool:
    """判断当前版本是否存在可用升级（最新版更高即为 True）。"""
    current = str(current_version or "").strip()
    latest = str(latest_version if latest_version is not None else latest_available_agent_version()).strip()
    if _is_unknown_version(latest):
        return False
    if _is_unknown_version(current):
        return True
    return _version_sort_key(latest) > _version_sort_key(current)


def normalize_os(value: str) -> str:
    """把目标系统名归一化为 windows/linux。

    Raises:
        ValueError: 不支持的目标系统。
    """
    text = str(value or "").strip().lower()
    if text.startswith(("win", "mingw", "msys", "cygwin")):
        return "windows"
    if text.startswith("linux"):
        return "linux"
    raise ValueError(f"不支持的目标系统: {value}")


def normalize_arch(value: str) -> str:
    """把目标架构别名归一化为标准架构名。

    Raises:
        ValueError: 不支持的目标架构。
    """
    text = str(value or "").strip().lower()
    mapping = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "x64": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "loongarch": "loongarch64",
        "loongarch64": "loongarch64",
    }
    if text in mapping:
        return mapping[text]
    if text.startswith("loongarch"):
        return "loongarch64"
    raise ValueError(f"不支持的目标架构: {value}")


def artifact_object_name(version: str, os_name: str, arch: str, filename: str) -> str:
    """构造制品在 S3 中的对象键。"""
    return f"node-client/{version}/{normalize_os(os_name)}/{normalize_arch(arch)}/{filename}"


def local_artifact_path(version: str, os_name: str, arch: str, filename: str) -> Path:
    """构造制品在本地制品目录中的路径。"""
    return _base_artifact_root() / version / normalize_os(os_name) / normalize_arch(arch) / filename


def sha256_file(path: Path) -> str:
    """分块计算文件 SHA-256 摘要。"""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def presign_existing_artifact(object_name: str, *, expires: int = 3600) -> str:
    """为已存在的 S3 对象生成预签名 URL，必要时补 /s3 前缀并绝对化。

    Raises:
        RuntimeError: 预签名 URL 生成失败。
    """
    from src.util.s3Utils import absolute_url

    url = get_presigned_url(object_name, expires=expires)
    if not url:
        raise RuntimeError(f"S3存储 预签名 URL 生成失败: {object_name}")
    # 安装指令由节点执行：票据相对路径必须绝对化。
    target = urlsplit(url)
    base = urlsplit(str(settings.S3.get("PUBLIC_BASE") or ""))
    if (
        target.scheme == base.scheme == "https"
        and target.netloc == base.netloc
        and "X-Amz-Signature=" in target.query
        and not target.path.startswith(("/api/", "/s3/"))
    ):
        return target._replace(path="/s3" + target.path).geturl()
    return absolute_url(url)


def ensure_artifact_uploaded(local_path: Path, object_name: str, *, content_type: str = "application/octet-stream") -> InstallArtifact:
    """确保本地制品已上传 S3（缺失时上传），返回带预签名 URL 与摘要的制品。

    Raises:
        FileNotFoundError: 本地文件不存在。
        RuntimeError: S3 上传失败。
    """
    if not local_path.exists():
        raise FileNotFoundError(str(local_path))
    digest = sha256_file(local_path)
    if not file_exists_in_s3(object_name):
        uploaded = upload_file_to_s3(str(local_path), object_name, content_type=content_type)
        if not uploaded:
            raise RuntimeError(f"安装制品上传 S3存储 失败: {object_name}")
    return InstallArtifact(
        object_name=object_name,
        url=presign_existing_artifact(object_name),
        sha256=digest,
        local_path=str(local_path),
    )


def _artifact(version: str, os_name: str, arch: str, filename: str, *, content_type: str = "application/octet-stream") -> InstallArtifact:
    """解析单个制品文件并确保上传，返回制品对象。"""
    return ensure_artifact_uploaded(
        local_artifact_path(version, os_name, arch, filename),
        artifact_object_name(version, os_name, arch, filename),
        content_type=content_type,
    )


def resolve_artifacts(os_name: str, arch: str, *, version: str | None = None) -> InstallArtifactBundle:
    """解析目标系统所需的全部安装制品集合（Linux 含可选 wheelhouse）。"""
    resolved_version = resolve_install_artifact_version(version)
    normalized_os = normalize_os(os_name)
    normalized_arch = normalize_arch(arch)
    if normalized_os == "windows":
        return InstallArtifactBundle(
            binary=_artifact(resolved_version, normalized_os, normalized_arch, "main.exe"),
            install_script=_artifact(resolved_version, normalized_os, normalized_arch, "install.ps1", content_type="text/plain; charset=utf-8"),
        )
    return InstallArtifactBundle(
        source=_artifact(resolved_version, normalized_os, normalized_arch, "node-source.tar.gz"),
        requirements=_artifact(resolved_version, normalized_os, normalized_arch, "requirements.txt", content_type="text/plain; charset=utf-8"),
        install_script=_artifact(resolved_version, normalized_os, normalized_arch, "install.sh", content_type="text/plain; charset=utf-8"),
        service_template=_artifact(resolved_version, normalized_os, normalized_arch, "node-client.service", content_type="text/plain; charset=utf-8"),
        wheelhouse=_artifact(resolved_version, normalized_os, normalized_arch, "wheelhouse.tar.gz")
        if local_artifact_path(resolved_version, normalized_os, normalized_arch, "wheelhouse.tar.gz").exists()
        else None,
    )


class AgentReleaseGuardError(ValueError):
    """The registered release is unverified or requires an administrator preflight."""


def _trusted_release_dir(version: str) -> Path:
    root = _base_artifact_root().resolve()
    if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}", version):
        raise AgentReleaseGuardError("未登记的节点客户端版本")
    path = root / version
    if not path.is_dir() or path.is_symlink() or path.resolve().parent != root:
        raise AgentReleaseGuardError("未登记的节点客户端版本")
    return path


def _regular_release_file(path: Path, directory: Path) -> bool:
    return path.is_file() and not path.is_symlink() and path.resolve().parent == directory.resolve()


def _protected_source(source: Path) -> bool:
    """Check actual registered archive and optional digest-bound release policy."""
    directory = source.parent
    if not _regular_release_file(source, directory):
        raise AgentReleaseGuardError("无法核验节点客户端源码包")
    metadata = directory / "release-policy.json"
    declared = False
    try:
        if metadata.exists() or metadata.is_symlink():
            if not _regular_release_file(metadata, directory) or metadata.stat().st_size > 65536:
                raise ValueError("invalid metadata")
            value = json.loads(metadata.read_text(encoding="utf-8"))
            if (
                not isinstance(value, dict) or value.get("schema") != 1
                or type(value.get("requires_managed_identity_policy")) is not bool
                or value.get("source_sha256") != sha256_file(source)
            ):
                raise ValueError("invalid metadata")
            declared = value["requires_managed_identity_policy"]
        with tarfile.open(source, "r:gz") as archive:
            count = 0
            for member in archive:
                count += 1
                if count > 100000:
                    raise ValueError("archive too large")
                if member.name.rstrip("/").endswith("/node_agent/plugins/identity_policy.py") or member.name == "node_agent/plugins/identity_policy.py":
                    if not member.isfile():
                        raise ValueError("invalid identity policy")
                    declared = True
            if not count:
                raise ValueError("empty archive")
    except (OSError, tarfile.TarError, ValueError) as exc:
        raise AgentReleaseGuardError("无法核验节点客户端源码包或发行策略") from exc
    return declared


def require_ordinary_agent_release(version: str) -> None:
    """Block panel-controlled installs for any registered protected Linux target."""
    directory = _trusted_release_dir(version)
    for source in directory.glob("linux/*/node-source.tar.gz"):
        if source.parent.is_symlink() or source.parent.parent.is_symlink() or not source.resolve().is_relative_to(directory):
            raise AgentReleaseGuardError("无法核验节点客户端源码包")
        if _protected_source(source):
            raise AgentReleaseGuardError("该节点客户端需要管理员预先审核受管身份策略，请使用已校验的管理员部署流程")


def require_registered_agent_upgrade(payload: dict[str, str]) -> None:
    """Accept only exact registered source/dependencies and their server-owned object URLs."""
    version = payload.get("version", "")
    require_ordinary_agent_release(version)
    directory = _trusted_release_dir(version)
    for source in directory.glob("linux/*/node-source.tar.gz"):
        target = source.parent
        if not _regular_release_file(source, target) or sha256_file(source) != payload.get("source_sha256"):
            continue
        requirements = target / "requirements.txt"
        wheelhouse = target / "wheelhouse.tar.gz"
        requested = [("source", source), ("requirements", requirements)]
        if payload.get("wheelhouse_url") or payload.get("wheelhouse_sha256"):
            requested.append(("wheelhouse", wheelhouse))
        for key, path in requested:
            if not _regular_release_file(path, target) or sha256_file(path) != payload.get(key + "_sha256"):
                raise AgentReleaseGuardError("升级依赖或源码摘要与登记制品不一致")
            try:
                expected = urlsplit(presign_existing_artifact(artifact_object_name(version, "linux", target.name, path.name)))
            except (ValueError, RuntimeError, OSError) as exc:
                raise AgentReleaseGuardError("无法核验升级制品存储对象") from exc
            actual = urlsplit(payload.get(key + "_url", ""))
            if (
                (actual.scheme, actual.netloc) != (expected.scheme, expected.netloc)
                or actual.username or actual.password or actual.fragment
            ):
                raise AgentReleaseGuardError("升级制品来源不是面板登记的存储对象")
            from src.apps.s3_storage.tickets import OBJECT_PROXY_PREFIX, TicketError, verify_ticket
            if actual.path.startswith(OBJECT_PROXY_PREFIX):
                from src.util.s3Utils import get_s3_bucket
                try:
                    ticket = verify_ticket(actual.path[len(OBJECT_PROXY_PREFIX):])
                except TicketError as exc:
                    raise AgentReleaseGuardError("升级制品存储票据无效") from exc
                if ticket.op != "get" or ticket.bucket != get_s3_bucket() or ticket.key != artifact_object_name(version, "linux", target.name, path.name):
                    raise AgentReleaseGuardError("升级制品票据未绑定登记对象")
            elif actual.path != expected.path:
                raise AgentReleaseGuardError("升级制品来源不是面板登记的存储对象")
        return
    raise AgentReleaseGuardError("升级源码摘要与登记制品不一致，禁止未登记升级包")
