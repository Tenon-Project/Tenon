from __future__ import annotations

import hashlib
import os
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings

from src.apps.node_manager.services.node_installer.contracts import InstallArtifact, InstallArtifactBundle
from src.util.s3Utils import file_exists_in_s3, get_presigned_url, upload_file_to_s3


def _base_artifact_root() -> Path:
    base_dir = Path(settings.BASE_DIR)
    return base_dir / "data" / "node_artifacts"


def resolve_install_artifact_version(explicit_version: str | None = None) -> str:
    configured = str(explicit_version or os.getenv("TENON_NODE_INSTALLER_VERSION", "") or "").strip()
    root = _base_artifact_root()
    if configured:
        if not (root / configured).exists():
            raise FileNotFoundError(f"节点安装包版本不存在: {configured}")
        return configured
    if not root.exists():
        raise FileNotFoundError(f"节点安装包目录不存在: {root}")
    versions = sorted(item.name for item in root.iterdir() if item.is_dir())
    if not versions:
        raise FileNotFoundError("没有可用的节点安装包版本")
    return versions[-1]


def normalize_os(value: str) -> str:
    text = str(value or "").strip().lower()
    if text.startswith(("win", "mingw", "msys", "cygwin")):
        return "windows"
    if text.startswith("linux"):
        return "linux"
    raise ValueError(f"不支持的目标系统: {value}")


def normalize_arch(value: str) -> str:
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
    return f"node-client/{version}/{normalize_os(os_name)}/{normalize_arch(arch)}/{filename}"


def local_artifact_path(version: str, os_name: str, arch: str, filename: str) -> Path:
    return _base_artifact_root() / version / normalize_os(os_name) / normalize_arch(arch) / filename


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def presign_existing_artifact(object_name: str, *, expires: int = 3600) -> str:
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
    return ensure_artifact_uploaded(
        local_artifact_path(version, os_name, arch, filename),
        artifact_object_name(version, os_name, arch, filename),
        content_type=content_type,
    )


def resolve_artifacts(os_name: str, arch: str, *, version: str | None = None) -> InstallArtifactBundle:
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
