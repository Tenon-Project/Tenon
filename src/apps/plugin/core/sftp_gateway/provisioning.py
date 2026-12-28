"""SFTPGo 二进制的解析、自动下载与完整性校验。

解析顺序：``SFTPGO_BINARY`` → ``<SFTPGO.DATA_DIR>/bin/sftpgo`` → ``PATH`` →
按平台自动下载。下载只允许 HTTPS + 固定版本 + 固定 SHA-256，归档中只提取
根目录的 ``sftpgo`` 普通文件，拒绝符号链接与路径穿越。
"""
from __future__ import annotations

import hashlib
import hmac
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from time import monotonic

from src.util.logger import Log

from .config import data_dir, runtime_assets_dir

#: 固定发布的版本与各平台归档 SHA-256。
PINNED_VERSION = "2.7.6"
PINNED_ASSETS: dict[tuple[str, str], tuple[str, str]] = {
    # (系统, 架构): (归档名后缀, sha256)
    ("linux", "x86_64"): (
        "linux_x86_64",
        "71f5c9ae3284fc20bb606b2cf396db49645f9bdf4dba770cd76d6fd4720d5cb4",
    ),
    ("linux", "arm64"): (
        "linux_arm64",
        "0d5c54a266515ae86a6a534e76c94807453353a1913ba3a26e81b9c20e548937",
    ),
}
_RELEASE_BASE = "https://github.com/drakkan/sftpgo/releases/download"
_PACKAGED_ARCHIVE = Path("/usr/local/share/tenon/sftpgo/release.tar.xz")
_MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
_ARCHIVE_DEADLINE_SECONDS = 600
_MAX_ASSET_FILES = 3000
_MAX_ASSET_BYTES = 64 * 1024 * 1024
_ASSET_DIRECTORIES = {"templates", "static", "openapi"}
_VERSION_RE = re.compile(r"^SFTPGo\s+(\d+)\.(\d+)\.(\d+)", re.MULTILINE)


class SftpGoUnavailable(RuntimeError):
    """SFTPGo 不可用的可诊断原因（供状态接口映射为 i18n 文案）。"""

    def __init__(self, reason: str, message: str = "") -> None:
        """记录可诊断原因码与可选的展示文案。"""
        super().__init__(message or reason)
        self.reason = reason


def binary_path() -> Path:
    """返回自动安装目录中的 SFTPGo 二进制路径。"""
    return data_dir() / "bin" / "sftpgo"


def _executable(path: Path) -> bool:
    """判断路径是普通文件且当前用户可执行。"""
    return path.is_file() and os.access(path, os.X_OK)


def _machine_arch() -> str:
    """把常见架构名收敛为 ``x86_64`` / ``arm64``。"""
    machine = platform.machine().strip().lower()
    if machine in {"x86_64", "amd64"}:
        return "x86_64"
    if machine in {"aarch64", "arm64"}:
        return "arm64"
    return machine


def _platform() -> str:
    """返回当前操作系统标识（linux/darwin）。"""
    return sys.platform


def platform_asset() -> tuple[str, str] | None:
    """返回当前平台对应的 (归档名后缀, sha256)；无官方资产返回 ``None``。"""
    return PINNED_ASSETS.get((_platform(), _machine_arch()))


def sftpgo_version(binary: Path) -> tuple[int, int, int]:
    """执行 ``sftpgo --version`` 并解析版本号。

    Raises:
        SftpGoUnavailable: 二进制不可执行、执行失败或输出无法解析。
    """
    try:
        completed = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            check=False,
            timeout=8,
            env={"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SftpGoUnavailable("binary_unusable", f"SFTPGo 无法执行: {type(exc).__name__}") from exc
    output = (completed.stdout or b"").decode("utf-8", errors="replace")
    match = _VERSION_RE.search(output)
    if completed.returncode != 0 or match is None:
        raise SftpGoUnavailable("binary_unusable", "SFTPGo 版本输出无法解析")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _download_archive(version: str, asset_suffix: str, *, heartbeat: Callable[[], None] | None = None) -> Path:
    """下载版本归档到临时文件并返回路径。

    Raises:
        SftpGoUnavailable: 下载失败或超过大小上限。
    """
    url = f"{_RELEASE_BASE}/v{version}/sftpgo_v{version}_{asset_suffix}.tar.xz"
    if not url.startswith("https://github.com/drakkan/sftpgo/releases/"):
        raise SftpGoUnavailable("download_failed", "SFTPGo 下载地址非法")
    descriptor, temp_name = tempfile.mkstemp(prefix="sftpgo-", suffix=".tar.xz")
    os.close(descriptor)
    target = Path(temp_name)
    total = 0
    deadline = monotonic() + _ARCHIVE_DEADLINE_SECONDS
    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "tenon-sftpgo-provisioner/1.0"},
        )
        with urllib.request.urlopen(request, timeout=25) as response, target.open("wb") as handle:
            while monotonic() < deadline:
                if heartbeat is not None:
                    heartbeat()
                chunk = response.read1(1024 * 1024)
                if not chunk:
                    return target
                total += len(chunk)
                if total > _MAX_ARCHIVE_BYTES:
                    raise SftpGoUnavailable("download_failed", "SFTPGo 归档超过大小上限")
                handle.write(chunk)
            raise SftpGoUnavailable("download_timeout", "SFTPGo 资源下载超时")
    except SftpGoUnavailable:
        target.unlink(missing_ok=True)
        raise
    except Exception as exc:
        target.unlink(missing_ok=True)
        raise SftpGoUnavailable("download_failed", f"SFTPGo 下载失败: {type(exc).__name__}") from exc


def _sha256_file(path: Path) -> str:
    """计算文件 SHA-256。"""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_binary(archive: Path, destination: Path) -> None:
    """只提取归档根目录的 ``sftpgo`` 普通文件并原子安装。"""
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temp_name = tempfile.mkstemp(prefix="sftpgo-bin-", dir=str(destination.parent))
    os.close(descriptor)
    temp_path = Path(temp_name)
    try:
        with tarfile.open(archive, "r:xz") as handle:
            member = next(
                (
                    item
                    for item in handle.getmembers()
                    if item.name == "sftpgo" and item.isfile()
                ),
                None,
            )
            if member is None:
                raise SftpGoUnavailable("download_failed", "SFTPGo 归档缺少 sftpgo 二进制")
            source = handle.extractfile(member)
            if source is None:
                raise SftpGoUnavailable("download_failed", "SFTPGo 归档无法读取二进制")
            with temp_path.open("wb") as target:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    target.write(chunk)
        temp_path.chmod(0o755)
        os.replace(temp_path, destination)
    except SftpGoUnavailable:
        temp_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        temp_path.unlink(missing_ok=True)
        raise SftpGoUnavailable("download_failed", f"SFTPGo 解包失败: {type(exc).__name__}") from exc


def _extract_assets(archive: Path, destination: Path) -> None:
    """从归档中安全解包资源目录到目标位置。

    Args:
        archive: 待解包的 tar.xz 归档路径。
        destination: 资源解包目标目录。

    Raises:
        SftpGoUnavailable: 路径非法、文件类型不支持、超出数量/大小上限或缺少必需模板。
    """
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp_dir = Path(tempfile.mkdtemp(prefix="sftpgo-assets-", dir=str(destination.parent)))
    total_size = 0
    file_count = 0
    try:
        with tarfile.open(archive, "r:xz") as handle:
            for member in handle:
                relative = PurePosixPath(member.name)
                if not relative.parts or relative.parts[0] not in _ASSET_DIRECTORIES:
                    continue
                if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
                    raise SftpGoUnavailable("download_failed", "SFTPGo 资源包路径非法")
                if not (member.isdir() or member.isfile()):
                    raise SftpGoUnavailable("download_failed", "SFTPGo 资源包包含不支持的文件类型")
                target = temp_dir.joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                if member.isdir():
                    target.mkdir(exist_ok=True)
                    continue
                file_count += 1
                total_size += member.size
                if file_count > _MAX_ASSET_FILES or total_size > _MAX_ASSET_BYTES:
                    raise SftpGoUnavailable("download_failed", "SFTPGo 资源包超过大小限制")
                source = handle.extractfile(member)
                if source is None:
                    raise SftpGoUnavailable("download_failed", "SFTPGo 资源文件无法读取")
                with source, target.open("xb") as output:
                    for chunk in iter(lambda: source.read(1024 * 1024), b""):
                        output.write(chunk)
        required_template = temp_dir / "templates" / "email" / "reset-password.html"
        if not required_template.is_file():
            raise SftpGoUnavailable("download_failed", "SFTPGo 资源包缺少邮件模板")
        if destination.exists():
            shutil.rmtree(destination)
        os.replace(temp_dir, destination)
    except SftpGoUnavailable:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise
    except Exception as exc:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise SftpGoUnavailable("download_failed", f"SFTPGo 资源解包失败: {type(exc).__name__}") from exc


def ensure_runtime_assets(binary: Path, *, heartbeat: Callable[[], None] | None = None) -> None:
    """确保运行时资源（模板等）与固定版本二进制匹配且已解包。

    版本不符或资源已存在时直接返回；优先使用容器构建期保留的已校验
    归档离线解包，否则下载并校验后解包。

    Args:
        binary: 已安装的 SFTPGo 二进制路径。
        heartbeat: 下载过程中的心跳回调（可选）。

    Raises:
        SftpGoUnavailable: 版本不匹配、平台无资源包、校验失败或解包失败。
    """
    if sftpgo_version(binary) != tuple(map(int, PINNED_VERSION.split("."))):
        return
    assets = runtime_assets_dir()
    if (assets / "templates" / "email" / "reset-password.html").is_file():
        return
    asset = platform_asset()
    if asset is None:
        raise SftpGoUnavailable("unsupported_arch", "当前平台没有固定版本 SFTPGo 资源包")
    asset_suffix, expected_sha256 = asset
    # Container builds already verify this exact upstream archive before installing
    # the binary. Re-verify the retained archive and extract its matching assets
    # without a second network dependency at startup.
    if _PACKAGED_ARCHIVE.exists():
        if not _PACKAGED_ARCHIVE.is_file() or not _constant_time_equal(
            _sha256_file(_PACKAGED_ARCHIVE), expected_sha256
        ):
            raise SftpGoUnavailable("checksum_mismatch", "内置 SFTPGo 资源包 SHA-256 校验失败")
        _extract_assets(_PACKAGED_ARCHIVE, assets)
        return
    archive = _download_archive(PINNED_VERSION, asset_suffix, heartbeat=heartbeat)
    try:
        actual = _sha256_file(archive)
        if not _constant_time_equal(actual, expected_sha256):
            raise SftpGoUnavailable("checksum_mismatch", "SFTPGo 资源包 SHA-256 校验失败")
        _extract_assets(archive, assets)
    finally:
        archive.unlink(missing_ok=True)


def provision_binary(version: str = PINNED_VERSION, *, heartbeat: Callable[[], None] | None = None) -> Path:
    """下载、校验并安装固定版本的 SFTPGo 二进制。

    Args:
        version: 期望版本；仅支持仓库内固定校验和的版本。

    Returns:
        已安装的二进制路径。

    Raises:
        SftpGoUnavailable: 平台无官方资产、版本不匹配或下载/校验/解包失败。
    """
    if version != PINNED_VERSION:
        raise SftpGoUnavailable(
            "unsupported_version",
            f"仅支持固定校验的 SFTPGo {PINNED_VERSION}，当前配置 {version}",
        )
    asset = platform_asset()
    if asset is None:
        raise SftpGoUnavailable(
            "unsupported_arch",
            f"当前平台 {_platform()}/{_machine_arch()} 无官方 SFTPGo 二进制",
        )
    asset_suffix, expected_sha256 = asset
    archive = _download_archive(version, asset_suffix, heartbeat=heartbeat)
    try:
        actual = _sha256_file(archive)
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or not _constant_time_equal(actual, expected_sha256):
            raise SftpGoUnavailable("checksum_mismatch", "SFTPGo 归档 SHA-256 校验失败")
        destination = binary_path()
        _extract_binary(archive, destination)
        _extract_assets(archive, runtime_assets_dir())
        sftpgo_version(destination)
        Log.info(f"[sftpgo] 已安装 SFTPGo {version} path={destination} sha256={actual}")
        return destination
    finally:
        archive.unlink(missing_ok=True)


def _constant_time_equal(left: str, right: str) -> bool:
    """常量时间比较两个十六进制摘要。"""
    return hmac.compare_digest(left.lower(), right.lower())


def _verified_binary(candidate: Path) -> Path:
    """确认二进制可执行且版本不低于 2.7（配置结构要求）。"""
    version = sftpgo_version(candidate)
    if version < (2, 7, 0):
        raise SftpGoUnavailable(
            "binary_too_old",
            f"SFTPGo 版本过低（{version[0]}.{version[1]}.{version[2]}），需要 2.7+",
        )
    return candidate


def resolve_binary(*, allow_download: bool = True, heartbeat: Callable[[], None] | None = None) -> Path:
    """解析可用的 SFTPGo 二进制，必要时按平台自动下载。

    Raises:
        SftpGoUnavailable: 所有来源均不可用。
    """
    from .config import sftpgo_settings

    configured = str(sftpgo_settings().get("BINARY") or "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if not _executable(candidate):
            raise SftpGoUnavailable("binary_missing", f"SFTPGO_BINARY 不可执行: {candidate}")
        return _verified_binary(candidate)
    installed = binary_path()
    if _executable(installed):
        return _verified_binary(installed)
    on_path = shutil.which("sftpgo")
    if on_path:
        candidate = Path(on_path)
        if _executable(candidate):
            return _verified_binary(candidate)
    if allow_download and bool(sftpgo_settings().get("AUTO_DOWNLOAD")):
        return provision_binary(str(sftpgo_settings().get("VERSION") or PINNED_VERSION), heartbeat=heartbeat)
    raise SftpGoUnavailable(
        "binary_missing",
        "未找到 SFTPGo 二进制：请安装 sftpgo、设置 SFTPGO_BINARY，或开启 SFTPGO_AUTO_DOWNLOAD",
    )


__all__ = [
    "PINNED_ASSETS",
    "PINNED_VERSION",
    "SftpGoUnavailable",
    "binary_path",
    "ensure_runtime_assets",
    "platform_asset",
    "provision_binary",
    "resolve_binary",
    "sftpgo_version",
]
