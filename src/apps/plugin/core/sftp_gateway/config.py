"""宿主托管 SFTPGo 的配置读取、Hook 密钥与来源校验。

本模块只读取部署级配置（环境变量 + ``settings.SFTPGO`` + ``settings.S3``），
不访问数据库，也不创建任何进程或网络连接，可在 Hook、supervisor 与测试中安全复用。
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
from pathlib import Path

from django.conf import settings
from django.http.request import split_domain_port

from src.util.logger import Log

#: SFTPGo Hook 请求头名称。SFTPGo 的 ``http.headers`` 只为匹配前缀的 Hook 请求注入。
SFTP_HOOK_HEADER = "X-SM-SFTP-Hook"
#: 对外暴露给 SFTPGo 的 Hook 路径（仅容器/本机回环可达，nginx 拒绝外部访问）。
SFTP_HOOK_PATH = "/internal/sftp/auth/"
#: 凭据用户名格式：固定前缀 + 16 位十六进制。
SFTP_USERNAME_RE = re.compile(r"^up_[0-9a-f]{16}$")

#: Hook 密钥最短/最长长度，与 runtime control 的密钥文件校验口径一致。
_MIN_SECRET_BYTES = 32
_MAX_SECRET_BYTES = 256
#: 单次 Hook 请求体上限。
MAX_HOOK_BODY_BYTES = 16 * 1024

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")


def sftpgo_settings() -> dict[str, object]:
    """返回 ``settings.SFTPGO`` 的浅拷贝，避免调用方修改模块级配置。"""
    return dict(settings.SFTPGO)


def data_dir() -> Path:
    """返回 SFTPGo 私有数据目录（配置、SQLite、host keys、日志）。"""
    return Path(str(sftpgo_settings()["DATA_DIR"])).expanduser().resolve()


def runtime_assets_dir() -> Path:
    """返回 SFTPGo 运行时共享资源目录。"""
    return data_dir() / "share"


def ensure_private_dir(path: Path) -> Path:
    """创建仅当前用户可访问的目录（0700），并返回同一路径。"""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        path.chmod(0o700)
    except OSError as exc:
        Log.warning(f"[sftpgo] 设置目录权限失败 path={path}: {type(exc).__name__}")
    return path


def hook_secret_file() -> Path:
    """返回自动生成的 Hook 密钥文件路径。"""
    return data_dir() / "hook_secret"


def load_hook_secret() -> str:
    """读取部署级 Hook 共享密钥；未配置时生成并持久化 0600 文件。

    优先级：``SFTPGO_HOOK_SECRET`` → ``SFTPGO_HOOK_SECRET_FILE`` → 自动生成
    ``<data>/hook_secret``。自动生成使用 ``O_EXCL``，多进程并发只会有一个
    写入者，其余读取同一份文件。
    """
    configured = str(sftpgo_settings().get("HOOK_SECRET") or "").strip()
    if configured:
        return _validate_secret(configured, "SFTPGO_HOOK_SECRET")

    secret_file_value = str(sftpgo_settings().get("HOOK_SECRET_FILE") or "").strip()
    secret_file = Path(secret_file_value).expanduser() if secret_file_value else hook_secret_file()
    if secret_file.exists():
        return _validate_secret(_read_secret_file(secret_file), str(secret_file))

    ensure_private_dir(secret_file.parent)
    generated = secrets.token_urlsafe(48)
    try:
        descriptor = os.open(
            secret_file,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(generated)
        return generated
    except FileExistsError:
        return _validate_secret(_read_secret_file(secret_file), str(secret_file))


def _read_secret_file(path: Path) -> str:
    """严格读取密钥文件：普通文件、非符号链接、大小受限。"""
    if path.is_symlink() or not path.is_file():
        raise PermissionError(f"SFTPGo Hook 密钥文件必须是普通文件: {path}")
    size = path.stat().st_size
    if not _MIN_SECRET_BYTES <= size <= _MAX_SECRET_BYTES:
        raise ValueError(f"SFTPGo Hook 密钥长度必须在 {_MIN_SECRET_BYTES}..{_MAX_SECRET_BYTES} 字节")
    return path.read_text(encoding="utf-8").strip()


def _validate_secret(value: str, source: str) -> str:
    """拒绝含控制字符或长度越界的 Hook 密钥。"""
    if not _MIN_SECRET_BYTES <= len(value) <= _MAX_SECRET_BYTES:
        raise ValueError(f"SFTPGo Hook 密钥长度必须在 {_MIN_SECRET_BYTES}..{_MAX_SECRET_BYTES} 字符")
    if any(ord(char) < 33 or ord(char) == 127 for char in value):
        raise ValueError(f"SFTPGo Hook 密钥含空白或控制字符: {source}")
    return value


def panel_hook_url() -> str:
    """返回 SFTPGo 调用的 Panel Hook 绝对地址。"""
    base = str(sftpgo_settings().get("PANEL_INTERNAL_URL") or "").strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise ValueError("SFTPGO_PANEL_INTERNAL_URL 必须是 http(s) 绝对地址")
    return f"{base}{SFTP_HOOK_PATH}"


def resolve_public_host(request_host: str, *, configured: str | None = None) -> str:
    """解析展示给用户的 SFTP 主机名。

    Args:
        request_host: 当前 HTTP 请求的 Host（可能带端口）。
        configured: 显式配置的对外主机名；非空时优先使用。

    Returns:
        不含端口的主机名；请求 Host 非法时回退 ``localhost``。
    """
    explicit = (
        configured
        if configured is not None
        else str(sftpgo_settings().get("PUBLIC_HOST") or "")
    ).strip()
    if explicit:
        return _validate_public_host(explicit)
    domain, _port = split_domain_port(str(request_host or "").strip())
    if domain and _HOSTNAME_RE.fullmatch(domain):
        return domain
    if str(request_host or "").strip().startswith("["):
        candidate = str(request_host).strip().split("]", 1)[0] + "]"
        try:
            ipaddress.IPv6Address(candidate.strip("[]"))
        except ValueError:
            return "localhost"
        return candidate
    return "localhost"


def _validate_public_host(value: str) -> str:
    """校验显式配置的对外主机名，拒绝空白、路径分隔符与控制字符。"""
    if any(char.isspace() or ord(char) < 33 or ord(char) == 127 for char in value):
        raise ValueError("SFTPGO_PUBLIC_HOST 不能包含空白或控制字符")
    if "/" in value or "\\" in value or ":" in value:
        raise ValueError("SFTPGO_PUBLIC_HOST 只填写主机名，不包含端口或路径")
    if len(value) > 253:
        raise ValueError("SFTPGO_PUBLIC_HOST 过长")
    return value


def normalized_s3_endpoint() -> str:
    """返回 SFTPGo 可用的 S3 endpoint（必须带 http/https scheme）。"""
    endpoint = str(
        sftpgo_settings().get("S3_ENDPOINT") or settings.S3.get("ENDPOINT") or ""
    ).strip()
    if not endpoint:
        return ""
    if not endpoint.startswith(("http://", "https://")):
        scheme = "https" if bool(settings.S3.get("SECURE")) else "http"
        endpoint = f"{scheme}://{endpoint}"
    return endpoint.rstrip("/")


def trusted_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """解析允许访问 Hook 的来源 CIDR；非法条目告警后跳过。"""
    raw = str(sftpgo_settings().get("TRUSTED_CIDRS") or "127.0.0.0/8,::1/128")
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw.split(","):
        value = item.strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            Log.warning(f"[sftpgo] 忽略非法 SFTPGO_TRUSTED_CIDRS 条目: {value!r}")
    return tuple(networks) or (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))


def is_trusted_source(remote_addr: str) -> bool:
    """判断请求来源是否在允许的 Hook 来源网段内。

    只信任 TCP 对端地址，不读取 ``X-Forwarded-For``；SFTPGo 与 Panel 同容器/
    同主机运行，正常来源恒为回环地址。external 模式需显式扩大信任网段。
    """
    raw = str(remote_addr or "").strip()
    if not raw:
        return False
    if raw.startswith("::ffff:"):
        raw = raw[len("::ffff:"):]
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return any(address in network for network in trusted_networks())


def s3_status() -> tuple[bool, str]:
    """返回 SFTP 写入所需的 S3 可用性及原因码。

    原因码供状态接口映射为 i18n 文案，不直接暴露内部地址或凭据。
    """
    from src.apps.s3_storage.state import current_mode

    mode = current_mode()
    if not mode.configured:
        return False, "s3_not_configured"
    if mode.degraded:
        return False, "s3_degraded"
    if not normalized_s3_endpoint():
        return False, "s3_not_configured"
    if not str(settings.S3.get("BUCKET") or "").strip():
        return False, "s3_not_configured"
    if not str(settings.S3.get("ACCESS_KEY") or "").strip():
        return False, "s3_not_configured"
    if not str(settings.S3.get("SECRET_KEY") or "").strip():
        return False, "s3_not_configured"
    return True, ""


__all__ = [
    "MAX_HOOK_BODY_BYTES",
    "SFTP_HOOK_HEADER",
    "SFTP_HOOK_PATH",
    "SFTP_USERNAME_RE",
    "data_dir",
    "ensure_private_dir",
    "hook_secret_file",
    "is_trusted_source",
    "load_hook_secret",
    "normalized_s3_endpoint",
    "panel_hook_url",
    "resolve_public_host",
    "s3_status",
    "sftpgo_settings",
    "trusted_networks",
]
