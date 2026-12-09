"""SFTPGo 外部鉴权 Hook。

SFTPGo 在密码登录时以 JSON POST 调用本视图，携带 ``username`` / ``password``。
视图校验共享密钥、来源网段、限流与 Redis 凭据后，返回一个完整 SFTPGo 用户对象：
S3 filesystem（provider=1）绑定到该数据集版本的 ``key_prefix``，权限只覆盖当前
前缀内的列表、上传、建目录、覆盖与重命名。S3 凭据只出现在本响应中。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST

from src.util.cache_keys import CACHE_PREFIX_SFTP_AUTH_RATE, CACHE_TTL_SFTP_AUTH_RATE
from src.util.logger import Log

from .config import (
    MAX_HOOK_BODY_BYTES,
    SFTP_HOOK_HEADER,
    is_trusted_source,
    load_hook_secret,
    normalized_s3_endpoint,
    s3_status,
)
from .credentials import SftpCredentialRecord, validate_credential

#: 允许的 SFTPGo 权限：不含 download/delete，避免读取他人文件或删除已上传内容。
#: rename 用于 FileZilla/WinSCP 的临时文件上传策略（xxx.filepart → 正式名）。
_SFTP_PERMISSIONS: tuple[str, ...] = (
    "list",
    "upload",
    "create_dirs",
    "overwrite",
    "rename",
)
#: 同一 IP + 临时用户名每分钟允许的认证尝试次数。
_AUTH_ATTEMPTS_PER_MINUTE = 60
#: 同一来源 IP 每分钟允许的总 Hook 请求次数（覆盖畸形请求与用户名轮换）。
_IP_ATTEMPTS_PER_MINUTE = 1200
#: 同一用户允许的并发 SFTP 会话数。
_MAX_SESSIONS = 4


def _json_error(status: int, code: str) -> JsonResponse:
    """返回不含内部细节的 Hook 错误响应。"""
    return JsonResponse({"error": code}, status=status)


def _rate_limited(identity: str, limit: int) -> bool:
    """固定窗口限流：同一身份每分钟最多 ``limit`` 次。"""
    bucket = int(time.time() // 60)
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]
    key = f"{CACHE_PREFIX_SFTP_AUTH_RATE}{digest}:{bucket}"
    try:
        if cache.add(key, 1, timeout=CACHE_TTL_SFTP_AUTH_RATE):
            return False
        count = int(cache.incr(key))
    except ValueError:
        return False
    except Exception as exc:
        # 缓存不可用时 fail-open 会放大暴力尝试；Hook 由高熵密码与共享密钥保护，
        # 这里记录告警并继续，避免 Redis 抖动导致所有 SFTP 登录失败。
        Log.warning(f"[sftpgo] 认证限流缓存不可用: {type(exc).__name__}")
        return False
    return count > limit


def _parse_credentials(request: HttpRequest) -> tuple[str, str] | None:
    """解析 SFTPGo Hook 请求体，只返回 ``(username, password)``。"""
    content_type = str(request.META.get("CONTENT_TYPE") or "").split(";", 1)[0].strip().lower()
    if content_type not in {"application/json", "text/json"}:
        return None
    try:
        body = request.body
    except Exception:
        return None
    if len(body) > MAX_HOOK_BODY_BYTES:
        return None
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if type(payload) is not dict:
        return None
    username = payload.get("username")
    password = payload.get("password")
    if type(username) is not str or not username.strip():
        return None
    if type(password) is not str or not password:
        return None
    return username.strip(), password


def _sftpgo_user_payload(record: SftpCredentialRecord) -> dict[str, Any]:
    """构造 SFTPGo 标准用户 JSON（含 S3 filesystem）。

    ``access_secret`` 使用 SFTPGo KMS 的 ``BaseSecret`` 形态；裸字符串在
    2.7.x 无法反序列化为该结构。S3 凭据不写入日志、不返回前端。
    """
    s3 = settings.S3
    endpoint = normalized_s3_endpoint()
    if not endpoint:
        raise RuntimeError("S3 endpoint 未配置")
    s3config: dict[str, Any] = {
        "bucket": str(s3.get("BUCKET") or ""),
        "endpoint": endpoint,
        "region": str(settings.SFTPGO.get("S3_REGION") or "us-east-1"),
        "access_key": str(s3.get("ACCESS_KEY") or ""),
        "access_secret": {
            "status": "Plain",
            "payload": str(s3.get("SECRET_KEY") or ""),
        },
        "key_prefix": record.storage_prefix,
        "force_path_style": bool(settings.SFTPGO.get("S3_FORCE_PATH_STYLE")),
    }
    if bool(settings.SFTPGO.get("S3_SKIP_TLS_VERIFY")):
        s3config["skip_tls_verify"] = True
    return {
        "status": 1,
        "username": record.username,
        # S3 后端把 home_dir 当作本地缓冲目录使用，必须是可写目录；
        # 虚拟根由 key_prefix 决定，不能使用只读的 "/"。
        "home_dir": str(settings.SFTPGO.get("HOME_DIR") or "/tmp"),
        "uid": 0,
        "gid": 0,
        "permissions": {"/": list(_SFTP_PERMISSIONS)},
        "filesystem": {
            "provider": 1,
            "s3config": s3config,
        },
        "expiration_date": record.expires_at * 1000,
        "quota_size": record.quota_size,
        "quota_files": record.quota_files,
        "max_sessions": _MAX_SESSIONS,
    }


@csrf_exempt
@require_POST
@sensitive_post_parameters()
def sftp_auth_hook(request: HttpRequest) -> JsonResponse:
    """SFTPGo 密码认证 Hook：校验临时凭据并返回 S3 用户配置。"""
    remote_addr = str(request.META.get("REMOTE_ADDR") or "").strip()
    if not is_trusted_source(remote_addr):
        Log.warning(f"[sftpgo] 拒绝非信任来源的 Hook 请求 ip={remote_addr}")
        return _json_error(403, "forbidden")

    try:
        expected_secret = load_hook_secret()
    except Exception as exc:
        Log.error(f"[sftpgo] Hook 密钥不可用: {type(exc).__name__}")
        return _json_error(503, "unavailable")
    provided_secret = str(request.headers.get(SFTP_HOOK_HEADER) or "")
    if not provided_secret or not hmac.compare_digest(provided_secret, expected_secret):
        Log.warning(f"[sftpgo] Hook 共享密钥校验失败 ip={remote_addr}")
        return _json_error(403, "forbidden")

    if _rate_limited(f"ip:{remote_addr}", _IP_ATTEMPTS_PER_MINUTE):
        Log.warning(f"[sftpgo] Hook 来源 IP 请求超过限流 ip={remote_addr}")
        return _json_error(429, "rate_limited")

    parsed = _parse_credentials(request)
    if parsed is None:
        return _json_error(401, "invalid_credentials")
    username, password = parsed

    if _rate_limited(f"user:{remote_addr}:{username}", _AUTH_ATTEMPTS_PER_MINUTE):
        Log.warning(f"[sftpgo] Hook 认证尝试超过限流 ip={remote_addr} username={username[:19]}")
        return _json_error(429, "rate_limited")

    record = validate_credential(username, password)
    if record is None:
        Log.warning(f"[sftpgo] 临时凭据校验失败 ip={remote_addr} username={username[:19]}")
        return _json_error(401, "invalid_credentials")

    available, reason = s3_status()
    if not available:
        Log.warning(f"[sftpgo] S3 不可用，拒绝 SFTP 登录 reason={reason}")
        return _json_error(503, "unavailable")

    try:
        payload = _sftpgo_user_payload(record)
    except Exception as exc:
        Log.error(f"[sftpgo] 构造 SFTPGo 用户失败: {type(exc).__name__}")
        return _json_error(503, "unavailable")

    response = JsonResponse(payload)
    response["Cache-Control"] = "no-store, max-age=0"
    response["Pragma"] = "no-cache"
    Log.info(
        f"[sftpgo] SFTP 登录已授权 username={record.username} "
        f"plugin={record.plugin_id} prefix={record.storage_prefix}"
    )
    return response


__all__ = ["sftp_auth_hook"]
