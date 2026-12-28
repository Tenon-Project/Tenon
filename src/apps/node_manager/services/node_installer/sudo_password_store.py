"""节点安装交互式 sudo 密码的短时效安全暂存。

用户在安装任务等待 sudo 密码（``WAITING_SUDO_PASSWORD``）时经 API 提交密码，本模块
用带过期时间的 AES-256-GCM 密文票据（``encrypt_ephemeral_token``）加密后写入 Redis
（短 TTL），worker 重入安装时解密消费一次即删除。

安全要点：
- 密码从不落库、不以明文长期驻留；Redis 中始终是域隔离的密文票据；
- 票据内嵌 ``task_id`` 与过期时间，消费时校验归属并强校验时效，防止跨任务误用与
  过期密码被采信；
- 丢失或过期等价于用户重新提交（见 ``cache_key_registry`` 的恢复策略）。
"""
from __future__ import annotations

from django.conf import settings
from django.core.cache import cache

from src.apps.core.crypto.symmetric import (
    CryptoSymmetricError,
    decrypt_ephemeral_token,
    encrypt_ephemeral_token,
)
from src.util.cache_keys import (
    CACHE_PREFIX_INSTALL_SUDO_PASSWORD,
    CACHE_TTL_INSTALL_SUDO_PASSWORD,
)
from src.util.logger import Log

SUDO_PASSWORD_DOMAIN = "node_install_sudo_password"
MAX_SUDO_PASSWORD_LENGTH = 512


def _redis_key(task_id: str) -> str:
    """构造 sudo 密码票据的 Redis 键。"""
    return f"{CACHE_PREFIX_INSTALL_SUDO_PASSWORD}{task_id}"


def _master_secret() -> bytes:
    """返回票据加密用的主密钥（Django SECRET_KEY 的 UTF-8 字节）。"""
    return settings.SECRET_KEY.encode("utf-8")


def store_sudo_password(task_id: str, plaintext: str, *, ttl_seconds: int = CACHE_TTL_INSTALL_SUDO_PASSWORD) -> None:
    """把 sudo 密码加密后写入 Redis（短 TTL），供 worker 重入消费一次。

    Args:
        task_id (str): 安装任务 ID
        plaintext (str): 用户提交的 sudo 密码明文
        ttl_seconds (int): 暂存有效期（秒），默认 300s
    """
    normalized_task_id = str(task_id or "").strip()
    if not normalized_task_id:
        raise ValueError("task_id 不能为空")
    if not plaintext or not plaintext.strip():
        raise ValueError("sudo 密码不能为空")
    if len(plaintext) > MAX_SUDO_PASSWORD_LENGTH:
        raise ValueError("sudo 密码过长")
    ttl = max(1, int(ttl_seconds))
    token = encrypt_ephemeral_token(
        _master_secret(),
        payload={"task_id": normalized_task_id, "password": plaintext},
        domain=SUDO_PASSWORD_DOMAIN,
        ttl_seconds=ttl,
    )
    cache.set(_redis_key(normalized_task_id), token, timeout=ttl)


def consume_sudo_password(task_id: str) -> str | None:
    """读取并消费 sudo 密码（解密 + 校验归属 + 删除）。

    缺失、解密失败、归属不符或已过期时返回 ``None``（调用方据此回退到等待态）。
    """
    normalized_task_id = str(task_id or "").strip()
    if not normalized_task_id:
        return None
    key = _redis_key(normalized_task_id)
    token = cache.get(key)
    if not token:
        return None
    try:
        payload = decrypt_ephemeral_token(
            _master_secret(),
            str(token),
            domain=SUDO_PASSWORD_DOMAIN,
            max_age_seconds=CACHE_TTL_INSTALL_SUDO_PASSWORD,
        )
    except (CryptoSymmetricError, ValueError, TypeError) as exc:
        Log.warning(f"[NodeInstallSudoPassword] task {normalized_task_id} 密码票据解密失败，忽略: {type(exc).__name__}")
        cache.delete(key)
        return None
    if str(payload.get("task_id") or "") != normalized_task_id:
        Log.warning(f"[NodeInstallSudoPassword] task {normalized_task_id} 密码票据归属不符，丢弃")
        cache.delete(key)
        return None
    cache.delete(key)
    return str(payload.get("password") or "")
