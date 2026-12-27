"""基于 ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM 的密码传输加密服务。

替代传统 RSA-2048 OAEP，支持 Redis 多副本共享及 300s/600s 双窗口平滑轮换。
信封格式：
    ``pqc1.<key_id>.<b64url(kem_ct_1568B)>.<b64url(nonce_12B)>.<b64url(aead_ct+tag)>``
"""
from __future__ import annotations

import base64
import re
import secrets
import threading
import time
from typing import Any, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.core.cache import cache

from src.apps.core.crypto.symmetric import SymmetricCipher
from src.util.cache_keys import (
    CACHE_KEY_PWD_KEM_ACTIVE,
    CACHE_PREFIX_PWD_KEM_KEY,
    CACHE_TTL_PWD_KEM_ACTIVE,
    CACHE_TTL_PWD_KEM_KEY,
)
from src.util.logger import Log

KEM_ALGORITHM_LABEL = "ML-KEM-1024+HKDF-SHA384+AES-256-GCM"
KEM_ENVELOPE_VERSION = "pqc1"
KEM_PUBLIC_KEY_BYTES = 1568
KEM_CIPHERTEXT_BYTES = 1568
KEM_NONCE_BYTES = 12
KEM_MIN_AEAD_BYTES = 16
KEM_MAX_ENVELOPE_CHARS = 8192
_KEM_HKDF_INFO = b"tenon.pwd.transport.pqc1"
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

_LOCK = threading.Lock()
_LOCAL_ACTIVE_KEY_ID: str = ""
_LOCAL_ACTIVE_EXPIRES_AT: float = 0.0
_LOCAL_KEY_RECORDS: dict[str, dict[str, Any]] = {}


class PasswordKemError(ValueError):
    """密码传输 KEM 信封解析、密钥查找或解密失败。"""


def _b64url_encode(raw: bytes) -> str:
    """将字节编码为无填充 base64url 字符串。"""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str, *, label: str) -> bytes:
    """解码 base64url 字符串并校验规范格式。

    Args:
        encoded: 待解码的 base64url 字符串。
        label: 错误信息中标识字段名的标签。

    Returns:
        解码后的字节。

    Raises:
        PasswordKemError: 字符串为空、非法 base64url 或非规范编码时。
    """
    if not isinstance(encoded, str) or not encoded:
        raise PasswordKemError(f"{label} 为空")
    padding = "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except (UnicodeEncodeError, ValueError) as exc:
        raise PasswordKemError(f"{label} 不是合法 base64url") from exc
    if _b64url_encode(raw) != encoded:
        raise PasswordKemError(f"{label} 不是规范 base64url")
    return raw


def _seed_cipher() -> SymmetricCipher:
    """构造用于加密 ML-KEM 私钥种子的对称加密器（派生自 SECRET_KEY）。

    Raises:
        PasswordKemError: SECRET_KEY 未配置时。
    """
    secret = str(settings.SECRET_KEY or "")
    if not secret:
        raise PasswordKemError("SECRET_KEY 未配置")
    return SymmetricCipher(secret.encode("utf-8"), domain="pwd_kem_seed")


def _prune_local_records(now: float) -> None:
    """清理进程内已过宽限期的密钥记录。"""
    expired = [
        kid
        for kid, rec in _LOCAL_KEY_RECORDS.items()
        if float(rec.get("grace_expires_at") or 0) <= now
    ]
    for kid in expired:
        _LOCAL_KEY_RECORDS.pop(kid, None)


def _store_key_record(key_id: str, record: dict[str, Any]) -> None:
    """写入密钥记录到进程内窗口与 Redis 缓存（缓存失败时回退进程内）。"""
    global _LOCAL_ACTIVE_KEY_ID, _LOCAL_ACTIVE_EXPIRES_AT
    _prune_local_records(time.time())
    _LOCAL_KEY_RECORDS[key_id] = record
    _LOCAL_ACTIVE_KEY_ID = key_id
    _LOCAL_ACTIVE_EXPIRES_AT = float(record["expires_at"])
    try:
        cache.set(f"{CACHE_PREFIX_PWD_KEM_KEY}{key_id}", record, timeout=CACHE_TTL_PWD_KEM_KEY)
        cache.set(CACHE_KEY_PWD_KEM_ACTIVE, key_id, timeout=CACHE_TTL_PWD_KEM_ACTIVE)
    except Exception as exc:
        Log.warning(f"[PasswordKEM] 写入缓存失败，回退进程内密钥窗口: {type(exc).__name__}")


def _load_active_key_id() -> str | None:
    """读取当前活跃密钥 ID：优先 Redis，缓存故障时回退进程内窗口。"""
    try:
        active = cache.get(CACHE_KEY_PWD_KEM_ACTIVE)
        if isinstance(active, str) and _KEY_ID_RE.fullmatch(active):
            return active
        return None
    except Exception:
        pass
    now = time.time()
    if _LOCAL_ACTIVE_KEY_ID and _LOCAL_ACTIVE_EXPIRES_AT > now:
        return _LOCAL_ACTIVE_KEY_ID
    return None


def _load_key_record(key_id: str) -> dict[str, Any] | None:
    """按 ID 读取密钥记录：优先 Redis，缓存故障时回退进程内窗口。"""
    try:
        record = cache.get(f"{CACHE_PREFIX_PWD_KEM_KEY}{key_id}")
        if isinstance(record, dict):
            return record
        return None
    except Exception:
        pass
    now = time.time()
    _prune_local_records(now)
    record = _LOCAL_KEY_RECORDS.get(key_id)
    if isinstance(record, dict) and float(record.get("grace_expires_at") or 0) > now:
        return record
    return None


def _generate_and_store_key_record() -> dict[str, Any]:
    """生成新的 ML-KEM-1024 密钥对，加密种子后落缓存并返回记录。"""
    now = int(time.time())
    key_id = f"kem_{now}_{secrets.token_hex(6)}"
    private_key = MLKEM1024PrivateKey.generate()
    seed = private_key.private_bytes_raw()
    public_raw = private_key.public_key().public_bytes_raw()
    record = {
        "key_id": key_id,
        "public_key": base64.b64encode(public_raw).decode("ascii"),
        "seed_ciphertext": _seed_cipher().encrypt(seed),
        "created_at": now,
        "expires_at": now + CACHE_TTL_PWD_KEM_ACTIVE,
        "grace_expires_at": now + CACHE_TTL_PWD_KEM_KEY,
    }
    _store_key_record(key_id, record)
    return record


def get_active_public_key_bundle() -> dict[str, object]:
    """返回当前活跃的 ML-KEM-1024 公钥信息。"""
    with _LOCK:
        active_id = _load_active_key_id()
        record = _load_key_record(active_id) if active_id else None
        now = int(time.time())
        if record is None or int(record.get("expires_at") or 0) <= now:
            record = _generate_and_store_key_record()
        return {
            "algorithm": KEM_ALGORITHM_LABEL,
            "envelope_version": KEM_ENVELOPE_VERSION,
            "key_id": str(record["key_id"]),
            "public_key": str(record["public_key"]),
            "expires_at": int(record["expires_at"]),
        }


def _derive_aead_key(shared_secret: bytes, key_id: str) -> bytes:
    """从 KEM 共享秘密派生 32 字节 AEAD 密钥（HKDF-SHA384）。"""
    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=key_id.encode("ascii"),
        info=_KEM_HKDF_INFO,
    ).derive(shared_secret)


def encrypt_password_envelope(
    plaintext: str,
    bundle: Mapping[str, Any] | None = None,
) -> str:
    """使用 ML-KEM-1024 公钥包构造 ``pqc1`` 密码信封（主要供服务端测试及工具使用）。"""
    resolved = dict(bundle) if bundle is not None else get_active_public_key_bundle()
    if resolved.get("envelope_version") != KEM_ENVELOPE_VERSION:
        raise PasswordKemError("不支持的密码信封版本")
    key_id = str(resolved.get("key_id") or "")
    if not _KEY_ID_RE.fullmatch(key_id):
        raise PasswordKemError("公钥 key_id 非法")
    try:
        pub_raw = base64.b64decode(str(resolved.get("public_key") or "").encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise PasswordKemError("公钥 base64 格式非法") from exc
    if len(pub_raw) != KEM_PUBLIC_KEY_BYTES:
        raise PasswordKemError("ML-KEM-1024 公钥长度非法")

    pub_key = MLKEM1024PublicKey.from_public_bytes(pub_raw)
    shared_secret, kem_ct = pub_key.encapsulate()
    aes_key = _derive_aead_key(shared_secret, key_id)
    nonce = secrets.token_bytes(KEM_NONCE_BYTES)
    aad = f"{KEM_ENVELOPE_VERSION}.{key_id}".encode("ascii")
    aead_ct = AESGCM(aes_key).encrypt(nonce, str(plaintext).encode("utf-8"), aad)
    return (
        f"{KEM_ENVELOPE_VERSION}.{key_id}."
        f"{_b64url_encode(kem_ct)}.{_b64url_encode(nonce)}.{_b64url_encode(aead_ct)}"
    )


def decrypt_password_envelope(envelope: str) -> str:
    """解密浏览器提交的 ``pqc1`` ML-KEM-1024 密码传输信封。"""
    if not isinstance(envelope, str) or not envelope or len(envelope) > KEM_MAX_ENVELOPE_CHARS:
        raise PasswordKemError("密码信封缺失或长度超限")
    parts = envelope.split(".")
    if len(parts) != 5:
        raise PasswordKemError("密码信封格式非法")
    version, key_id, kem_b64, nonce_b64, aead_b64 = parts
    if version != KEM_ENVELOPE_VERSION:
        raise PasswordKemError("不支持的密码信封版本")
    if not _KEY_ID_RE.fullmatch(key_id):
        raise PasswordKemError("密码信封 key_id 非法")

    kem_ct = _b64url_decode(kem_b64, label="kem_ct")
    nonce = _b64url_decode(nonce_b64, label="nonce")
    aead_ct = _b64url_decode(aead_b64, label="aead_ct")
    if len(kem_ct) != KEM_CIPHERTEXT_BYTES:
        raise PasswordKemError("ML-KEM-1024 密文长度非法")
    if len(nonce) != KEM_NONCE_BYTES:
        raise PasswordKemError("AEAD nonce 长度非法")
    if len(aead_ct) < KEM_MIN_AEAD_BYTES:
        raise PasswordKemError("AEAD 密文长度不足")

    record = _load_key_record(key_id)
    if record is None:
        raise PasswordKemError("密码传输密钥已过期或不存在")

    seed = _seed_cipher().decrypt(str(record.get("seed_ciphertext") or ""))
    private_key = MLKEM1024PrivateKey.from_seed_bytes(seed)
    shared_secret = private_key.decapsulate(kem_ct)
    aes_key = _derive_aead_key(shared_secret, key_id)
    aad = f"{KEM_ENVELOPE_VERSION}.{key_id}".encode("ascii")
    try:
        plaintext_bytes = AESGCM(aes_key).decrypt(nonce, aead_ct, aad)
    except InvalidTag as exc:
        raise PasswordKemError("密码信封 AEAD 认证失败") from exc
    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PasswordKemError("密码明文编码无效") from exc


__all__ = [
    "KEM_ALGORITHM_LABEL",
    "KEM_ENVELOPE_VERSION",
    "PasswordKemError",
    "decrypt_password_envelope",
    "encrypt_password_envelope",
    "get_active_public_key_bundle",
]
