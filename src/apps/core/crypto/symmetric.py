"""Tenon 中性对称加密原语（HKDF-SHA384 + AES-256-GCM）。

本模块不依赖 Django ``settings``，可在 ``Tenon/settings.py`` 启动阶段安全导入。
设计要点：
- 新密文统一使用 ``enc:v2:<base64url(nonce_12B || ciphertext || tag_16B)>``；
- 按调用域（``domain``）使用 ``HKDF-SHA384`` 派生独立 256-bit AES-GCM 密钥，并把
  ``domain`` 绑定进 AAD，彻底消除跨用途密钥重用风险；
- 存量 ``Fernet``（``AES-128-CBC + HMAC-SHA256``）仅在调用方显式传入
  ``legacy_fernet_key`` 且 ``TENON_ALLOW_LEGACY_FERNET_READ`` 未禁用时执行只读
  兼容解密；迁移完成并关闭该开关后将直接拒绝旧格式。
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import threading
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

V2_PREFIX = "enc:v2:"
_HKDF_SALT = b"tenon.aead.v2"
_NONCE_BYTES = 12
_MIN_AEAD_BYTES = _NONCE_BYTES + 16
_LEGACY_FERNET_DISABLED_VALUES = frozenset({"0", "false", "no", "off"})

_WARN_LOCK = threading.Lock()
_WARNED_DOMAINS: set[str] = set()


class CryptoSymmetricError(ValueError):
    """对称加解密失败或密文格式无效。"""


class LegacyCipherRejectedError(CryptoSymmetricError):
    """旧版 Fernet 密文已被策略拒绝。"""


def _b64url_encode(raw: bytes) -> str:
    """将字节编码为无填充的 base64url 字符串。"""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    """解码 base64url 字符串并校验其为规范编码。

    Args:
        encoded: base64url 编码文本。

    Returns:
        解码后的原始字节。

    Raises:
        CryptoSymmetricError: 编码为空、解码失败或非规范 base64url。
    """
    if not isinstance(encoded, str) or not encoded:
        raise CryptoSymmetricError("密文编码为空")
    padding = "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except (UnicodeEncodeError, ValueError) as exc:
        raise CryptoSymmetricError("密文 base64url 解码失败") from exc
    if _b64url_encode(raw) != encoded:
        raise CryptoSymmetricError("密文不是规范 base64url 编码")
    return raw


def is_v2_ciphertext(value: object) -> bool:
    """判断值是否为 enc:v2 前缀的 v2 密文。"""
    return isinstance(value, str) and value.startswith(V2_PREFIX) and len(value) > len(V2_PREFIX)


def is_legacy_fernet_token(value: object) -> bool:
    """判断值是否为旧版 Fernet token（gAAAAA 前缀）。"""
    return isinstance(value, str) and value.startswith("gAAAAA")


def is_encrypted_marker(value: object) -> bool:
    """判断值是否为任一受支持格式的加密标记。"""
    return is_v2_ciphertext(value) or is_legacy_fernet_token(value)


def allow_legacy_fernet_read() -> bool:
    """检查环境变量开关是否允许读取旧版 Fernet 密文。"""
    raw = str(os.environ.get("TENON_ALLOW_LEGACY_FERNET_READ") or "1").strip().lower()
    return raw not in _LEGACY_FERNET_DISABLED_VALUES


def derive_domain_key(master_secret: bytes, domain: str) -> bytes:
    """用 HKDF-SHA384 从主密钥材料派生指定域的 256-bit AES-GCM 密钥。

    Args:
        master_secret: 主密钥材料（非空字节串）。
        domain: 加密域标识（非空 ASCII 字符串）。

    Returns:
        派生出的 32 字节域密钥。

    Raises:
        CryptoSymmetricError: 主密钥材料为空或域标识非法。
    """
    if not isinstance(master_secret, (bytes, bytearray)) or not master_secret:
        raise CryptoSymmetricError("主密钥材料不能为空")
    if not isinstance(domain, str) or not domain.isascii() or not domain.strip():
        raise CryptoSymmetricError("加密域标识必须为非空 ASCII 字符串")
    hkdf = HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=_HKDF_SALT,
        info=domain.encode("ascii"),
    )
    return hkdf.derive(bytes(master_secret))


def _warn_legacy_once(domain: str) -> None:
    """对每个域最多一次的旧版 Fernet 密文使用告警（日志失败静默）。"""
    with _WARN_LOCK:
        if domain in _WARNED_DOMAINS:
            return
        _WARNED_DOMAINS.add(domain)
    try:
        from src.util.logger import Log

        Log.warning(
            f"[Crypto] 检测到域 '{domain}' 仍在使用旧版 Fernet 密文，"
            "请运行 `python3 manage.py migrate_crypto_secrets` 完成迁移。"
        )
    except Exception:
        pass


class SymmetricCipher:
    """按域隔离的 AES-256-GCM 对称加解密器。"""

    def __init__(self, master_secret: bytes | str, *, domain: str) -> None:
        """按主密钥材料派生域密钥并初始化 AESGCM 实例。"""
        secret_bytes = (
            master_secret.encode("utf-8")
            if isinstance(master_secret, str)
            else bytes(master_secret)
        )
        self._domain = domain
        self._domain_bytes = domain.encode("ascii")
        self._key = derive_domain_key(secret_bytes, domain)
        self._aead = AESGCM(self._key)

    def _effective_aad(self, aad: bytes = b"") -> bytes:
        """构造实际 AAD：域字节前缀加调用方附加认证数据。"""
        if not aad:
            return self._domain_bytes
        return self._domain_bytes + b"\x00" + aad

    def encrypt(self, plaintext: str | bytes, *, aad: bytes = b"") -> str:
        """加密明文并返回 enc:v2 前缀的 base64url 密文串。

        Args:
            plaintext: 待加密明文（字符串或字节）。
            aad: 附加认证数据，与域字节合并后参与 GCM 认证。

        Returns:
            ``enc:v2:<base64url(nonce || ciphertext || tag)>`` 格式密文。
        """
        raw = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
        nonce = secrets.token_bytes(_NONCE_BYTES)
        ct = self._aead.encrypt(nonce, raw, self._effective_aad(aad))
        return f"{V2_PREFIX}{_b64url_encode(nonce + ct)}"

    def decrypt(
        self,
        ciphertext: str | bytes,
        *,
        aad: bytes = b"",
        legacy_fernet_key: bytes | None = None,
    ) -> bytes:
        """解密密文：v2 格式走 AES-GCM，旧 Fernet 仅在显式传入回退密钥时只读兼容。

        Args:
            ciphertext: 密文串或字节。
            aad: 解密时使用的附加认证数据，须与加密时一致。
            legacy_fernet_key: 旧版 Fernet 密钥；为 None 时不支持旧格式。

        Returns:
            解密后的原始字节。

        Raises:
            CryptoSymmetricError: 密文为空、格式不支持、长度不足、认证失败或旧密文解密失败。
            LegacyCipherRejectedError: 旧版 Fernet 读取已被安全策略禁用。
        """
        text = ciphertext.decode("utf-8") if isinstance(ciphertext, (bytes, bytearray)) else str(ciphertext or "")
        if not text:
            raise CryptoSymmetricError("密文不能为空")
        if text.startswith(V2_PREFIX):
            body = text[len(V2_PREFIX) :]
            raw = _b64url_decode(body)
            if len(raw) < _MIN_AEAD_BYTES:
                raise CryptoSymmetricError("enc:v2 密文长度不足")
            nonce = raw[:_NONCE_BYTES]
            ct = raw[_NONCE_BYTES:]
            try:
                return self._aead.decrypt(nonce, ct, self._effective_aad(aad))
            except InvalidTag as exc:
                raise CryptoSymmetricError("enc:v2 密文认证失败") from exc

        if legacy_fernet_key is not None:
            if not allow_legacy_fernet_read():
                raise LegacyCipherRejectedError("旧版 Fernet 密文已被安全策略禁用")
            try:
                plaintext = Fernet(legacy_fernet_key).decrypt(text.encode("utf-8"))
            except (InvalidToken, ValueError, TypeError) as exc:
                raise CryptoSymmetricError("旧版 Fernet 密文解密失败") from exc
            _warn_legacy_once(self._domain)
            return plaintext

        raise CryptoSymmetricError("不支持的密文格式")


def encrypt_ephemeral_token(
    secret: bytes | str,
    payload: dict[str, Any],
    *,
    domain: str,
    ttl_seconds: int,
    now: float | None = None,
) -> str:
    """签发带过期时间与域隔离的短时效 AES-256-GCM 密文票据（无 Fernet 回退）。"""
    issued_at = int(time.time() if now is None else now)
    body = {
        **dict(payload),
        "issued_at": issued_at,
        "expires_at": issued_at + int(ttl_seconds),
    }
    encoded = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return SymmetricCipher(secret, domain=domain).encrypt(encoded)


def decrypt_ephemeral_token(
    secret: bytes | str,
    token: str,
    *,
    domain: str,
    max_age_seconds: int,
    now: float | None = None,
) -> dict[str, Any]:
    """解密并校验短时效 AES-256-GCM 密文票据。"""
    if not isinstance(token, str) or not token.startswith(V2_PREFIX):
        raise CryptoSymmetricError("短时效票据必须是 enc:v2 格式")
    raw = SymmetricCipher(secret, domain=domain).decrypt(token)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoSymmetricError("短时效票据载荷不是合法 JSON") from exc
    if not isinstance(data, dict):
        raise CryptoSymmetricError("短时效票据载荷格式无效")
    current = time.time() if now is None else float(now)
    issued_at = float(data.get("issued_at") or 0)
    expires_at = float(data.get("expires_at") or 0)
    if issued_at <= 0 or expires_at <= 0:
        raise CryptoSymmetricError("短时效票据缺少时间戳")
    if current > expires_at or (current - issued_at) > max_age_seconds:
        raise CryptoSymmetricError("短时效票据已过期")
    return data


__all__ = [
    "CryptoSymmetricError",
    "LegacyCipherRejectedError",
    "SymmetricCipher",
    "V2_PREFIX",
    "allow_legacy_fernet_read",
    "decrypt_ephemeral_token",
    "derive_domain_key",
    "encrypt_ephemeral_token",
    "is_encrypted_marker",
    "is_legacy_fernet_token",
    "is_v2_ciphertext",
]
