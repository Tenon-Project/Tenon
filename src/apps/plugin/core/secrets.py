"""
插件密钥服务

提供插件敏感配置的加密存储和安全管理功能。
支持：
- AES-256-GCM 对称加密（HKDF-SHA384 域隔离；生产环境使用 PLUGIN_SECRET_MASTER_KEY，开发环境使用 SECRET_KEY）
- 兼容读取旧版 Fernet 密文（受 TENON_ALLOW_LEGACY_FERNET_READ 控制）
- 密钥轮换（key_version）
- API响应脱敏
- 审计日志脱敏
"""

import base64
import hashlib
import hmac
import logging
import os
import threading
from dataclasses import dataclass, field
from typing import Optional, Tuple

from django.conf import settings
from django.core.cache import cache

from src.apps.core.crypto.symmetric import (
    CryptoSymmetricError,
    SymmetricCipher,
    is_encrypted_marker,
    is_v2_ciphertext,
)

logger = logging.getLogger(__name__)

SECRET_KEY_VERSION_PREFIX = "plugin:secret:version:"

# 密钥版本TTL（7天）
KEY_VERSION_TTL = 7 * 24 * 3600


@dataclass(frozen=True, slots=True)
class PreparedSecretValue:
    """预处理后的插件密钥值，含密文、密钥版本、指纹与脱敏值。"""

    plugin_instance_id: str
    namespace: str
    key: str
    encrypted_value: str = field(repr=False)
    key_version: int = 0
    value_fingerprint: str = field(default="", repr=False)
    masked_value: str = ""


class SecretService:
    """插件密钥服务"""
    
    def __init__(self):
        """初始化密钥服务，加密器与主密钥延迟创建。"""
        self._cipher = None
        self._legacy_fernet_key = None
        self._master_key = None
    
    def _get_master_key(self) -> bytes:
        """获取主密钥（优先使用环境变量，回退到SECRET_KEY）"""
        if self._master_key is not None:
            return self._master_key
        
        # 优先使用专用密钥
        env_key = os.environ.get('PLUGIN_SECRET_MASTER_KEY', '')
        if env_key:
            self._master_key = hashlib.sha256(env_key.encode()).digest()
            return self._master_key
        
        # 开发环境回退到SECRET_KEY（打印警告）
        logger.warning(
            "使用SECRET_KEY作为插件密钥主密钥（仅限开发环境）。"
            "生产环境请设置PLUGIN_SECRET_MASTER_KEY环境变量。"
        )
        secret_key = settings.SECRET_KEY
        self._master_key = hashlib.sha256(secret_key.encode()).digest()
        return self._master_key
    
    def _get_cipher(self) -> SymmetricCipher:
        """获取 AES-256-GCM 加密器（延迟初始化）。"""
        if self._cipher is None:
            self._cipher = SymmetricCipher(self._get_master_key(), domain="plugin_secret")
        return self._cipher

    def _get_legacy_fernet_key(self) -> bytes:
        """派生旧版 PBKDF2-Fernet 密钥（仅用于存量只读兼容）。"""
        if self._legacy_fernet_key is not None:
            return self._legacy_fernet_key
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        master_key = self._get_master_key()
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"tenon_plugin_secret",
            iterations=100000,
        )
        self._legacy_fernet_key = base64.urlsafe_b64encode(kdf.derive(master_key))
        return self._legacy_fernet_key

    def encrypt(self, plaintext: str, *, key_version: int | None = None) -> Tuple[str, int]:
        """加密明文

        Args:
            plaintext: 明文字符串

        Returns:
            (密文字符串, key_version)
        """
        cipher = self._get_cipher()
        if key_version is None:
            key_version = self.current_key_version()
        if type(key_version) is not int or not 0 < key_version <= 2**31 - 1:
            raise ValueError("插件密钥版本无效")
        encrypted = cipher.encrypt(plaintext.encode("utf-8"))
        return encrypted, key_version

    def decrypt(self, ciphertext: str, key_version: int = 0) -> str:
        """解密密文（支持 enc:v2 与受控旧版 Fernet 兼容读）"""
        cipher = self._get_cipher()
        try:
            decrypted = cipher.decrypt(
                ciphertext,
                legacy_fernet_key=self._get_legacy_fernet_key(),
            )
            return decrypted.decode("utf-8")
        except CryptoSymmetricError as e:
            logger.error(f"解密失败: {e}")
            raise ValueError("密钥解密失败") from e

    def fingerprint(
        self,
        plugin_instance_id: str,
        namespace: str,
        key: str,
        plaintext: str,
    ) -> str:
        """返回用于精确重放比较的宿主密钥指纹。"""
        values = (plugin_instance_id, namespace, key, plaintext)
        if any(type(value) is not str or value == "" for value in values):
            raise TypeError("插件密钥指纹输入必须是非空字符串")

        fingerprint_key = hmac.new(
            self._get_master_key(),
            b"tenon:plugin-secret-fingerprint-key:v1",
            hashlib.sha256,
        ).digest()
        framed = bytearray(b"tenon:plugin-secret-claim:v2")
        for value in values:
            encoded = value.encode("utf-8")
            framed.extend(len(encoded).to_bytes(8, "big"))
            framed.extend(encoded)
        return hmac.new(fingerprint_key, bytes(framed), hashlib.sha256).hexdigest()

    def prepare_value(
        self,
        plugin_instance_id: str,
        namespace: str,
        key: str,
        plaintext: str,
    ) -> PreparedSecretValue:
        """在数据库写入前完成缓存访问、KDF 初始化与加密。"""

        encrypted, key_version = self.encrypt(plaintext)
        return PreparedSecretValue(
            plugin_instance_id=plugin_instance_id,
            namespace=namespace,
            key=key,
            encrypted_value=encrypted,
            key_version=key_version,
            value_fingerprint=self.fingerprint(
                plugin_instance_id,
                namespace,
                key,
                plaintext,
            ),
            masked_value=self.mask_value(plaintext),
        )

    def validate_prepared_value(
        self,
        prepared: object,
        *,
        plugin_instance_id: str,
        namespace: str,
        key: str,
        plaintext: str,
    ) -> PreparedSecretValue:
        """校验预处理密钥值与请求一致且字段合法。

        Args:
            prepared: 待校验的预处理密钥值。
            plugin_instance_id: 插件实例标识。
            namespace: 命名空间。
            key: 密钥键。
            plaintext: 原始明文。

        Returns:
            校验通过的预处理密钥值。

        Raises:
            TypeError: 预处理值类型无效。
            ValueError: 预处理值与请求不匹配。
        """
        if type(prepared) is not PreparedSecretValue:
            raise TypeError("预处理插件 Secret 无效")
        expected_fingerprint = self.fingerprint(
            plugin_instance_id,
            namespace,
            key,
            plaintext,
        )
        if (
            prepared.plugin_instance_id != plugin_instance_id
            or prepared.namespace != namespace
            or prepared.key != key
            or type(prepared.encrypted_value) is not str
            or not is_v2_ciphertext(prepared.encrypted_value)
            or type(prepared.key_version) is not int
            or not 0 < prepared.key_version <= 2**31 - 1
            or type(prepared.value_fingerprint) is not str
            or not hmac.compare_digest(
                prepared.value_fingerprint,
                expected_fingerprint,
            )
            or type(prepared.masked_value) is not str
            or not prepared.masked_value
        ):
            raise ValueError("预处理插件 Secret 与请求不匹配")
        return prepared
    
    def current_key_version(self) -> int:
        """获取当前密钥版本"""
        cached = cache.get(f"{SECRET_KEY_VERSION_PREFIX}current")
        if cached is not None:
            if type(cached) is int and 0 < cached <= 2**31 - 1:
                return cached
        
        # 简单实现：使用时间戳作为版本号
        import time
        version = int(time.time())
        cache.set(f"{SECRET_KEY_VERSION_PREFIX}current", version, KEY_VERSION_TTL)
        return version
    
    def rotate_secret(self) -> int:
        """轮换密钥（更新key_version）
        
        Returns:
            新的key_version
        """
        import time
        new_version = int(time.time())
        cache.set(f"{SECRET_KEY_VERSION_PREFIX}current", new_version, KEY_VERSION_TTL)
        logger.info(f"密钥版本已轮换: {new_version}")
        return new_version
    
    def mask_value(self, value: str) -> str:
        """脱敏显示（用于API响应和日志）
        
        Args:
            value: 原始值
        
        Returns:
            脱敏后的值
        """
        if not value:
            return ""
        
        # 如果是密文（enc:v2 或旧版 Fernet），直接返回掩码
        if is_encrypted_marker(value):
            return "***ENCRYPTED***"
        
        # 明文脱敏：显示前3位和后3位
        if len(value) <= 6:
            return "***"
        
        return f"{value[:3]}***{value[-3:]}"
    
_secret_service: Optional[SecretService] = None
_secret_service_lock = threading.Lock()


def get_secret_service() -> SecretService:
    """获取全局密钥服务实例"""
    global _secret_service
    if _secret_service is None:
        with _secret_service_lock:
            if _secret_service is None:
                _secret_service = SecretService()
    return _secret_service


def encrypt_secret(value: str) -> Tuple[str, int]:
    """加密密钥（便捷函数）"""
    return get_secret_service().encrypt(value)


def decrypt_secret(ciphertext: str, key_version: int = 0) -> str:
    """解密密钥（便捷函数）"""
    return get_secret_service().decrypt(ciphertext, key_version)


def mask_secret(value: str) -> str:
    """脱敏密钥（便捷函数）"""
    return get_secret_service().mask_value(value)
