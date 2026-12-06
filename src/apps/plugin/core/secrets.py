"""
插件密钥服务

提供插件敏感配置的加密存储和安全管理功能。
支持：
- Fernet对称加密（生产环境使用PLUGIN_SECRET_MASTER_KEY，开发环境使用SECRET_KEY）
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

logger = logging.getLogger(__name__)

SECRET_KEY_VERSION_PREFIX = "plugin:secret:version:"

# 密钥版本TTL（7天）
KEY_VERSION_TTL = 7 * 24 * 3600


@dataclass(frozen=True, slots=True)
class PreparedSecretValue:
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
        self._fernet = None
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
    
    def _get_fernet(self):
        """获取Fernet实例（延迟初始化）"""
        if self._fernet is not None:
            return self._fernet
        
        try:
            from cryptography.fernet import Fernet
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
            
            master_key = self._get_master_key()
            # 使用PBKDF2派生Fernet密钥
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b'tenon_plugin_secret',
                iterations=100000,
            )
            fernet_key = base64.urlsafe_b64encode(kdf.derive(master_key))
            self._fernet = Fernet(fernet_key)
            return self._fernet
        except ImportError:
            logger.error("cryptography库未安装，无法使用密钥加密功能")
            return None
    
    def encrypt(self, plaintext: str, *, key_version: int | None = None) -> Tuple[str, int]:
        """加密明文
        
        Args:
            plaintext: 明文字符串
        
        Returns:
            (密文字符串, key_version)
        """
        fernet = self._get_fernet()
        if not fernet:
            raise RuntimeError("插件密钥加密不可用")
        
        if key_version is None:
            key_version = self.current_key_version()
        if type(key_version) is not int or not 0 < key_version <= 2**31 - 1:
            raise ValueError("插件密钥版本无效")
        encrypted = fernet.encrypt(plaintext.encode())
        return encrypted.decode(), key_version
    
    def decrypt(self, ciphertext: str, key_version: int = 0) -> str:
        """解密密文
        
        Args:
            ciphertext: 密文字符串
            key_version: 密钥版本（当前版本，用于密钥轮换）
        
        Returns:
            明文字符串
        """
        fernet = self._get_fernet()
        if not fernet:
            raise RuntimeError("插件密钥解密不可用")
        
        try:
            decrypted = fernet.decrypt(ciphertext.encode())
            return decrypted.decode()
        except Exception as e:
            logger.error(f"解密失败: {e}")
            raise ValueError("密钥解密失败")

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
        """Complete cache access, KDF initialization and encryption before DB work."""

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
            or not prepared.encrypted_value.startswith("gAAAAA")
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
        
        # 如果是密文（Fernet格式），直接返回掩码
        if value.startswith('gAAAAA'):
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
