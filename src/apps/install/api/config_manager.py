from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping
from urllib.parse import quote, unquote, urlparse

from src.apps.core.crypto.symmetric import CryptoSymmetricError, SymmetricCipher
from django.conf import settings

PROJECT_ROOT = Path(__file__).resolve().parents[4]
CONFIG_FILE = PROJECT_ROOT / 'data' / 'config.json'
ENCRYPTED_VALUE_MARKER = "__tenon_install_encrypted__"
LEGACY_ENCRYPTED_VALUE_MARKERS = ("__tenon_install_encrypted__", "__server_manager_install_encrypted__")
ENCRYPTED_VALUE_VERSION = "aead:v2"
SUPPORTED_ENCRYPTED_VALUE_VERSIONS = frozenset({"aead:v2", "fernet:v1"})
# 配置自举根密钥字段：独立于 django_secret_key 生成，用于加解密其余敏感字段。
BOOTSTRAP_KEY_FIELD = "config_encryption_key"
SENSITIVE_CONFIG_FIELDS = MappingProxyType({
    "database": frozenset({"password", "url"}),
    "redis": frozenset({"password", "url"}),
    "s3": frozenset({"secret_key"}),
    "minio": frozenset({"secret_key"}),  # 旧段名兼容脱敏
    "tdengine": frozenset({"password"}),
    "container_registry": frozenset({"password"}),
    # security 节只加密业务私钥。django_secret_key / jwt_secret 是启动自举密钥：
    # settings 必须先读到明文才能建立 SECRET_KEY 与 JWT 密钥，加密它们会造成
    # 无法自解的循环。它们与 data/config.json 同权限（0600）保护。
    "security": frozenset({"bundle_signing_private_key"}),
})


@dataclass(frozen=True)
class DatabaseConfig:
    """不可变的数据库连接配置。"""

    type: str = 'sqlite'
    host: str = ''
    port: int = 3306
    user: str = ''
    password: str = ''
    name: str = ''
    prefix: str = ''
    url: str = ''

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any] | None) -> 'DatabaseConfig':
        """从原始映射构建 DatabaseConfig。

        Args:
            payload: 原始配置映射；为 None 时使用默认值。

        Returns:
            解析后的 DatabaseConfig 实例。
        """
        data = payload or {}
        db_type = _str_value(data.get('type'), 'sqlite')
        default_port = 2881 if db_type == 'oceanbase' else 3306 if db_type == 'mysql' else 5432 if db_type == 'postgresql' else 3306
        return cls(
            type=db_type,
            host=_str_value(data.get('host'), ''),
            port=_int_value(data.get('port'), default_port),
            user=_str_value(data.get('user'), ''),
            password=_str_value(data.get('password'), ''),
            name=_str_value(data.get('name'), ''),
            prefix=_str_value(data.get('prefix'), ''),
            url=_str_value(data.get('url'), ''),
        )


@dataclass(frozen=True)
class RedisConfig:
    """不可变的 Redis 连接配置。"""

    host: str = 'localhost'
    port: int = 6379
    password: str = ''
    db: int = 0
    url: str = ''

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any] | None) -> 'RedisConfig':
        """从原始映射构建 RedisConfig。

        Args:
            payload: 原始配置映射；为 None 时使用默认值。

        Returns:
            解析后的 RedisConfig 实例。
        """
        data = payload or {}
        return cls(
            host=_str_value(data.get('host'), 'localhost'),
            port=_int_value(data.get('port'), 6379),
            password=_str_value(data.get('password'), ''),
            db=_int_value(data.get('db'), 0),
            url=_str_value(data.get('url'), ''),
        )


@dataclass(frozen=True)
class S3Config:
    """不可变的 S3 兼容对象存储配置。"""

    # 空 endpoint 即本地文件系统模式（apps.s3_storage 降级层）。
    endpoint: str = ''
    public_endpoint: str = ''
    access_key: str = 'rustfsadmin'
    secret_key: str = 'rustfsadmin'
    bucket: str = 'file-distribution'
    secure: bool = False
    public_secure: bool = False

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any] | None) -> 'S3Config':
        """从原始映射构建 S3Config。

        Args:
            payload: 原始配置映射；为 None 时使用默认值。

        Returns:
            解析后的 S3Config 实例。
        """
        data = payload or {}
        return cls(
            endpoint=_str_value(data.get('endpoint'), ''),
            public_endpoint=_str_value(data.get('public_endpoint'), ''),
            access_key=_str_value(data.get('access_key'), 'rustfsadmin'),
            secret_key=_str_value(data.get('secret_key'), 'rustfsadmin'),
            bucket=_str_value(data.get('bucket'), 'file-distribution'),
            secure=parse_bool(data.get('secure'), False),
            public_secure=parse_bool(data.get('public_secure'), False),
        )


@dataclass(frozen=True)
class TDengineConfig:
    """不可变的 TDengine 时序数据库配置。"""

    # 空 URL 即主库模式（遥测写降级表，不做 TDengine 回迁）。
    url: str = ''
    user: str = 'root'
    password: str = 'taosdata'
    database: str = 'tenon'
    keep_days: int = 180

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any] | None) -> 'TDengineConfig':
        """从原始映射构建 TDengineConfig。

        Args:
            payload: 原始配置映射；为 None 时使用默认值。

        Returns:
            解析后的 TDengineConfig 实例。
        """
        data = payload or {}
        return cls(
            url=_str_value(data.get('url'), ''),
            user=_str_value(data.get('user'), 'root'),
            password=_str_value(data.get('password'), 'taosdata'),
            database=_str_value(data.get('database'), 'tenon'),
            keep_days=_int_value(data.get('keep_days'), 180),
        )


@dataclass(frozen=True)
class ContainerRegistryConfig:
    """不可变的容器镜像仓库配置。"""

    host: str = 'localhost:5000'
    scheme: str = 'http'
    service_url: str = 'http://registry:5000'
    storage_prefix: str = ''
    username: str = ''
    password: str = ''

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any] | None) -> 'ContainerRegistryConfig':
        """从原始映射构建 ContainerRegistryConfig。

        Args:
            payload: 原始配置映射；为 None 时使用默认值。

        Returns:
            解析后的 ContainerRegistryConfig 实例。
        """
        data = payload or {}
        return cls(
            host=_str_value(data.get('host'), 'localhost:5000'),
            scheme=_str_value(data.get('scheme'), 'http'),
            service_url=_str_value(data.get('service_url'), 'http://registry:5000'),
            storage_prefix=_str_value(data.get('storage_prefix'), ''),
            username=_str_value(data.get('username'), ''),
            password=_str_value(data.get('password'), ''),
        )


@dataclass(frozen=True)
class SecurityConfig:
    """不可变的安全密钥配置。"""

    django_secret_key: str = ''
    jwt_secret: str = ''
    bundle_signing_private_key: str = ''

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any] | None) -> 'SecurityConfig':
        """从原始映射构建 SecurityConfig。

        Args:
            payload: 原始配置映射；为 None 时使用默认值。

        Returns:
            解析后的 SecurityConfig 实例。
        """
        data = payload or {}
        return cls(
            django_secret_key=_str_value(data.get('django_secret_key'), ''),
            jwt_secret=_str_value(data.get('jwt_secret'), ''),
            bundle_signing_private_key=_str_value(data.get('bundle_signing_private_key'), ''),
        )


@dataclass(frozen=True)
class InstallConfig:
    """顶层不可变的安装配置容器。"""

    database: DatabaseConfig = DatabaseConfig()
    redis: RedisConfig = RedisConfig()
    s3: S3Config = S3Config()
    tdengine: TDengineConfig = TDengineConfig()
    container_registry: ContainerRegistryConfig = ContainerRegistryConfig()
    security: SecurityConfig = SecurityConfig()
    installed: bool = False

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any] | None) -> 'InstallConfig':
        """从原始映射构建 InstallConfig。

        Args:
            payload: 原始配置映射；为 None 时使用默认值。

        Returns:
            解析后的 InstallConfig 实例。
        """
        data = payload or {}
        return cls(
            database=DatabaseConfig.from_mapping(_mapping_value(data.get('database'))),
            redis=RedisConfig.from_mapping(_mapping_value(data.get('redis'))),
            # 旧段名 `minio` 兼容读取
            s3=S3Config.from_mapping(_mapping_value(data.get('s3') or data.get('minio'))),
            tdengine=TDengineConfig.from_mapping(_mapping_value(data.get('tdengine'))),
            container_registry=ContainerRegistryConfig.from_mapping(_mapping_value(data.get('container_registry'))),
            security=SecurityConfig.from_mapping(_mapping_value(data.get('security'))),
            installed=parse_bool(data.get('installed'), False),
        )

    def to_dict(self) -> dict[str, Any]:
        """将当前配置转换为嵌套普通字典。

        Returns:
            包含全部配置节的字典表示。
        """
        return asdict(self)

    def with_updates(self, updates: 'InstallConfig | Mapping[str, Any]') -> 'InstallConfig':
        """返回应用了指定配置节更新后的副本。

        Args:
            updates: 替换用的 InstallConfig 实例，或包含部分配置节的映射。

        Returns:
            更新后的 InstallConfig 实例。
        """
        if isinstance(updates, InstallConfig):
            return updates
        data = updates or {}
        return replace(
            self,
            database=DatabaseConfig.from_mapping(data.get('database')) if 'database' in data else self.database,
            redis=RedisConfig.from_mapping(data.get('redis')) if 'redis' in data else self.redis,
            # 旧段名 `minio` 兼容更新
            s3=(
                S3Config.from_mapping(data.get('s3') if 's3' in data else data.get('minio'))
                if ('s3' in data or 'minio' in data) else self.s3
            ),
            tdengine=TDengineConfig.from_mapping(data.get('tdengine')) if 'tdengine' in data else self.tdengine,
            container_registry=(
                ContainerRegistryConfig.from_mapping(data.get('container_registry'))
                if 'container_registry' in data else self.container_registry
            ),
            security=SecurityConfig.from_mapping(data.get('security')) if 'security' in data else self.security,
            installed=parse_bool(data.get('installed'), self.installed) if 'installed' in data else self.installed,
        )


DEFAULT_CONFIG = InstallConfig()


@dataclass(frozen=True)
class InstallConfigDocument:
    """配置文件读取结果。

    对业务层只暴露类型化配置和文件中显式出现的字段集合。
    """

    config: InstallConfig
    section_keys: Mapping[str, frozenset[str]]

    def keys_for(self, section: str) -> frozenset[str]:
        """返回指定配置节在配置文件中显式存在的键集合。

        Args:
            section: 配置节名称。

        Returns:
            文件中该配置节包含的键的冻结集合。
        """
        if section == 's3' and not self.section_keys.get('s3'):
            # 旧段名 `minio` 兼容：历史 config.json 的存储字段挂在 minio 节
            return self.section_keys.get('minio', frozenset())
        return self.section_keys.get(section, frozenset())


def _ensure_data_dir():
    """确保配置文件所在的父目录存在。"""
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)


def _mapping_value(value: Any) -> Mapping[str, Any]:
    """当输入为映射时原样返回，否则返回空字典。

    Args:
        value: 待检查的对象。

    Returns:
        原映射对象或空字典。
    """
    return value if isinstance(value, Mapping) else {}


def _str_value(value: Any, default: str) -> str:
    """将值转换为字符串；为 None 时返回默认值。

    Args:
        value: 原始值。
        default: 当值为 None 时的回退字符串。

    Returns:
        转换后的字符串或默认值。
    """
    if value is None:
        return default
    return str(value)


def _int_value(value: Any, default: int) -> int:
    """将值转换为整数；为空或解析失败时返回默认值。

    Args:
        value: 原始值。
        default: 为空或无法解析时的回退整数。

    Returns:
        解析后的整数或默认值。
    """
    if value in (None, ''):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _read_config_payload() -> dict[str, Any]:
    """从配置文件读取原始 JSON 字典。

    Returns:
        磁盘上的配置字典；文件不存在或读取失败时返回空字典。
    """
    _ensure_data_dir()
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                payload = json.load(f)
                return payload if isinstance(payload, dict) else {}
        except (json.JSONDecodeError, IOError):
            pass
    return {}


def _install_config_cipher(bootstrap_key: bytes | None = None) -> tuple[SymmetricCipher, bytes]:
    """返回配置加密器及旧版 Fernet 只读兼容密钥。

    密钥优先取安装时生成并持久化的 ``security.config_encryption_key``（自举
    根密钥），仅在它缺失时才回落到 ``SECRET_KEY`` 派生。自举根密钥不参与
    ``django_secret_key`` 的生成，因此不会在重装/轮换后失效；早期部署没有该
    字段时仍可解密旧配置。

    Args:
        bootstrap_key: 调用方已解析出的根密钥材料（32 字节原始密钥或其
            urlsafe-base64 编码）；写入新配置时必须显式传入。

    Returns:
        二元组 ``(SymmetricCipher, legacy_fernet_key_bytes)``。
    """
    if bootstrap_key:
        raw = bootstrap_key
        if len(raw) != 32:
            raw = base64.urlsafe_b64decode(raw)
        return (
            SymmetricCipher(raw, domain="install_config"),
            base64.urlsafe_b64encode(raw),
        )
    resolved = _bootstrap_key_material()
    if resolved:
        raw = base64.urlsafe_b64decode(resolved)
        return (
            SymmetricCipher(raw, domain="install_config"),
            resolved,
        )
    secret_bytes = settings.SECRET_KEY.encode("utf-8")
    key_material = hashlib.sha256(secret_bytes).digest()
    return (
        SymmetricCipher(secret_bytes, domain="install_config"),
        base64.urlsafe_b64encode(key_material),
    )


def _bootstrap_key_material(encoded_key: str | None = None) -> bytes:
    """读取并校验配置自举根密钥材料。

    Args:
        encoded_key: 可选的 base64url 编码密钥文本；省略时从磁盘读取。

    Returns:
        base64url 编码的 32 字节密钥；缺失或非法时返回空字节。
    """
    if encoded_key is None:
        raw_value = _read_config_payload().get("security") or {}
        encoded_key = raw_value.get(BOOTSTRAP_KEY_FIELD) if isinstance(raw_value, Mapping) else None
    if not isinstance(encoded_key, str) or not encoded_key.strip():
        return b""
    try:
        decoded = base64.urlsafe_b64decode(encoded_key.strip().encode("ascii"))
    except (ValueError, TypeError):
        return b""
    return base64.urlsafe_b64encode(decoded) if len(decoded) == 32 else b""


def generate_config_encryption_key() -> str:
    """生成配置自举根密钥（32 字节，base64url 文本）。

    Returns:
        base64url 编码的 32 字节随机密钥字符串。
    """
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def generate_bundle_signing_private_key() -> str:
    """生成节点插件 bundle 的 ML-DSA-87 发布私钥种子。

    返回 32 字节 FIPS 204 种子的 base64 文本，与
    ``apps.plugin.core.node_bundle_signing.NodePluginBundleSigner._load_private_key``
    的 base64 分支格式一致，安装流程写入 ``data/config.json`` 的 security 节后
    由签名器在运行时读取。

    Returns:
        base64 编码的 32 字节随机种子字符串。
    """
    seed = secrets.token_bytes(32)
    return base64.b64encode(seed).decode("ascii")


def _is_encrypted_value(value: Any) -> bool:
    """判断配置字段值是否为加密信封结构。

    Args:
        value: 待检查的配置字段值。

    Returns:
        值包含受支持的加密标记及版本时返回 True。
    """
    if not isinstance(value, Mapping):
        return False
    return any(
        value.get(marker) in SUPPORTED_ENCRYPTED_VALUE_VERSIONS
        for marker in LEGACY_ENCRYPTED_VALUE_MARKERS
    )


def encrypt_config_secret(value: Any, bootstrap_key: bytes | None = None) -> Any:
    """对尚未加密的单个配置敏感字段值进行加密。

    Args:
        value: 明文值或已有的加密信封。
        bootstrap_key: 可选的显式自举根密钥字节。

    Returns:
        加密后的信封字典；若值为空或已加密则原样返回。
    """
    if value in (None, "") or _is_encrypted_value(value):
        return value
    cipher, _ = _install_config_cipher(bootstrap_key)
    encrypted = cipher.encrypt(str(value).encode("utf-8"))
    return {
        ENCRYPTED_VALUE_MARKER: ENCRYPTED_VALUE_VERSION,
        "value": encrypted,
    }


def decrypt_config_secret(value: Any) -> Any:
    """解密单个加密的配置敏感字段信封。

    Args:
        value: 加密信封或明文值。

    Returns:
        解密后的字符串；未加密时原样返回，解密失败时返回空字符串。
    """
    if not _is_encrypted_value(value):
        return value
    cipher, legacy_key = _install_config_cipher()
    try:
        return cipher.decrypt(
            str(value.get("value") or ""),
            legacy_fernet_key=legacy_key,
        ).decode("utf-8")
    except (CryptoSymmetricError, TypeError, ValueError):
        return ""


def _encrypt_sensitive_payload(
    payload: Mapping[str, Any],
    bootstrap_key: bytes | None = None,
) -> dict[str, Any]:
    """返回加密全部已声明敏感字段后的载荷副本。

    Args:
        payload: 原始配置字典。
        bootstrap_key: 可选的显式自举根密钥字节。

    Returns:
        敏感字段已加密的新字典。
    """
    encrypted_payload = dict(payload or {})
    for section, fields in SENSITIVE_CONFIG_FIELDS.items():
        section_payload = encrypted_payload.get(section)
        if not isinstance(section_payload, Mapping):
            continue
        updated_section = dict(section_payload)
        for field in fields:
            if field in updated_section:
                updated_section[field] = encrypt_config_secret(updated_section[field], bootstrap_key)
        encrypted_payload[section] = updated_section
    return encrypted_payload


def _decrypt_sensitive_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """返回解密全部已声明敏感字段后的载荷副本。

    Args:
        payload: 从磁盘读取的原始配置字典。

    Returns:
        敏感字段已解密的新字典。
    """
    decrypted_payload = dict(payload or {})
    for section, fields in SENSITIVE_CONFIG_FIELDS.items():
        section_payload = decrypted_payload.get(section)
        if not isinstance(section_payload, Mapping):
            continue
        updated_section = dict(section_payload)
        for field in fields:
            if field in updated_section:
                updated_section[field] = decrypt_config_secret(updated_section[field])
        decrypted_payload[section] = updated_section
    return decrypted_payload


def _load_config_document() -> InstallConfigDocument:
    """加载并解密配置文件，封装为 InstallConfigDocument。

    Returns:
        包含类型化配置与各配置节显式键集合的文档对象。
    """
    raw_payload = _read_config_payload()
    payload = _decrypt_sensitive_payload(raw_payload)
    section_keys = {
        section: frozenset(value.keys()) if isinstance(value, Mapping) else frozenset()
        for section, value in raw_payload.items()
    }
    return InstallConfigDocument(
        config=InstallConfig.from_mapping(payload),
        section_keys=MappingProxyType(section_keys),
    )


def read_config() -> InstallConfig:
    """读取并返回已解密的安装配置。

    Returns:
        从磁盘加载的类型化 InstallConfig 实例。
    """
    return _load_config_document().config


def write_config(config: InstallConfig | Mapping[str, Any]):
    """写入安装配置。

    自举根密钥必须先落盘，否则首次安装时加密器读不到它、会回落到当前进程的
    ``SECRET_KEY``；等下次启动改用新的 ``django_secret_key`` 后，全部密文都
    不可读。这里固定为"先确保根密钥存在，再加密业务字段"的顺序。

    Args:
        config: 待持久化的完整 InstallConfig 或部分配置节更新映射。
    """
    _ensure_data_dir()
    existing = read_config()
    updated = existing.with_updates(config)
    payload = _ensure_bootstrap_key(updated.to_dict())
    # 加密必须使用即将写入文件的那把根密钥，而不是磁盘上的旧值。
    bootstrap_key = _bootstrap_key_material(payload['security'].get(BOOTSTRAP_KEY_FIELD))
    with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
        json.dump(_encrypt_sensitive_payload(payload, bootstrap_key), f, indent=2, ensure_ascii=False)
    _chmod_config_file()


def _ensure_bootstrap_key(payload: dict[str, Any]) -> dict[str, Any]:
    """确保输出载荷沿用已存在的自举根密钥，缺失时才生成新的。

    重装会带来全新的 ``django_secret_key``；若此时也换掉根密钥，此前用旧根
    密钥加密的业务密文将全部不可读。因此根密钥一旦存在就必须原样保留。

    Args:
        payload: 待更新的配置载荷字典。

    Returns:
        已确保包含 ``security.config_encryption_key`` 的配置载荷字典。
    """
    existing_security = _read_config_payload().get('security') or {}
    existing_key = (
        existing_security.get(BOOTSTRAP_KEY_FIELD)
        if isinstance(existing_security, Mapping)
        else None
    )
    security = dict(payload.get('security') or {})
    if isinstance(existing_key, str) and existing_key.strip():
        security[BOOTSTRAP_KEY_FIELD] = existing_key
    elif not security.get(BOOTSTRAP_KEY_FIELD):
        security[BOOTSTRAP_KEY_FIELD] = generate_config_encryption_key()
    payload['security'] = security
    return payload


def _chmod_config_file() -> None:
    """配置含自举根密钥明文，收紧为仅属主可读写。"""
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError:
        pass


def parse_database_url(url: str) -> DatabaseConfig | None:
    """解析 ``DATABASE_URL`` 为类型化 DatabaseConfig。

    Args:
        url: 数据库连接 URL 字符串。

    Returns:
        解析后的 DatabaseConfig；为空、类型不支持或格式非法时返回 None。
    """
    if not url:
        return None
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        db_type = 'sqlite'
        if scheme in ('mysql', 'mysql2'):
            db_type = 'mysql'
        elif scheme in ('oceanbase', 'oceanbase+mysql', 'mysql+oceanbase'):
            db_type = 'oceanbase'
        elif scheme in ('postgres', 'postgresql'):
            db_type = 'postgresql'
        else:
            return None
        return DatabaseConfig(
            type=db_type,
            host=parsed.hostname or 'localhost',
            port=parsed.port or (2881 if db_type == 'oceanbase' else 3306 if db_type == 'mysql' else 5432),
            user=unquote(parsed.username or ''),
            password=unquote(parsed.password or ''),
            name=unquote(parsed.path.lstrip('/')) if parsed.path else '',
            url=url,
        )
    except Exception:
        return None


def parse_redis_url(url: str) -> RedisConfig | None:
    """解析 ``REDIS_URL`` 为类型化 RedisConfig。

    Args:
        url: Redis 连接 URL 字符串。

    Returns:
        解析后的 RedisConfig；为空或格式非法时返回 None。
    """
    if not url:
        return None
    try:
        parsed = urlparse(url)
        return RedisConfig(
            host=parsed.hostname or 'localhost',
            port=parsed.port or 6379,
            password=parsed.password or '',
            db=int(parsed.path.lstrip('/')) if parsed.path else 0,
            url=url,
        )
    except Exception:
        return None


def parse_bool(value, default=False) -> bool:
    """将类布尔值解析为 bool。

    Args:
        value: 输入值（bool、字符串、整数或 None）。
        default: 输入为 None 时返回的默认值。

    Returns:
        解析后的布尔值。
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def build_database_url(db_type: str, config: DatabaseConfig | Mapping[str, Any]) -> str:
    """构建数据库连接 URL 字符串。

    Args:
        db_type: 数据库后端类型（sqlite、mysql、oceanbase、postgresql）。
        config: DatabaseConfig 实例或连接参数映射。

    Returns:
        格式化的数据库 URL；SQLite 或不支持的类型返回空字符串。
    """
    db_config = config if isinstance(config, DatabaseConfig) else DatabaseConfig.from_mapping(config)
    if db_type == 'sqlite':
        return ''
    host = db_config.host or 'localhost'
    port = db_config.port or (2881 if db_type == 'oceanbase' else 3306 if db_type == 'mysql' else 5432)
    user = quote(db_config.user, safe='')
    password = quote(db_config.password, safe='')
    name = quote(db_config.name, safe='')
    if db_type == 'mysql':
        return f"mysql://{user}:{password}@{host}:{port}/{name}"
    if db_type == 'oceanbase':
        return f"oceanbase://{user}:{password}@{host}:{port}/{name}"
    if db_type == 'postgresql':
        return f"postgres://{user}:{password}@{host}:{port}/{name}"
    return ''


def build_redis_url(config: RedisConfig | Mapping[str, Any]) -> str:
    """构建 Redis 连接 URL 字符串。

    Args:
        config: RedisConfig 实例或连接参数映射。

    Returns:
        格式化的 ``redis://`` URL 字符串。
    """
    redis_config = config if isinstance(config, RedisConfig) else RedisConfig.from_mapping(config)
    host = redis_config.host or 'localhost'
    port = redis_config.port or 6379
    password = quote(redis_config.password, safe='')
    db = redis_config.db
    if password:
        return f"redis://:{password}@{host}:{port}/{db}"
    return f"redis://{host}:{port}/{db}"


def get_env_defaults() -> InstallConfig:
    """从环境变量构建默认安装配置。

    Returns:
        填充了环境变量与默认值的 InstallConfig 实例。
    """
    defaults = DEFAULT_CONFIG

    db_url = os.getenv('OCEANBASE_URL', '') or os.getenv('DATABASE_URL', '')
    parsed_database = parse_database_url(db_url)
    if parsed_database:
        defaults = replace(defaults, database=parsed_database)

    redis_url = os.getenv('REDIS_URL', '')
    parsed_redis = parse_redis_url(redis_url)
    if parsed_redis:
        defaults = replace(defaults, redis=parsed_redis)

    database = defaults.database
    if os.getenv('DB_HOST'):
        database = replace(database, host=os.getenv('DB_HOST', ''))
    if os.getenv('DB_PORT'):
        database = replace(database, port=_int_value(os.getenv('DB_PORT'), 3306))
    if os.getenv('DB_USER'):
        database = replace(database, user=os.getenv('DB_USER', ''))
    if os.getenv('DB_PASSWORD'):
        database = replace(database, password=os.getenv('DB_PASSWORD', ''))
    if os.getenv('DB_NAME'):
        database = replace(database, name=os.getenv('DB_NAME', ''))
    if os.getenv('DB_TABLE_PREFIX'):
        database = replace(database, prefix=os.getenv('DB_TABLE_PREFIX', ''))

    s3 = S3Config(
        endpoint=os.getenv('S3_ENDPOINT') or os.getenv('RUSTFS_ENDPOINT') or os.getenv('MINIO_ENDPOINT', DEFAULT_CONFIG.s3.endpoint),
        public_endpoint=os.getenv('S3_PUBLIC_ENDPOINT') or os.getenv('RUSTFS_PUBLIC_ENDPOINT') or os.getenv('MINIO_PUBLIC_ENDPOINT', DEFAULT_CONFIG.s3.public_endpoint),
        access_key=os.getenv('S3_ACCESS_KEY') or os.getenv('RUSTFS_ACCESS_KEY') or os.getenv('MINIO_ACCESS_KEY', DEFAULT_CONFIG.s3.access_key),
        secret_key=os.getenv('S3_SECRET_KEY') or os.getenv('RUSTFS_SECRET_KEY') or os.getenv('MINIO_SECRET_KEY', DEFAULT_CONFIG.s3.secret_key),
        bucket=os.getenv('S3_BUCKET') or os.getenv('RUSTFS_BUCKET') or os.getenv('MINIO_BUCKET', DEFAULT_CONFIG.s3.bucket),
        secure=parse_bool(os.getenv('S3_SECURE') or os.getenv('RUSTFS_SECURE') or os.getenv('MINIO_SECURE'), DEFAULT_CONFIG.s3.secure),
        public_secure=parse_bool(os.getenv('S3_PUBLIC_SECURE') or os.getenv('RUSTFS_PUBLIC_SECURE') or os.getenv('MINIO_PUBLIC_SECURE'), DEFAULT_CONFIG.s3.public_secure),
    )

    tdengine = TDengineConfig(
        url=os.getenv('TDENGINE_URL', DEFAULT_CONFIG.tdengine.url),
        user=os.getenv('TDENGINE_USER', DEFAULT_CONFIG.tdengine.user),
        password=os.getenv('TDENGINE_PASSWORD', DEFAULT_CONFIG.tdengine.password),
        database=os.getenv('TDENGINE_DB', DEFAULT_CONFIG.tdengine.database),
        keep_days=_int_value(os.getenv('TDENGINE_KEEP_DAYS'), DEFAULT_CONFIG.tdengine.keep_days),
    )

    container_registry = ContainerRegistryConfig(
        host=os.getenv('CONTAINER_REGISTRY_HOST', DEFAULT_CONFIG.container_registry.host),
        scheme=os.getenv('CONTAINER_REGISTRY_SCHEME', DEFAULT_CONFIG.container_registry.scheme),
        service_url=os.getenv('CONTAINER_REGISTRY_SERVICE_URL', DEFAULT_CONFIG.container_registry.service_url),
        storage_prefix=os.getenv('CONTAINER_REGISTRY_STORAGE_PREFIX', DEFAULT_CONFIG.container_registry.storage_prefix),
        username=os.getenv('CONTAINER_REGISTRY_USERNAME', DEFAULT_CONFIG.container_registry.username),
        password=os.getenv('CONTAINER_REGISTRY_PASSWORD', DEFAULT_CONFIG.container_registry.password),
    )

    return replace(
        defaults,
        database=database,
        s3=s3,
        tdengine=tdengine,
        container_registry=container_registry,
    )


def _merge_section(env_section, file_section, stored_keys: frozenset[str] | set[str]) -> dict[str, Any]:
    """合并环境变量默认值与配置文件中显式保存的非空字段。

    Args:
        env_section: 来自环境变量的默认配置节 dataclass。
        file_section: 从磁盘读取的配置节 dataclass。
        stored_keys: 配置文件中该节显式出现的键集合。

    Returns:
        以文件值为优先的合并配置节字典。
    """
    env_payload = asdict(env_section)
    file_payload = asdict(file_section)
    return {
        **env_payload,
        **{key: value for key, value in file_payload.items() if key in stored_keys and value not in ('', None)},
    }


def _redact_initial_form_secrets(payload: dict[str, Any]) -> dict[str, Any]:
    """清理安装初始表单中的敏感值，避免未认证页面泄露环境变量或配置文件 secret。

    Args:
        payload: 按配置节组织的合并初始表单字典。

    Returns:
        敏感字段已置为空字符串的载荷副本。
    """
    redacted = {
        section: dict(values) if isinstance(values, Mapping) else values
        for section, values in payload.items()
    }
    for section, fields in SENSITIVE_CONFIG_FIELDS.items():
        section_payload = redacted.get(section)
        if not isinstance(section_payload, dict):
            continue
        for field in fields:
            if field in section_payload:
                section_payload[field] = ''
    return redacted


def get_initial_form_data() -> dict:
    """获取表单初始数据（配置文件优先，环境变量兜底）。

    Returns:
        各安装配置节的脱敏初始值字典。
    """
    env_defaults = get_env_defaults()
    document = _load_config_document()
    config = document.config

    data = {
        'database': _merge_section(env_defaults.database, config.database, document.keys_for('database')),
        'redis': _merge_section(env_defaults.redis, config.redis, document.keys_for('redis')),
        's3': _merge_section(env_defaults.s3, config.s3, document.keys_for('s3')),
        'tdengine': _merge_section(env_defaults.tdengine, config.tdengine, document.keys_for('tdengine')),
        'container_registry': _merge_section(
            env_defaults.container_registry,
            config.container_registry,
            document.keys_for('container_registry'),
        ),
    }
    return _redact_initial_form_secrets(data)
