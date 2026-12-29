"""SecretPort — 宿主托管的插件加密密钥管理接口与请求/结果类型。"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Mapping, Protocol
from uuid import UUID


_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")
MAX_SECRET_VALUE_BYTES = 64 * 1024


def _validate_name(value: str, field_name: str, *, max_len: int = 160) -> str:
    """校验标识符字段匹配 [A-Za-z0-9_.-] 且长度合规。

    Args:
        value: 待校验的字符串。
        field_name: 出错信息中显示的字段名。
        max_len: 允许的最大长度。

    Returns:
        原样返回的 value。

    Raises:
        ValueError: 类型、首尾空白、长度或字符集不合规。
    """
    if (
        type(value) is not str
        or value != value.strip()
        or not value
        or len(value) > max_len
        or not _NAME_RE.fullmatch(value)
    ):
        raise ValueError(f"{field_name} must match [A-Za-z0-9_.-] and be at most {max_len} chars")
    return value


def _normalize_metadata(value: object) -> Mapping[str, object]:
    """把元数据规范化为键排序的规范 JSON 只读映射。

    Args:
        value: 原始元数据（dict 或 MappingProxyType）。

    Returns:
        规范化的只读映射。

    Raises:
        ValueError: 类型不是对象、含非规范 JSON 值或超过 4096 字节。
    """
    if type(value) is dict:
        source = value
    elif type(value) is MappingProxyType:
        source = dict(value)
    else:
        raise ValueError("metadata must be an object")
    try:
        encoded = json.dumps(
            source,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        normalized = json.loads(encoded)
    except (TypeError, ValueError) as exc:
        raise ValueError("metadata must contain canonical JSON values") from exc
    if normalized != source or len(encoded.encode("utf-8")) > 4096:
        raise ValueError("metadata must contain canonical JSON values within 4096 bytes")
    return MappingProxyType(normalized)


def _validate_actor_id(value: object) -> int | None:
    """校验操作者 ID 为正整数或 None。

    Raises:
        ValueError: 既不是 None 也不是正整数。
    """
    if value is not None and (type(value) is not int or value <= 0):
        raise ValueError("actor_id must be a positive integer")
    return value


def _validate_claim_generation(value: object, *, allow_zero: bool = False) -> int:
    """校验认领代次为有效整数（默认最小 1，allow_zero 时最小 0）。

    Raises:
        ValueError: 类型或取值范围非法。
    """
    minimum = 0 if allow_zero else 1
    if type(value) is not int or not minimum <= value <= 2**63 - 1:
        raise ValueError("claim_generation is invalid")
    return value


def _validate_claim_id(value: object) -> str:
    """校验认领 ID 为规范形式的 UUID 字符串。

    Raises:
        ValueError: 不是合法或非规范形式的 UUID。
    """
    if type(value) is not str or value != value.strip():
        raise ValueError("claim_id is invalid")
    try:
        parsed = UUID(value)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("claim_id is invalid") from exc
    if value != str(parsed):
        raise ValueError("claim_id must be a canonical UUID")
    return value


def _validate_expires_at(value: object) -> datetime | None:
    """校验过期时间为 datetime 或 None。

    Raises:
        TypeError: 类型不合规。
    """
    if value is not None and type(value) is not datetime:
        raise TypeError("expires_at must be a datetime or None")
    return value


def _validate_key_version(value: object) -> int:
    """校验密钥版本为 0 到 2^31-1 之间的整数。

    Raises:
        ValueError: 类型或取值范围非法。
    """
    if type(value) is not int or not 0 <= value <= 2**31 - 1:
        raise ValueError("key_version is invalid")
    return value


def _validate_secret_value(value: object) -> str:
    """校验密钥值为非空且不超过 64 KiB 的 UTF-8 字符串。

    Raises:
        ValueError: 为空、超长或含非法 UTF-8 字符。
    """
    if type(value) is not str or value == "":
        raise ValueError("value must be a non-empty string")
    if len(value) > MAX_SECRET_VALUE_BYTES:
        raise ValueError(f"value must not exceed {MAX_SECRET_VALUE_BYTES} UTF-8 bytes")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("value must be valid UTF-8") from exc
    if len(encoded) > MAX_SECRET_VALUE_BYTES:
        raise ValueError(f"value must not exceed {MAX_SECRET_VALUE_BYTES} UTF-8 bytes")
    return value


def _validate_secret_ref(plugin_id: str, namespace: str, key: str, value: object) -> str:
    """校验 secret_ref 与插件/命名空间/密钥身份一致。

    Raises:
        ValueError: 引用与身份不匹配。
    """
    expected = f"plugin-secret://{plugin_id}/{namespace}/{key}"
    if type(value) is not str or value != expected:
        raise ValueError("secret_ref does not match the secret identity")
    return value


_UNSET = object()


@dataclass(frozen=True, slots=True)
class _SecretWriteRequestBase:
    """密钥写入请求的字段基类（不含校验逻辑）。"""

    plugin_id: str
    namespace: str
    key: str
    value: str = field(repr=False)
    metadata: Mapping[str, object] = field(default_factory=dict)
    expires_at: datetime | None = None
    actor_id: int | None = None


@dataclass(frozen=True, slots=True, init=False)
class SecretWriteRequest(_SecretWriteRequestBase):
    """经全字段校验后构造的密钥写入请求。"""

    def __init__(
        self,
        plugin_id: str,
        namespace: str,
        key: str,
        value: str,
        metadata: object = _UNSET,
        expires_at: datetime | None = None,
        actor_id: int | None = None,
    ):
        """校验全部字段后构造密钥写入请求。

        Raises:
            ValueError: 标识、密钥值、元数据或操作者 ID 不合规。
            TypeError: 过期时间类型不合规。
        """
        raw_metadata = {} if metadata is _UNSET else metadata
        _SecretWriteRequestBase.__init__(
            self,
            plugin_id=_validate_name(plugin_id, "plugin_id"),
            namespace=_validate_name(namespace, "namespace", max_len=120),
            key=_validate_name(key, "key"),
            value=_validate_secret_value(value),
            metadata=_normalize_metadata(raw_metadata),
            expires_at=_validate_expires_at(expires_at),
            actor_id=_validate_actor_id(actor_id),
        )


@dataclass(frozen=True, slots=True)
class _SecretClaimRequestBase:
    """密钥认领请求的字段基类（不含校验逻辑）。"""

    plugin_id: str
    namespace: str
    key: str
    value: str = field(repr=False)
    claim_token: str = field(repr=False)
    metadata: Mapping[str, object] = field(default_factory=dict)
    expires_at: datetime | None = None
    actor_id: int | None = None
    allow_reclaim: bool = True


@dataclass(frozen=True, slots=True, init=False)
class SecretClaimRequest(_SecretClaimRequestBase):
    """经全字段校验后构造的密钥认领请求。"""

    def __init__(
        self,
        plugin_id: str,
        namespace: str,
        key: str,
        value: str,
        claim_token: str,
        metadata: object = _UNSET,
        expires_at: datetime | None = None,
        actor_id: int | None = None,
        allow_reclaim: bool = True,
    ):
        """校验全部字段后构造密钥认领请求。

        Raises:
            ValueError: 标识、认领令牌、密钥值、元数据或代次不合规。
            TypeError: 过期时间类型或 allow_reclaim 类型不合规。
        """
        raw_metadata = {} if metadata is _UNSET else metadata
        validated_plugin_id = _validate_name(plugin_id, "plugin_id")
        validated_namespace = _validate_name(namespace, "namespace", max_len=120)
        validated_key = _validate_name(key, "key")
        validated_claim_token = _validate_name(claim_token, "claim_token", max_len=128)
        validated_value = _validate_secret_value(value)
        normalized_metadata = _normalize_metadata(raw_metadata)
        validated_expires_at = _validate_expires_at(expires_at)
        validated_actor_id = _validate_actor_id(actor_id)
        if type(allow_reclaim) is not bool:
            raise TypeError('allow_reclaim must be bool')
        _SecretClaimRequestBase.__init__(
            self,
            plugin_id=validated_plugin_id,
            namespace=validated_namespace,
            key=validated_key,
            value=validated_value,
            claim_token=validated_claim_token,
            metadata=normalized_metadata,
            expires_at=validated_expires_at,
            actor_id=validated_actor_id,
            allow_reclaim=allow_reclaim,
        )


@dataclass(frozen=True, slots=True)
class SecretLookupRequest:
    """密钥查询请求：按插件、命名空间与 key 定位一条密钥。"""

    plugin_id: str
    namespace: str
    key: str

    def __post_init__(self):
        """构造时校验插件、命名空间与 key 字段。"""
        _validate_name(self.plugin_id, "plugin_id")
        _validate_name(self.namespace, "namespace", max_len=120)
        _validate_name(self.key, "key")


@dataclass(frozen=True, slots=True)
class SecretDeleteRequest(SecretLookupRequest):
    """密钥删除请求：在查询请求基础上附带操作者 ID。"""

    actor_id: int | None = None

    def __post_init__(self):
        """校验继承字段并检查操作者 ID。"""
        SecretLookupRequest.__post_init__(self)
        _validate_actor_id(self.actor_id)


@dataclass(frozen=True, slots=True)
class SecretCompareDeleteRequest(SecretLookupRequest):
    """带认领信息的条件删除请求（compare-delete），按代次防并发误删。"""

    claim_token: str = field(default="", repr=False)
    claim_id: str = field(default="", repr=False)
    claim_generation: int = field(default=0, repr=False)
    actor_id: int | None = None

    def __post_init__(self):
        """校验继承字段与认领令牌、认领 ID、代次及操作者。"""
        SecretLookupRequest.__post_init__(self)
        _validate_name(self.claim_token, "claim_token", max_len=128)
        _validate_claim_id(self.claim_id)
        _validate_claim_generation(self.claim_generation)
        _validate_actor_id(self.actor_id)


@dataclass(frozen=True, slots=True)
class _SecretReferenceBase:
    """密钥引用结果的字段基类（不含校验逻辑）。"""

    plugin_id: str
    namespace: str
    key: str
    secret_ref: str
    key_version: int
    masked_value: str
    metadata: Mapping[str, object] = field(default_factory=dict)
    expires_at: datetime | None = None
    revoked: bool = False


@dataclass(frozen=True, slots=True, init=False)
class SecretReference(_SecretReferenceBase):
    """密钥引用：对外展示的脱敏结果，含 secret_ref、掩码值与版本。"""

    def __init__(
        self,
        plugin_id: str,
        namespace: str,
        key: str,
        secret_ref: str,
        key_version: int,
        masked_value: str,
        metadata: object = _UNSET,
        expires_at: datetime | None = None,
        revoked: bool = False,
    ):
        """校验全部字段后构造密钥引用；secret_ref 必须与密钥身份一致。

        Raises:
            ValueError: 标识、secret_ref、密钥版本、掩码值、元数据或代次不合规。
            TypeError: 过期时间类型或 revoked 类型不合规。
        """
        validated_plugin_id = _validate_name(plugin_id, "plugin_id")
        validated_namespace = _validate_name(namespace, "namespace", max_len=120)
        validated_key = _validate_name(key, "key")
        validated_secret_ref = _validate_secret_ref(
            validated_plugin_id,
            validated_namespace,
            validated_key,
            secret_ref,
        )
        validated_key_version = _validate_key_version(key_version)
        if type(masked_value) is not str or not masked_value or len(masked_value) > 512:
            raise ValueError("masked_value is invalid")
        raw_metadata = {} if metadata is _UNSET else metadata
        normalized_metadata = _normalize_metadata(raw_metadata)
        validated_expires_at = _validate_expires_at(expires_at)
        if type(revoked) is not bool:
            raise TypeError("revoked must be bool")
        _SecretReferenceBase.__init__(
            self,
            plugin_id=validated_plugin_id,
            namespace=validated_namespace,
            key=validated_key,
            secret_ref=validated_secret_ref,
            key_version=validated_key_version,
            masked_value=masked_value,
            metadata=normalized_metadata,
            expires_at=validated_expires_at,
            revoked=revoked,
        )


@dataclass(frozen=True, slots=True)
class SecretClaimReference:
    """密钥认领结果：密钥引用加认领令牌、认领 ID 与代次。"""

    reference: SecretReference
    claim_token: str = field(repr=False)
    claim_id: str = field(repr=False)
    claim_generation: int = field(repr=False)
    created: bool

    def __post_init__(self):
        """校验引用类型与认领字段合法性。"""
        if type(self.reference) is not SecretReference:
            raise TypeError("reference must be SecretReference")
        _validate_name(self.claim_token, "claim_token", max_len=128)
        _validate_claim_id(self.claim_id)
        _validate_claim_generation(self.claim_generation)
        if type(self.created) is not bool:
            raise TypeError("created must be bool")


@dataclass(frozen=True, slots=True)
class SecretCompareDeleteResult:
    """条件删除结果：deleted/replayed/stale 三个标志恰有一个为真。"""

    deleted: bool
    replayed: bool
    stale: bool

    def __post_init__(self):
        """校验三个标志均为布尔值且恰有一个结果生效。"""
        if any(type(value) is not bool for value in (self.deleted, self.replayed, self.stale)):
            raise TypeError("secret compare-delete flags must be bool")
        if sum((self.deleted, self.replayed, self.stale)) != 1:
            raise ValueError("secret compare-delete result must have one outcome")


@dataclass(frozen=True, slots=True)
class SecretResolveResult:
    """密钥解析结果：含明文值、版本与认领信息。"""

    plugin_id: str
    namespace: str
    key: str
    secret_ref: str
    value: str = field(repr=False)
    key_version: int
    claim_token: str = field(default="", repr=False)
    claim_id: str = field(default="", repr=False)
    claim_generation: int = field(default=0, repr=False)

    def __post_init__(self):
        """校验字段合法性；未认领的密钥代次必须为零。"""
        plugin_id = _validate_name(self.plugin_id, "plugin_id")
        namespace = _validate_name(self.namespace, "namespace", max_len=120)
        key = _validate_name(self.key, "key")
        _validate_secret_ref(plugin_id, namespace, key, self.secret_ref)
        _validate_secret_value(self.value)
        _validate_key_version(self.key_version)
        if type(self.claim_token) is not str:
            raise TypeError("claim_token must be a string")
        _validate_claim_id(self.claim_id)
        if self.claim_token:
            _validate_name(self.claim_token, "claim_token", max_len=128)
            _validate_claim_generation(self.claim_generation)
        else:
            if self.claim_generation != 0:
                raise ValueError("unclaimed Secret must use generation zero")
            _validate_claim_generation(self.claim_generation, allow_zero=True)
            if self.claim_generation != 0:
                raise ValueError("legacy secret claim_generation must be zero")


class SecretPort(Protocol):
    """宿主提供的密钥存储、认领、解析与删除能力端口。"""

    def store(self, request: SecretWriteRequest) -> SecretReference:
        """存储密钥密文并返回引用（含版本信息）。"""
        ...

    def claim(self, request: SecretClaimRequest) -> SecretClaimReference:
        """认领密钥并返回认领凭据，供后续解析使用。"""
        ...

    def claim_from(self, request: SecretClaimRequest, source: SecretLookupRequest) -> SecretClaimReference:
        """以一致的源快照和期限原子认领目标副本。"""
        ...

    def describe(self, request: SecretLookupRequest) -> SecretReference:
        """查询密钥元数据，不返回明文。"""
        ...

    def resolve(self, request: SecretLookupRequest) -> SecretResolveResult:
        """解析密钥明文，返回含版本与认领信息的结果。"""
        ...

    def delete(self, request: SecretDeleteRequest) -> bool:
        """删除密钥，返回是否实际删除。"""
        ...

    def delete_claim(self, request: SecretCompareDeleteRequest) -> SecretCompareDeleteResult:
        """按认领比较条件删除密钥并返回比较删除结果。"""
        ...


__all__ = [
    "MAX_SECRET_VALUE_BYTES",
    "SecretClaimReference",
    "SecretClaimRequest",
    "SecretCompareDeleteRequest",
    "SecretCompareDeleteResult",
    "SecretDeleteRequest",
    "SecretLookupRequest",
    "SecretPort",
    "SecretReference",
    "SecretResolveResult",
    "SecretWriteRequest",
]
