"""API v2 插件逻辑缓存命名空间。

物理缓存键、序列化、加密与指标均由宿主控制；插件只能提交 manifest 声明的
namespace、类型化逻辑键和有限 TTL。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import asdict, is_dataclass
from datetime import date, datetime, time
from decimal import Decimal
from time import monotonic
from uuid import UUID

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.cache import cache

from src.apps.plugin.core.data_contracts import CacheKeyFieldGrant, CacheNamespaceGrant
from src.plugin_sdk.cache_namespace import CacheRead, CacheWrite
from src.plugin_sdk.errors import (
    PluginPermissionError,
    PluginQuotaError,
    PluginUnavailableError,
    PluginValidationError,
)


_LOG = logging.getLogger(__name__)
_CACHE_PREFIX = "sm:plugin:namespace:v1"
_GLOBAL_MAX_VALUE_BYTES = 1024 * 1024
_SENSITIVE_KEY_DOMAIN = b"tenon:plugin-cache:key:v1"


class _CorruptSensitiveCacheValue(PluginUnavailableError):
    """A sensitive cache item that is safe to discard and recover from."""


def _sensitive_master_key() -> bytes:
    try:
        master_key = str(settings.SECRET_KEY or "").strip()
    except ImproperlyConfigured as exc:
        raise PluginUnavailableError("敏感缓存命名空间需要 Django SECRET_KEY") from exc
    if not master_key:
        raise PluginUnavailableError("敏感缓存命名空间需要 Django SECRET_KEY")
    return master_key.encode("utf-8")


def _sensitive_cipher():
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise PluginUnavailableError("敏感缓存加密组件不可用") from exc
    key = base64.urlsafe_b64encode(hashlib.sha256(_sensitive_master_key()).digest())
    return Fernet(key)


def validate_sensitive_cache_encryption(grants: Iterable[CacheNamespaceGrant]) -> None:
    if any(grant.sensitive for grant in grants):
        _sensitive_cipher()


def _json_value(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return _json_value(asdict(value))
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    raise PluginValidationError("缓存值必须是 JSON 安全类型")


class PluginCacheGateway:
    def __init__(self, *, plugin_id: str, grants: Iterable[CacheNamespaceGrant]):
        self._plugin_id = str(plugin_id)
        self._grants = {grant.name: grant for grant in grants}

    def call(self, namespace: str, operation: str, request: object) -> object:
        grant = self._grants.get(str(namespace))
        if grant is None:
            raise PluginPermissionError("缓存命名空间未在清单中声明")
        if operation not in grant.operations:
            raise PluginPermissionError("缓存操作未在清单中声明")
        if operation in {"get", "delete"}:
            if not isinstance(request, CacheRead):
                raise PluginValidationError("缓存读取请求无效")
            return self._read_or_delete(grant, operation, request)
        if operation in {"set", "add"}:
            if not isinstance(request, CacheWrite):
                raise PluginValidationError("缓存写入请求无效")
            return self._write(grant, operation, request)
        raise PluginPermissionError("缓存操作未在清单中声明")

    def _canonical_key(self, grant: CacheNamespaceGrant, request: CacheRead | CacheWrite) -> str:
        supplied = dict(request.key.fields)
        fields = {field.name: field for field in grant.key_fields}
        if set(supplied) != set(fields):
            raise PluginValidationError("缓存键字段必须与清单精确匹配")
        canonical = []
        for name in sorted(fields):
            canonical.append((name, self._key_field_value(fields[name], supplied[name])))
        payload = json.dumps(
            {"plugin": self._plugin_id, "namespace": grant.name, "key": canonical},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
        encoded_payload = payload.encode("utf-8")
        if grant.sensitive:
            digest = hmac.new(_sensitive_master_key(), _SENSITIVE_KEY_DOMAIN + encoded_payload, hashlib.sha256).hexdigest()
        else:
            digest = hashlib.sha256(encoded_payload).hexdigest()
        return f"{_CACHE_PREFIX}:{self._plugin_id}:{grant.name}:{digest}"

    @staticmethod
    def _key_field_value(field: CacheKeyFieldGrant, value: object):
        if field.value_type == "str":
            if not isinstance(value, str) or len(value) > int(field.max_length or 0):
                raise PluginValidationError("缓存字符串键无效")
            return value
        if field.value_type == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                raise PluginValidationError("缓存整数键无效")
            return value
        if field.value_type == "uuid":
            try:
                return str(UUID(str(value)))
            except (TypeError, ValueError, AttributeError) as exc:
                raise PluginValidationError("缓存 UUID 键无效") from exc
        if field.value_type == "enum":
            if not isinstance(value, str) or value not in field.enum_values:
                raise PluginValidationError("缓存枚举键无效")
            return value
        raise PluginValidationError("缓存键类型未受支持")

    def _encode_value(self, grant: CacheNamespaceGrant, value: object) -> str:
        try:
            encoded = json.dumps(_json_value(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise PluginValidationError("缓存值无法序列化") from exc
        size = len(encoded.encode("utf-8"))
        maximum = min(grant.max_value_bytes, _GLOBAL_MAX_VALUE_BYTES)
        if size > maximum:
            raise PluginQuotaError("缓存值超过命名空间大小上限")
        if not grant.sensitive:
            return encoded
        cipher = _sensitive_cipher()
        return json.dumps({"encrypted": cipher.encrypt(encoded.encode("utf-8")).decode("ascii")})

    @staticmethod
    def _decode_value(grant: CacheNamespaceGrant, encoded: object):
        if not isinstance(encoded, str):
            if grant.sensitive:
                raise _CorruptSensitiveCacheValue("敏感缓存存储格式无效")
            raise PluginUnavailableError("缓存存储格式无效")
        try:
            envelope = json.loads(encoded)
            if grant.sensitive:
                ciphertext = envelope["encrypted"]
                plaintext = _sensitive_cipher().decrypt(ciphertext.encode("ascii")).decode("utf-8")
                return json.loads(plaintext)
            return envelope
        except PluginUnavailableError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            if grant.sensitive:
                raise _CorruptSensitiveCacheValue("敏感缓存值无法解码") from exc
            raise PluginUnavailableError("缓存值无法解码") from exc
        except Exception as exc:
            if grant.sensitive:
                raise _CorruptSensitiveCacheValue("敏感缓存值无法解密") from exc
            raise PluginUnavailableError("缓存值无法解码") from exc

    @staticmethod
    def _ttl(grant: CacheNamespaceGrant, requested_ttl: int) -> int:
        ttl = int(requested_ttl)
        if ttl <= 0:
            raise PluginValidationError("缓存 TTL 必须为正数")
        if ttl > grant.max_ttl_seconds:
            raise PluginQuotaError("缓存 TTL 超过命名空间上限")
        return ttl

    def _read_or_delete(self, grant: CacheNamespaceGrant, operation: str, request: CacheRead):
        key = self._canonical_key(grant, request)
        started = monotonic()
        if operation == "delete":
            cache.delete(key)
            self._audit(grant, operation, "deleted", started)
            return None
        encoded = cache.get(key)
        if encoded is None:
            self._audit(grant, operation, "miss", started)
            return request.default
        try:
            value = self._decode_value(grant, encoded)
        except _CorruptSensitiveCacheValue:
            cache.delete(key)
            self._audit(grant, operation, "discarded", started)
            return request.default
        self._audit(grant, operation, "hit", started)
        return value

    def _write(self, grant: CacheNamespaceGrant, operation: str, request: CacheWrite):
        key = self._canonical_key(grant, request)
        value = self._encode_value(grant, request.value)
        ttl = self._ttl(grant, request.ttl_seconds or grant.default_ttl_seconds)
        started = monotonic()
        if operation == "add":
            result = bool(cache.add(key, value, timeout=ttl))
            self._audit(grant, operation, "stored" if result else "exists", started)
            return result
        cache.set(key, value, timeout=ttl)
        self._audit(grant, operation, "stored", started)
        return None

    def _audit(self, grant: CacheNamespaceGrant, operation: str, result: str, started: float) -> None:
        _LOG.info(
            "plugin cache plugin=%s namespace=%s operation=%s result=%s latency_ms=%d",
            self._plugin_id, grant.name, operation, result, int((monotonic() - started) * 1000),
        )


__all__ = ["PluginCacheGateway", "validate_sensitive_cache_encryption"]
