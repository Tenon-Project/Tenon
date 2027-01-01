"""插件缓存命名空间与敏感值加密的安全测试。

覆盖物理 key 与明文隐藏、未知 key 字段与超额 TTL 拒绝、
敏感命名空间的密钥来源，以及损坏缓存值的丢弃与降级。
"""
from __future__ import annotations

import json
from uuid import UUID

import pytest
from django.test import override_settings

from src.apps.core.crypto.symmetric import CryptoSymmetricError, SymmetricCipher
from src.apps.plugin.core import plugin_cache
from src.apps.plugin.core.data_contracts import CacheKeyFieldGrant, CacheNamespaceGrant
from src.apps.plugin.core.plugin_cache import PluginCacheGateway, validate_sensitive_cache_encryption
from src.plugin_sdk.cache_namespace import CacheKey, CacheRead, CacheWrite
from src.plugin_sdk.errors import PluginQuotaError, PluginUnavailableError, PluginValidationError


class _Cache:
    """记录全部调用参数的内存缓存后端，用于断言落盘内容。"""

    def __init__(self):
        """初始化内存值字典与调用记录列表。"""
        self.values = {}
        self.calls = []

    def get(self, key):
        """记录读取调用并返回值。"""
        self.calls.append(("get", key))
        return self.values.get(key)

    def set(self, key, value, timeout):
        """记录写入调用并存储值。"""
        self.calls.append(("set", key, value, timeout))
        self.values[key] = value

    def add(self, key, value, timeout):
        """记录新增调用；key 已存在时返回 False。"""
        self.calls.append(("add", key, value, timeout))
        if key in self.values:
            return False
        self.values[key] = value
        return True

    def delete(self, key):
        """记录删除调用并移除值。"""
        self.calls.append(("delete", key))
        self.values.pop(key, None)


def _grant(*, sensitive=True):
    """构造 challenge 缓存命名空间授权。"""
    return CacheNamespaceGrant(
        name="challenge", operations=frozenset({"get", "set", "add", "delete"}),
        key_fields=(CacheKeyFieldGrant(name="challenge_id", value_type="uuid"),),
        default_ttl_seconds=60, max_ttl_seconds=300, max_value_bytes=1024,
        loss_tolerance="recoverable", recovery="resend_challenge", sensitive=sensitive,
    )


def _cipher_for(master_key: str) -> SymmetricCipher:
    """按主密钥构造插件敏感缓存域的对称加密器。"""
    return SymmetricCipher(master_key, domain="plugin_sensitive_cache")


def test_sensitive_namespace_hides_physical_key_and_plaintext(monkeypatch):
    """敏感命名空间在后端中不出现明文值与物理 key。"""
    backend = _Cache()
    monkeypatch.delenv("PLUGIN_SECRET_MASTER_KEY", raising=False)
    original_cache = plugin_cache.cache
    plugin_cache.cache = backend
    try:
        with override_settings(DEBUG=False, SECRET_KEY="test-cache-encryption-key"):
            gateway = PluginCacheGateway(plugin_id="sample", grants=(_grant(),))
            key = CacheKey({"challenge_id": UUID("00000000-0000-0000-0000-000000000001")})

            gateway.call("challenge", "set", CacheWrite(key=key, value={"code": "123456"}, ttl_seconds=60))
            value = gateway.call("challenge", "get", CacheRead(key=key))
    finally:
        plugin_cache.cache = original_cache

    assert value == {"code": "123456"}
    # 调用记录里的明文与 key 字段都必须被加密遮蔽。
    assert "123456" not in repr(backend.calls)
    assert "00000000-0000-0000-0000-000000000001" not in repr(backend.calls)


def test_namespace_rejects_unknown_key_field_and_excessive_ttl(monkeypatch):
    """未知 key 字段与超过上限的 TTL 必须被拒绝。"""
    original_cache = plugin_cache.cache
    plugin_cache.cache = _Cache()
    try:
        gateway = PluginCacheGateway(plugin_id="sample", grants=(_grant(sensitive=False),))

        # 未声明的字段名不能用来绕过命名空间。
        with pytest.raises(PluginValidationError):
            gateway.call("challenge", "get", CacheRead(key=CacheKey({"raw_key": "escape"})))
        with pytest.raises(PluginQuotaError):
            gateway.call(
                "challenge", "set",
                CacheWrite(key=CacheKey({"challenge_id": UUID(int=1)}), value={}, ttl_seconds=301),
            )
    finally:
        plugin_cache.cache = original_cache


def test_non_sensitive_namespace_round_trips_json_value(monkeypatch):
    """非敏感命名空间的 JSON 值可正常往返。"""
    backend = _Cache()
    original_cache = plugin_cache.cache
    plugin_cache.cache = backend
    try:
        gateway = PluginCacheGateway(plugin_id="sample", grants=(_grant(sensitive=False),))
        key = CacheKey({"challenge_id": UUID("00000000-0000-0000-0000-000000000001")})
        gateway.call("challenge", "set", CacheWrite(key=key, value={"state": "ready"}, ttl_seconds=60))

        assert gateway.call("challenge", "get", CacheRead(key=key)) == {"state": "ready"}
    finally:
        plugin_cache.cache = original_cache


def test_sensitive_namespace_uses_django_secret_key_without_dedicated_environment_key(monkeypatch):
    """未配置专用主密钥时，敏感缓存回落到 Django SECRET_KEY。"""
    monkeypatch.delenv("PLUGIN_SECRET_MASTER_KEY", raising=False)

    with override_settings(DEBUG=False, SECRET_KEY="test-production-django-secret-key"):
        validate_sensitive_cache_encryption((_grant(),))


def test_sensitive_namespace_ignores_legacy_plugin_master_key(monkeypatch):
    """历史插件主密钥环境变量不参与加密，密文只用 Django 密钥。"""
    backend = _Cache()
    monkeypatch.setenv("PLUGIN_SECRET_MASTER_KEY", "legacy-plugin-master-key")
    original_cache = plugin_cache.cache
    plugin_cache.cache = backend
    try:
        with override_settings(DEBUG=False, SECRET_KEY="django-secret-key"):
            gateway = PluginCacheGateway(plugin_id="sample", grants=(_grant(),))
            key = CacheKey({"challenge_id": UUID("00000000-0000-0000-0000-000000000001")})
            gateway.call("challenge", "set", CacheWrite(key=key, value={"code": "123456"}, ttl_seconds=60))
    finally:
        plugin_cache.cache = original_cache

    envelope = json.loads(next(iter(backend.values.values())))
    ciphertext = envelope["encrypted"].encode("ascii")
    assert ciphertext.startswith(b"enc:v2:")
    assert _cipher_for("django-secret-key").decrypt(ciphertext) == b'{"code":"123456"}'
    with pytest.raises(CryptoSymmetricError):
        _cipher_for("legacy-plugin-master-key").decrypt(ciphertext)


def test_sensitive_namespace_discards_corrupt_value_and_returns_default(monkeypatch):
    """缓存信封损坏时丢弃脏值并返回调用方默认值。"""
    backend = _Cache()
    original_cache = plugin_cache.cache
    plugin_cache.cache = backend
    try:
        with override_settings(DEBUG=False, SECRET_KEY="test-cache-encryption-key"):
            gateway = PluginCacheGateway(plugin_id="sample", grants=(_grant(),))
            key = CacheKey({"challenge_id": UUID("00000000-0000-0000-0000-000000000001")})
            backend.values[gateway._canonical_key(_grant(), CacheRead(key=key))] = "not-a-cache-envelope"

            value = gateway.call("challenge", "get", CacheRead(key=key, default="miss"))
    finally:
        plugin_cache.cache = original_cache

    assert value == "miss"
    assert backend.values == {}


def test_routine_cache_logs_debug_but_sensitive_and_delete_remain_info(monkeypatch, caplog):
    """常规缓存日志不刷屏，敏感访问与删除仍保留 INFO。"""
    import logging

    monkeypatch.setattr(plugin_cache, "cache", _Cache())
    key = CacheKey({"challenge_id": UUID(int=1)})
    with caplog.at_level(logging.DEBUG, logger=plugin_cache.__name__):
        normal = PluginCacheGateway(plugin_id="sample", grants=(_grant(sensitive=False),))
        normal.call("challenge", "get", CacheRead(key=key))
        normal.call("challenge", "set", CacheWrite(key=key, value={"state": "ready"}, ttl_seconds=60))
        normal.call("challenge", "add", CacheWrite(key=key, value={"state": "ready"}, ttl_seconds=60))
        normal.call("challenge", "get", CacheRead(key=key))
        normal.call("challenge", "delete", CacheRead(key=key))
        with override_settings(SECRET_KEY="test-cache-audit-key"):
            sensitive = PluginCacheGateway(plugin_id="sensitive", grants=(_grant(),))
            sensitive.call("challenge", "set", CacheWrite(key=key, value={"state": "ready"}, ttl_seconds=60))
            sensitive.call("challenge", "get", CacheRead(key=key))
    records = [r for r in caplog.records if r.name == plugin_cache.__name__ and "plugin cache" in r.message]
    assert [r.levelno for r in records] == [logging.DEBUG] * 4 + [logging.INFO] * 3
    assert "operation=delete" in records[4].message
    assert all("plugin=sensitive" in r.message for r in records[5:])
