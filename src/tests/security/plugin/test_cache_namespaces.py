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
    def __init__(self):
        self.values = {}
        self.calls = []

    def get(self, key):
        self.calls.append(("get", key))
        return self.values.get(key)

    def set(self, key, value, timeout):
        self.calls.append(("set", key, value, timeout))
        self.values[key] = value

    def add(self, key, value, timeout):
        self.calls.append(("add", key, value, timeout))
        if key in self.values:
            return False
        self.values[key] = value
        return True

    def delete(self, key):
        self.calls.append(("delete", key))
        self.values.pop(key, None)


def _grant(*, sensitive=True):
    return CacheNamespaceGrant(
        name="challenge", operations=frozenset({"get", "set", "add", "delete"}),
        key_fields=(CacheKeyFieldGrant(name="challenge_id", value_type="uuid"),),
        default_ttl_seconds=60, max_ttl_seconds=300, max_value_bytes=1024,
        loss_tolerance="recoverable", recovery="resend_challenge", sensitive=sensitive,
    )


def _cipher_for(master_key: str) -> SymmetricCipher:
    return SymmetricCipher(master_key, domain="plugin_sensitive_cache")


def test_sensitive_namespace_hides_physical_key_and_plaintext(monkeypatch):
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
    assert "123456" not in repr(backend.calls)
    assert "00000000-0000-0000-0000-000000000001" not in repr(backend.calls)


def test_namespace_rejects_unknown_key_field_and_excessive_ttl(monkeypatch):
    original_cache = plugin_cache.cache
    plugin_cache.cache = _Cache()
    try:
        gateway = PluginCacheGateway(plugin_id="sample", grants=(_grant(sensitive=False),))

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
    monkeypatch.delenv("PLUGIN_SECRET_MASTER_KEY", raising=False)

    with override_settings(DEBUG=False, SECRET_KEY="test-production-django-secret-key"):
        validate_sensitive_cache_encryption((_grant(),))


def test_sensitive_namespace_ignores_legacy_plugin_master_key(monkeypatch):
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
