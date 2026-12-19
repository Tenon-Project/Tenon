from __future__ import annotations
from src.tests.plugin_modules import plugin_paths_for

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
import yaml
from django.test import override_settings

from src.apps.plugin.core import plugin_cache
from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
from src.apps.plugin.core.plugin_cache import PluginCacheGateway
from src.apps.plugin.core.loader import PluginLoader
from src.plugin_sdk.cache_namespace import CacheKey, CacheRead, CacheWrite
from src.plugin_sdk.errors import PluginUnavailableError
from src.plugin_sdk.testing import FakeHost


ROOT = plugin_paths_for(__file__).root


class _Cache:
    def __init__(self):
        self.values = {}

    def get(self, key):
        return self.values.get(key)

    def set(self, key, value, timeout):
        self.values[key] = value

    def add(self, key, value, timeout):
        if key in self.values:
            return False
        self.values[key] = value
        return True

    def delete(self, key):
        self.values.pop(key, None)


def load_backend():
    spec = importlib.util.spec_from_file_location("auth_email_code_v3_backend_for_tests", ROOT / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _host():
    host = (
        FakeHost(plugin_id="auth-email-code")
        .declare_model(
            "UserEmailCodeBinding",
            fields={"id": "int", "email": "str", "confirmed": "bool", "version": "int"},
            operations=("get", "list", "create", "update", "delete"),
            readable_fields=("id", "email", "confirmed", "version"),
            writable_fields=("email", "confirmed"),
            filters={"confirmed": ("eq",)},
            scope="user",
        )
        .declare_cache_namespace(
            "challenge",
            operations=("get", "set", "delete"),
            key_fields=(("user_id", "int"), ("purpose", "enum")),
            default_ttl_seconds=300,
            max_ttl_seconds=3600,
            max_value_bytes=2048,
            recovery="resend_challenge",
        )
    )
    host.gateway.current_user = {
        "id": 42,
        "username": "alice",
        "real_name": "Alice",
        "email": "alice@example.test",
    }
    host.gateway.settings.update({
        "enabled": True,
        "code_length": 6,
        "timeout_minutes": 5,
        "resend_interval_seconds": 10,
    })
    return host


def test_manifest_uses_declared_v3_data_contracts_only():
    manifest = yaml.safe_load((ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    permissions = {item["permission"] for item in manifest["permissions"]}

    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "database_access" not in manifest
    assert "cache_keys" not in manifest
    assert manifest["system_services"]["users"][0]["operation"] == "profile.read"
    assert manifest["cache_namespaces"][0]["sensitive"] is True
    assert {"plugin.hook", "notification.send"} <= permissions
    security_matrix = manifest["security_matrix"]
    assert security_matrix[0]["id"] == "auth_email_code.sensitive_challenge_cache"
    assert any("宿主 SECRET_KEY" in item for item in security_matrix[0]["must_cover"])


def test_manifest_loads_with_django_secret_key_without_plugin_master_key(monkeypatch):
    monkeypatch.delenv("PLUGIN_SECRET_MASTER_KEY", raising=False)
    loader = PluginLoader()
    loader.invalidate_caches(str(ROOT))

    try:
        with override_settings(DEBUG=False, SECRET_KEY="test-production-django-secret-key"):
            manifest = loader.load_manifest(str(ROOT))
    finally:
        loader.invalidate_caches(str(ROOT))

    assert manifest["id"] == "auth-email-code"


def test_manifest_rejects_empty_django_secret_key_after_cache_invalidation(monkeypatch):
    monkeypatch.setenv("PLUGIN_SECRET_MASTER_KEY", "legacy-plugin-master-key")
    loader = PluginLoader()
    loader.invalidate_caches(str(ROOT))

    try:
        with override_settings(DEBUG=False, SECRET_KEY=""):
            with pytest.raises(PluginUnavailableError, match="Django SECRET_KEY"):
                loader.load_manifest(str(ROOT))
    finally:
        loader.invalidate_caches(str(ROOT))


def test_sensitive_challenge_key_hides_user_id_and_rotates_to_a_cache_miss(monkeypatch):
    manifest = yaml.safe_load((ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    grant = normalize_api_v2_data_contract(manifest).cache_namespaces[0]
    backend = _Cache()
    original_cache = plugin_cache.cache
    plugin_cache.cache = backend
    key = CacheKey({"user_id": 42, "purpose": "login"})
    try:
        with override_settings(DEBUG=False, SECRET_KEY="first-django-secret-key"):
            gateway = PluginCacheGateway(plugin_id="auth-email-code", grants=(grant,))
            gateway.call("challenge", "set", CacheWrite(key=key, value={"code": "123456"}, ttl_seconds=60))
            physical_key = next(iter(backend.values))

        raw_payload = json.dumps(
            {"plugin": "auth-email-code", "namespace": "challenge", "key": [("purpose", "login"), ("user_id", 42)]},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        )
        assert not physical_key.endswith(hashlib.sha256(raw_payload.encode("utf-8")).hexdigest())

        with override_settings(DEBUG=False, SECRET_KEY="second-django-secret-key"):
            rotated_gateway = PluginCacheGateway(plugin_id="auth-email-code", grants=(grant,))
            assert rotated_gateway.call("challenge", "get", CacheRead(key=key, default="miss")) == "miss"
    finally:
        plugin_cache.cache = original_cache


def test_send_and_verify_use_current_user_service_and_sensitive_namespace(monkeypatch):
    module = load_backend()
    host = _host()
    context = host.context()
    monkeypatch.setattr(module, "_generate_code", lambda _ctx: "123456")

    sent = module.send(context, {
        "user": {"id": 999, "email": "attacker@example.test"},
        "purpose": "two_factor_bind",
    })
    verified = module.verify(context, {"purpose": "two_factor_bind", "code": "123456"})

    assert sent["success"] is True
    assert verified == {
        "success": True,
        "purpose": "two_factor_bind",
        "email": "alice@example.test",
        "method": "email",
    }
    assert host.gateway.messages[0]["channel"] == "email"
    assert host.gateway.messages[0]["user_ids"] == [42]
    assert host.gateway.v3_cache_values == {}
    assert any(call[0] == "system:users:profile.read" for call in host.gateway.calls)


def test_bind_confirm_writes_only_declared_repository(monkeypatch):
    module = load_backend()
    host = _host()
    context = host.context()
    monkeypatch.setattr(module, "_generate_code", lambda _ctx: "123456")

    assert module.bind_start(context, {})["success"] is True
    result = module.bind_confirm(context, {"code": "123456"})

    rows = host.gateway.declared_v3_models["UserEmailCodeBinding"].rows
    assert result == {"success": True, "method": "email"}
    assert rows == [{"id": 1, "email": "alice@example.test", "confirmed": True, "user_id": 42, "version": 1}]


def test_email_masking_does_not_return_full_local_part():
    module = load_backend()

    assert module._mask_email("alice@example.test") == "al***e@example.test"
