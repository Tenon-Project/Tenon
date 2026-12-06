import importlib.util
from pathlib import Path

import pyotp
import yaml

from src.plugin_sdk.testing import FakeHost


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    spec = importlib.util.spec_from_file_location("totp_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_totp_uses_v3_repository_and_never_imports_base_plugin():
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "database_access" not in manifest
    assert "src.apps.plugin.base" not in source
    assert ".objects." not in source

    module = _backend_module()
    host = FakeHost(plugin_id="2fa-totp").declare_model(
        "UserTotpBinding",
        fields={"id": "int", "secret": "str", "confirmed": "bool", "version": "int"},
        operations=("get", "list", "create", "update", "delete"),
        readable_fields=("id", "secret", "confirmed", "version"),
        writable_fields=("secret", "confirmed"),
        filters={"confirmed": ("eq",)},
        scope="user",
    )
    context = host.context()
    payload = {"user": {"id": 1, "username": "tester"}, "site_name": "Tenon"}

    started = module.bind_start(context, payload)
    secret = host.gateway.declared_v3_models["UserTotpBinding"].rows[0]["secret"]
    confirmed = module.bind_confirm(context, {"user": {"id": 1}, "code": pyotp.TOTP(secret).now()})

    assert started["success"] is True
    assert confirmed == {"success": True, "method": "totp"}
