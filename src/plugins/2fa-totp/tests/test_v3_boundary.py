"""2fa-totp 插件的 API-v2 SDK 边界与绑定流程测试。"""
import importlib.util
from pathlib import Path

import pyotp
import yaml

from src.plugin_sdk.testing import FakeHost


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    """按文件路径加载插件后端模块，避免依赖宿主插件加载器。

    Returns:
        已执行完毕的后端模块对象。
    """
    spec = importlib.util.spec_from_file_location("totp_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_totp_uses_v3_repository_and_never_imports_base_plugin():
    """清单须为 API-v2/SDK-v3 声明，后端不得引用旧插件基类或 Django ORM。

    同时在 FakeHost 上跑通「发起绑定 → 确认绑定」链路，确认读写只经过
    已声明的 v3 仓储。
    """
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
