"""test_plugin 的 API-v2 SDK 边界测试：清单声明与后端实现均不得触碰旧版契约。"""
import importlib.util
from pathlib import Path

import yaml

from src.plugin_sdk import AccessRequest, VerifiedPrincipal
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing import FakeHost


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def _backend_module():
    """按文件路径独立加载后端模块，避免受插件包导入影响。

    Returns:
        已执行的后端模块对象。
    """
    spec = importlib.util.spec_from_file_location("test_plugin_v3_backend", PLUGIN_DIR / "backend" / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_preview_access_is_scoped_to_the_authenticated_owner():
    service = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text())["gateway_services"][1]
    authorize = _backend_module().plugin.get_gateway_authorizer(service["authorize"])
    owner = VerifiedPrincipal(9, "tester")
    request = AccessRequest(service["name"], "user-9", "route-1")
    assert authorize(owner, request).allow
    assert not authorize(VerifiedPrincipal(10, "other"), request).allow
    assert not authorize(owner, AccessRequest("docs", "user-9", "route-1")).allow


def _host():
    """按 V3 契约声明 TestResult 仓储与 test_state 缓存命名空间的测试宿主。

    Returns:
        完成模型与缓存声明的 FakeHost 实例。
    """
    return FakeHost(plugin_id="test_plugin").with_user(9, "tester", email="tester@example.test").declare_model(
        "TestResult",
        fields={"id": "int", "owner_user_id": "int", "result_key": "str", "value": "json", "version": "int"},
        operations=("get", "list", "create", "update", "delete"),
        readable_fields=("id", "owner_user_id", "result_key", "value", "version"),
        writable_fields=("result_key", "value"), filters={"result_key": ("eq",)}, ordering=("id",), scope="user", user_field="owner_user_id",
    ).declare_cache_namespace(
        "test_state", operations=("get", "set", "delete"), key_fields=(("item_id", "str"),),
        default_ttl_seconds=60, max_ttl_seconds=300, max_value_bytes=8192, recovery="rerun_cache_test",
    )


def test_test_plugin_uses_v3_repository_user_client_and_cache_namespace():
    """清单与后端源码均使用 V3 契约，且仓储、缓存链路可真实跑通。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    source = (PLUGIN_DIR / "backend" / "__init__.py").read_text(encoding="utf-8")
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "database_access" not in manifest
    assert "cache_keys" not in manifest
    assert "PluginService" not in source
    assert "context.models" not in source
    assert "cache_set(" not in source

    module = _backend_module()
    host = _host()
    context = host.context()
    with bind_context(context):
        stored = module.api_test_data(context, host.request(method="POST", data={"action": "set_result", "key": "sdk", "value": {"ok": True}}))
        read = module.api_test_data(context, host.request(method="POST", data={"action": "get_result", "key": "sdk"}))
        cache = module.api_test_sandbox(context, host.request(method="POST", data={"test": "cache_test"}))

    assert stored["status"] == 1
    assert read["data"] == {"sdk": {"ok": True}}
    assert cache["data"]["status"] == "pass"
