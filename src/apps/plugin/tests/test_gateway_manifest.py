"""插件网关服务清单解析器（gateway_manifest）单元与边界测试。"""
from __future__ import annotations

from pathlib import Path
import pytest

from src.apps.plugin.core.gateway_manifest import (
    parse_services,
    serialize_services,
    validate_gateway_service_bindings,
)
from src.apps.plugin.core.loader import PluginLoader


def test_parse_services_valid_static_and_dynamic() -> None:
    """验证合法的静态与动态服务声明被解析为冻结 DTO 并可无损序列化。"""
    raw = [
        {
            "name": "docs",
            "mode": "static",
            "protocols": ["http"],
            "access": "login",
            "entry": {"kind": "path", "binding": "docs_path"},
            "target": {"kind": "direct", "binding": "docs_backend"},
        },
        {
            "name": "preview",
            "mode": "dynamic",
            "protocols": ["http", "websocket"],
            "access": "resource",
            "authorize": "preview_access",
            "entry": {"kind": "subdomain", "binding": "apps_zone"},
            "target": {"kind": "node", "binding": "owned_endpoint"},
        },
        {
            "name": "metrics",
            "mode": "static",
            "protocols": ["http"],
            "access": "permission",
            "permission_code": "plugin.demo.metrics.view",
            "entry": {"kind": "custom", "binding": "metrics_domain"},
            "target": {"kind": "direct", "binding": "metrics_backend"},
        },
        {
            "name": "landing",
            "mode": "static",
            "protocols": ["http"],
            "access": "public",
            "entry": {"kind": "subdomain", "binding": "public_zone"},
            "target": {"kind": "direct", "binding": "landing_backend"},
        },
    ]
    specs = parse_services(raw)
    assert len(specs) == 4
    assert specs[0].name == "docs"
    assert specs[0].protocols == ("http",)
    assert specs[1].authorize == "preview_access"
    assert specs[2].permission_code == "plugin.demo.metrics.view"
    assert serialize_services(specs) == raw


def test_parse_services_none_or_empty() -> None:
    """验证未声明或空数组返回空元组。"""
    assert parse_services(None) == ()
    assert parse_services([]) == ()


@pytest.mark.parametrize(
    "bad_raw,match_msg",
    [
        ("not-a-list", "必须是列表"),
        ([{"name": "a", "mode": "static", "protocols": ["http"], "entry": {"kind": "subdomain", "binding": "z"}, "target": {"kind": "direct", "binding": "b"}}], "禁止隐式公开"),
        ([{"name": "a", "mode": "static", "protocols": ["http"], "access": None, "entry": {"kind": "subdomain", "binding": "z"}, "target": {"kind": "direct", "binding": "b"}}], "禁止隐式公开"),
        ([
            {"name": "dup", "mode": "static", "protocols": ["http"], "access": "login", "entry": {"kind": "path", "binding": "p1"}, "target": {"kind": "direct", "binding": "b1"}},
            {"name": "dup", "mode": "dynamic", "protocols": ["http"], "access": "login", "entry": {"kind": "subdomain", "binding": "p2"}, "target": {"kind": "direct", "binding": "b2"}},
        ], "重复的服务名"),
        ([{"name": "res", "mode": "dynamic", "protocols": ["http"], "access": "resource", "entry": {"kind": "subdomain", "binding": "z"}, "target": {"kind": "node", "binding": "b"}}], "必须声明合法 authorize"),
        ([{"name": "perm", "mode": "static", "protocols": ["http"], "access": "permission", "entry": {"kind": "subdomain", "binding": "z"}, "target": {"kind": "direct", "binding": "b"}}], "必须声明合法 permission_code"),
        ([{"name": "extra", "mode": "static", "protocols": ["http"], "access": "login", "unknown_key": 1, "entry": {"kind": "path", "binding": "p"}, "target": {"kind": "direct", "binding": "b"}}], "包含未知字段"),
        ([{"name": "extra_entry", "mode": "static", "protocols": ["http"], "access": "login", "entry": {"kind": "path", "binding": "p", "host": "evil"}, "target": {"kind": "direct", "binding": "b"}}], "包含未知字段"),
        ([{"name": "pub_path", "mode": "static", "protocols": ["http"], "access": "public", "entry": {"kind": "path", "binding": "p"}, "target": {"kind": "direct", "binding": "b"}}], "公开服务禁止绑定面板同源 path"),
    ],
)
def test_parse_services_rejects_invalid_declarations(bad_raw: object, match_msg: str) -> None:
    """验证同名服务、隐式公开、缺少授权器/权限码、未知字段及公开同源路径均被拒绝。"""
    with pytest.raises(ValueError, match=match_msg):
        parse_services(bad_raw)


def test_validate_gateway_service_bindings_requires_permissions_and_authorizer() -> None:
    """验证动态服务缺失插件能力权限或缺失运行时授权处理器实现时立即失败。"""
    specs = parse_services([
        {
            "name": "preview",
            "mode": "dynamic",
            "protocols": ["http", "websocket"],
            "access": "resource",
            "authorize": "check_preview",
            "entry": {"kind": "subdomain", "binding": "apps_zone"},
            "target": {"kind": "node", "binding": "owned_endpoint"},
        }
    ])
    with pytest.raises(ValueError, match="gateway.service.declare"):
        validate_gateway_service_bindings(specs, permissions=())
    with pytest.raises(ValueError, match="gateway.route.dynamic"):
        validate_gateway_service_bindings(specs, permissions=("gateway.service.declare",))
    with pytest.raises(ValueError, match="未在插件中注册"):
        validate_gateway_service_bindings(
            specs,
            permissions=("gateway.service.declare", "gateway.route.dynamic"),
            registered_authorizers=("other_authorizer",),
        )
    validate_gateway_service_bindings(
        specs,
        permissions=("gateway.service.declare", "gateway.route.dynamic"),
        registered_authorizers=("check_preview",),
    )


def test_loader_rejects_reserved_gateway_plugin_id_and_missing_authorizer(tmp_path: Path) -> None:
    """验证 PluginLoader 拒绝 id=gateway 的保留名插件以及未实现 authorize 处理器的插件。"""
    loader = PluginLoader()
    reserved_dir = tmp_path / "gateway"
    reserved_dir.mkdir()
    (reserved_dir / "plugin.yaml").write_text(
        "id: gateway\nname: Bad\nversion: 1.0.0\napi_version: 2\nsdk_version: '^4.0'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="系统路由保留词"):
        loader.load_manifest(str(reserved_dir))

    missing_auth_dir = tmp_path / "demo_gw_missing"
    (missing_auth_dir / "backend").mkdir(parents=True)
    (missing_auth_dir / "plugin.yaml").write_text(
        """
id: demo_gw_missing
name: Demo Gateway Missing Authorizer
version: 1.0.0
api_version: 2
sdk_version: "^4.0"
permissions:
  - permission: gateway.service.declare
    purpose: { zh-CN: 声明服务, en: Declare service }
    effect: { zh-CN: 登记入口, en: Register entry }
  - permission: gateway.route.dynamic
    purpose: { zh-CN: 动态注册, en: Dynamic route }
    effect: { zh-CN: 管理租约, en: Manage lease }
gateway_services:
  - name: preview
    mode: dynamic
    protocols: [http]
    access: resource
    authorize: missing_fn
    entry: { kind: subdomain, binding: apps_zone }
    target: { kind: direct, binding: backend_pool }
""".strip(),
        encoding="utf-8",
    )
    (missing_auth_dir / "backend" / "__init__.py").write_text(
        "from src.plugin_sdk import Plugin\nplugin = Plugin('demo_gw_missing')\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="未在插件中注册: missing_fn"):
        loader.load_plugin(str(missing_auth_dir))
