"""插件网关 SDK 沙箱隔离与越权防护测试（Task 04）。"""
from __future__ import annotations

from pathlib import Path
import pytest

from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.models import GatewayPolicy, Plugin
from src.plugin_sdk import CAP_GATEWAY, GrantedTarget
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginValidationError,
)
from src.plugin_sdk.testing import FakeHost


def _create_sandbox_gateway_plugin(base_dir: Path, plugin_id: str, *, with_dynamic_perm: bool = True) -> Path:
    """在临时目录生成真实过沙箱加载的测试插件。"""
    pdir = base_dir / plugin_id
    (pdir / "backend").mkdir(parents=True)
    dyn_perm_yaml = (
        """
  - permission: gateway.route.dynamic
    purpose: { zh-CN: 动态注册网关路由, en: Register dynamic gateway routes }
    effect: { zh-CN: 管理本插件实例租约, en: Manage instance route leases }
"""
        if with_dynamic_perm
        else ""
    )
    mode = "dynamic" if with_dynamic_perm else "static"
    (pdir / "plugin.yaml").write_text(
        f"""
id: {plugin_id}
name: {plugin_id}
version: 1.0.0
api_version: 2
sdk_version: "^4.0"
capabilities:
  gateway: ">=1"
permissions:
  - permission: gateway.service.declare
    purpose: {{ zh-CN: 声明网关服务, en: Declare gateway service }}
    effect: {{ zh-CN: 登记转发入口, en: Register proxy entry }}
{dyn_perm_yaml}
gateway_services:
  - name: preview
    mode: {mode}
    protocols: [http, websocket]
    access: login
    entry: {{ kind: subdomain, binding: apps_zone }}
    target: {{ kind: direct, binding: local_grant }}
""".strip(),
        encoding="utf-8",
    )
    (pdir / "backend" / "__init__.py").write_text(
        f"""
from src.plugin_sdk import Plugin

plugin = Plugin({plugin_id!r})
""",
        encoding="utf-8",
    )
    return pdir


@pytest.mark.django_db
def test_two_plugins_isolated_and_injected_caller_fields_rejected(tmp_path: Path) -> None:
    """验证两个沙箱插件严格隔离：插件 B 不能使用或查询插件 A 的端点与路由，且拒绝伪造 plugin_id/host。"""
    loader = PluginLoader()
    dir_a = _create_sandbox_gateway_plugin(tmp_path, "gw_iso_alpha")
    dir_b = _create_sandbox_gateway_plugin(tmp_path, "gw_iso_beta")
    dir_static = _create_sandbox_gateway_plugin(tmp_path, "gw_iso_static", with_dynamic_perm=False)

    for pid in ("gw_iso_alpha", "gw_iso_beta", "gw_iso_static"):
        p_manifest = loader.load_manifest(str(tmp_path / pid))
        Plugin.objects.create(
            name=pid,
            version="1.0.0",
            api_version=2,
            status="enabled",
            directory_name=pid,
            manifest=p_manifest,
        )
        GatewayPolicy.objects.create(
            owner_plugin_id=pid,
            service="preview",
            version=1,
            entry_rules=[{"kind": "subdomain", "binding": "apps_zone", "zone": "apps.example.test", "prefix": "/"}],
            target_rules=[
                {
                    "binding": "local_grant",
                    "transport": "direct",
                    "proof_kind": "grant",
                    "scheme": "http",
                    "node_scope": [],
                    "allowed_cidrs": ["127.0.0.1/32"],
                    "ports": [19080],
                    "allowed_hosts": [],
                }
            ],
            enabled=True,
        )

    inst_a = loader.load_plugin(str(dir_a))
    inst_b = loader.load_plugin(str(dir_b))
    inst_static = loader.load_plugin(str(dir_static))
    try:
        ctx_a = inst_a._bound_sdk_context()
        ctx_b = inst_b._bound_sdk_context()
        ctx_static = inst_static._bound_sdk_context()

        assert ctx_a.capabilities.available(CAP_GATEWAY) is True

        ep_a = ctx_a.gateway.resolve_endpoint(
            service="preview",
            resource_id="r42",
            binding="local_grant",
            target=GrantedTarget(host="127.0.0.1", port=19080),
            idempotency_key="a-ep-1",
        )
        route_a = ctx_a.gateway.register(
            service="preview",
            resource_id="r42",
            endpoint_ref=ep_a,
            ttl_seconds=120,
            idempotency_key="a-reg-1",
        )
        assert route_a.version == 1

        # 插件 B 试图引用插件 A 的 endpoint_ref、读取或撤销插件 A 的 route_id 均被拒绝
        with pytest.raises(PluginNotFoundError):
            ctx_b.gateway.register(
                service="preview",
                resource_id="r42",
                endpoint_ref=ep_a.id,
                ttl_seconds=120,
                idempotency_key="b-steal-ep",
            )
        with pytest.raises(PluginNotFoundError):
            ctx_b.gateway.get_status(route_a.id)
        with pytest.raises(PluginNotFoundError):
            ctx_b.gateway.revoke(route_a.id, expected_version=1, idempotency_key="b-revoke-a")

        # 试图绕过 GatewayClient 直接调用 capability 注入 plugin_id / host / user_id 必须被拦截
        for spoof_field, spoof_val in [
            ("plugin_id", "gw_iso_alpha"),
            ("host", "hijack.apps.example.test"),
            ("user_id", 1),
            ("access", "public"),
        ]:
            with pytest.raises(PluginValidationError, match="越界或未知字段"):
                ctx_b.call_capability(
                    "gateway.routes.register",
                    {
                        "service": "preview",
                        "resource_id": "r42",
                        "endpoint_ref": ep_a.id,
                        "ttl_seconds": 120,
                        "idempotency_key": f"spoof-{spoof_field}",
                        spoof_field: spoof_val,
                    },
                )

        # 未声明 gateway.route.dynamic 权限的静态插件调用动态注册必须拒绝
        with pytest.raises(PermissionError):
            ctx_static.gateway.resolve_endpoint(
                service="preview",
                resource_id="r1",
                binding="local_grant",
                target=GrantedTarget(host="127.0.0.1", port=19080),
                idempotency_key="static-try-dyn",
            )
    finally:
        loader.unload_plugin("gw_iso_alpha")
        loader.unload_plugin("gw_iso_beta")
        loader.unload_plugin("gw_iso_static")


def test_fake_host_gateway_contract_and_transaction_side_effect_guard() -> None:
    """验证 FakeHost 模拟网关 SDK 全流程且禁止在 ctx.data.transaction() 内调用外部网关能力。"""
    host = (
        FakeHost(plugin_id="fake_gw_demo")
        .grant("gateway.service.declare", "gateway.route.dynamic", "database.write")
        .declare_model(
            "Item",
            fields={"name": "str"},
            operations={"create"},
            readable_fields={"id", "name"},
            writable_fields={"name"},
        )
    )
    ctx = host.context()
    ep = ctx.gateway.resolve_endpoint(
        service="preview",
        resource_id="r1",
        binding="b1",
        target=GrantedTarget(host="127.0.0.1", port=8080),
        idempotency_key="fh-ep-1",
    )
    rt = ctx.gateway.register(
        service="preview",
        resource_id="r1",
        endpoint_ref=ep,
        ttl_seconds=60,
        idempotency_key="fh-reg-1",
    )
    assert rt.status == "pending"
    with pytest.raises(PluginConflictError):
        ctx.gateway.register(
            service="preview",
            resource_id="r1",
            endpoint_ref=ep,
            ttl_seconds=120,
            idempotency_key="fh-reg-1",
        )

    with pytest.raises(PluginConflictError, match="数据事务中禁止调用外部能力"):
        with ctx.data.transaction():
            ctx.gateway.renew(
                rt.id,
                expected_version=1,
                lease_id=str(rt.lease_id),
                ttl_seconds=60,
                idempotency_key="tx-forbidden",
            )
