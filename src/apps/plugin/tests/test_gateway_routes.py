"""插件网关路由生命周期、20 并发幂等、事务回滚、路径冲突与插件启停对账测试（Task 05 / R01 / R02 / R03 / R07）。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch
import uuid

from django.db import close_old_connections, connection
from django.utils import timezone
import pytest

from src.apps.plugin.models import (
    GatewayChange,
    GatewayEntryClaim,
    GatewayPolicy,
    GatewayRoute,
    Plugin,
)
from src.apps.plugin.services.gateway.authorization import _build_exchange_url, issue_ticket, store_navigation_intent
from src.apps.user_manager.models import User
from src.apps.plugin.services.gateway.repository import panel_public_address
from src.apps.plugin.services.gateway.routes import build_route_display_url
from src.apps.plugin.ports.gateway import (
    GatewayGetRouteStatusQuery,
    GatewayRegisterRouteCommand,
    GatewayRenewRouteCommand,
    GatewayResolveEndpointCommand,
    GatewayRevokeAccessCommand,
    GatewayRevokeRouteCommand,
    GatewayUpdateRouteCommand,
)
from src.apps.plugin.services.gateway.endpoints import resolve_endpoint
from src.apps.plugin.services.gateway.lifecycle import (
    purge_plugin_gateway_data,
    reconcile_plugin_gateway_services,
    revoke_all_routes_for_plugin,
)
from src.apps.plugin.services.gateway.routes import (
    get_route_status,
    register_route,
    renew_route,
    revoke_resource_access,
    revoke_route,
    update_route,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginValidationError,
)
from src.plugin_sdk.gateway import GrantedTarget


@pytest.mark.parametrize("port, expected", [(":38443", ":38443"), (":443", ""), ("", "")])
def test_gateway_public_port_is_preserved_for_display_and_exchange(monkeypatch, port, expected):
    monkeypatch.setenv("S3_PUBLIC_BASE", "https://storage.example.org")
    monkeypatch.setenv("GATEWAY_PANEL_PUBLIC_URL", f"https://panel.example.org{port}")
    assert panel_public_address()[1] == "panel.example.org"
    origin = f"https://preview.example.org{expected}"
    assert build_route_display_url("preview.example.org", "/docs") == origin + "/docs/"
    assert _build_exchange_url("preview.example.org", "/docs") == origin + "/docs/_gateway/exchange"
    assert _build_exchange_url("preview.example.org", "/") == origin + "/_gateway/exchange"


def _setup_dynamic_service(plugin_id: str, *, entry_kind: str = "subdomain", prefix: str = "/", port: int = 18080) -> str:
    """初始化带动态网关服务与授权端点的插件，返回 endpoint_id。"""
    entry_decl = (
        {"kind": "subdomain", "binding": "apps_zone"}
        if entry_kind == "subdomain"
        else {"kind": "path", "binding": "panel_path"}
    )
    Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        api_version=2,
        status="enabled",
        directory_name=plugin_id,
        manifest={
            "id": plugin_id,
            "name": plugin_id,
            "version": "1.0.0",
            "api_version": 2,
            "sdk_version": "^4.0",
            "gateway_services": [
                {
                    "name": "preview",
                    "mode": "dynamic",
                    "protocols": ["http", "websocket"],
                    "access": "login",
                    "entry": entry_decl,
                    "target": {"kind": "direct", "binding": "local_pool"},
                }
            ],
        },
    )
    entry_rules = (
        [{"kind": "subdomain", "binding": "apps_zone", "zone": "apps.example.test", "prefix": prefix}]
        if entry_kind == "subdomain"
        else [{"kind": "path", "binding": "panel_path", "host": "panel.example.test", "prefix": prefix, "trusted_same_origin": True}]
    )
    GatewayPolicy.objects.create(
        owner_plugin_id=plugin_id,
        service="preview",
        version=1,
        entry_rules=entry_rules,
        target_rules=[
            {
                "binding": "local_pool",
                "transport": "direct",
                "proof_kind": "grant",
                "scheme": "http",
                "node_scope": [],
                "allowed_cidrs": ["127.0.0.1/32"],
                "ports": [port, 18081],
                "allowed_hosts": [],
            }
        ],
        enabled=True,
    )
    ep = resolve_endpoint(
        GatewayResolveEndpointCommand(
            plugin_id=plugin_id,
            service="preview",
            resource_id="r42",
            binding="local_pool",
            target=GrantedTarget(host="127.0.0.1", port=port),
            idempotency_key=f"{plugin_id}-ep-r42-1",
        )
    )
    return ep.id


@pytest.mark.django_db
def test_ticket_requires_current_entry_and_route_version():
    plugin_id = f"gw_ticket_{uuid.uuid4().hex[:8]}"
    endpoint = _setup_dynamic_service(plugin_id)
    result = register_route(GatewayRegisterRouteCommand(
        plugin_id=plugin_id, service="preview", resource_id="r42", endpoint_id=endpoint,
        ttl_seconds=120, idempotency_key="ticket-r42",
    ))
    GatewayRoute.objects.filter(id=result.id).update(state="active")
    route = GatewayRoute.objects.select_related("namespace").get(id=result.id)
    user = User.objects.create(userName=plugin_id, password="x", passwordSalt=uuid.uuid4().hex)

    def request_ticket(version, prefix):
        intent = store_navigation_intent(
            route_id=str(route.id), route_version=version, host_ascii=route.namespace.host_ascii,
            path_prefix=prefix, return_path="/", browser_bind_hash="a" * 64,
        )
        return issue_ticket(actor_user_id=user.id, route_id=str(route.id), intent_id=intent["intent_id"])

    with pytest.raises(PluginNotFoundError):
        request_ticket(route.version + 1, route.path_prefix)
    with pytest.raises(PluginNotFoundError):
        request_ticket(route.version, "/other")
    assert request_ticket(route.version, route.path_prefix)["ticket"]


@pytest.mark.django_db(transaction=True)
def test_r01_concurrent_20_same_key_and_conflict_checks() -> None:
    """R01：20 并发同键注册仅产生一条路由与一条创建变更；换键同资源、同键异参数均返回 409。"""
    plugin_id = f"gw_conc_{uuid.uuid4().hex[:8]}"
    ep_id = _setup_dynamic_service(plugin_id)
    before_changes = GatewayChange.objects.filter(kind="route_upserted").count()

    def _worker(_idx: int):
        close_old_connections()
        try:
            return register_route(
                GatewayRegisterRouteCommand(
                    plugin_id=plugin_id,
                    service="preview",
                    resource_id="r42",
                    endpoint_id=ep_id,
                    ttl_seconds=120,
                    idempotency_key="preview-r42-1",
                )
            )
        finally:
            if connection.vendor != "sqlite":
                close_old_connections()

    workers = 4 if connection.vendor == "sqlite" else 20
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_worker, range(20)))

    route_ids = {r.id for r in results}
    revisions = {r.revision for r in results}
    assert len(route_ids) == 1
    assert len(revisions) == 1
    assert GatewayRoute.objects.filter(policy__owner_plugin_id=plugin_id, resource_id="r42").count() == 1
    assert GatewayChange.objects.filter(kind="route_upserted").count() - before_changes == 1

    # 同键异参数 -> 409 idempotency_conflict
    with pytest.raises(PluginConflictError) as conflict_param:
        register_route(
            GatewayRegisterRouteCommand(
                plugin_id=plugin_id,
                service="preview",
                resource_id="r42",
                endpoint_id=ep_id,
                ttl_seconds=300,
                idempotency_key="preview-r42-1",
            )
        )
    assert conflict_param.value.details.get("error_code") == "idempotency_conflict"

    # 换键同资源 -> 409 binding_exists
    with pytest.raises(PluginConflictError) as conflict_res:
        register_route(
            GatewayRegisterRouteCommand(
                plugin_id=plugin_id,
                service="preview",
                resource_id="r42",
                endpoint_id=ep_id,
                ttl_seconds=120,
                idempotency_key="preview-r42-different-key",
            )
        )
    assert conflict_res.value.details.get("error_code") == "binding_exists"


@pytest.mark.django_db
def test_r02_exception_before_change_rolls_back_and_retry_succeeds() -> None:
    """R02：在事务内写变更处注入异常，路由与占用完全回滚，随后原幂等键重试成功。"""
    plugin_id = f"gw_rb_{uuid.uuid4().hex[:8]}"
    ep_id = _setup_dynamic_service(plugin_id)

    with patch(
        "src.apps.plugin.services.gateway.routes.append_gateway_change",
        side_effect=RuntimeError("injected_change_failure"),
    ):
        with pytest.raises(RuntimeError, match="injected_change_failure"):
            register_route(
                GatewayRegisterRouteCommand(
                    plugin_id=plugin_id,
                    service="preview",
                    resource_id="r42",
                    endpoint_id=ep_id,
                    ttl_seconds=120,
                    idempotency_key="rb-key-1",
                )
            )

    assert GatewayRoute.objects.filter(policy__owner_plugin_id=plugin_id).count() == 0
    assert GatewayEntryClaim.objects.filter(route__policy__owner_plugin_id=plugin_id).count() == 0

    retried = register_route(
        GatewayRegisterRouteCommand(
            plugin_id=plugin_id,
            service="preview",
            resource_id="r42",
            endpoint_id=ep_id,
            ttl_seconds=120,
            idempotency_key="rb-key-1",
        )
    )
    assert retried.version == 1
    assert GatewayRoute.objects.filter(id=retried.id).exists()


@pytest.mark.django_db
def test_r07_update_renew_revoke_version_races_and_republish_generation_bump() -> None:
    """R07：校验 update 换代换租约、renew 不变版本且过期不可续活、迟到旧版撤销不伤新实例。"""
    plugin_id = f"gw_ver_{uuid.uuid4().hex[:8]}"
    ep1_id = _setup_dynamic_service(plugin_id)
    ep2 = resolve_endpoint(
        GatewayResolveEndpointCommand(
            plugin_id=plugin_id,
            service="preview",
            resource_id="r42",
            binding="local_pool",
            target=GrantedTarget(host="127.0.0.1", port=18081),
            idempotency_key=f"{plugin_id}-ep-r42-2",
        )
    )

    rt_v1 = register_route(
        GatewayRegisterRouteCommand(
            plugin_id=plugin_id,
            service="preview",
            resource_id="r42",
            endpoint_id=ep1_id,
            ttl_seconds=60,
            idempotency_key="ver-reg-1",
        )
    )
    assert rt_v1.version == 1

    # update 切换到 ep2：version=2，lease_id 更换；并发再次提交 expected_version=1 返回 stale_version
    rt_v2 = update_route(
        GatewayUpdateRouteCommand(
            plugin_id=plugin_id,
            route_id=rt_v1.id,
            expected_version=1,
            endpoint_id=ep2.id,
            idempotency_key="ver-upd-1",
        )
    )
    assert rt_v2.version == 2
    assert rt_v2.lease_id != rt_v1.lease_id

    with pytest.raises(PluginConflictError) as stale_upd:
        update_route(
            GatewayUpdateRouteCommand(
                plugin_id=plugin_id,
                route_id=rt_v1.id,
                expected_version=1,
                endpoint_id=ep1_id,
                idempotency_key="ver-upd-stale",
            )
        )
    assert stale_upd.value.details.get("error_code") == "stale_version"

    # renew：版本保持 2，重放同一幂等键不再次延长有效期
    renewed = renew_route(
        GatewayRenewRouteCommand(
            plugin_id=plugin_id,
            route_id=rt_v2.id,
            expected_version=2,
            lease_id=str(rt_v2.lease_id),
            ttl_seconds=180,
            idempotency_key="ver-ren-1",
        )
    )
    assert renewed.version == 2
    assert renewed.revision > rt_v2.revision
    replayed_renew = renew_route(
        GatewayRenewRouteCommand(
            plugin_id=plugin_id,
            route_id=rt_v2.id,
            expected_version=2,
            lease_id=str(rt_v2.lease_id),
            ttl_seconds=180,
            idempotency_key="ver-ren-1",
        )
    )
    assert replayed_renew.expires_at == renewed.expires_at
    assert replayed_renew.revision == renewed.revision

    # 强制过期后禁止 renew
    GatewayRoute.objects.filter(id=rt_v2.id).update(expires_at=timezone.now() - timedelta(seconds=5))
    status_expired = get_route_status(GatewayGetRouteStatusQuery(plugin_id=plugin_id, route_id=rt_v2.id))
    assert status_expired.status == "expired"
    with pytest.raises(PluginConflictError) as exp_err:
        renew_route(
            GatewayRenewRouteCommand(
                plugin_id=plugin_id,
                route_id=rt_v2.id,
                expected_version=2,
                lease_id=str(rt_v2.lease_id),
                ttl_seconds=120,
                idempotency_key="ver-ren-after-exp",
            )
        )
    assert exp_err.value.details.get("error_code") == "lease_expired"

    # 过期/撤销后同资源重新注册必须换代（version=3）；迟到的旧版（version=2）撤销不得终止新实例
    rt_v3 = register_route(
        GatewayRegisterRouteCommand(
            plugin_id=plugin_id,
            service="preview",
            resource_id="r42",
            endpoint_id=ep2.id,
            ttl_seconds=120,
            idempotency_key="ver-reg-republish",
        )
    )
    assert rt_v3.version == 3
    with pytest.raises(PluginConflictError) as late_revoke:
        revoke_route(
            GatewayRevokeRouteCommand(
                plugin_id=plugin_id,
                route_id=rt_v3.id,
                expected_version=2,
                idempotency_key="ver-late-revoke",
            )
        )
    assert late_revoke.value.details.get("error_code") == "stale_version"
    assert GatewayRoute.objects.get(id=rt_v3.id).state == "pending"

    # 正确版本的撤销可重复调用
    rev1 = revoke_route(
        GatewayRevokeRouteCommand(
            plugin_id=plugin_id,
            route_id=rt_v3.id,
            expected_version=3,
            idempotency_key="ver-revoke-ok-1",
        )
    )
    rev2 = revoke_route(
        GatewayRevokeRouteCommand(
            plugin_id=plugin_id,
            route_id=rt_v3.id,
            expected_version=3,
            idempotency_key="ver-revoke-ok-2",
        )
    )
    assert rev1.status == "revoked"
    assert rev2.status == "revoked"

    epoch = revoke_resource_access(
        GatewayRevokeAccessCommand(
            plugin_id=plugin_id,
            service="preview",
            resource_id="r42",
            subject_id="42",
            idempotency_key="revoke-subj-42",
        )
    )
    assert epoch.epoch == 2


@pytest.mark.django_db
def test_r03_static_path_conflict_reserved_paths_and_lifecycle_purge_tombstones() -> None:
    """R03 & Task 05：两个插件抢占父子重叠路径仅一个成功；禁用释放路径；清除数据保留撤销墓碑。"""
    for pid, prefix in [("static_alpha", "/svc-docs"), ("static_beta", "/svc-docs/sub")]:
        Plugin.objects.create(
            name=pid,
            version="1.0.0",
            api_version=2,
            status="enabled",
            directory_name=pid,
            manifest={
                "id": pid,
                "name": pid,
                "version": "1.0.0",
                "api_version": 2,
                "sdk_version": "^4.0",
                "gateway_services": [
                    {
                        "name": "docs",
                        "mode": "static",
                        "protocols": ["http"],
                        "access": "login",
                        "entry": {"kind": "path", "binding": "docs_path"},
                        "target": {"kind": "direct", "binding": "docs_backend"},
                    }
                ],
            },
        )
        GatewayPolicy.objects.create(
            owner_plugin_id=pid,
            service="docs",
            version=1,
            entry_rules=[
                {
                    "kind": "path",
                    "binding": "docs_path",
                    "host": "panel.example.test",
                    "prefix": prefix,
                    "trusted_same_origin": True,
                }
            ],
            target_rules=[
                {
                    "binding": "docs_backend",
                    "transport": "direct",
                    "proof_kind": "grant",
                    "scheme": "http",
                    "node_scope": [],
                    "allowed_cidrs": ["127.0.0.1/32"],
                    "ports": [18090],
                    "allowed_hosts": [],
                    "static_host": "127.0.0.1",
                    "static_port": 18090,
                }
            ],
            enabled=True,
        )

    res_alpha = reconcile_plugin_gateway_services("static_alpha")
    assert res_alpha["upserted_static"] == 1

    # 父子重叠路径 (/svc-docs vs /svc-docs/sub) 冲突，第二个插件无法抢占
    res_beta = reconcile_plugin_gateway_services("static_beta")
    assert res_beta["upserted_static"] == 0
    assert GatewayEntryClaim.objects.filter(namespace__host_ascii="panel.example.test").count() == 1

    # 禁用 static_alpha 先撤销路由并释放占用，随后 static_beta 对账成功
    revoke_all_routes_for_plugin("static_alpha", reason="plugin_disabled")
    assert GatewayEntryClaim.objects.filter(namespace__host_ascii="panel.example.test").count() == 0
    res_beta_after = reconcile_plugin_gateway_services("static_beta")
    assert res_beta_after["upserted_static"] == 1

    # 清除数据时保留 GatewayChange 撤销墓碑记录供网关同步
    beta_route = GatewayRoute.objects.get(policy__owner_plugin_id="static_beta")
    purge_plugin_gateway_data("static_beta")
    tombstones = list(GatewayChange.objects.filter(kind="route_revoked", object_id=beta_route.id))
    assert len(tombstones) >= 1

    # 系统保留路径（/api、/_gateway、点路径段）必须被拒绝
    for bad_path in ["/api/custom", "/_gateway/exchange", "/svc/../api", "/svc/%2fadmin"]:
        with pytest.raises((PluginValidationError, PluginPermissionError)):
            from src.apps.plugin.services.gateway.repository import normalize_path_prefix

            normalize_path_prefix(bad_path, reject_panel_reserved=True)
