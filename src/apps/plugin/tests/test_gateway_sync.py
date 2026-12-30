"""插件网关副本内部同步、水位确认、过旧游标 410、过期回收与内网边界测试（Task 06 / R08）。"""
from __future__ import annotations

from datetime import timedelta
import os
import time
import uuid

from django.test import Client
from django.utils import timezone
import pytest

from src.apps.plugin.api.gateway_sync import compute_gateway_internal_signature
from src.apps.plugin.models import GatewayChange, GatewayPolicy, GatewayRoute, Plugin
from src.apps.plugin.ports.gateway import (
    GatewayRegisterRouteCommand,
    GatewayResolveEndpointCommand,
    GatewayRevokeRouteCommand,
)
from src.apps.plugin.services.gateway.endpoints import resolve_endpoint
from src.apps.plugin.services.gateway.jobs import sweep_expired_gateway_state
from src.apps.plugin.services.gateway.routes import register_route, revoke_route
from src.plugin_sdk.gateway import GrantedTarget


def _signed_headers(secret: str, method: str, path: str, gateway_id: str, boot_id: str) -> dict[str, str]:
    """构造通过内部 HMAC 鉴权的网关副本请求头。"""
    ts = int(time.time())
    sig = compute_gateway_internal_signature(
        secret=secret,
        method=method,
        path=path,
        gateway_id=gateway_id,
        boot_id=boot_id,
        timestamp_sec=ts,
    )
    return {
        "HTTP_X_TENON_GATEWAY_SECRET": secret,
        "HTTP_X_TENON_GATEWAY_ID": gateway_id,
        "HTTP_X_TENON_GATEWAY_BOOT_ID": boot_id,
        "HTTP_X_TENON_GATEWAY_TS": str(ts),
        "HTTP_X_TENON_GATEWAY_SIG": sig,
    }


@pytest.mark.django_db
def test_internal_sync_rejects_public_ingress_and_self_reported_id(monkeypatch, tmp_path) -> None:
    """验证携带公共 Nginx 入站头或缺少签名/mTLS 认证仅自报 gateway_id 的请求一律被拒绝。"""
    secret = "test-internal-gw-secret-999"
    ingress_token = "P" * 48
    secret_file = tmp_path / "trusted_ingress_secret"
    secret_file.write_text(ingress_token, encoding="utf-8")
    monkeypatch.setenv("TENON_GATEWAY_INTERNAL_SECRET", secret)
    monkeypatch.setenv("TRUSTED_INGRESS_SECRET_FILE", str(secret_file))
    client = Client()

    # 公共 Nginx 转发请求必须返回 404
    pub_headers = _signed_headers(secret, "GET", "/api/plugins/gateway/internal/snapshot", "gw-a", "boot-1")
    pub_headers["HTTP_X_SM_TRUSTED_INGRESS_TOKEN"] = ingress_token
    resp_pub = client.get("/api/plugins/gateway/internal/snapshot", **pub_headers)
    assert resp_pub.status_code == 404

    # 仅带共享密钥和自报 gateway_id（无 mTLS 反代头且无签名）必须 403
    resp_unverified = client.post(
        "/api/plugins/gateway/internal/ack",
        data='{"gateway_id":"gw-a","boot_id":"boot-1","applied_revision":0}',
        content_type="application/json",
        HTTP_X_TENON_GATEWAY_SECRET=secret,
    )
    assert resp_unverified.status_code == 403


@pytest.mark.django_db
def test_r08_snapshot_incremental_ack_route_activation_and_stale_boot_rejection(monkeypatch) -> None:
    """R08：验证多副本快照与增量同步、收齐两副本 ack 后激活路由、退役 boot_id 拒绝、缺口/过旧游标 410 与过期回收。"""
    secret = "test-internal-gw-secret-sync"
    monkeypatch.setenv("TENON_GATEWAY_INTERNAL_SECRET", secret)
    client = Client()

    # 两台网关 gw-a 与 gw-b 启动拉取初始快照并上报初始水位
    for gw_id, boot_id in [("gw-a", "boot-a1"), ("gw-b", "boot-b1")]:
        snap_path = "/api/plugins/gateway/internal/snapshot"
        res_snap = client.get(snap_path, **_signed_headers(secret, "GET", snap_path, gw_id, boot_id))
        assert res_snap.status_code == 200
        init_rev = res_snap.json()["data"]["revision"]

        ack_path = "/api/plugins/gateway/internal/ack"
        res_ack = client.post(
            ack_path,
            data={"gateway_id": gw_id, "boot_id": boot_id, "applied_revision": init_rev, "errors": []},
            content_type="application/json",
            **_signed_headers(secret, "POST", ack_path, gw_id, boot_id),
        )
        assert res_ack.status_code == 200

    # 注册动态路由：此时目标副本集合冻结为 [gw-a, gw-b]，初始状态为 pending
    pid = f"gw_sync_{uuid.uuid4().hex[:8]}"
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
                    "name": "preview",
                    "mode": "dynamic",
                    "protocols": ["http"],
                    "access": "login",
                    "entry": {"kind": "subdomain", "binding": "apps_zone"},
                    "target": {"kind": "direct", "binding": "pool"},
                }
            ],
        },
    )
    GatewayPolicy.objects.create(
        owner_plugin_id=pid,
        service="preview",
        version=1,
        entry_rules=[{"kind": "subdomain", "binding": "apps_zone", "zone": "apps.example.test", "prefix": "/"}],
        target_rules=[
            {
                "binding": "pool",
                "transport": "direct",
                "proof_kind": "grant",
                "scheme": "http",
                "node_scope": [],
                "allowed_cidrs": ["127.0.0.1/32"],
                "ports": [18100],
                "allowed_hosts": [],
            }
        ],
        enabled=True,
    )
    ep = resolve_endpoint(
        GatewayResolveEndpointCommand(
            plugin_id=pid,
            service="preview",
            resource_id="r-sync",
            binding="pool",
            target=GrantedTarget(host="127.0.0.1", port=18100),
            idempotency_key="sync-ep-1",
        )
    )
    rt = register_route(
        GatewayRegisterRouteCommand(
            plugin_id=pid,
            service="preview",
            resource_id="r-sync",
            endpoint_id=ep.id,
            ttl_seconds=120,
            idempotency_key="sync-reg-1",
        )
    )
    assert rt.status == "pending"

    # 仅 gw-a 确认时路由仍保持 pending；待 gw-b 也确认后自动转为 active
    ack_path = "/api/plugins/gateway/internal/ack"
    res_a = client.post(
        ack_path,
        data={"gateway_id": "gw-a", "boot_id": "boot-a1", "applied_revision": rt.revision, "errors": []},
        content_type="application/json",
        **_signed_headers(secret, "POST", ack_path, "gw-a", "boot-a1"),
    )
    assert res_a.status_code == 200
    assert GatewayRoute.objects.get(id=rt.id).state == "pending"

    res_b = client.post(
        ack_path,
        data={"gateway_id": "gw-b", "boot_id": "boot-b1", "applied_revision": rt.revision, "errors": []},
        content_type="application/json",
        **_signed_headers(secret, "POST", ack_path, "gw-b", "boot-b1"),
    )
    assert res_b.status_code == 200
    assert GatewayRoute.objects.get(id=rt.id).state == "active"

    # gw-a 重启为 boot-a2 后，旧实例 boot-a1 迟到的 ack 与回退水位均返回 409
    snap_path = "/api/plugins/gateway/internal/snapshot"
    assert client.get(snap_path, **_signed_headers(secret, "GET", snap_path, "gw-a", "boot-a2")).status_code == 200
    stale_boot_resp = client.post(
        ack_path,
        data={"gateway_id": "gw-a", "boot_id": "boot-a1", "applied_revision": rt.revision, "errors": []},
        content_type="application/json",
        **_signed_headers(secret, "POST", ack_path, "gw-a", "boot-a1"),
    )
    assert stale_boot_resp.status_code == 409

    # 撤销路由产生墓碑变更，增量拉取有序包含 route_upserted 与 route_revoked
    revoked_rt = revoke_route(
        GatewayRevokeRouteCommand(
            plugin_id=pid,
            route_id=rt.id,
            expected_version=1,
            idempotency_key="sync-rev-1",
        )
    )
    chg_path = "/api/plugins/gateway/internal/changes"
    chg_resp = client.get(
        f"{chg_path}?after={rt.revision - 1}&limit=50",
        **_signed_headers(secret, "GET", chg_path, "gw-a", "boot-a2"),
    )
    assert chg_resp.status_code == 200
    changes = chg_resp.json()["data"]["changes"]
    kinds = [c["kind"] for c in changes if c["object_id"] == rt.id]
    assert kinds == ["route_upserted", "route_revoked"]

    # 模拟中间变更缺失（删除修订 rt.revision 制造缺口）：增量拉取必须返回 410 强制全量重同步
    GatewayChange.objects.filter(revision=rt.revision).delete()
    gap_resp = client.get(
        f"{chg_path}?after={max(1, rt.revision - 1)}&limit=50",
        **_signed_headers(secret, "GET", chg_path, "gw-a", "boot-a2"),
    )
    assert gap_resp.status_code == 410

    # 测试过期租约后台回收任务生成 route_revoked 墓碑
    ep2 = resolve_endpoint(
        GatewayResolveEndpointCommand(
            plugin_id=pid,
            service="preview",
            resource_id="r-exp",
            binding="pool",
            target=GrantedTarget(host="127.0.0.1", port=18100),
            idempotency_key="sync-ep-exp",
        )
    )
    rt_exp = register_route(
        GatewayRegisterRouteCommand(
            plugin_id=pid,
            service="preview",
            resource_id="r-exp",
            endpoint_id=ep2.id,
            ttl_seconds=60,
            idempotency_key="sync-reg-exp",
        )
    )
    GatewayRoute.objects.filter(id=rt_exp.id).update(
        state="active",
        expires_at=timezone.now() - timedelta(seconds=10),
    )
    sweep_summary = sweep_expired_gateway_state()
    assert sweep_summary["expired_routes"] >= 1
    assert GatewayRoute.objects.get(id=rt_exp.id).state == "expired"
    assert GatewayChange.objects.filter(kind="route_revoked", object_id=rt_exp.id).exists()
    _ = revoked_rt
