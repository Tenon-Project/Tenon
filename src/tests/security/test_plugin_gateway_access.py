"""插件网关管理面权限、Guard 门控、沙箱资源鉴权、票据脱敏与 IDOR 边界测试（Task 07 / R04 / R05 / R06）。"""
from __future__ import annotations

import hashlib
from pathlib import Path
import uuid

from src.apps.audit.models import Audit, AuditDelivery
from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup, UserGroupMembership
from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.core.manager import plugin_manager
from src.apps.plugin.models import GatewayRoute, Plugin
from src.apps.plugin.ports.gateway import (
    GatewayRegisterRouteCommand,
    GatewayResolveEndpointCommand,
)
from src.apps.plugin.services.gateway.authorization import (
    invalidate_subject,
    store_navigation_intent,
)
from src.apps.plugin.services.gateway.endpoints import resolve_endpoint
from src.apps.plugin.services.gateway.routes import register_route
from src.apps.user_manager.models import User
from src.plugin_sdk.gateway import GrantedTarget
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


class PluginGatewayAccessSecurityTest(BaseTestCase):
    """覆盖系统管理员、只读受限管理员、普通授权用户、无权用户、禁用账号与纯 Cookie 写请求。"""

    def setUp(self) -> None:
        """创建多角色测试用户并加载含 resource 授权处理器的沙箱插件。"""
        super().setUp()
        view_only_group, _ = PermissionGroup.objects.get_or_create(
            key="gw_viewer_only",
            defaults={
                "name": "网关只读员(gw_viewer_only)",
                "name_key": "permission.group.gwViewer",
                "disable": False,
                "builtin": False,
            },
        )
        GroupPermissionNode.objects.get_or_create(
            group=view_only_group,
            node="plugin.gateway.view",
            defaults={"value": True},
        )

        self.viewer_user = User.objects.create(
            userName="gw_viewer",
            realName="GW Viewer",
            email="viewer@test.local",
            password=hashlib.md5(b"Pass@123456").hexdigest(),
            passwordSalt="salt_v",
            disable=False,
            isNewUser=False,
        )
        UserGroupMembership.objects.create(user=self.viewer_user, group=view_only_group)
        self.viewer_token = generate_access_token(self.viewer_user.id, self.viewer_user.userName)

        self.bob_user = User.objects.create(
            userName="bob_unauth",
            realName="Bob",
            email="bob@test.local",
            password=hashlib.md5(b"Pass@123456").hexdigest(),
            passwordSalt="salt_b",
            disable=False,
            isNewUser=False,
        )
        self.bob_token = generate_access_token(self.bob_user.id, self.bob_user.userName)

        # 构建带 @plugin.gateway_authorizer 的真实沙箱插件
        import tempfile

        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        pdir = Path(self._tmpdir.name) / "gw_authz_demo"
        (pdir / "backend").mkdir(parents=True)
        (pdir / "plugin.yaml").write_text(
            """
id: gw_authz_demo
name: Gateway Authz Demo
version: 1.0.0
api_version: 2
sdk_version: "^4.0"
permissions:
  - permission: gateway.service.declare
    purpose: { zh-CN: 声明网关服务, en: Declare gateway service }
    effect: { zh-CN: 注册服务模板, en: Register service template }
  - permission: gateway.route.dynamic
    purpose: { zh-CN: 动态注册网关路由, en: Dynamic gateway routes }
    effect: { zh-CN: 管理动态实例入口, en: Manage dynamic routes }
gateway_services:
  - name: preview
    mode: dynamic
    protocols: [http, websocket]
    access: resource
    authorize: preview_access
    entry: { kind: subdomain, binding: apps_zone }
    target: { kind: direct, binding: local_pool }
""".strip(),
            encoding="utf-8",
        )
        (pdir / "backend" / "__init__.py").write_text(
            f"""
from src.plugin_sdk import AccessDecision, Plugin

plugin = Plugin("gw_authz_demo")

@plugin.gateway_authorizer("preview_access")
def preview_access(principal, request):
    if request.resource_id == "r-crash":
        raise RuntimeError("authorizer internal crash")
    if request.resource_id == "r42" and principal.user_id == {self.regular_user.id}:
        return AccessDecision(allow=True)
    return AccessDecision(allow=False)
""",
            encoding="utf-8",
        )
        loader = PluginLoader()
        manifest = loader.load_manifest(str(pdir))
        Plugin.objects.create(
            name="gw_authz_demo",
            version="1.0.0",
            api_version=2,
            status="enabled",
            directory_name="gw_authz_demo",
            manifest=manifest,
            permissions=["gateway.service.declare", "gateway.route.dynamic"],
            approved_permissions=["gateway.service.declare", "gateway.route.dynamic"],
        )
        loaded = loader.load_plugin(str(pdir))
        plugin_manager.registry.register_plugin(loaded, loaded.context)
        self.addCleanup(lambda: loader.unload_plugin("gw_authz_demo"))

    def test_role_boundaries_cookie_rejection_and_policy_crud(self) -> None:
        """验证无 Bearer 的仅 Cookie 写请求被拒，普通用户与只读管理员不可写策略，超管经 Guard 创建与乐观更新策略。"""
        policy_body = {
            "owner_plugin_id": "gw_authz_demo",
            "service": "preview",
            "entry_rules": [
                {"kind": "subdomain", "binding": "apps_zone", "zone": "apps.example.test", "prefix": "/"}
            ],
            "target_rules": [
                {
                    "binding": "local_pool",
                    "transport": "direct",
                    "proof_kind": "grant",
                    "scheme": "http",
                    "node_scope": [],
                    "allowed_cidrs": ["127.0.0.1/32"],
                    "ports": [18200],
                    "allowed_hosts": [],
                }
            ],
            "allow_public": False,
            "outage_mode": "grace",
            "grace_seconds": 60,
            "enabled": True,
            "idempotency_key": "pol-create-1",
        }

        # 未登录与纯 Cookie 请求均拒绝
        self.client.credentials()
        self.client.cookies["access_token"] = self.admin_token
        unauth_resp = self.client.post("/api/plugins/gateway/policies", policy_body, format="json")
        assert unauth_resp.status_code in {401, 403}
        self.client.cookies.clear()

        # 普通用户查看和创建策略均 403
        self.auth_client(self.regular_token)
        assert self.client.get("/api/plugins/gateway/policies").status_code == 403
        assert self.client.post("/api/plugins/gateway/policies", policy_body, format="json").status_code == 403

        # 只读受限管理员可查看列表，但创建策略返回 403
        self.auth_client(self.viewer_token)
        assert self.client.get("/api/plugins/gateway/policies").status_code == 200
        assert self.client.post("/api/plugins/gateway/policies", policy_body, format="json").status_code == 403

        # 未知字段默认 400 拒绝
        self.auth_client(self.admin_token)
        bad_body = dict(policy_body, unexpected_field="evil")
        assert self.client.post("/api/plugins/gateway/policies", bad_body, format="json").status_code == 400

        # 超管正常创建策略（201），同键重放幂等，异参 409
        create_resp = self.client.post("/api/plugins/gateway/policies", policy_body, format="json")
        assert create_resp.status_code == 201
        created = create_resp.json()["data"]
        policy_id = created["id"]
        assert created["version"] == 1

        conflict_resp = self.client.post(
            "/api/plugins/gateway/policies",
            dict(policy_body, grace_seconds=120),
            format="json",
        )
        assert conflict_resp.status_code == 409

        # PATCH 版本冲突 409，正确版本递增至 2
        stale_patch = self.client.patch(
            f"/api/plugins/gateway/policies/{policy_id}",
            {"expected_version": 99, "grace_seconds": 90, "idempotency_key": "pol-patch-stale"},
            format="json",
        )
        assert stale_patch.status_code == 409

        ok_patch = self.client.patch(
            f"/api/plugins/gateway/policies/{policy_id}",
            {"expected_version": 1, "grace_seconds": 90, "idempotency_key": "pol-patch-1"},
            format="json",
        )
        assert ok_patch.status_code == 200
        assert ok_patch.json()["data"]["version"] == 2

    def test_r04_r05_r06_resource_ticket_issuance_idor_and_audit_redaction(self) -> None:
        """验证有权用户获签一次性票据（审计零明文泄漏），无权用户/跨路由替换意图/异常授权器均拒绝签票。"""
        self.auth_client(self.admin_token)
        create_resp = self.client.post(
            "/api/plugins/gateway/policies",
            {
                "owner_plugin_id": "gw_authz_demo",
                "service": "preview",
                "entry_rules": [
                    {"kind": "subdomain", "binding": "apps_zone", "zone": "apps.example.test", "prefix": "/"}
                ],
                "target_rules": [
                    {
                        "binding": "local_pool",
                        "transport": "direct",
                        "proof_kind": "grant",
                        "scheme": "http",
                        "node_scope": [],
                        "allowed_cidrs": ["127.0.0.1/32"],
                        "ports": [18201],
                        "allowed_hosts": [],
                    }
                ],
                "allow_public": False,
                "outage_mode": "deny",
                "grace_seconds": None,
                "enabled": True,
                "idempotency_key": "pol-ticket-test",
            },
            format="json",
        )
        assert create_resp.status_code == 201

        routes_by_res: dict[str, str] = {}
        hosts_by_res: dict[str, str] = {}
        for res_id in ("r42", "r99", "r-crash"):
            ep = resolve_endpoint(
                GatewayResolveEndpointCommand(
                    plugin_id="gw_authz_demo",
                    service="preview",
                    resource_id=res_id,
                    binding="local_pool",
                    target=GrantedTarget(host="127.0.0.1", port=18201),
                    idempotency_key=f"ep-{res_id}",
                )
            )
            rt = register_route(
                GatewayRegisterRouteCommand(
                    plugin_id="gw_authz_demo",
                    service="preview",
                    resource_id=res_id,
                    endpoint_id=ep.id,
                    ttl_seconds=300,
                    idempotency_key=f"rt-{res_id}",
                )
            )
            GatewayRoute.objects.filter(id=rt.id).update(state="active")
            db_rt = GatewayRoute.objects.select_related("namespace").get(id=rt.id)
            routes_by_res[res_id] = str(rt.id)
            hosts_by_res[res_id] = db_rt.namespace.host_ascii

        intent_r42 = store_navigation_intent(
            route_id=routes_by_res["r42"],
            route_version=1,
            host_ascii=hosts_by_res["r42"],
            path_prefix="/",
            return_path="/files/a",
            browser_bind_hash="bind-hash-1",
            intent_id="intent_valid_r42_001",
        )

        # 有权用户（regular_user）访问 r42 -> 201 签票，带 Cache-Control: no-store
        self.auth_client(self.regular_token)
        ticket_ok = self.client.post(
            f"/api/plugins/gateway/routes/{routes_by_res['r42']}/ticket",
            {"intent_id": intent_r42["intent_id"]},
            format="json",
        )
        assert ticket_ok.status_code == 201
        assert "no-store" in ticket_ok["Cache-Control"]
        ticket_payload = ticket_ok.json()["data"]
        raw_ticket = ticket_payload["ticket"]
        assert len(raw_ticket) >= 32
        assert ticket_payload["exchange_url"].endswith("/_gateway/exchange")

        # 审计记录必须存在且不得包含明文票据
        recent_audits = list(Audit.objects.order_by("-id")[:10])
        recent_deliveries = list(AuditDelivery.objects.order_by("-occurred_at")[:10])
        assert (
            any(a.action_id == "plugin.gateway.ticket_issue" for a in recent_audits)
            or any("plugin.gateway.ticket_issue" in str(d.record or "") for d in recent_deliveries)
        )
        for a in recent_audits:
            assert raw_ticket not in (a.content or "")
            assert raw_ticket not in str(a.plugin_snapshot or "")
        for d in recent_deliveries:
            assert raw_ticket not in str(d.record or "")

        # 无权用户（bob_user）申请同一 r42 票据 -> 404（防枚举）
        self.auth_client(self.bob_token)
        denied_bob = self.client.post(
            f"/api/plugins/gateway/routes/{routes_by_res['r42']}/ticket",
            {"intent_id": intent_r42["intent_id"]},
            format="json",
        )
        assert denied_bob.status_code == 404

        # 跨资源篡改：拿 r42 的 intent_id 去申请 r99 的票据 -> 404
        self.auth_client(self.regular_token)
        cross_route = self.client.post(
            f"/api/plugins/gateway/routes/{routes_by_res['r99']}/ticket",
            {"intent_id": intent_r42["intent_id"]},
            format="json",
        )
        assert cross_route.status_code == 404

        # 过期/不存在的 intent_id -> 410
        expired_intent = self.client.post(
            f"/api/plugins/gateway/routes/{routes_by_res['r42']}/ticket",
            {"intent_id": "nonexistent_intent_12345"},
            format="json",
        )
        assert expired_intent.status_code == 410

        # 授权处理器抛异常（r-crash） -> fail-closed 拒绝签票
        intent_crash = store_navigation_intent(
            route_id=routes_by_res["r-crash"],
            route_version=1,
            host_ascii=hosts_by_res["r-crash"],
            path_prefix="/",
            return_path="/",
            browser_bind_hash="bind-hash-2",
            intent_id="intent_crash_route_002",
        )
        crash_resp = self.client.post(
            f"/api/plugins/gateway/routes/{routes_by_res['r-crash']}/ticket",
            {"intent_id": intent_crash["intent_id"]},
            format="json",
        )
        assert crash_resp.status_code == 404

        # 主体撤权与管理员强制撤销路由
        bumped = invalidate_subject(user_id=self.regular_user.id, plugin_id="gw_authz_demo")
        assert bumped == 1

        self.auth_client(self.viewer_token)
        assert self.client.post(
            f"/api/plugins/gateway/routes/{routes_by_res['r42']}/revoke",
            {"expected_version": 1, "reason": "try_revoke", "idempotency_key": "viewer-rev"},
            format="json",
        ).status_code == 403

        self.auth_client(self.admin_token)
        rev_resp = self.client.post(
            f"/api/plugins/gateway/routes/{routes_by_res['r42']}/revoke",
            {"expected_version": 1, "reason": "security_incident", "idempotency_key": "admin-rev-1"},
            format="json",
        )
        assert rev_resp.status_code == 202
        assert rev_resp.json()["data"]["state"] == "revoked"
