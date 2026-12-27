"""运行时清单 API 测试：宿主/资源池管理权限、注册令牌与放置目标。"""

from __future__ import annotations

import uuid
from unittest.mock import patch

from src.tests.base import BaseTestCase


IMAGE_DIGEST = "sha256:" + "a" * 64


def _host_payload(**overrides):
    """构造宿主创建请求载荷，可用 overrides 覆盖字段。"""
    value = {
        "display_name": "resource-host-01",
        "host_kind": "dedicated",
        "node_id": None,
        "architecture": "x86_64",
        "labels": {"resource": "enabled", "zone": "local-a"},
        "storage_modes": ["node_local"],
        "cpu_capacity_millicores": 8000,
        "memory_capacity_bytes": 16 * 1024**3,
        "disk_capacity_bytes": 200 * 1024**3,
        "max_running": 8,
        "max_starting": 2,
    }
    value.update(overrides)
    return value


def _pool_payload(**overrides):
    """构造资源池创建请求载荷，可用 overrides 覆盖字段。"""
    value = {
        "name": "dedicated-pool",
        "enabled": True,
        "priority": 100,
        "target_kind": "dedicated_hosts",
        "node_group_id": None,
        "fixed_node_id": None,
        "architectures": ["x86_64"],
        "label_selector": {"resource": "enabled"},
        "security_mode": "hostile_multi_tenant",
        "storage_mode": "node_local",
        "allowed_image_digests": [IMAGE_DIGEST],
        "pre_pull_images": True,
        "cpu_capacity_millicores": 8000,
        "memory_capacity_bytes": 16 * 1024**3,
        "disk_capacity_bytes": 200 * 1024**3,
        "max_running": 8,
        "max_starting": 2,
        "network_policy": {"profile": "resource-default"},
        "allow_fallback": False,
        "fallback_pool_id": None,
        "dedicated_host_ids": [],
    }
    value.update(overrides)
    return value


class RuntimeInventoryApiTests(BaseTestCase):
    """运行时宿主与资源池管理接口的权限与行为测试。"""

    def test_regular_user_cannot_list_or_create_physical_runtime_inventory(self):
        """普通用户无法列出或创建物理运行时清单。"""
        self.auth_client(self.regular_token)

        list_response = self.client.get("/api/runtime/hosts")
        create_response = self.client.post(
            "/api/runtime/hosts/create",
            _host_payload(),
            format="json",
        )

        self.assertEqual(list_response.status_code, 403)
        self.assertEqual(create_response.status_code, 403)

    def test_admin_creates_host_and_dedicated_pool_then_drains_host(self):
        """管理员创建宿主与专属资源池后可将宿主置为排空状态。"""
        self.auth_client()
        host_response = self.client.post(
            "/api/runtime/hosts/create",
            _host_payload(),
            format="json",
        )

        self.assertEqual(host_response.status_code, 201)
        host = host_response.json()["data"]
        self.assertEqual(host["status"], "pending_enrollment")
        self.assertEqual(host["host_kind"], "dedicated")
        self.assertEqual(str(uuid.UUID(host["host_instance_id"])), host["host_instance_id"])
        self.assertNotIn("client_cert_sha256", host)

        pool_response = self.client.post(
            "/api/runtime/pools/create",
            _pool_payload(dedicated_host_ids=[host["id"]]),
            format="json",
        )
        self.assertEqual(pool_response.status_code, 201)
        pool = pool_response.json()["data"]
        self.assertEqual(pool["dedicated_host_ids"], [host["id"]])

        drain_response = self.client.post(
            f"/api/runtime/hosts/{host['id']}/drain",
            {"draining": True, "reason": "Scheduled kernel maintenance"},
            format="json",
        )
        self.assertEqual(drain_response.status_code, 200)
        self.assertTrue(drain_response.json()["data"]["draining"])
        self.assertEqual(
            drain_response.json()["data"]["status"],
            "pending_enrollment",
        )

    def test_pool_targets_require_real_group_or_node_and_reject_unknown_fields(self):
        """资源池目标必须引用真实节点组或节点，且拒绝未知字段与类型不匹配。"""
        self.auth_client()
        group = self.create_group("resource-group")
        node = self.create_node("resource-node")

        group_response = self.client.post(
            "/api/runtime/pools/create",
            _pool_payload(
                name="group-pool",
                target_kind="node_group",
                node_group_id=group.id,
                security_mode="trusted_single_tenant",
            ),
            format="json",
        )
        fixed_response = self.client.post(
            "/api/runtime/pools/create",
            _pool_payload(
                name="fixed-pool",
                target_kind="fixed_node",
                fixed_node_id=str(node.uuid),
                security_mode="trusted_single_tenant",
            ),
            format="json",
        )
        unknown_response = self.client.post(
            "/api/runtime/pools/create",
            {**_pool_payload(name="bad-pool"), "physical_host": "127.0.0.1"},
            format="json",
        )
        mismatched_response = self.client.post(
            "/api/runtime/pools/create",
            _pool_payload(name="bad-target", node_group_id=group.id),
            format="json",
        )

        self.assertEqual(group_response.status_code, 201)
        self.assertEqual(group_response.json()["data"]["node_group_id"], group.id)
        self.assertEqual(fixed_response.status_code, 201)
        self.assertEqual(
            fixed_response.json()["data"]["fixed_node_id"], str(node.uuid)
        )
        self.assertEqual(unknown_response.status_code, 400)
        self.assertEqual(mismatched_response.status_code, 400)

    def test_pool_update_is_versionless_but_transactionally_replaces_memberships(self):
        """资源池更新无需版本号，但在事务内整体替换宿主成员。"""
        self.auth_client()
        first = self.client.post(
            "/api/runtime/hosts/create",
            _host_payload(display_name="resource-host-a"),
            format="json",
        ).json()["data"]
        second = self.client.post(
            "/api/runtime/hosts/create",
            _host_payload(display_name="resource-host-b"),
            format="json",
        ).json()["data"]
        pool = self.client.post(
            "/api/runtime/pools/create",
            _pool_payload(dedicated_host_ids=[first["id"]]),
            format="json",
        ).json()["data"]

        response = self.client.post(
            f"/api/runtime/pools/{pool['id']}/update",
            _pool_payload(
                name="dedicated-pool-renamed",
                dedicated_host_ids=[second["id"]],
            ),
            format="json",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["name"], "dedicated-pool-renamed")
        self.assertEqual(
            response.json()["data"]["dedicated_host_ids"], [second["id"]]
        )

    def test_admin_issues_one_time_enrollment_and_public_exchange_is_strict(self):
        """管理员签发一次性注册令牌，公开兑换接口严格校验且拒绝多余字段。"""
        import src.apps.core.runtime_control.admin_views as admin_views

        patchers = (
            patch.object(admin_views, "RUNTIME_ALLOWED_AGENT_DIGESTS", (IMAGE_DIGEST,)),
            patch.object(admin_views, "RUNTIME_CA_CERTIFICATE_FILE", "/not-read-for-token-issue/ca.pem"),
            patch.object(admin_views, "RUNTIME_CA_PRIVATE_KEY_FILE", "/not-read-for-token-issue/ca.key"),
            patch.object(admin_views, "RUNTIME_GATEWAY_SERVER_NAME", "resource-gateway.internal"),
            patch.object(admin_views, "RUNTIME_GATEWAY_CERTIFICATE_SHA256", "b" * 64),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.auth_client()
        host = self.client.post(
            "/api/runtime/hosts/create",
            _host_payload(),
            format="json",
        ).json()["data"]

        issued = self.client.post(
            f"/api/runtime/hosts/{host['id']}/enrollment-token",
            {"ttl_seconds": 600},
            format="json",
        )
        self.assertEqual(issued.status_code, 201)
        enrollment = issued.json()["data"]
        self.assertTrue(enrollment["token"].startswith("wrte_"))
        self.assertEqual(enrollment["architecture"], "x86_64")
        self.assertEqual(enrollment["storage_modes"], ["node_local"])

        self.auth_client(self.regular_token)
        denied = self.client.post(
            f"/api/runtime/hosts/{host['id']}/enrollment-token",
            {"ttl_seconds": 600},
            format="json",
        )
        self.assertEqual(denied.status_code, 403)

        exchange_result = {
            "host_id": host["id"],
            "host_instance_id": host["host_instance_id"],
            "certificate_pem": "certificate",
            "ca_certificate_pem": "ca",
            "certificate_expires_at": "2026-08-13T12:00:00+00:00",
            "gateway_server_name": "resource-gateway.internal",
            "gateway_control_host": "resource-gateway.internal",
            "gateway_certificate_sha256": "b" * 64,
        }
        with patch(
            "src.apps.core.runtime_control.admin_views._enrollment_service"
        ) as factory:
            factory.return_value.enroll.return_value = exchange_result
            self.client.credentials()
            exchanged = self.client.post(
                "/api/runtime/enroll",
                {
                    "token": enrollment["token"],
                    "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nrequest\n-----END CERTIFICATE REQUEST-----",
                    "capability": {"schema_version": 1},
                },
                format="json",
            )
            unknown = self.client.post(
                "/api/runtime/enroll",
                {
                    "token": enrollment["token"],
                    "csr_pem": "request",
                    "capability": {},
                    "endpoint": "http://attacker.invalid",
                },
                format="json",
            )

        self.assertEqual(exchanged.status_code, 200)
        self.assertEqual(exchanged.json()["data"], exchange_result)
        self.assertEqual(unknown.status_code, 400)

    def test_admin_updates_pending_host_without_changing_runtime_identity(self):
        """管理员可更新待注册宿主的可调字段，但不改变运行时身份标识。"""
        self.auth_client()
        with patch("src.apps.core.audit.publisher.AuditPublisher.write") as audit:
            host = self.client.post(
                "/api/runtime/hosts/create",
                _host_payload(),
                format="json",
            ).json()["data"]
        self.assertEqual(
            audit.call_args.kwargs["action_id"],
            "runtime.host.created",
        )
        self.assertEqual(audit.call_args.kwargs["target_id"], host["id"])

        updated = self.client.post(
            f"/api/runtime/hosts/{host['id']}/update",
            _host_payload(
                display_name="resource-host-renamed",
                labels={"resource": "enabled", "zone": "local-b"},
                max_running=6,
            ),
            format="json",
        )

        self.assertEqual(updated.status_code, 200)
        data = updated.json()["data"]
        self.assertEqual(data["display_name"], "resource-host-renamed")
        self.assertEqual(data["labels"]["zone"], "local-b")
        self.assertEqual(data["max_running"], 6)
        self.assertEqual(data["host_instance_id"], host["host_instance_id"])
        self.assertEqual(data["status"], "pending_enrollment")

    def test_admin_lists_sanitized_node_and_group_placement_targets(self):
        """管理员可列出已脱敏的节点与节点组放置目标，不泄漏敏感字段。"""
        self.auth_client()
        group = self.create_group("runtime-target-group")
        node = self.create_node("runtime-target-node")

        response = self.client.get("/api/runtime/placement-targets")

        self.assertEqual(response.status_code, 200)
        data = response.json()["data"]
        self.assertIn(
            {"id": group.id, "name": "runtime-target-group"},
            data["node_groups"],
        )
        self.assertIn(
            {"id": str(node.uuid), "name": "runtime-target-node"},
            data["nodes"],
        )
        self.assertNotIn("token_hash", str(data))

    def test_admin_lists_only_ready_image_choices_for_runtime_pools(self):
        """管理员仅能列出就绪镜像作为运行时资源池候选。"""
        self.auth_client()
        with patch(
            "src.apps.container_image.services.catalog.list_ready_container_images"
        ) as catalog:
            catalog.return_value = ()
            response = self.client.get("/api/runtime/ready-images")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"], [])
