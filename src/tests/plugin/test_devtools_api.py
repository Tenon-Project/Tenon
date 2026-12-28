"""插件开发者工具（Devtools）API 端点的行为与权限测试。"""
from __future__ import annotations

import os
from unittest.mock import patch

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django

django.setup()

from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token
from src.util.response_serializers import api_success


class PluginDevtoolsApiTests(BaseTestCase):
    """Devtools API 端点的测试集。"""

    def setUp(self):
        """创建一个已启用的测试插件并以管理员身份登录。"""
        super().setUp()
        self.plugin = self.create_plugin(
            "devtools-api-plugin",
            status="enabled",
            manifest={
                "id": "devtools-api-plugin",
                "version": "1.0.0",
                "permissions": ["plugin.preference.read", "plugin.preference.write"],
            },
        )
        self.auth_client()

    def test_trace_session_can_be_closed_idempotently_and_publishes_event(self):
        """验证跟踪会话可幂等关闭，且创建与关闭事件都被发布。"""
        with patch("src.apps.plugin.api.plugin_api.plugin_manager.event_bus.publish_sync") as publish:
            create_resp = self.client.post(
                f"/api/plugins/{self.plugin.name}/devtools/trace-sessions",
                {"scopes": ["api"], "idempotency_key": "trace-api-test"},
                format="json",
            )

            self.assertEqual(create_resp.status_code, 200)
            session_id = create_resp.json()["data"]["trace_session"]["session_id"]

            close_resp = self.client.delete(f"/api/plugins/{self.plugin.name}/devtools/trace-sessions/{session_id}")
            second_close_resp = self.client.delete(f"/api/plugins/{self.plugin.name}/devtools/trace-sessions/{session_id}")

        self.assertEqual(close_resp.status_code, 200)
        self.assertEqual(close_resp.json()["data"]["trace_session"]["status"], "closed")
        self.assertEqual(second_close_resp.status_code, 200)
        self.assertEqual(second_close_resp.json()["data"]["trace_session"]["status"], "closed")
        published = [call.args[0] for call in publish.call_args_list]
        self.assertIn("plugin.devtools.trace.created", published)
        self.assertIn("plugin.devtools.trace.closed", published)

    def test_trace_session_records_devtools_events(self):
        """验证 Devtools 事件被记录到跟踪会话并可按会话查询。"""
        create_resp = self.client.post(
            f"/api/plugins/{self.plugin.name}/devtools/trace-sessions",
            {"scopes": ["api"], "idempotency_key": "trace-event-test"},
            format="json",
        )
        self.assertEqual(create_resp.status_code, 200)
        session_id = create_resp.json()["data"]["trace_session"]["session_id"]

        trace_resp = self.client.get(
            f"/api/plugins/{self.plugin.name}/devtools/traces",
            {"session_id": session_id, "limit": 20},
        )

        self.assertEqual(trace_resp.status_code, 200)
        event_names = [item["event_type"] for item in trace_resp.json()["data"]["events"]]
        self.assertIn("plugin.devtools.trace.created", event_names)

    def test_user_preferences_are_scoped_to_current_user(self):
        """验证用户偏好按当前用户隔离，其他用户读不到。"""
        put_resp = self.client.put(
            f"/api/plugins/{self.plugin.name}/user-preferences",
            {"preferences": [{"namespace": "table", "key": "columns", "value": ["name"]}]},
            format="json",
        )
        self.assertEqual(put_resp.status_code, 200)
        self.assertEqual(put_resp.json()["data"]["preferences"][0]["version"], 1)

        self.auth_client(self.regular_token)
        get_resp = self.client.get(f"/api/plugins/{self.plugin.name}/user-preferences", {"namespace": "table"})

        self.assertEqual(get_resp.status_code, 200)
        self.assertEqual(get_resp.json()["data"]["preferences"], [])

    def test_storage_probe_rejects_unknown_fields_before_service_call(self):
        """验证存储探测在调用服务前先拒绝未知字段。"""
        with patch("src.apps.plugin.api.plugin_api.devtools_service.storage_probe") as storage_probe:
            resp = self.client.post(
                f"/api/plugins/{self.plugin.name}/devtools/storage-probe",
                {"prefix": "exports", "secret": "should-not-pass"},
                format="json",
            )

        self.assertEqual(resp.status_code, 400)
        storage_probe.assert_not_called()

    def test_storage_probe_passes_prefix_to_service(self):
        """验证前缀参数被正确透传到存储服务。"""
        with patch(
            "src.apps.plugin.api.plugin_api.devtools_service.storage_probe",
            return_value={"plugin_id": self.plugin.name, "storage": {"prefix": "exports", "object_count": 0}},
        ) as storage_probe:
            resp = self.client.post(
                f"/api/plugins/{self.plugin.name}/devtools/storage-probe",
                {"prefix": "exports"},
                format="json",
            )

        self.assertEqual(resp.status_code, 200)
        storage_probe.assert_called_once_with(self.plugin.name, prefix="exports")

    def test_api_probe_dispatches_through_plugin_route_view(self):
        """验证 API 探测经插件路由视图派发而非直接调用后端。"""
        with patch("src.apps.plugin.views.PluginRouteAPIView.get", return_value=api_success(data={"through": "route-view"})) as route_get:
            resp = self.client.post(
                f"/api/plugins/{self.plugin.name}/devtools/api-probe",
                {"route_path": "health", "method": "GET", "payload": {}, "query": {"page": 1}},
                format="json",
            )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["data"], {"through": "route-view"})
        route_get.assert_called_once()

    def test_develop_plugins_user_can_read_devtools_but_cannot_write_api_probe(self):
        """验证插件开发者可读目录但写操作探测被拒绝且不派发到路由视图。"""
        developer_role = self.create_permission_group("插件开发者", permissions=["plugin.develop"])
        developer = self.create_user("plugin-dev-user", role=developer_role)
        self.auth_client(generate_access_token(developer.id, developer.userName))

        catalog_resp = self.client.get("/api/plugins/devtools/catalog")
        self.assertEqual(catalog_resp.status_code, 200)

        with patch("src.apps.plugin.views.PluginRouteAPIView.post", return_value=api_success(data={"mutated": True})) as route_post:
            write_probe_resp = self.client.post(
                f"/api/plugins/{self.plugin.name}/devtools/api-probe",
                {
                    "route_path": "mutate",
                    "method": "POST",
                    "payload": {"name": "x"},
                    "query": {},
                    "confirm": True,
                },
                format="json",
            )

        self.assertEqual(write_probe_resp.status_code, 403)
        route_post.assert_not_called()

    def test_regular_user_cannot_access_devtools_catalog(self):
        """验证普通用户访问开发者工具目录被拒绝。"""
        self.auth_client(self.regular_token)

        resp = self.client.get("/api/plugins/devtools/catalog")

        self.assertEqual(resp.status_code, 403)

    def test_model_rows_use_standard_page_size_query_parameter(self):
        """验证模型行查询使用标准的 pageSize 查询参数。"""
        with patch(
            "src.apps.plugin.api.plugin_api.devtools_service.list_model_rows",
            return_value={"rows": [], "pagination": {"page": 2, "page_size": 50}},
        ) as list_model_rows:
            resp = self.client.get(
                f"/api/plugins/{self.plugin.name}/devtools/models/Sample/rows",
                {"page": 2, "pageSize": 50},
            )

        self.assertEqual(resp.status_code, 200)
        list_model_rows.assert_called_once_with(
            self.plugin.name,
            "Sample",
            page=2,
            page_size=50,
        )

    def test_model_rows_reject_legacy_page_size_query_parameter(self):
        """验证已废弃的 page_size 查询参数被拒绝且不调用服务。"""
        with patch("src.apps.plugin.api.plugin_api.devtools_service.list_model_rows") as list_model_rows:
            resp = self.client.get(
                f"/api/plugins/{self.plugin.name}/devtools/models/Sample/rows",
                {"page_size": 50},
            )

        self.assertEqual(resp.status_code, 400)
        list_model_rows.assert_not_called()

    def test_user_preferences_require_plugin_preference_permission(self):
        """验证插件未声明偏好权限时用户偏好接口被拒绝。"""
        plugin = self.create_plugin(
            "devtools-no-pref-plugin",
            status="enabled",
            manifest={"id": "devtools-no-pref-plugin", "version": "1.0.0", "permissions": []},
        )

        resp = self.client.get(f"/api/plugins/{plugin.name}/user-preferences")

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "PLUGIN_PERMISSION_DENIED")

    def test_validate_devtools_creates_recoverable_idempotent_job(self):
        """验证同一幂等键复用同一个校验作业，且作业可查询恢复。"""
        first_resp = self.client.post(
            "/api/plugins/devtools/validate",
            {"plugin_id": self.plugin.name, "idempotency_key": "same-validate-job"},
            format="json",
        )
        second_resp = self.client.post(
            "/api/plugins/devtools/validate",
            {"plugin_id": self.plugin.name, "idempotency_key": "same-validate-job"},
            format="json",
        )

        self.assertEqual(first_resp.status_code, 200)
        self.assertEqual(second_resp.status_code, 200)
        first_data = first_resp.json()["data"]
        second_data = second_resp.json()["data"]
        self.assertTrue(first_data["queued"])
        self.assertFalse(first_data["reused"])
        self.assertTrue(second_data["reused"])
        self.assertEqual(first_data["job"]["job_id"], second_data["job"]["job_id"])
        self.assertEqual(first_data["job"]["status"], "queued")

        job_resp = self.client.get(f"/api/plugins/devtools/jobs/{first_data['job']['job_id']}")

        self.assertEqual(job_resp.status_code, 200)
        self.assertEqual(job_resp.json()["data"]["job"]["job_id"], first_data["job"]["job_id"])
