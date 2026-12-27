"""插件 API 全面审计修复的专项回归测试。"""
from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.apps.plugin.core.loader import validate_plugin_id
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.models import Plugin
from src.apps.plugin.realtime_stream import PluginStreamConsumer
from src.tests.base import BaseTestCase
from src.util.secret_masking import mask_sensitive_fields_recursive


class TestPluginApiAuditFixesUnit:
    """插件 API 审计修复的单元测试组（不依赖数据库）。"""

    def test_plugin_stream_consumer_disconnect_before_accept_does_not_raise(self):
        """连接接受前收到断开事件不应抛异常（connect 提前拒绝场景）。"""
        consumer = PluginStreamConsumer()
        # 模拟 connect() 提前拒绝后 Channels 直接触发 disconnect()
        asyncio.run(consumer.disconnect(4001))

    def test_validate_plugin_id_rejects_reserved_route_names(self):
        """插件 id 不得占用与系统路由冲突的保留词，正常名称应原样通过。"""
        for reserved in ("install", "upload", "events", "components", "devtools", "slots", "permissions"):
            with pytest.raises(ValueError, match="保留词"):
                validate_plugin_id(reserved)
        assert validate_plugin_id("my_normal_plugin") == "my_normal_plugin"

    def test_recursive_secret_masking_masks_nested_dicts_and_lists(self):
        """敏感字段脱敏应递归覆盖嵌套字典与列表，且不误伤普通字段。"""
        raw = {
            "host": "example.com",
            "auth": {
                "api_key": "sk-1234567890",
                "nested": [{"client_secret": "top-secret-val", "label": "ok"}],
            },
        }
        masked = mask_sensitive_fields_recursive(raw)
        assert masked["host"] == "example.com"
        assert masked["auth"]["api_key"] == "sk-1*********"
        assert masked["auth"]["nested"][0]["client_secret"] == "top-**********"
        assert masked["auth"]["nested"][0]["label"] == "ok"

    def test_sdk_gateway_registers_command_scheduler_groups_artifacts_realtime(self):
        """能力网关应注册 SDK 的命令/调度/集群/制品/实时全部操作，并拦截越界实时分组。"""
        dummy_plugin = SimpleNamespace(
            plugin_id="audit_plugin",
            plugin_dir="",
            context=SimpleNamespace(capability_set=None, permissions=frozenset()),
        )
        gateway = PluginCapabilityGateway(dummy_plugin, {})
        for op in (
            "command.execute_on_node",
            "command.get_command_handle",
            "command.read_command_output",
            "command.stream_command_output",
            "scheduler.list_jobs",
            "scheduler.register_job",
            "scheduler.unregister_job",
            "groups.get",
            "groups.list",
            "groups.nodes",
            "artifacts.request_upload",
            "artifacts.get_upload_status",
            "realtime.send_group",
            "realtime.send_group_sync",
        ):
            assert op in gateway._handlers

        # realtime 命名空间越界校验
        with pytest.raises(PermissionError):
            gateway._assert_owned_realtime_group("other_plugin_group")
        assert gateway._assert_owned_realtime_group("plugin.audit_plugin.updates") == "plugin.audit_plugin.updates"


@pytest.mark.django_db
class TestPluginApiAuditFixesHTTP(BaseTestCase):
    """插件 API 审计修复的 HTTP 接口回归测试组。"""

    def setUp(self):
        """创建测试用启用状态插件记录。"""
        super().setUp()
        self.plugin = Plugin.objects.create(
            name="audit-http-plugin",
            version="1.0.0",
            status="enabled",
            directory_name="audit-http-plugin",
            manifest={"id": "audit-http-plugin", "name": "Audit HTTP", "version": "1.0.0"},
        )

    def test_events_and_permissions_require_manage_or_develop_permission(self):
        """事件与权限列表接口：普通用户 403，管理/开发权限用户 200。"""
        self.auth_client(self.regular_token)
        assert self.client.get("/api/plugins/events").status_code == 403
        assert self.client.get("/api/plugins/permissions").status_code == 403

        self.auth_client()
        assert self.client.get("/api/plugins/events").status_code == 200
        assert self.client.get("/api/plugins/permissions").status_code == 200

    def test_empty_post_endpoints_reject_unknown_fields(self):
        """空请求体的 POST 接口应拒绝未知字段（严格请求契约）。"""
        self.auth_client()
        for url in (
            f"/api/plugins/{self.plugin.name}/disable",
            f"/api/plugins/{self.plugin.name}/unload",
            f"/api/plugins/{self.plugin.name}/git/update-check",
        ):
            resp = self.client.post(url, {"unexpected_field": True}, format="json")
            assert resp.status_code == 400

    def test_plugin_static_returns_304_when_etag_matches(self):
        """静态资源接口：首次请求返回 ETag，携带 If-None-Match 时应返回 304。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            frontend_dir = Path(tmpdir) / "frontend"
            frontend_dir.mkdir(parents=True)
            js_file = frontend_dir / "app.js"
            js_file.write_text("console.log('ok');", encoding="utf-8")

            self.auth_client()
            with patch(
                "src.apps.plugin.api.plugin_api.plugin_manager.resolve_plugin_dir",
                return_value=(tmpdir, False),
            ):
                first = self.client.get(f"/api/plugins/{self.plugin.name}/static/app.js")
                assert first.status_code == 200
                etag = first["ETag"]
                assert etag

                second = self.client.get(
                    f"/api/plugins/{self.plugin.name}/static/app.js",
                    HTTP_IF_NONE_MATCH=etag,
                )
                assert second.status_code == 304
                assert second["ETag"] == etag

    def test_components_filters_by_required_permission(self):
        """组件列表按最终用户权限过滤：普通用户只见无权限要求的组件。"""
        mock_components = [
            {"plugin_id": "p1", "component_name": "PublicWidget", "required_permission": None},
            {"plugin_id": "p1", "component_name": "AdminWidget", "required_permission": "managePlugins"},
        ]
        with patch(
            "src.apps.plugin.api.plugin_api.plugin_manager.registry.get_frontend_components_for_menu",
            return_value=mock_components,
        ):
            self.auth_client(self.regular_token)
            regular_resp = self.client.get("/api/plugins/components")
            assert regular_resp.status_code == 200
            names = [c["component_name"] for c in regular_resp.json()["data"]]
            assert names == ["PublicWidget"]

            self.auth_client()
            admin_resp = self.client.get("/api/plugins/components")
            assert admin_resp.status_code == 200
            admin_names = [c["component_name"] for c in admin_resp.json()["data"]]
            assert admin_names == ["PublicWidget", "AdminWidget"]
