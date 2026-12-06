"""系统文档中心真实 HTTP API 集成测试。"""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import override_settings

from src.apps.core.help.api import _plugin_asset_path
from src.apps.core.help.contracts import HelpDocumentSpec, HelpGroupSpec
from src.apps.core.help.registry import default_help_registry
from src.apps.plugin.models import Plugin
from src.tests.base import BaseTestCase


class HelpApiTests(BaseTestCase):
    """验证认证、统一响应、分组、详情和搜索链路。"""

    def test_groups_require_authentication(self) -> None:
        """匿名用户不能读取系统与插件文档目录。"""

        response = self.client.get("/api/help/groups")
        self.assertIn(response.status_code, {401, 403})

    def test_admin_can_list_groups_and_open_system_document(self) -> None:
        """已认证用户可通过真实 API 打开系统文档。"""

        self.auth_client(self.admin_token)
        groups_response = self.client.get("/api/help/groups", {"language": "zh-CN"})
        self.assertEqual(groups_response.status_code, 200)
        payload = groups_response.json()["data"]
        system_group = next(item for item in payload["list"] if item["owner_kind"] == "system")
        self.assertEqual(system_group["title"], "系统文档")
        self.assertTrue(system_group["documents"])

        document = system_group["documents"][0]
        detail_response = self.client.get(
            f"/api/help/documents/{document['owner_kind']}/{document['owner_id']}/{document['id']}",
            {"language": "zh-CN"},
        )
        self.assertEqual(detail_response.status_code, 200)
        detail = detail_response.json()["data"]
        self.assertIn("# 快速入门", detail["content"])
        self.assertNotIn("<script", detail["content"].lower())

    def test_query_endpoints_reject_unknown_and_invalid_fields(self) -> None:
        """未知筛选字段和非法路径标识不能被静默忽略。"""

        self.auth_client(self.admin_token)
        unknown = self.client.get("/api/help/groups", {"language": "zh-CN", "ignored": "1"})
        invalid_path = self.client.get("/api/help/documents/system/tenon/bad$id")

        self.assertEqual(unknown.status_code, 400)
        self.assertIn("ignored", unknown.json()["data"])
        self.assertEqual(invalid_path.status_code, 400)

    def test_regular_user_cannot_discover_permission_protected_plugin_docs(self) -> None:
        """插件文档分组、详情和搜索都必须按最终用户权限过滤。"""

        owner_id = "sample-restricted"
        group = HelpGroupSpec(
            group_id="sample-restricted",
            owner_kind="plugin",
            owner_id=owner_id,
            language="zh-CN",
            title="受限示例",
            required_permissions=("plugin.sample.restricted",),
        )
        document = HelpDocumentSpec(
            document_id="restricted-guide",
            group_id=group.group_id,
            owner_kind="plugin",
            owner_id=owner_id,
            language="zh-CN",
            title="受限操作指南",
            summary="仅授权用户可见",
            content="# 受限操作指南\n\n受限检索唯一词。",
            required_permissions=group.required_permissions,
        )
        default_help_registry.register_bundle("plugin", owner_id, (group,), (document,))
        self.addCleanup(default_help_registry.unregister_owner, "plugin", owner_id)

        self.auth_client(self.regular_token)
        groups = self.client.get("/api/help/groups", {"language": "zh-CN"}).json()["data"]["list"]
        detail = self.client.get(f"/api/help/documents/plugin/{owner_id}/{document.document_id}")
        search = self.client.get("/api/help/search", {"query": "受限检索唯一词"}).json()["data"]

        self.assertFalse(any(item["owner_id"] == owner_id for item in groups))
        self.assertEqual(detail.status_code, 404)
        self.assertFalse(any(item["owner_id"] == owner_id for item in search["list"]))

    def test_download_ticket_can_read_authorized_help_asset_once(self) -> None:
        """浏览器图片使用一次性下载票据时应通过认证且不能重放。"""

        self.auth_client(self.admin_token)
        ticket_response = self.client.post("/api/auth/download-ticket")
        self.assertEqual(ticket_response.status_code, 200)
        ticket = ticket_response.json()["data"]["ticket"]
        self.client.credentials()

        with TemporaryDirectory() as temp_dir:
            asset = Path(temp_dir) / "sample.txt"
            asset.write_text("help asset", encoding="utf-8")
            with (
                patch("src.apps.core.help.api.can_access_help_asset", return_value=True),
                patch("src.apps.core.help.api.resolve_docs_asset", return_value=asset),
            ):
                first = self.client.get(
                    "/api/help/assets/system/tenon/sample.txt",
                    {"download_ticket": ticket},
                )
                self.assertEqual(first.status_code, 200)
                self.assertEqual(b"".join(first.streaming_content), b"help asset")
                second = self.client.get(
                    "/api/help/assets/system/tenon/sample.txt",
                    {"download_ticket": ticket},
                )
                # P1-15 口径：一次性下载票据耗尽后认证失效 → 统一 401
                # （中间件先行，无认证不进视图，因而是 401 而非 403/404）
                self.assertEqual(second.status_code, 401)

    def test_plugin_asset_uses_current_source_manifest_when_database_manifest_is_stale(self) -> None:
        """插件资源解析必须跟随当前源码清单，而不是数据库中的旧快照。"""

        plugin_id = "sample-help-assets"
        with TemporaryDirectory() as temp_dir:
            plugins_root = Path(temp_dir)
            plugin_dir = plugins_root / plugin_id
            docs_dir = plugin_dir / "docs" / "help"
            docs_dir.mkdir(parents=True)
            (plugin_dir / "plugin.yaml").write_text(
                """id: sample-help-assets
name: Sample Help Assets
version: 1.0.0
api_version: 2
sdk_version: \"^3.0\"
docs:
  directory: docs/help
  group:
    id: sample-help-assets
    title: Sample Help Assets
""",
                encoding="utf-8",
            )
            asset = docs_dir / "images" / "sample.txt"
            asset.parent.mkdir()
            asset.write_text("source manifest asset", encoding="utf-8")
            Plugin.objects.update_or_create(
                name=plugin_id,
                defaults={
                    "version": "1.0.0",
                    "directory_name": plugin_id,
                    "status": "enabled",
                    "manifest": {"id": plugin_id, "name": "Stale", "version": "0.9.0"},
                },
            )

            with override_settings(PLUGINS_DIR=str(plugins_root)):
                resolved = _plugin_asset_path(plugin_id, "images/sample.txt")

            self.assertEqual(resolved, asset.resolve())

    def test_search_validates_query_and_returns_ranked_docs(self) -> None:
        """搜索端点拒绝过短查询并返回当前语言的匹配文档。"""

        self.auth_client(self.admin_token)
        invalid = self.client.get("/api/help/search", {"query": "a"})
        self.assertEqual(invalid.status_code, 400)

        response = self.client.get("/api/help/search", {
            "query": "插件开发边界",
            "language": "zh-CN",
        })
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertGreater(payload["count"], 0)
        self.assertEqual(payload["list"][0]["id"], "plugin-boundaries")
