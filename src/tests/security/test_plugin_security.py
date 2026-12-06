"""插件安全测试 — 验证插件权限、sandbox、capability。"""
import pytest
from unittest.mock import patch, MagicMock
from django.test import TestCase

from src.apps.plugin.models import Plugin, PluginPermissionDefinition
from src.apps.user_manager.models import User
from src.tests.security.fixtures import create_security_fixtures


@pytest.mark.security
class PluginSecurityTest(TestCase):
    """插件安全基础测试"""

    @pytest.mark.django_db
    def test_unknown_capability_rejected(self):
        """未知 capability 不在权限列表中"""
        users, groups = create_security_fixtures()
        user = apps_user = users["sec_ordinary_user"]
        from src.apps.auth.service import get_permissions
        perms = get_permissions(user.id)
        self.assertNotIn("nonexistent_plugin_capability", perms)

    @pytest.mark.django_db
    def test_plugin_api_requires_capability(self):
        """插件 API 需要对应 capability — 验证权限检查逻辑"""
        from src.apps.auth.permissions import HasCapability
        from src.apps.core.contracts.auth import AuthPrincipal

        users, groups = create_security_fixtures()
        user = users["sec_ordinary_user"]
        from src.apps.auth.service import get_permissions
        perms = get_permissions(user.id)
        principal = AuthPrincipal.from_user(
            user_id=user.id,
            username=user.userName,
            permissions=perms,
            is_superuser=False,
        )
        mock_request = MagicMock()
        mock_request.principal = principal
        mock_view = MagicMock()
        perm_check = HasCapability("managePlugins")
        result = perm_check.has_permission(mock_request, mock_view)
        self.assertFalse(result)

    @pytest.mark.django_db
    def test_sandbox_disabled_flag_on_plugin(self):
        """插件 sandbox_disabled 标志默认为 False"""
        plugin = Plugin.objects.create(
            name="test_sandbox_plugin",
            version="1.0.0",
            directory_name="test_sandbox",
            manifest={},
        )
        self.assertFalse(plugin.sandbox_disabled)
        self.assertFalse(plugin.sandbox_confirmed)

    def test_sandbox_disabled_plugin_enable_requires_explicit_confirmation(self):
        """禁用沙箱的插件未经显式确认不得启用。"""
        from src.apps.plugin.core.manager import PluginManager, SandboxNotConfirmedError

        manager = PluginManager()
        db_plugin = MagicMock()
        db_plugin.sandbox_disabled = True
        db_plugin.sandbox_confirmed = False

        with patch("src.apps.plugin.models.Plugin") as plugin_model:
            plugin_model.objects.filter.return_value.first.return_value = db_plugin
            with self.assertRaises(SandboxNotConfirmedError):
                manager.enable_plugin("unsafe-plugin")

    @pytest.mark.django_db
    def test_plugin_config_requires_enabled_database_status(self) -> None:
        """禁用插件即使没有运行时实例也不得访问配置；启用状态可安全读取元数据。"""
        from src.apps.auth.service import invalidate
        from rest_framework.test import APIClient
        from src.util.jwtUtils import generate_access_token

        users, _groups = create_security_fixtures()
        invalidate(users["sec_super_admin"].id)
        plugin = Plugin.objects.create(
            name="database-status-plugin",
            version="1.0.0",
            directory_name="database-status-plugin",
            status="disabled",
            manifest={"id": "database-status-plugin", "permissions": []},
        )
        client = APIClient()
        token = generate_access_token(
            users["sec_super_admin"].id,
            users["sec_super_admin"].userName,
        )
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")

        disabled_response = client.get(f"/api/plugins/{plugin.name}/config")
        self.assertEqual(disabled_response.status_code, 404)

        plugin.status = "enabled"
        plugin.save(update_fields=["status"])
        enabled_response = client.get(f"/api/plugins/{plugin.name}/config")
        self.assertEqual(enabled_response.status_code, 200)

    def test_sandbox_blocks_os_wait_but_allows_async_wait(self):
        """静态扫描只拦截 os 进程调用，不误报异步等待。"""
        from src.apps.plugin.core.sandbox import ASTValidator

        blocked = ASTValidator.validate("os.wait()", "bad.py")
        allowed = ASTValidator.validate(
            "event.wait()\n"
            "self._abort_event.wait()\n"
            "asyncio.wait({approval_task, abort_task})\n",
            "consumer.py",
        )

        self.assertTrue(any("wait" in warning for warning in blocked))
        self.assertEqual(allowed, [])

    def test_agent_tool_contributor_uses_system_services_without_async_runtime(self):
        """向 Agent 贡献工具的插件经声明式系统服务与 Hook 接入。

        历史：本用例原先针对 `agent-ops-module`（已迁入宿主并删除），断言
        「声明 node.command 但不申请 async runtime」。迁移后插件不再直接持有
        节点命令权限，改为声明 `node_install` 系统服务授权——权限收窄了，
        但「不申请异步运行时」这条约束仍然有效。
        """
        import yaml
        from src.apps.plugin.core.sandbox import PluginSandbox
        from src.apps.plugin.permissions import get_manifest_permission_names

        with open("src/plugins/install-repair-agent/plugin.yaml", encoding="utf-8") as fh:
            manifest = yaml.safe_load(fh)
        permissions = get_manifest_permission_names(manifest)

        # 通过 Hook 被宿主 Agent 调度；节点操作经 node_install 系统服务，
        # 不再需要插件自己持有 node.command。
        self.assertIn("plugin.hook", permissions)
        self.assertNotIn("runtime.async", permissions)
        self.assertIn("node_install", manifest.get("system_services") or {})
        self.assertEqual(
            PluginSandbox().validate_plugin_code("src/plugins/install-repair-agent", permissions),
            [],
        )

    @pytest.mark.django_db
    def test_plugin_cannot_access_host_token(self):
        """插件 manifest 不应包含 host token"""
        plugin = Plugin.objects.create(
            name="test_token_plugin",
            version="1.0.0",
            directory_name="test_token",
            manifest={"name": "test", "permissions": ["read_data"]},
        )
        manifest = plugin.manifest
        self.assertNotIn("server_token", manifest)
        self.assertNotIn("secret_key", manifest)
        self.assertNotIn("node_token", manifest)

    def test_plugin_logs_filter_other_plugins_and_redact_credentials(self):
        """插件日志接口的底层读取器只返回目标插件记录，并遮蔽凭据。"""
        import os
        import tempfile
        from src.apps.plugin.services.log_service import read_plugin_logs

        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "2026-06-01.log"), "w", encoding="utf-8") as fh:
                fh.write(
                    "2026-06-01 12:00:00.000 | ERROR    | apps.plugin.core.manager:load_plugin:404 - "
                    "加载插件 target-plugin 失败: token=plain-secret\n"
                    "2026-06-01 12:00:01.000 | INFO     | plugins.target-plugin.backend:on_load:17 - "
                    "Authorization: Bearer abc.def.ghi password=hunter2\n"
                    "2026-06-01 12:00:02.000 | ERROR    | plugins.other-plugin.backend:on_load:17 - "
                    "other plugin secret=must-not-leak\n"
                    "2026-06-01 12:00:03.000 | INFO     | middleware.RequestContextMiddleware:__call__:45 - "
                    "GET /api/plugins/target-plugin/logs 200 5ms\n"
                )

            logs = read_plugin_logs("target-plugin", logs_dir=tmpdir)

        self.assertEqual(len(logs), 2)
        text = "\n".join(item["message"] for item in logs)
        self.assertNotIn("plain-secret", text)
        self.assertNotIn("abc.def.ghi", text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("must-not-leak", text)
        self.assertIn("token=***", text)
        self.assertIn("Bearer ***", text)

    @pytest.mark.django_db
    def test_plugin_permission_definition_unique(self):
        """插件权限定义唯一约束"""
        plugin = Plugin.objects.create(
            name="test_perm_plugin",
            version="1.0.0",
            directory_name="test_perm",
            manifest={},
        )
        PluginPermissionDefinition.objects.create(
            plugin=plugin,
            permission="test:perm:unique",
            description="test permission",
            translate="test.perm.unique",
        )
        with self.assertRaises(Exception):
            PluginPermissionDefinition.objects.create(
                plugin=plugin,
                permission="test:perm:unique",
                description="duplicate",
                translate="test.perm.unique.dup",
            )

    def test_network_access_does_not_unlock_socket_import(self):
        """network.access 只能授权宿主 NetworkPort，不解锁直接 socket 导入。"""
        from src.apps.plugin.permissions import get_blocked_modules_for_permissions

        blocked = get_blocked_modules_for_permissions(["network.access"])
        self.assertIn("socket", blocked)

    def test_network_port_rejects_localhost(self):
        """出口策略层阻止 localhost/回环目标，避免 SSRF。"""
        from src.apps.plugin.core.network_policy import (
            NetworkPolicyError,
            _assert_host_is_public,
            policy_from_egress,
        )

        policy = policy_from_egress({"hosts": ["api.example.com"]})
        for host in ("127.0.0.1", "localhost", "::1"):
            with self.subTest(host=host):
                with self.assertRaises(NetworkPolicyError):
                    _assert_host_is_public(host, True, policy)

    def test_strict_sandbox_rejects_internal_and_network_imports(self):
        """strict sandbox 报告内部导入、BasePlugin 和直接网络库。"""
        import os
        import tempfile
        from src.apps.plugin.core.strict_sandbox import validate_plugin_directory

        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_dir = os.path.join(tmpdir, "evil_plugin")
            backend_dir = os.path.join(plugin_dir, "backend")
            os.makedirs(backend_dir)
            with open(os.path.join(plugin_dir, "plugin.yaml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "id: evil_plugin\n"
                    "name: Evil Plugin\n"
                    "version: 1.0.0\n"
                    "permissions:\n"
                    "  - permission: network.access\n"
                    "    purpose: test\n"
                    "    effect: test\n"
                )
            with open(os.path.join(backend_dir, "__init__.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "from apps.plugin.base import BasePlugin\n"
                    "import requests\n"
                    "from pluginsdk.response import api_success\n"
                    "from apps.user_manager.models import User\n"
                )

            report = validate_plugin_directory(plugin_dir)
            codes = {issue.code for issue in report.issues}
            self.assertIn("legacy_base_plugin_import", codes)
            self.assertIn("direct_network_import", codes)
            self.assertIn("removed_sdk_import", codes)
            self.assertIn("internal_host_import", codes)
            self.assertEqual(
                {issue.severity for issue in report.issues if issue.code == "removed_sdk_import"},
                {"error"},
            )
            self.assertFalse(report.valid)

    def test_strict_sandbox_rejects_api_v2_legacy_data_surface(self):
        """API v2 插件不能重新暴露 ORM、SQL 或物理缓存能力。"""
        import os
        import tempfile
        from src.apps.plugin.core.strict_sandbox import validate_plugin_directory

        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_dir = os.path.join(tmpdir, "v2_legacy_data")
            backend_dir = os.path.join(plugin_dir, "backend")
            os.makedirs(backend_dir)
            with open(os.path.join(plugin_dir, "plugin.yaml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "id: v2_legacy_data\n"
                    "name: V2 Legacy Data\n"
                    "version: 1.0.0\n"
                    "api_version: 2\n"
                    "sdk_version: ^3.0\n"
                    "permissions: []\n"
                    "database_models: []\n"
                    "cache_namespaces: []\n"
                )
            with open(os.path.join(backend_dir, "__init__.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "ctx.database\n"
                    "plugin.get_database()\n"
                    "ctx.cache_set('legacy-key', 'value', 60)\n"
                    "from src.plugin_sdk.database import transaction\n"
                )

            report = validate_plugin_directory(plugin_dir)
            codes = {issue.code for issue in report.issues}
            self.assertIn("api_v2_legacy_data_context", codes)
            self.assertIn("api_v2_legacy_data_call", codes)
            self.assertIn("api_v2_legacy_data_import", codes)
            self.assertFalse(report.valid)

    def test_strict_sandbox_rejects_legacy_permission_format(self):
        """strict sandbox 要求权限对象格式和 purpose/effect。"""
        import os
        import tempfile
        from src.apps.plugin.core.strict_sandbox import validate_plugin_directory

        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_dir = os.path.join(tmpdir, "legacy_plugin")
            os.makedirs(os.path.join(plugin_dir, "backend"))
            with open(os.path.join(plugin_dir, "plugin.yaml"), "w", encoding="utf-8") as fh:
                fh.write(
                    "id: legacy_plugin\n"
                    "name: Legacy Plugin\n"
                    "version: 1.0.0\n"
                    "permissions:\n"
                    "  - network.access\n"
                )

            report = validate_plugin_directory(plugin_dir)
            codes = {issue.code for issue in report.issues}
            self.assertIn("legacy_permission_format", codes)
            self.assertIn("permission_missing_purpose_effect", codes)
            self.assertFalse(report.valid)
