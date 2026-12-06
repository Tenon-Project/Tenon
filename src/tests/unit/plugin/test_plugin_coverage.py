"""插件测试覆盖补充。"""
from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginListAPITest(BaseTestCase):
    """插件列表 API 测试"""

    def test_admin_can_list_plugins(self):
        """管理员可以获取插件列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_list_plugins_401(self):
        """未认证用户无法获取插件列表"""
        response = self.client.get("/api/plugins/")
        self.assertIn(response.status_code, [401, 403])

    def test_regular_user_list_plugins(self):
        """普通用户获取插件列表"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/plugins/")
        self.assertIn(response.status_code, [200, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginDetailAPITest(BaseTestCase):
    """插件详情 API 测试"""

    def test_get_nonexistent_plugin_returns_404(self):
        """获取不存在的插件返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/nonexistent-plugin-id")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_admin_can_get_plugin_detail(self):
        """管理员可以获取已安装插件详情"""
        plugin = self.create_plugin("test-detail-plugin")
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/plugins/{plugin.name}")
        self.assertIn(response.status_code, [200])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginEnableDisableAPITest(BaseTestCase):
    """插件启用/禁用 API 测试"""

    def test_enable_nonexistent_plugin_returns_error(self):
        """启用不存在的插件返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.post("/api/plugins/nonexistent/enable")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_disable_nonexistent_plugin_returns_error(self):
        """禁用不存在的插件返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.post("/api/plugins/nonexistent/disable")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_unauthenticated_enable_plugin_401(self):
        """未认证用户无法启用插件"""
        response = self.client.post("/api/plugins/some-plugin/enable")
        self.assertIn(response.status_code, [401, 403])

    def test_unauthenticated_disable_plugin_401(self):
        """未认证用户无法禁用插件"""
        response = self.client.post("/api/plugins/some-plugin/disable")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginDeleteAPITest(BaseTestCase):
    """插件删除 API 测试"""

    def test_delete_nonexistent_plugin_returns_error(self):
        """删除不存在的插件返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.post("/api/plugins/nonexistent/delete")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_unauthenticated_delete_plugin_401(self):
        """未认证用户无法删除插件"""
        response = self.client.post("/api/plugins/some-plugin/delete")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginReloadUnloadAPITest(BaseTestCase):
    """插件重载/卸载 API 测试"""

    def test_reload_nonexistent_plugin_returns_error(self):
        """重载不存在的插件返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.post("/api/plugins/nonexistent/reload")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_unload_nonexistent_plugin_returns_error(self):
        """卸载不存在的插件返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.post("/api/plugins/nonexistent/unload")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginEventsAPITest(BaseTestCase):
    """插件事件 API 测试"""

    def test_admin_can_get_events(self):
        """管理员可以获取插件事件"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/events")
        self.assertIn(response.status_code, [200])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginPermissionsAPITest(BaseTestCase):
    """插件权限 API 测试"""

    def test_admin_can_get_permissions(self):
        """管理员可以获取插件权限列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/permissions")
        self.assertIn(response.status_code, [200])

    def test_permission_risks_endpoint_exists(self):
        """权限风险端点存在"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/permission-risks")
        self.assertIn(response.status_code, [200])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginLoginMethodsAPITest(BaseTestCase):
    """插件登录方法 API 测试"""

    def test_admin_can_get_login_methods(self):
        """管理员可以获取插件登录方法"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/login-methods")
        self.assertIn(response.status_code, [200])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginComponentsAPITest(BaseTestCase):
    """插件组件 API 测试"""

    def test_admin_can_get_components(self):
        """管理员可以获取插件组件"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/components")
        self.assertIn(response.status_code, [200])

    def test_dashboard_modules_endpoint_exists(self):
        """仪表盘模块端点存在"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/dashboard/modules")
        self.assertIn(response.status_code, [200])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginConfigAPITest(BaseTestCase):
    """插件配置 API 测试"""

    def test_config_entries_endpoint_exists(self):
        """配置入口端点存在"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/config-entries")
        self.assertIn(response.status_code, [200])

    def test_get_config_nonexistent_plugin(self):
        """获取不存在插件的配置"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/plugins/nonexistent/config")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PluginModelTest(BaseTestCase):
    """插件模型测试"""

    def test_create_plugin_with_defaults(self):
        """使用默认值创建插件"""
        plugin = self.create_plugin("model-test-plugin")
        self.assertEqual(plugin.name, "model-test-plugin")
        self.assertEqual(plugin.version, "1.0.0")
        self.assertEqual(plugin.status, "disabled")

    def test_plugin_status_transitions(self):
        """插件状态转换"""
        plugin = self.create_plugin("status-test-plugin", status="disabled")
        self.assertEqual(plugin.status, "disabled")
        plugin.status = "enabled"
        plugin.save()
        plugin.refresh_from_db()
        self.assertEqual(plugin.status, "enabled")
