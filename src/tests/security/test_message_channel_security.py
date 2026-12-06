"""消息渠道插件边界安全测试。"""
import pytest

from src.tests.base import BaseTestCase


class _SecurityMessageChannelPlugin:
    plugin_id = "security-message-channel"
    plugin_name = "安全测试消息渠道"

    def __init__(self):
        self.context = None

    def set_context(self, context):
        self.context = context

    def plugin_message_channel(self, payload=None):
        payload = payload or {}
        if payload.get("action") == "send":
            return {"ok": True}
        return {
            "id": "security_hook_channel",
            "name": "安全测试 Hook 渠道",
            "plugin_id": self.plugin_id,
            "enabled": True,
            "configured": True,
            "order": 80,
        }


@pytest.mark.security
class MessageChannelSecurityTest(BaseTestCase):
    def setUp(self):
        super().setUp()
        from src.apps.plugin.core.registry import PluginRegistry

        PluginRegistry.reset()
        self.addCleanup(PluginRegistry.reset)

    def _register_channel_plugin(self, status="enabled"):
        from src.apps.plugin.base import PluginContext
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.plugin.models import Plugin

        Plugin.objects.update_or_create(
            name="security-message-channel",
            defaults={
                "version": "1.0.0",
                "directory_name": "security-message-channel",
                "manifest": {
                    "id": "security-message-channel",
                    "name": "安全测试消息渠道",
                    "version": "1.0.0",
                },
                "status": status,
                "permissions": ["plugin.hook"],
                "approved_permissions": ["plugin.hook"],
            },
        )
        registry = PluginRegistry()
        plugin = _SecurityMessageChannelPlugin()
        context = PluginContext(
            plugin.plugin_id,
            EventBus(),
            registry,
            ["plugin.hook"],
            "/tmp/security-message-channel",
            sandbox_disabled=True,
        )
        plugin.set_context(context)
        registry.register_plugin(plugin, context)
        registry.register_plugin_hook(plugin.plugin_id, "message_channel", plugin.plugin_message_channel)

    def test_regular_user_cannot_change_message_channels(self):
        self.auth_client(self.regular_token)

        resp = self.client.put(
            "/api/settings/",
            {"message": {"message_send_type": ["site", "email"]}},
            format="json",
        )

        self.assertEqual(resp.status_code, 403)

    def test_disabled_plugin_channel_not_selectable(self):
        self._register_channel_plugin(status="disabled")
        self.auth_client()

        resp = self.client.get("/api/settings/schema")

        self.assertEqual(resp.status_code, 200)
        values = [
            item["value"]
            for item in resp.json()["data"]["sections"]["message"]["message_send_type"]["ui"]["options"]
        ]
        self.assertNotIn("security_hook_channel", values)
