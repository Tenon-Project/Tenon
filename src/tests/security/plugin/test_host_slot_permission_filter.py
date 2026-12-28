"""HostPageSlotPort 安全测试。

确保插槽端点不会泄露未启用插件的贡献，也不会绕过权限过滤。
"""
import pytest
from unittest.mock import patch

from django.test import TestCase, RequestFactory

from src.apps.plugin.services.slot_registry import SlotRegistry


def _entry(**overrides):
    """构造一条插槽贡献记录，可按字段覆盖默认值。"""
    payload = {
        "slot_id": "node.detail.tabs",
        "component_path": "frontend/x.vue",
        "required_permissions": ["managePlugins"],
        "props_schema": {},
        "slot_priority": 100,
    }
    payload.update(overrides)
    return payload


@pytest.mark.security
@pytest.mark.django_db
class HostSlotPermissionFilterTest(TestCase):
    """插槽端点的启用状态与权限过滤回归测试。"""

    def setUp(self):
        """重置插槽注册表并准备请求工厂。"""
        SlotRegistry.reset()
        self.factory = RequestFactory()

    def tearDown(self):
        """重置插槽注册表，避免污染后续用例。"""
        SlotRegistry.reset()

    def test_user_without_permission_does_not_see_contribution(self):
        """无权限用户看不到对应插槽贡献。"""
        SlotRegistry().register_contribution("p1", _entry(
            required_permissions=["adminOnly"], component_path="a.vue"
        ))
        from src.apps.plugin.api import plugin_api
        request = self.factory.get("/api/plugins/slots/node.detail.tabs/")
        with patch.object(plugin_api, "_plugin_is_enabled", return_value=True), \
             patch.object(plugin_api, "_user_has_permission", return_value=False):
            response = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"], [])

    def test_disabled_plugin_contribution_not_returned(self):
        """未启用插件的贡献不返回。"""
        SlotRegistry().register_contribution("disabled-plugin", _entry(component_path="a.vue"))
        from src.apps.plugin.api import plugin_api
        request = self.factory.get("/api/plugins/slots/node.detail.tabs/")
        with patch.object(plugin_api, "_plugin_is_enabled", return_value=False), \
             patch.object(plugin_api, "_user_has_permission", return_value=True):
            response = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"], [])

    def test_unknown_slot_id_returns_404(self):
        """未知插槽 id 返回 404。"""
        from src.apps.plugin.api import plugin_api
        request = self.factory.get("/api/plugins/slots/totally-fake-slot/")
        response = plugin_api.get_host_slot_contributions(request, slot_id="totally-fake-slot")
        self.assertEqual(response.status_code, 404)

    def test_user_a_and_user_b_see_different_contributions(self):
        """不同权限的用户各自只看到自己有权限的贡献。"""
        SlotRegistry().register_contribution("alpha", _entry(
            required_permissions=["permA"], component_path="alpha.vue"
        ))
        SlotRegistry().register_contribution("beta", _entry(
            required_permissions=["permB"], component_path="beta.vue"
        ))

        from src.apps.plugin.api import plugin_api

        request = self.factory.get("/api/plugins/slots/node.detail.tabs/")
        with patch.object(plugin_api, "_plugin_is_enabled", return_value=True), \
             patch.object(
                 plugin_api,
                 "_user_has_permission",
                 side_effect=lambda req, perm: perm == "permA",
             ):
            response_a = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")

        with patch.object(plugin_api, "_plugin_is_enabled", return_value=True), \
             patch.object(
                 plugin_api,
                 "_user_has_permission",
                 side_effect=lambda req, perm: perm == "permB",
             ):
            response_b = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")

        ids_a = [item["plugin_id"] for item in response_a.data["data"]]
        ids_b = [item["plugin_id"] for item in response_b.data["data"]]
        self.assertEqual(ids_a, ["alpha"])
        self.assertEqual(ids_b, ["beta"])

    def test_slot_payload_does_not_expose_internal_state(self):
        """插槽载荷不得暴露白名单之外的内部字段。"""
        SlotRegistry().register_contribution("p", _entry(
            required_permissions=["managePlugins"], component_path="a.vue"
        ))
        from src.apps.plugin.api import plugin_api
        request = self.factory.get("/api/plugins/slots/node.detail.tabs/")
        with patch.object(plugin_api, "_plugin_is_enabled", return_value=True), \
             patch.object(plugin_api, "_user_has_permission", return_value=True):
            response = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")
        item = response.data["data"][0]
        allowed_keys = {
            "plugin_id", "slot_id", "component_path", "component_path_url",
            "required_permissions", "props_schema", "slot_priority", "frontend_version",
            "i18n_locales",
        }
        self.assertTrue(set(item.keys()).issubset(allowed_keys),
                        f"unexpected keys in slot payload: {set(item.keys()) - allowed_keys}")


def test_environment_slot_reuses_only_exact_registered_permitted_page(monkeypatch):
    """环境插槽只复用入口文件、权限与注册页完全一致的前端页面。"""
    from src.apps.plugin.api import plugin_api
    from src.apps.plugin.services.slot_registry import SlotRegistry

    slot = "settings.workspace-runtime.environment-images"
    permission = "plugin.sample.workspace.environment.manage"
    SlotRegistry.reset()
    try:
        SlotRegistry().register_contribution("sample", _entry(
            slot_id=slot, component_path="Environment.vue", required_permissions=[permission],
        ))
        request = RequestFactory().get(f"/api/plugins/slots/{slot}/")
        page = {"entry_file": "Environment.vue", "component_type": "page",
                "required_permission": permission, "frontend_dependencies": ["vue-router"],
                "frontend_version": "1.2.3", "scripts": ["not-exported.js"]}
        monkeypatch.setattr(plugin_api, "_plugin_is_enabled", lambda _: True)
        monkeypatch.setattr(plugin_api, "_user_has_permission", lambda _, code: code == permission)
        monkeypatch.setattr(plugin_api.plugin_manager.registry, "get_all_frontend_components", lambda: {"sample": [page]})
        response = plugin_api.get_host_slot_contributions(request, slot_id=slot)
        visible = response.data["data"]
        assert len(visible) == 1
        assert visible[0]["component_path"] == "Environment.vue"
        assert visible[0]["frontend_dependencies"] == ["vue-router"]
        assert visible[0]["frontend_version"] == "1.2.3"
        # 内部脚本清单不得透出到插槽响应。
        assert "scripts" not in visible[0]
        page["entry_file"] = "Other.vue"
        assert plugin_api.get_host_slot_contributions(request, slot_id=slot).data["data"] == []
        page["entry_file"] = "Environment.vue"
        page["required_permission"] = "plugin.sample.different"
        assert plugin_api.get_host_slot_contributions(request, slot_id=slot).data["data"] == []
        page["required_permission"] = permission
        monkeypatch.setattr(plugin_api, "_plugin_is_enabled", lambda _: False)
        assert plugin_api.get_host_slot_contributions(request, slot_id=slot).data["data"] == []
    finally:
        SlotRegistry.reset()
