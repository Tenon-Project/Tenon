"""HostPageSlotPort backend 单元测试。

覆盖 manifest 校验、SlotRegistry 注册/反注册、HTTP 端点过滤与排序。
"""
import pytest
from unittest.mock import MagicMock, patch

from django.test import TestCase, RequestFactory
from django.urls import resolve

from src.apps.plugin.services.slot_registry import (
    InvalidHostSlotContribution,
    RESERVED_SLOTS,
    SlotRegistry,
    is_reserved_slot_id,
    normalize_host_slot_entries,
    normalize_host_slot_entry,
    reserved_slot_ids,
)


def _good_entry(**overrides):
    """构造一条合法的主机插槽贡献声明，可用关键字参数覆盖任意字段。"""
    payload = {
        "slot_id": "node.detail.tabs",
        "component_path": "frontend/slots/NodeTab.vue",
        "required_permissions": ["managePlugins"],
        "props_schema": {
            "type": "object",
            "properties": {"node": {"type": "object"}},
            "required": ["node"],
        },
        "slot_priority": 50,
    }
    payload.update(overrides)
    return payload


@pytest.mark.django_db
class HostSlotManifestValidationTest(TestCase):
    """主机插槽清单校验的测试集。"""

    def setUp(self):
        """每个用例前清空插槽注册表。"""
        SlotRegistry.reset()

    def tearDown(self):
        """每个用例后清空插槽注册表。"""
        SlotRegistry.reset()

    def test_manifest_host_slots_validated_against_reserved_ids(self):
        """验证保留插槽 ID 均可通过规范化校验。"""
        for slot_id in reserved_slot_ids():
            entry = _good_entry(slot_id=slot_id)
            contribution = normalize_host_slot_entry("p1", entry)
            self.assertEqual(contribution.slot_id, slot_id)

    def test_manifest_invalid_slot_id_rejected(self):
        """验证不在保留表中的插槽 ID 被拒绝。"""
        entry = _good_entry(slot_id="random.made.up.slot")
        with self.assertRaises(InvalidHostSlotContribution):
            normalize_host_slot_entry("p1", entry)

    def test_manifest_missing_component_path_rejected(self):
        """验证缺少组件路径的声明被拒绝。"""
        entry = _good_entry()
        entry["component_path"] = ""
        with self.assertRaises(InvalidHostSlotContribution):
            normalize_host_slot_entry("p1", entry)

    def test_manifest_traversal_in_component_path_rejected(self):
        """验证组件路径中的路径穿越被拒绝。"""
        entry = _good_entry(component_path="../escape.vue")
        with self.assertRaises(InvalidHostSlotContribution):
            normalize_host_slot_entry("p1", entry)

    def test_manifest_non_vue_extension_rejected(self):
        """验证非 .vue 后缀的组件路径被拒绝。"""
        entry = _good_entry(component_path="frontend/slots/NodeTab.py")
        with self.assertRaises(InvalidHostSlotContribution):
            normalize_host_slot_entry("p1", entry)

    def test_manifest_required_permissions_must_be_list(self):
        """验证必需权限不是数组时被拒绝。"""
        entry = _good_entry()
        entry["required_permissions"] = "not-a-list"
        with self.assertRaises(InvalidHostSlotContribution):
            normalize_host_slot_entry("p1", entry)

    def test_manifest_slot_priority_must_be_integer(self):
        """验证插槽优先级不是整数时被拒绝。"""
        entry = _good_entry(slot_priority="high")
        with self.assertRaises(InvalidHostSlotContribution):
            normalize_host_slot_entry("p1", entry)

    def test_manifest_dup_in_same_plugin_rejected(self):
        """验证同一插件内的重复插槽声明被拒绝。"""
        entries = [
            _good_entry(),
            _good_entry(),
        ]
        with self.assertRaises(InvalidHostSlotContribution):
            normalize_host_slot_entries("p1", entries)

    def test_loader_validates_host_slots_against_reserved(self):
        """验证插件加载器按保留表校验 host_slots 声明。"""
        from src.apps.plugin.core.loader import PluginLoader

        manifest = {
            "id": "p1",
            "name": "p1",
            "version": "1.0.0",
            "permissions": [
                {"permission": "frontend.component", "purpose": "x", "effect": "y"},
            ],
            "host_slots": [_good_entry(slot_id="not.a.real.slot")],
        }
        with self.assertRaises(ValueError):
            PluginLoader()._validate_manifest(manifest)

    def test_loader_rejects_host_slots_without_frontend_permission(self):
        """验证声明 host_slots 却缺少前端组件权限的插件被拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader

        manifest = {
            "id": "p1",
            "name": "p1",
            "version": "1.0.0",
            "permissions": [],
            "host_slots": [_good_entry()],
        }
        with self.assertRaises(ValueError):
            PluginLoader()._validate_manifest(manifest)


@pytest.mark.django_db
class SlotRegistryTest(TestCase):
    """插槽注册表注册、排序与反注册的测试集。"""

    def setUp(self):
        """每个用例前清空插槽注册表。"""
        SlotRegistry.reset()

    def tearDown(self):
        """每个用例后清空插槽注册表。"""
        SlotRegistry.reset()

    def test_register_and_list_sorted_by_priority(self):
        """验证列表按插槽优先级升序返回。"""
        registry = SlotRegistry()
        registry.register_contribution("p-high", _good_entry(slot_priority=10, component_path="a.vue"))
        registry.register_contribution("p-low", _good_entry(slot_priority=200, component_path="b.vue"))
        registry.register_contribution("p-mid", _good_entry(slot_priority=100, component_path="c.vue"))

        listing = registry.list_contributions("node.detail.tabs")
        self.assertEqual(
            [item.plugin_id for item in listing],
            ["p-high", "p-mid", "p-low"],
        )

    def test_register_unknown_slot_id_rejected(self):
        """验证注册未知插槽 ID 被拒绝。"""
        registry = SlotRegistry()
        with self.assertRaises(InvalidHostSlotContribution):
            registry.register_contribution("p", _good_entry(slot_id="bogus.slot"))

    def test_unregister_plugin_removes_only_its_contributions(self):
        """验证反注册插件只移除该插件自己的贡献。"""
        registry = SlotRegistry()
        registry.register_contribution("p1", _good_entry(component_path="a.vue"))
        registry.register_contribution("p2", _good_entry(component_path="b.vue"))

        removed = registry.unregister_plugin("p1")
        self.assertEqual(removed, 1)
        remaining = registry.list_contributions("node.detail.tabs")
        self.assertEqual([item.plugin_id for item in remaining], ["p2"])

    def test_list_unknown_slot_raises_key_error(self):
        """验证查询未知插槽 ID 抛出 KeyError。"""
        registry = SlotRegistry()
        with self.assertRaises(KeyError):
            registry.list_contributions("not.reserved")

    def test_register_contributions_atomic_on_failure(self):
        """验证批量注册失败时不留下部分注册结果。"""
        registry = SlotRegistry()
        entries = [
            _good_entry(component_path="a.vue", slot_priority=10),
            _good_entry(component_path="a.vue", slot_priority=20),
        ]
        with self.assertRaises(InvalidHostSlotContribution):
            registry.register_contributions("p-batch", entries)
        self.assertEqual(registry.list_contributions("node.detail.tabs"), [])

    def test_is_reserved_slot_id(self):
        """验证保留插槽 ID 判定区分保留与非保留形态。"""
        self.assertTrue(is_reserved_slot_id("node.detail.tabs"))
        self.assertFalse(is_reserved_slot_id("plugin.invented.slot"))

    def test_reserved_slots_is_frozen(self):
        """验证保留插槽表为不可变映射，写入抛 TypeError。"""
        with self.assertRaises(TypeError):
            RESERVED_SLOTS["node.detail.tabs"] = "should-not-mutate"


@pytest.mark.django_db
class HostSlotEndpointTest(TestCase):
    """主机插槽 HTTP 端点过滤、排序与授权的测试集。"""

    def setUp(self):
        """清空插槽注册表并准备请求工厂。"""
        SlotRegistry.reset()
        self.factory = RequestFactory()

    def tearDown(self):
        """每个用例后清空插槽注册表。"""
        SlotRegistry.reset()

    def _request(self, slot_id):
        """构造指向指定插槽的 GET 请求。"""
        return self.factory.get(f"/api/plugins/slots/{slot_id}/")

    def _call(self, slot_id, *, enabled, has_permission):
        """在指定的插件启用状态与用户权限下调用插槽贡献端点。"""
        from src.apps.plugin.api import plugin_api

        request = self._request(slot_id)
        with patch.object(plugin_api, "_plugin_is_enabled", return_value=enabled), \
             patch.object(plugin_api, "_user_has_permission", return_value=has_permission):
            return plugin_api.get_host_slot_contributions(request, slot_id=slot_id)

    def test_endpoint_returns_only_enabled_plugins(self):
        """验证端点只返回已启用插件的贡献。"""
        registry = SlotRegistry()
        registry.register_contribution("enabled-plugin", _good_entry(component_path="a.vue"))
        registry.register_contribution("disabled-plugin", _good_entry(component_path="b.vue"))

        from src.apps.plugin.api import plugin_api

        request = self._request("node.detail.tabs")
        with patch.object(
            plugin_api,
            "_plugin_is_enabled",
            side_effect=lambda pid: pid == "enabled-plugin",
        ), patch.object(plugin_api, "_user_has_permission", return_value=True):
            response = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")

        self.assertEqual(response.status_code, 200)
        body = response.data
        plugin_ids = [item["plugin_id"] for item in body["data"]]
        self.assertEqual(plugin_ids, ["enabled-plugin"])

    def test_endpoint_filtered_by_user_permission(self):
        """验证端点按最终用户的权限过滤贡献。"""
        registry = SlotRegistry()
        registry.register_contribution("p1", _good_entry(
            required_permissions=["managePlugins"], component_path="a.vue"
        ))
        registry.register_contribution("p2", _good_entry(
            required_permissions=["viewAudit"], component_path="b.vue"
        ))

        from src.apps.plugin.api import plugin_api

        request = self._request("node.detail.tabs")
        with patch.object(plugin_api, "_plugin_is_enabled", return_value=True), \
             patch.object(
                 plugin_api,
                 "_user_has_permission",
                 side_effect=lambda req, perm: perm == "managePlugins",
             ):
            response = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")

        body = response.data
        plugin_ids = [item["plugin_id"] for item in body["data"]]
        self.assertEqual(plugin_ids, ["p1"])

    def test_endpoint_sorted_by_priority(self):
        """验证端点结果按插槽优先级升序排列。"""
        registry = SlotRegistry()
        registry.register_contribution("plugin-low", _good_entry(
            slot_priority=999, component_path="low.vue"
        ))
        registry.register_contribution("plugin-mid", _good_entry(
            slot_priority=50, component_path="mid.vue"
        ))
        registry.register_contribution("plugin-high", _good_entry(
            slot_priority=1, component_path="high.vue"
        ))

        response = self._call("node.detail.tabs", enabled=True, has_permission=True)
        self.assertEqual(response.status_code, 200)
        ids = [item["plugin_id"] for item in response.data["data"]]
        self.assertEqual(ids, ["plugin-high", "plugin-mid", "plugin-low"])

    def test_endpoint_includes_component_path_url(self):
        """验证端点返回组件相对路径与对应的静态资源 URL。"""
        registry = SlotRegistry()
        registry.register_contribution("my-plugin", _good_entry(component_path="frontend/x.vue"))
        response = self._call("node.detail.tabs", enabled=True, has_permission=True)
        item = response.data["data"][0]
        self.assertEqual(item["component_path"], "frontend/x.vue")
        self.assertEqual(item["component_path_url"], "/api/plugins/my-plugin/static/frontend/x.vue")

    def test_url_route_exposes_slot_endpoint(self):
        """验证 URL 路由确实指向插槽贡献视图并解析出插槽 ID。"""
        match = resolve("/api/plugins/slots/node.detail.tabs/")

        self.assertEqual(match.func.view_class.__name__, "PluginHostSlotAPIView")
        self.assertEqual(match.kwargs["slot_id"], "node.detail.tabs")

    def test_endpoint_unknown_slot_returns_404(self):
        """验证请求未知插槽 ID 返回 404。"""
        response = self._call("not.a.reserved.slot", enabled=True, has_permission=True)
        self.assertEqual(response.status_code, 404)

    def test_endpoint_requires_all_listed_permissions(self):
        """验证贡献声明的多个权限缺一不可，否则该贡献被过滤。"""
        registry = SlotRegistry()
        registry.register_contribution("p", _good_entry(
            required_permissions=["a", "b"], component_path="x.vue"
        ))
        from src.apps.plugin.api import plugin_api

        request = self._request("node.detail.tabs")
        with patch.object(plugin_api, "_plugin_is_enabled", return_value=True), \
             patch.object(
                 plugin_api,
                 "_user_has_permission",
                 side_effect=lambda req, perm: perm == "a",
             ):
            response = plugin_api.get_host_slot_contributions(request, slot_id="node.detail.tabs")

        self.assertEqual(response.data["data"], [])
