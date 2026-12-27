"""插件菜单声明策略的守护测试。

侧边栏分组由宿主统一规划，插件菜单声明走 registry 注册链时必须通过
menu_policy 校验：分组白名单、显式声明、i18n 标题 key 与同插件不跨分组。
这里同时覆盖纯校验函数的正反向用例与 registry 集成行为（违规条目被菜单
目录排除并在插件详情暴露 issues，页面路由本身不受影响）。
"""
from __future__ import annotations

import pytest

from src.apps.plugin.core.menu_policy import (
    MENU_SECTION_WHITELIST,
    validate_menu_component,
)
from src.apps.plugin.core.registry import PluginRegistry


def _menu_component(**overrides: object) -> dict:
    """构造一条合法的菜单组件声明，测试用例按需覆盖字段。"""
    component: dict = {
        "component_name": "DemoPage",
        "menu_title": "示例菜单",
        "menu_title_key": "plugin.demo.menu.title",
        "menu_section": "operations",
        "menu_parent": "",
        "menu_parent_title_key": "",
    }
    component.update(overrides)
    return component


class TestValidateMenuComponent:
    """菜单声明校验函数的正反向用例。"""

    def test_valid_declaration_passes(self) -> None:
        """合法声明：分组在白名单、标题 key 齐全，无违规信息。"""
        violations = validate_menu_component("demo", _menu_component(), [])
        assert violations == []

    def test_valid_parent_declaration_passes(self) -> None:
        """声明父级分组时提供父级标题 key，视为合法。"""
        violations = validate_menu_component(
            "demo",
            _menu_component(
                menu_parent="demo-parent",
                menu_parent_title_key="plugin.demo.menu.parent",
            ),
            ["operations"],
        )
        assert violations == []

    def test_missing_section_rejected(self) -> None:
        """未声明 menu_section 必须被拒绝，禁止静默落入兜底分组。"""
        violations = validate_menu_component("demo", _menu_component(menu_section=""), [])
        assert any("menu_section" in message for message in violations)

    def test_unknown_section_rejected(self) -> None:
        """声明未知分组必须被拒绝，并提示允许值。"""
        violations = validate_menu_component("demo", _menu_component(menu_section="sidebar"), [])
        assert any("sidebar" in message for message in violations)
        assert any("training" in message for message in violations)

    def test_missing_title_key_rejected(self) -> None:
        """只声明硬编码标题、不提供 menu_title_key 必须被拒绝。"""
        violations = validate_menu_component("demo", _menu_component(menu_title_key=""), [])
        assert any("menu_title_key" in message for message in violations)

    def test_parent_without_title_key_rejected(self) -> None:
        """声明 menu_parent 但缺 menu_parent_title_key 必须被拒绝。"""
        violations = validate_menu_component("demo", _menu_component(menu_parent="demo-group"), [])
        assert any("menu_parent_title_key" in message for message in violations)

    def test_cross_section_rejected(self) -> None:
        """同插件已有合法分组时，声明到其他分组必须被拒绝。"""
        violations = validate_menu_component(
            "demo", _menu_component(menu_section="system"), ["operations"],
        )
        assert any("分散在多个分组" in message for message in violations)

    def test_cross_section_not_flagged_when_invalid_section(self) -> None:
        """分组本身非法时不再叠加跨分组违规，避免重复信息。"""
        violations = validate_menu_component("demo", _menu_component(menu_section="bad"), ["operations"])
        assert len([m for m in violations if "分散在多个分组" in m]) == 0

    def test_violation_message_contains_display_name(self) -> None:
        """违规信息须可定位到具体菜单项。"""
        violations = validate_menu_component("demo", _menu_component(menu_section=""), [])
        assert any("示例菜单" in message for message in violations)


@pytest.fixture()
def registry() -> PluginRegistry:
    """返回干净的 registry 单例并在用例后重置，避免跨用例污染。

    单测不依赖数据库，直接把 demo 插件放进启用缓存，
    让菜单目录过滤逻辑（启用 + 违规两层）都参与断言。
    """
    PluginRegistry.reset()
    instance = PluginRegistry()
    instance._enabled_plugins_cache = {"demo"}
    yield instance
    PluginRegistry.reset()


class TestRegistryMenuPolicyIntegration:
    """前端组件注册与菜单目录的集成行为。"""

    def _register(
        self,
        registry: PluginRegistry,
        component_name: str,
        *,
        menu_title: str = "示例菜单",
        menu_section: str = "operations",
        menu_title_key: str = "plugin.demo.menu.title",
        **extra: object,
    ) -> None:
        """以 demo 插件身份注册一个前端组件，菜单字段按参数可控覆盖。"""
        registry.register_frontend_component(
            "demo",
            component_name,
            "page",
            f"{component_name}.vue",
            route_path="/plugins/demo/page",
            menu_title=menu_title,
            menu_title_key=menu_title_key,
            menu_section=menu_section,
            **extra,  # type: ignore[arg-type]
        )

    def test_valid_component_registered_without_violations(self, registry: PluginRegistry) -> None:
        """合法菜单组件注册后无违规标记，目录正常返回。"""
        self._register(registry, "DemoPage")
        components = registry._frontend_components["demo"]
        assert components[0]["menu_policy_violations"] == []
        catalog = registry.get_frontend_components_for_menu()
        assert [item["component_name"] for item in catalog] == ["DemoPage"]

    def test_violating_component_excluded_from_menu_catalog(self, registry: PluginRegistry) -> None:
        """缺分组声明的组件仍注册（路由可达），但被菜单目录排除。"""
        self._register(registry, "BadPage", menu_section="")
        components = registry._frontend_components["demo"]
        assert components[0]["menu_policy_violations"]
        assert registry.get_frontend_components_for_menu() == []

    def test_issues_aggregated_for_detail_page(self, registry: PluginRegistry) -> None:
        """违规信息按插件汇总，供插件详情页标红展示。"""
        self._register(registry, "BadPage", menu_section="")
        issues = registry.get_menu_policy_issues()
        assert "demo" in issues
        assert issues["demo"]

    def test_same_plugin_cross_section_excluded(self, registry: PluginRegistry) -> None:
        """同插件第二个分组声明被拒绝，首个合法分组条目保持可见。"""
        self._register(registry, "OpsPage", menu_title_key="plugin.demo.menu.ops")
        self._register(registry, "AdminPage", menu_section="system", menu_title_key="plugin.demo.menu.admin")
        catalog = registry.get_frontend_components_for_menu()
        assert [item["component_name"] for item in catalog] == ["OpsPage"]
        issues = registry.get_menu_policy_issues()["demo"]
        assert any("分散在多个分组" in message for message in issues)

    def test_non_menu_component_not_validated(self, registry: PluginRegistry) -> None:
        """未声明菜单标题的组件（如路由子页）不参与菜单策略校验。"""
        registry.register_frontend_component(
            "demo", "SubPage", "page", "SubPage.vue",
            route_path="/plugins/demo/sub", title="子页", icon="mdi-file",
        )
        components = registry._frontend_components["demo"]
        assert components[0]["menu_policy_violations"] == []
        assert registry.get_menu_policy_issues() == {}

    def test_violating_component_not_returned_even_when_enabled(self, registry: PluginRegistry) -> None:
        """启用插件集合包含该插件时，违规条目依旧被目录排除。"""
        self._register(registry, "BadPage", menu_section="")
        registry._enabled_plugins_cache = {"demo"}
        try:
            assert registry.get_frontend_components_for_menu() == []
        finally:
            registry.invalidate_enabled_plugins_cache()

    def test_subpage_menu_active_route_preserved_without_menu_violation(self, registry: PluginRegistry) -> None:
        """子页声明 menu_active_route 时不触发菜单策略违规并可透传给前端序列化器。"""
        from src.apps.plugin.serializers import PluginFrontendComponentSerializer

        registry.register_frontend_component(
            "demo",
            "DetailPage",
            "page",
            "DetailPage.vue",
            route_path="/plugins/demo/items/:id",
            menu_active_route="/plugins/demo/home",
            title="详情",
            icon="mdi-file",
        )
        component = registry._frontend_components["demo"][0]
        assert component["menu_policy_violations"] == []
        assert component["menu_active_route"] == "/plugins/demo/home"
        assert registry.get_menu_policy_issues() == {}
        serialized = PluginFrontendComponentSerializer(component).data
        assert serialized["menu_active_route"] == "/plugins/demo/home"
