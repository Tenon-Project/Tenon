"""插件前端菜单声明的分组策略与校验规则。

侧边栏分组由宿主统一规划（总览 / 训练中心 / 运维中心 / 系统管理 / 更多），
插件只允许把菜单入口声明到白名单分组，且同一插件的全部菜单入口必须聚合
在同一分组，避免侧边栏出现重复入口或页面落入兜底分组。
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, List

# 宿主侧边栏分组白名单：与 web_develop/src/components/header/sidebar.vue 的
# sectionMeta 保持一致，新增分组时须两侧同步。
MENU_SECTION_WHITELIST = frozenset({"main", "training", "operations", "system", "other"})


def validate_menu_component(
    plugin_id: str,
    component: Mapping[str, Any],
    valid_sections: Sequence[str],
) -> List[str]:
    """校验单个插件菜单组件的声明，返回违规信息列表（空列表表示合法）。

    - menu_section 必须显式声明且在宿主白名单内；
    - menu_title_key 必填，禁止只声明硬编码标题导致语言切换失效；
    - 声明 menu_parent 时必须同时声明 menu_parent_title_key；
    - 同一插件的菜单入口不得分散在多个分组。

    Args:
        plugin_id (str): 插件 ID，用于生成可定位的违规信息
        component (Mapping[str, Any]): 组件声明字典，须包含 menu_* 元数据字段
        valid_sections (Sequence[str]): 该插件此前已通过校验的菜单分组集合，作为跨分组一致性基线

    Returns:
        违规信息列表，每条为可直接展示给插件开发者的中文说明
    """
    section = str(component.get("menu_section") or "").strip()
    title_key = str(component.get("menu_title_key") or "").strip()
    parent = str(component.get("menu_parent") or "").strip()
    parent_title_key = str(component.get("menu_parent_title_key") or "").strip()
    display_name = str(component.get("menu_title") or component.get("component_name") or "").strip()
    violations: List[str] = []
    if not section:
        violations.append(
            f"菜单「{display_name}」未声明 menu_section，必须显式指定宿主分组"
            f"（允许值: {', '.join(sorted(MENU_SECTION_WHITELIST))}）"
        )
    elif section not in MENU_SECTION_WHITELIST:
        violations.append(
            f"菜单「{display_name}」声明了未知分组 menu_section={section}，"
            f"允许值: {', '.join(sorted(MENU_SECTION_WHITELIST))}"
        )
    if not title_key:
        violations.append(
            f"菜单「{display_name}」未声明 menu_title_key，菜单标题必须提供 i18n key"
        )
    if parent and not parent_title_key:
        violations.append(
            f"菜单「{display_name}」声明了 menu_parent={parent} 但未声明 "
            "menu_parent_title_key，父级标题必须提供 i18n key"
        )
    if not violations and valid_sections and section not in set(valid_sections):
        violations.append(
            f"插件 {plugin_id} 的菜单入口分散在多个分组"
            f"（{', '.join(sorted(set(valid_sections)))} 与 {section}），"
            "同一插件的菜单必须聚合在同一分组"
        )
    return violations


__all__ = [
    "MENU_SECTION_WHITELIST",
    "validate_menu_component",
]
