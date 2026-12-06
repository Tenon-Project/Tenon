"""
仪表盘模块注册 Hook

其他模块可以通过调用 register_dashboard_source 和 register_dashboard_module 来注册仪表盘组件。

使用示例：

    # 方式1：使用通用显示组件（自动渲染）
    from src.apps.dashboard.hooks import register_dashboard_components

    register_dashboard_components(
        source_key="my_app.my_data",
        title="我的数据",
        icon="mdi-chart-line",
        color="primary",
        fields=[...],
        provider=my_data_provider,
    )

    # 方式2：注册自定义 Vue 组件
    from src.apps.dashboard.hooks import register_custom_dashboard_module

    register_custom_dashboard_module(
        module_type="my_app.custom_chart",
        title="自定义图表",
        icon="mdi-chart-line",
        color="primary",
        category="my_app",
        component_path="my_app/CustomChart",  # 对应 Vue 组件路径
        provider=my_data_provider,
        source_key="my_app.my_data",
    )
"""
from typing import Callable

from src.apps.dashboard.modules.registry import get_dashboard_registry


def register_dashboard_source(definition: dict, provider: Callable | None = None):
    """
    注册仪表盘数据源

    Args:
        definition: 数据源定义字典，必须包含 sourceKey、title、fields
        provider: 数据提供函数，签名: (request, config, source) -> dict
    """
    registry = get_dashboard_registry()
    try:
        registry.register_data_source(definition, provider)
    except Exception as e:
        from src.util.logger import Log
        Log.warning(f"注册仪表盘数据源失败: {e}")


def register_dashboard_module(definition: dict):
    """
    注册仪表盘模块

    Args:
        definition: 模块定义字典，必须包含 moduleType、title、dataSourceKey
    """
    registry = get_dashboard_registry()
    try:
        registry.register_module(definition)
    except Exception as e:
        from src.util.logger import Log
        Log.warning(f"注册仪表盘模块失败: {e}")


def register_dashboard_components(
    source_key: str,
    title: str,
    icon: str,
    color: str,
    fields: list,
    provider: Callable,
    module_type: str = None,
    category: str = "custom",
    display_modes: list = None,
    layout_constraints: dict = None,
    permission: str = "",
    default_limit: int = 6,
    **extra
):
    """
    便捷函数：同时注册数据源和模块（使用通用显示组件）

    Args:
        source_key: 数据源唯一标识，如 "my_app.my_data"
        title: 显示标题
        icon: MDI 图标
        color: 主题颜色
        fields: 字段定义列表
        provider: 数据提供函数
        module_type: 模块类型，默认为 source_key 加 "builtin." 前缀
        category: 分类
        display_modes: 显示模式列表
        layout_constraints: 布局约束
        permission: 所需权限
        default_limit: 默认数据限制
    """
    if module_type is None:
        module_type = f"builtin.{source_key.split('.')[-1]}"

    if display_modes is None:
        display_modes = [
            {"mode": "card", "label": "卡片", "icon": "mdi-card-text-outline"},
            {"mode": "metric", "label": "指标组", "icon": "mdi-view-grid-outline"},
            {"mode": "list", "label": "列表", "icon": "mdi-format-list-bulleted"},
        ]

    if layout_constraints is None:
        layout_constraints = {
            "minW": 4, "minH": 3,
            "maxW": 12, "maxH": 10,
            "defaultW": 6, "defaultH": 4,
        }

    register_dashboard_source({
        "sourceKey": source_key,
        "title": title,
        "icon": icon,
        "color": color,
        "fields": fields,
        "defaultLimit": default_limit,
        "permission": permission,
        **extra,
    }, provider)

    register_dashboard_module({
        "moduleType": module_type,
        "source": "builtin",
        "dataSourceKey": source_key,
        "presentation": {
            "title": title,
            "icon": icon,
            "color": color,
            "category": category,
        },
        "displayModes": display_modes,
        "layoutConstraints": layout_constraints,
        "requiredPermission": permission,
    })


def register_custom_dashboard_module(
    module_type: str,
    title: str,
    icon: str,
    color: str,
    category: str,
    component_path: str,
    provider: Callable = None,
    source_key: str = None,
    fields: list = None,
    permission: str = "",
    layout_constraints: dict = None,
    props: dict = None,
    **extra
):
    """
    注册自定义 Vue 组件的仪表盘模块

    Args:
        module_type: 模块类型唯一标识
        title: 显示标题
        icon: MDI 图标
        color: 主题颜色
        category: 分类
        component_path: Vue 组件路径，相对于 src/components/dashboard/modules/
        provider: 数据提供函数（可选）
        source_key: 数据源 key（如果需要数据源）
        fields: 字段定义列表（如果需要数据源）
        permission: 所需权限
        layout_constraints: 布局约束
        props: 传递给组件的额外属性
    """
    if layout_constraints is None:
        layout_constraints = {
            "minW": 4, "minH": 3,
            "maxW": 12, "maxH": 10,
            "defaultW": 6, "defaultH": 4,
        }

    display_modes = extra.pop("display_modes", None) or extra.pop("displayModes", None)
    if display_modes is None:
        display_modes = [
            {"mode": "custom", "label": "自定义", "icon": "mdi-view-dashboard-edit"},
        ]

    default_fields = extra.pop("default_fields", None) or extra.pop("defaultFields", None)
    default_limit = extra.pop("default_limit", None) or extra.pop("defaultLimit", None)

    if provider and source_key and fields:
        source_definition = {
            "sourceKey": source_key,
            "title": title,
            "icon": icon,
            "color": color,
            "fields": fields,
            "permission": permission,
            **extra,
        }
        if default_fields is not None:
            source_definition["defaultFields"] = default_fields
        if default_limit is not None:
            source_definition["defaultLimit"] = default_limit
        source_definition["displayModes"] = display_modes
        register_dashboard_source(source_definition, provider)

    module_def = {
        "moduleType": module_type,
        "source": "builtin",
        "component": "custom",  # 标记为自定义组件
        "entryFile": component_path,  # 组件路径
        "presentation": {
            "title": title,
            "icon": icon,
            "color": color,
            "category": category,
        },
        "displayModes": display_modes,
        "layoutConstraints": layout_constraints,
        "requiredPermission": permission,
    }

    if source_key:
        module_def["dataSourceKey"] = source_key

    if props:
        module_def["props"] = props

    register_dashboard_module(module_def)
