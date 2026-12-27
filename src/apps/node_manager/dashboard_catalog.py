"""节点仪表盘数据源与组件目录注册：最近节点事件与 CPU 架构分布。"""
from src.apps.dashboard.hooks import (
    register_dashboard_module,
    register_dashboard_source,
)
from src.apps.node_manager.dashboard import node_arch_distribution_provider, node_recent_events_provider


def register_node_insights() -> None:
    """注册最近节点事件与架构分布的数据源和仪表盘组件。"""
    register_dashboard_source({
        'sourceKey': 'dashboard.recent_events',
        'title': '最近节点事件',
        'icon': 'mdi-bell-alert-outline',
        'color': 'warning',
        'fields': [
            {'key': 'node_name', 'label': '节点', 'icon': 'mdi-server', 'color': 'primary', 'valueType': 'text'},
            {'key': 'type', 'label': '类型', 'icon': 'mdi-tag-outline', 'color': 'info', 'valueType': 'text'},
            {'key': 'level', 'label': '级别', 'icon': 'mdi-alert-outline', 'color': 'warning', 'valueType': 'status'},
            {'key': 'time', 'label': '时间', 'icon': 'mdi-clock-outline', 'color': 'info', 'valueType': 'datetime'},
        ],
        'defaultFields': ['node_name', 'type', 'level', 'time'],
        'displayModes': [
            {'mode': 'list', 'label': '列表', 'icon': 'mdi-format-list-bulleted'},
            {'mode': 'table', 'label': '表格', 'icon': 'mdi-table'},
        ],
        'defaultLimit': 8,
    }, node_recent_events_provider)
    register_dashboard_module({
        'moduleType': 'builtin.recent_events',
        'source': 'builtin',
        'component': 'metadata',
        'dataSourceKey': 'dashboard.recent_events',
        'presentation': {'title': '最近节点事件', 'icon': 'mdi-bell-alert-outline', 'color': 'warning', 'category': 'node', 'defaultDisplayMode': 'table'},
        'displayModes': [
            {'mode': 'table', 'label': '表格', 'icon': 'mdi-table'},
            {'mode': 'list', 'label': '列表', 'icon': 'mdi-format-list-bulleted'},
            {'mode': 'compact', 'label': '简略', 'icon': 'mdi-view-compact-outline'},
        ],
        'layoutConstraints': {'minW': 4, 'minH': 3, 'maxW': 12, 'maxH': 8, 'defaultW': 4, 'defaultH': 4},
    })
    register_dashboard_source({
        'sourceKey': 'dashboard.arch_distribution',
        'title': '架构分布', 'icon': 'mdi-chip', 'color': 'secondary',
        'fields': [
            {'key': 'name', 'label': '架构', 'icon': 'mdi-chip', 'color': 'secondary', 'valueType': 'text'},
            {'key': 'count', 'label': '节点数', 'icon': 'mdi-server', 'color': 'primary', 'valueType': 'number', 'sortable': True},
        ],
        'defaultFields': ['name', 'count'], 'defaultLimit': 10,
        'displayModes': [
            {'mode': 'chart', 'label': '分布图', 'icon': 'mdi-chart-donut'},
            {'mode': 'list', 'label': '列表', 'icon': 'mdi-format-list-bulleted'},
        ],
    }, node_arch_distribution_provider)
    register_dashboard_module({
        'moduleType': 'builtin.arch_distribution', 'source': 'builtin',
        'component': 'custom', 'entryFile': 'system/DistributionChart',
        'dataSourceKey': 'dashboard.arch_distribution',
        'presentation': {'title': '架构分布', 'icon': 'mdi-chip', 'color': 'secondary', 'category': 'node'},
        'displayModes': [{'mode': 'custom', 'label': '饼图', 'icon': 'mdi-chart-donut'}],
        'layoutConstraints': {'minW': 4, 'minH': 4, 'maxW': 12, 'maxH': 8, 'defaultW': 5, 'defaultH': 5},
    })
