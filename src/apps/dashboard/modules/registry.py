from copy import deepcopy
import threading
from typing import Callable

from src.apps.dashboard.modules.validation import (
    DashboardValidationError,
    normalize_icon,
    normalize_color,
    normalize_display_modes,
    normalize_field_metadata,
    normalize_filter_options,
    normalize_layout_constraints,
)


class DashboardModuleRegistry:
    def __init__(self):
        self._modules: dict[str, dict] = {}
        self._data_sources: dict[str, dict] = {}
        self._lock = threading.RLock()

    def clear(self):
        with self._lock:
            self._modules.clear()
            self._data_sources.clear()

    def register_data_source(self, definition: dict, provider: Callable | None = None):
        with self._lock:
            if not isinstance(definition, dict):
                raise DashboardValidationError("数据源定义必须是对象")
            source_key = str(definition.get("sourceKey") or "").strip()
            if not source_key:
                raise DashboardValidationError("数据源 sourceKey 不能为空")
            if source_key in self._data_sources:
                raise DashboardValidationError(f"数据源已存在: {source_key}")
            fields = normalize_field_metadata(definition.get("fields") or [])
            field_keys = {item["key"] for item in fields}
            default_fields = [
                str(key)
                for key in definition.get("defaultFields", [])
                if str(key) in field_keys
            ] or [item["key"] for item in fields[:4]]
            sort_options = []
            for item in definition.get("sortOptions") or []:
                if not isinstance(item, dict):
                    continue
                key = str(item.get("key") or "").strip()
                if key and key in field_keys:
                    sort_options.append({
                        "key": key,
                        "label": str(item.get("label") or key).strip(),
                        "direction": str(item.get("direction") or "desc").strip(),
                    })
            self._data_sources[source_key] = {
                "sourceKey": source_key,
                "title": str(definition.get("title") or source_key).strip(),
                "icon": normalize_icon(definition.get("icon"), "mdi-database-outline"),
                "color": normalize_color(definition.get("color"), "primary"),
                "permission": definition.get("permission") or "",
                "fields": fields,
                "defaultFields": default_fields,
                "filters": normalize_filter_options(definition.get("filters") or []),
                "sortOptions": sort_options,
                "defaultSort": str(definition.get("defaultSort") or "").strip(),
                "defaultLimit": int(definition.get("defaultLimit") or 6),
                "displayModes": normalize_display_modes(definition.get("displayModes") or [{"mode": "table", "label": "表格", "icon": "mdi-table"}]),
                "provider": provider,
            }

    def register_module(self, definition: dict):
        with self._lock:
            if not isinstance(definition, dict):
                raise DashboardValidationError("模块定义必须是对象")
            module_type = str(definition.get("moduleType") or "").strip()
            if not module_type:
                raise DashboardValidationError("模块 moduleType 不能为空")
            if module_type in self._modules:
                raise DashboardValidationError(f"模块类型已存在: {module_type}")
            presentation = definition.get("presentation") if isinstance(definition.get("presentation"), dict) else {}
            display_modes = normalize_display_modes(definition.get("displayModes") or presentation.get("displayModes") or [])
            default_mode = str(presentation.get("defaultDisplayMode") or display_modes[0]["mode"]).strip()
            if default_mode not in {item["mode"] for item in display_modes}:
                default_mode = display_modes[0]["mode"]
            color = normalize_color(presentation.get("color") or definition.get("color"), "primary")
            data_source_key = str(definition.get("dataSourceKey") or "").strip()
            if data_source_key and data_source_key not in self._data_sources:
                raise DashboardValidationError(f"模块引用的数据源不存在: {data_source_key}")
            self._modules[module_type] = {
                "moduleType": module_type,
                "source": str(definition.get("source") or "builtin").strip(),
                "presentation": {
                    "title": str(presentation.get("title") or definition.get("title") or module_type).strip(),
                    "description": str(presentation.get("description") or definition.get("description") or "").strip(),
                    "icon": normalize_icon(presentation.get("icon") or definition.get("icon"), "mdi-view-dashboard-outline"),
                    "color": color,
                    "category": str(presentation.get("category") or definition.get("category") or "system").strip(),
                    "defaultDisplayMode": default_mode,
                    "density": str(presentation.get("density") or "comfortable").strip(),
                    "emptyState": presentation.get("emptyState") if isinstance(presentation.get("emptyState"), dict) else {},
                },
                "layoutConstraints": normalize_layout_constraints(definition.get("layoutConstraints") or definition),
                "displayModes": display_modes,
                "dataSourceKey": data_source_key,
                "requiredPermission": definition.get("requiredPermission") or "",
                "component": definition.get("component") or "",
                "pluginId": definition.get("pluginId") or "",
                "entryFile": definition.get("entryFile") or "",
                "props": definition.get("props") if isinstance(definition.get("props"), dict) else {},
            }

    def list_modules(self):
        with self._lock:
            return [deepcopy(item) for item in self._modules.values()]

    def list_data_sources(self):
        with self._lock:
            result = []
            for item in self._data_sources.values():
                public = deepcopy(item)
                public.pop("provider", None)
                result.append(public)
            return result

    def get_module(self, module_type):
        with self._lock:
            item = self._modules.get(module_type)
            return deepcopy(item) if item else None

    def get_data_source(self, source_key):
        with self._lock:
            source = self._data_sources.get(source_key)
            return deepcopy(source) if source else None

    def read_source(self, source_key, request, data_config=None):
        with self._lock:
            source = deepcopy(self._data_sources.get(source_key))
        if not source:
            return {"items": [], "summary": {}, "unavailable": True}
        provider = source.pop("provider", None)
        if not callable(provider):
            return {"items": [], "summary": {}}
        return provider(request, data_config or {}, source)


_registry = DashboardModuleRegistry()
_builtins_registered = False
_registry_init_lock = threading.RLock()


def get_dashboard_registry():
    initialize_dashboard_registry()
    return _registry


def initialize_dashboard_registry():
    register_builtin_dashboard_modules()


def reset_dashboard_registry_for_tests():
    global _builtins_registered
    with _registry_init_lock:
        _registry.clear()
        _builtins_registered = False


def _source(source_key, title, icon, color, fields, provider, **extra):
    _registry.register_data_source({
        "sourceKey": source_key,
        "title": title,
        "icon": icon,
        "color": color,
        "fields": fields,
        **extra,
    }, provider)


def _module(module_type, title, icon, color, category, data_source_key, display_modes, constraints):
    _registry.register_module({
        "moduleType": module_type,
        "source": "builtin",
        "dataSourceKey": data_source_key,
        "presentation": {
            "title": title,
            "icon": icon,
            "color": color,
            "category": category,
            "defaultDisplayMode": display_modes[0]["mode"],
        },
        "displayModes": display_modes,
        "layoutConstraints": constraints,
        "component": "metadata",
    })


def register_builtin_dashboard_modules():
    global _builtins_registered
    with _registry_init_lock:
        if _builtins_registered:
            return
        from src.apps.dashboard.modules import sources

        # 节点类数据源由 node_manager 模块注册，dashboard 只保留平台级通用源。
        _source(
            "dashboard.statistics",
            "平台趋势",
            "mdi-chart-line",
            "info",
            [
                {"key": "API_Speed", "label": "接口请求量", "icon": "mdi-speedometer", "color": "primary", "valueType": "series"},
                {"key": "alarm_trend", "label": "告警趋势", "icon": "mdi-chart-timeline-variant", "color": "warning", "valueType": "series"},
            ],
            sources.statistics,
            defaultFields=["API_Speed", "alarm_trend"],
            displayModes=[{"mode": "chart", "label": "折线图", "icon": "mdi-chart-line"}, {"mode": "detail", "label": "详细", "icon": "mdi-text-box-outline"}],
        )
        _source(
            "dashboard.tasks",
            "最近任务",
            "mdi-clipboard-list-outline",
            "primary",
            [
                {"key": "source_label", "label": "来源", "icon": "mdi-source-branch", "color": "primary", "valueType": "text", "width": "narrow"},
                {"key": "name", "label": "任务", "icon": "mdi-format-title", "color": "primary", "valueType": "text", "width": "wide"},
                {"key": "status_label", "label": "状态", "icon": "mdi-progress-check", "color": "info", "valueType": "status", "width": "narrow"},
                {"key": "created_at", "label": "创建时间", "icon": "mdi-clock-outline", "color": "info", "valueType": "datetime", "width": "normal"},
                {"key": "target", "label": "目标", "icon": "mdi-target", "color": "secondary", "valueType": "text", "width": "normal"},
                {"key": "progress", "label": "进度", "icon": "mdi-progress-clock", "color": "success", "valueType": "text", "width": "normal"},
                {"key": "actor", "label": "发起人", "icon": "mdi-account-outline", "color": "secondary", "valueType": "text", "width": "narrow"},
            ],
            sources.tasks,
            defaultFields=["source_label", "name", "status_label", "created_at"],
            displayModes=[{"mode": "list", "label": "列表", "icon": "mdi-format-list-bulleted"}, {"mode": "table", "label": "表格", "icon": "mdi-table"}],
            defaultLimit=10,
        )
        _source(
            "dashboard.audit_heatmap",
            "审计热力图",
            "mdi-grid",
            "secondary",
            [{"key": "matrix", "label": "操作热力", "icon": "mdi-grid", "color": "secondary", "valueType": "matrix"}],
            sources.audit_heatmap,
            defaultFields=["matrix"],
            displayModes=[{"mode": "chart", "label": "热力图", "icon": "mdi-grid"}, {"mode": "detail", "label": "详细", "icon": "mdi-text-box-outline"}],
        )
        _source(
            "dashboard.cluster_distribution",
            "集群分布",
            "mdi-sitemap-outline",
            "primary",
            [
                {"key": "name", "label": "集群", "icon": "mdi-sitemap-outline", "color": "primary", "valueType": "text"},
                {"key": "count", "label": "节点数", "icon": "mdi-server", "color": "success", "valueType": "number", "sortable": True},
            ],
            sources.cluster_distribution,
            defaultFields=["name", "count"],
            displayModes=[{"mode": "chart", "label": "分布图", "icon": "mdi-chart-donut"}, {"mode": "list", "label": "列表", "icon": "mdi-format-list-bulleted"}],
            defaultLimit=10,
        )
        _source(
            "dashboard.quick_shortcuts",
            "快捷入口",
            "mdi-apps",
            "primary",
            [],
            sources.quick_shortcuts,
            defaultFields=[],
            displayModes=[{"mode": "custom", "label": "网格", "icon": "mdi-view-grid-outline"}],
        )

        common_modes = [
            {"mode": "card", "label": "卡片", "icon": "mdi-card-text-outline"},
            {"mode": "metric", "label": "指标组", "icon": "mdi-view-grid-outline"},
            {"mode": "list", "label": "列表", "icon": "mdi-format-list-bulleted"},
            {"mode": "table", "label": "表格", "icon": "mdi-table"},
            {"mode": "chart", "label": "折线图", "icon": "mdi-chart-line"},
            {"mode": "compact", "label": "简略", "icon": "mdi-view-compact-outline"},
            {"mode": "detail", "label": "详细", "icon": "mdi-text-box-outline"},
        ]
        # builtin.node_overview / builtin.quick_stats / builtin.node_list 已移至 node_manager 模块注册。
        _module("builtin.statistics", "平台趋势", "mdi-chart-line", "info", "system", "dashboard.statistics", [common_modes[4], common_modes[6]], {"minW": 6, "minH": 4, "maxW": 12, "maxH": 8, "defaultW": 6, "defaultH": 5})
        # builtin.messages 已移至 message 模块注册。
        _module("builtin.recent_tasks", "最近任务", "mdi-clipboard-list-outline", "primary", "system", "dashboard.tasks", [common_modes[2], common_modes[3], common_modes[5]], {"minW": 4, "minH": 3, "maxW": 12, "maxH": 8, "defaultW": 6, "defaultH": 4})
        _module("builtin.audit_heatmap", "审计热力图", "mdi-grid", "secondary", "audit", "dashboard.audit_heatmap", [common_modes[4], common_modes[6]], {"minW": 4, "minH": 3, "maxW": 12, "maxH": 8, "defaultW": 6, "defaultH": 4})

        for module in (
            {
                "moduleType": "builtin.quick_shortcuts",
                "source": "builtin",
                "component": "custom",
                "entryFile": "system/QuickShortcuts",
                "dataSourceKey": "dashboard.quick_shortcuts",
                "presentation": {
                    "title": "快捷入口",
                    "icon": "mdi-apps",
                    "color": "primary",
                    "category": "system",
                },
                "displayModes": [{"mode": "custom", "label": "网格", "icon": "mdi-view-grid-outline"}],
                "layoutConstraints": {"minW": 4, "minH": 3, "maxW": 12, "maxH": 6, "defaultW": 6, "defaultH": 4},
            },
            {
                "moduleType": "builtin.cluster_distribution",
                "source": "builtin",
                "component": "custom",
                "entryFile": "system/DistributionChart",
                "dataSourceKey": "dashboard.cluster_distribution",
                "presentation": {
                    "title": "集群分布",
                    "icon": "mdi-sitemap-outline",
                    "color": "primary",
                    "category": "node",
                },
                "displayModes": [{"mode": "custom", "label": "饼图", "icon": "mdi-chart-donut"}],
                "layoutConstraints": {"minW": 4, "minH": 4, "maxW": 12, "maxH": 8, "defaultW": 5, "defaultH": 5},
            },
        ):
            _registry.register_module(module)

        _builtins_registered = True
