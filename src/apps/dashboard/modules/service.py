from typing import Callable

from django.db import transaction
from django.utils import timezone

from src.apps.dashboard.models import DashboardConfig
from src.apps.dashboard.modules.constants import MAX_DASHBOARD_CONFIGS
from src.apps.dashboard.modules.registry import get_dashboard_registry
from src.apps.dashboard.modules.validation import (
    DashboardValidationError,
    sanitize_layout,
)
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.requestUtils import get_user_id_from_request


def _request_user(request):
    user = get_user_by_id(get_user_id_from_request(request))
    if user is False:
        return None
    return user


def _permission_lookup(user: object | None) -> Callable[[str | None], bool]:
    """为单次仪表盘请求缓存权限判断，避免按模块重复查询相同权限。"""
    permission_cache: dict[str, bool] = {}

    def _allowed(permission: str | None) -> bool:
        """判断当前用户是否拥有指定权限。"""
        if not permission:
            return True
        if not user:
            return False
        if "__all__" not in permission_cache:
            permission_cache["__all__"] = authz.check_user_permission(user, "all")
        if permission_cache["__all__"]:
            return True
        key = str(permission)
        if key not in permission_cache:
            permission_cache[key] = authz.check_user_permission(user, key)
        return permission_cache[key]

    return _allowed


def _available_definitions(request):
    user = _request_user(request)
    has_permission = _permission_lookup(user)
    registry = get_dashboard_registry()
    _sync_plugin_dashboard_modules(registry)
    modules = [
        item
        for item in registry.list_modules()
        if has_permission(item.get("requiredPermission"))
    ]
    source_keys = {item.get("dataSourceKey") for item in modules if item.get("dataSourceKey")}
    data_sources = [
        item
        for item in registry.list_data_sources()
        if item.get("sourceKey") in source_keys and has_permission(item.get("permission"))
    ]
    return modules, data_sources


def _sync_plugin_dashboard_modules(registry):
    try:
        from src.apps.plugin.core.manager import plugin_manager
    except Exception:
        return
    for item in plugin_manager.registry.get_dashboard_modules():
        module_type = item.get("moduleType")
        if registry.get_module(module_type):
            continue
        try:
            registry.register_module({
                "moduleType": module_type,
                "source": "plugin",
                "presentation": {
                    "title": item.get("title") or item.get("component_name") or module_type,
                    "icon": item.get("icon") or "mdi-view-dashboard-outline",
                    "color": item.get("color") or "primary",
                    "category": item.get("category") or "plugin",
                    "defaultDisplayMode": (item.get("displayModes") or [{}])[0].get("mode") or "card",
                },
                "layoutConstraints": item.get("layoutConstraints") or {},
                "displayModes": item.get("displayModes") or [],
                "requiredPermission": item.get("required_permission") or "",
                "component": "plugin",
                "pluginId": item.get("plugin_id") or "",
                "entryFile": item.get("entry_file") or "",
                "props": item.get("props") or {},
            })
        except Exception:
            continue


def _default_module_item(definition, index, spec):
    presentation = definition.get("presentation") or {}
    constraints = definition.get("layoutConstraints") or {}
    display_mode = spec.get("displayMode") or presentation.get("defaultDisplayMode")
    return {
        "id": f"{definition['moduleType']}.{index}",
        "moduleType": definition["moduleType"],
        "x": spec["x"],
        "y": spec["y"],
        "w": min(constraints.get("maxW", spec["w"]), max(constraints.get("minW", spec["w"]), spec["w"])),
        "h": min(constraints.get("maxH", spec["h"]), max(constraints.get("minH", spec["h"]), spec["h"])),
        "displayMode": display_mode,
        "displayConfig": {
            "color": presentation.get("color") or "primary",
            "icon": presentation.get("icon") or "mdi-view-dashboard-outline",
            "density": presentation.get("density") or "comfortable",
        },
        "dataConfig": {},
        "hidden": False,
    }


def _default_layout_from_definitions(
    modules: list[dict[str, object]],
    data_sources: list[dict[str, object]],
) -> dict[str, object]:
    """根据用户可见模块定义构建紧凑、层次分明的默认仪表盘布局。"""
    placed = []
    row_pairs = [
        (
            {"moduleType": "builtin.node_overview", "w": 6, "h": 4, "displayMode": "card"},
            {"moduleType": "builtin.quick_stats", "w": 6, "h": 4, "displayMode": "metric"},
        ),
        (
            {"moduleType": "builtin.statistics", "w": 8, "h": 5, "displayMode": "chart"},
            {"moduleType": "builtin.arch_distribution", "w": 4, "h": 5, "displayMode": "chart"},
        ),
        (
            {"moduleType": "builtin.node_list", "w": 7, "h": 5, "displayMode": "table"},
            {"moduleType": "builtin.recent_tasks", "w": 5, "h": 5, "displayMode": "list"},
        ),
        (
            {"moduleType": "builtin.recent_events", "w": 6, "h": 4, "displayMode": "list"},
            {"moduleType": "builtin.messages", "w": 6, "h": 4, "displayMode": "list"},
        ),
        (
            {"moduleType": "builtin.quick_shortcuts", "w": 6, "h": 4, "displayMode": "custom"},
            {"moduleType": "builtin.cluster_distribution", "w": 6, "h": 4, "displayMode": "custom"},
        ),
    ]
    by_type = {item["moduleType"]: item for item in modules}
    all_present = all(
        spec["moduleType"] in by_type
        for pair in row_pairs
        for spec in pair
    )
    index = 1
    if all_present:
        current_y = 0
        for left_spec, right_spec in row_pairs:
            row_h = max(left_spec["h"], right_spec["h"])
            left_item = _default_module_item(
                by_type[left_spec["moduleType"]],
                index,
                {**left_spec, "x": 0, "y": current_y, "h": row_h},
            )
            index += 1
            right_item = _default_module_item(
                by_type[right_spec["moduleType"]],
                index,
                {**right_spec, "x": left_item["w"], "y": current_y, "h": row_h},
            )
            index += 1
            placed.extend([left_item, right_item])
            current_y += row_h
    else:
        column_heights = [0, 0]
        for pair in row_pairs:
            for spec in pair:
                definition = by_type.get(spec["moduleType"])
                if not definition:
                    continue
                col_idx = 0 if column_heights[0] <= column_heights[1] else 1
                item_spec = {
                    **spec,
                    "w": 6,
                    "x": col_idx * 6,
                    "y": column_heights[col_idx],
                }
                item = _default_module_item(definition, index, item_spec)
                index += 1
                column_heights[col_idx] += int(item["h"])
                placed.append(item)
    return sanitize_layout({"modules": placed}, modules, data_sources)


def _default_layout(request):
    modules, data_sources = _available_definitions(request)
    return _default_layout_from_definitions(modules, data_sources)


def _serialize_config(config):
    return {
        "id": config.id,
        "name": config.name,
        "layout": config.layout or {},
        "isActive": config.is_active,
        "sortOrder": config.sort_order,
        "createdAt": config.created_at,
        "updatedAt": config.updated_at,
    }


def ensure_default_config(request):
    user = _request_user(request)
    if not user:
        raise DashboardValidationError("用户不存在")
    current = DashboardConfig.objects.filter(user=user).order_by("sort_order", "created_at")
    if current.exists():
        active = current.filter(is_active=True).first()
        if active:
            return active
        first = current.first()
        first.is_active = True
        first.save(update_fields=["is_active", "updated_at"])
        return first
    return DashboardConfig.objects.create(
        user=user,
        name="默认仪表盘",
        layout=_default_layout(request),
        is_active=True,
        sort_order=0,
    )


def get_dashboard_payload(request):
    active = ensure_default_config(request)
    modules, data_sources = _available_definitions(request)
    configs = DashboardConfig.objects.filter(user=active.user).order_by("sort_order", "created_at", "id")
    return {
        "configs": [_serialize_config(item) for item in configs],
        "activeConfig": _serialize_config(active),
        "defaultLayout": _default_layout_from_definitions(modules, data_sources),
        "modules": modules,
        "dataSources": data_sources,
        "maxConfigs": MAX_DASHBOARD_CONFIGS,
    }


@transaction.atomic
def create_config(request, name=None):
    user = _request_user(request)
    if not user:
        raise DashboardValidationError("用户不存在")
    if DashboardConfig.objects.filter(user=user).count() >= MAX_DASHBOARD_CONFIGS:
        raise DashboardValidationError("每个用户最多只能保存 3 套仪表盘")
    name = str(name or "").strip() or f"仪表盘 {DashboardConfig.objects.filter(user=user).count() + 1}"
    if DashboardConfig.objects.filter(user=user, name=name).exists():
        raise DashboardValidationError("仪表盘名称已存在")
    sort_order = DashboardConfig.objects.filter(user=user).count()
    config = DashboardConfig.objects.create(
        user=user,
        name=name,
        layout=_default_layout(request),
        is_active=False,
        sort_order=sort_order,
    )
    return config


@transaction.atomic
def activate_config(request, config_id):
    user = _request_user(request)
    config = DashboardConfig.objects.filter(id=config_id, user=user).first()
    if not config:
        raise DashboardValidationError("仪表盘不存在")
    DashboardConfig.objects.filter(user=user, is_active=True).update(is_active=False, updated_at=timezone.now())
    config.is_active = True
    config.save(update_fields=["is_active", "updated_at"])
    return config


@transaction.atomic
def update_config(request, config_id, payload):
    user = _request_user(request)
    config = DashboardConfig.objects.filter(id=config_id, user=user).first()
    if not config:
        raise DashboardValidationError("仪表盘不存在")
    payload = payload if isinstance(payload, dict) else {}
    if "name" in payload:
        name = str(payload.get("name") or "").strip()
        if not name:
            raise DashboardValidationError("仪表盘名称不能为空")
        if DashboardConfig.objects.filter(user=user, name=name).exclude(id=config.id).exists():
            raise DashboardValidationError("仪表盘名称已存在")
        config.name = name
    if "layout" in payload:
        modules, data_sources = _available_definitions(request)
        config.layout = sanitize_layout(payload.get("layout"), modules, data_sources, allow_missing=False, strict=True)
    config.save()
    return config


@transaction.atomic
def delete_config(request, config_id):
    user = _request_user(request)
    config = DashboardConfig.objects.filter(id=config_id, user=user).first()
    if not config:
        raise DashboardValidationError("仪表盘不存在")
    if DashboardConfig.objects.filter(user=user).count() <= 1:
        raise DashboardValidationError("至少需要保留一套仪表盘")
    was_active = config.is_active
    config.delete()
    if was_active:
        next_config = DashboardConfig.objects.filter(user=user).order_by("sort_order", "created_at").first()
        if next_config:
            next_config.is_active = True
            next_config.save(update_fields=["is_active", "updated_at"])


def get_config_data(request, config_id=None):
    config = None
    user = _request_user(request)
    if config_id is not None:
        config = DashboardConfig.objects.filter(id=config_id, user=user).first()
        if config is None:
            raise DashboardValidationError("仪表盘不存在")
    else:
        config = ensure_default_config(request)
    registry = get_dashboard_registry()
    modules, data_sources = _available_definitions(request)
    modules_by_type = {item["moduleType"]: item for item in modules}
    payload = {}
    for item in (config.layout or {}).get("modules", []):
        if item.get("hidden"):
            continue
        definition = modules_by_type.get(item.get("moduleType"))
        if not definition:
            payload[item.get("id")] = {"unavailable": True, "items": [], "summary": {}}
            continue
        source_key = definition.get("dataSourceKey")
        if not source_key:
            payload[item.get("id")] = {"items": [], "summary": {}}
            continue
        try:
            payload[item.get("id")] = registry.read_source(source_key, request, item.get("dataConfig") or {})
        except Exception as exc:
            payload[item.get("id")] = {
                "error": str(exc),
                "items": [],
                "summary": {},
            }
    return {
        "configId": config.id,
        "modules": payload,
    }
