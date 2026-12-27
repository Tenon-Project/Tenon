import re
from copy import deepcopy

from src.apps.dashboard.modules.constants import (
    ALLOWED_THEME_COLORS,
    ALLOWED_MODULE_ICONS,
    DEFAULT_GRID,
    DISPLAY_DENSITIES,
    DISPLAY_MODES,
    FIELD_ALIGNMENTS,
    FIELD_WIDTHS,
    GRID_COLUMNS,
    GRID_MAX_ROWS,
)


class DashboardValidationError(ValueError):
    """当仪表盘定义、配置或布局不合法时抛出的校验异常。"""

    pass


_MDI_ICON_PATTERN = re.compile(r"^mdi-[a-z0-9]+(?:-[a-z0-9]+)*$")


def _to_int(value, default=0):
    """尽力将输入值转换为整数。

    Args:
        value: 待解析的输入值。
        default: 转换失败时返回的默认整数。

    Returns:
        解析后的整数或 ``default``。
    """
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _strict_int(value, message):
    """严格解析精确整数值，拒绝布尔值与浮点数。

    Args:
        value: 待校验的输入值。
        message: ``DashboardValidationError`` 使用的错误信息。

    Returns:
        解析后的整数值。

    Raises:
        DashboardValidationError: 输入为布尔值或非精确整数表示时抛出。
    """
    if isinstance(value, bool):
        raise DashboardValidationError(message)
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise DashboardValidationError(message)
    if str(value).strip() != str(parsed):
        raise DashboardValidationError(message)
    return parsed


def normalize_color(color, default="primary"):
    """校验并规范化仪表盘主题色名称。

    Args:
        color: 候选主题色字符串。
        default: ``color`` 为空时使用的默认主题色。

    Returns:
        规范化后且位于白名单中的主题色字符串。

    Raises:
        DashboardValidationError: 主题色不在 ``ALLOWED_THEME_COLORS`` 中时抛出。
    """
    color = str(color or default).strip()
    if color not in ALLOWED_THEME_COLORS:
        raise DashboardValidationError(f"不支持的主题色: {color}")
    return color


def normalize_icon(icon, default="mdi-view-dashboard-outline"):
    """校验并规范化 MDI 图标名称。

    Args:
        icon: 候选图标名称。
        default: ``icon`` 为空时使用的默认图标名称。

    Returns:
        规范化后的图标名称字符串。

    Raises:
        DashboardValidationError: 图标既不在白名单中也不符合 MDI 命名规则时抛出。
    """
    icon = str(icon or default).strip()
    if icon not in ALLOWED_MODULE_ICONS and not _MDI_ICON_PATTERN.fullmatch(icon):
        raise DashboardValidationError(f"不支持的图标: {icon}")
    return icon


def normalize_display_modes(display_modes):
    """校验并规范化模块显示模式定义列表。

    Args:
        display_modes: 显示模式字典的可迭代对象。

    Returns:
        非空的规范化显示模式字典列表。

    Raises:
        DashboardValidationError: 任一模式名称不在 ``DISPLAY_MODES`` 中时抛出。
    """
    modes = []
    for item in display_modes or []:
        if not isinstance(item, dict):
            continue
        mode = str(item.get("mode") or "").strip()
        if mode not in DISPLAY_MODES:
            raise DashboardValidationError(f"不支持的显示方式: {mode}")
        modes.append({
            "mode": mode,
            "label": str(item.get("label") or mode).strip(),
            "icon": str(item.get("icon") or "mdi-view-dashboard-outline").strip(),
            "defaultConfig": item.get("defaultConfig") if isinstance(item.get("defaultConfig"), dict) else {},
            "configSchema": item.get("configSchema") if isinstance(item.get("configSchema"), dict) else {},
        })
    if not modes:
        modes = [{"mode": "card", "label": "卡片", "icon": "mdi-card-text-outline", "defaultConfig": {}, "configSchema": {}}]
    return modes


def normalize_layout_constraints(raw):
    """裁剪并规范化模块栅格布局约束边界。

    Args:
        raw: 原始约束映射字典。

    Returns:
        包含 ``minW``、``minH``、``maxW``、``maxH``、``defaultW`` 与 ``defaultH`` 的字典。
    """
    raw = raw if isinstance(raw, dict) else {}
    min_w = max(1, min(GRID_COLUMNS, _to_int(raw.get("minW"), 3)))
    min_h = max(1, min(GRID_MAX_ROWS, _to_int(raw.get("minH"), 2)))
    max_w = max(min_w, min(GRID_COLUMNS, _to_int(raw.get("maxW"), GRID_COLUMNS)))
    max_h = max(min_h, min(GRID_MAX_ROWS, _to_int(raw.get("maxH"), 12)))
    default_w = max(min_w, min(max_w, _to_int(raw.get("defaultW"), min_w)))
    default_h = max(min_h, min(max_h, _to_int(raw.get("defaultH"), min_h)))
    return {
        "minW": min_w,
        "minH": min_h,
        "maxW": max_w,
        "maxH": max_h,
        "defaultW": default_w,
        "defaultH": default_h,
    }


def normalize_field_metadata(fields):
    """校验并去重数据源字段元数据定义。

    Args:
        fields: 原始字段元数据字典的可迭代对象。

    Returns:
        规范化后的字段元数据字典列表。

    Raises:
        DashboardValidationError: 颜色、对齐方式或列宽值非法时抛出。
    """
    normalized = []
    seen = set()
    for item in fields or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not key or key in seen:
            continue
        color = normalize_color(item.get("color"), "primary")
        align = str(item.get("align") or "start").strip()
        if align not in FIELD_ALIGNMENTS:
            raise DashboardValidationError("字段对齐方式不在允许范围内")
        width = str(item.get("width") or "auto").strip()
        if width not in FIELD_WIDTHS:
            raise DashboardValidationError("字段列宽不在允许范围内")
        normalized.append({
            "key": key,
            "label": str(item.get("label") or key).strip(),
            "icon": normalize_icon(item.get("icon"), "mdi-circle-small"),
            "color": color,
            "valueType": str(item.get("valueType") or "text").strip(),
            "unit": str(item.get("unit") or "").strip(),
            "precision": _to_int(item.get("precision"), 0),
            "sortable": bool(item.get("sortable", False)),
            "align": align,
            "width": width,
            "valueMap": item.get("valueMap") if isinstance(item.get("valueMap"), dict) else {},
            "severityMap": item.get("severityMap") if isinstance(item.get("severityMap"), dict) else {},
        })
        seen.add(key)
    return normalized


def normalize_filter_options(filters):
    """规范化仪表盘数据源的过滤选项定义。

    Args:
        filters: 原始过滤定义字典的可迭代对象。

    Returns:
        规范化后的过滤字典列表。
    """
    normalized = []
    for item in filters or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        normalized.append({
            "key": key,
            "label": str(item.get("label") or key).strip(),
            "type": str(item.get("type") or "select").strip(),
            "options": item.get("options") if isinstance(item.get("options"), list) else [],
        })
    return normalized


def _allowed_field_keys(data_source):
    """收集数据源上允许的字段键集合。

    Args:
        data_source: 数据源定义字典或 None。

    Returns:
        允许的字段键字符串集合。
    """
    return {item["key"] for item in (data_source or {}).get("fields", [])}


def _allowed_sort_keys(data_source):
    """收集数据源上允许的排序选项键集合。

    Args:
        data_source: 数据源定义字典或 None。

    Returns:
        允许的排序键集合。
    """
    return {item.get("key") for item in (data_source or {}).get("sortOptions", []) if isinstance(item, dict)}


def sanitize_display_config(raw_config, module_definition, data_source):
    """校验并规范化单个模块的显示配置。

    Args:
        raw_config: 布局输入中的原始 ``displayConfig`` 字典。
        module_definition: 已注册的模块定义字典。
        data_source: 关联的数据源定义字典或 None。

    Returns:
        净化后的 ``displayConfig`` 字典。

    Raises:
        DashboardValidationError: 颜色、显示密度、对齐方式或列宽值不被允许时抛出。
    """
    raw_config = raw_config if isinstance(raw_config, dict) else {}
    presentation = module_definition.get("presentation") or {}
    result = {}

    color = raw_config.get("color") or presentation.get("color") or "primary"
    result["color"] = normalize_color(color, "primary")

    icon = str(raw_config.get("icon") or presentation.get("icon") or "mdi-view-dashboard-outline").strip()
    result["icon"] = icon or "mdi-view-dashboard-outline"

    density = str(raw_config.get("density") or presentation.get("density") or "comfortable").strip()
    if density not in DISPLAY_DENSITIES:
        raise DashboardValidationError("显示密度不在允许范围内")
    result["density"] = density

    field_keys = _allowed_field_keys(data_source)
    raw_fields = raw_config.get("fields") if isinstance(raw_config.get("fields"), dict) else {}
    fields = {}
    for key, item in raw_fields.items():
        key = str(key)
        if key not in field_keys or not isinstance(item, dict):
            continue
        field_config = {}
        if "label" in item:
            field_config["label"] = str(item.get("label") or "").strip()[:32]
        if "unit" in item:
            field_config["unit"] = str(item.get("unit") or "").strip()[:16]
        if "precision" in item:
            field_config["precision"] = max(0, min(6, _to_int(item.get("precision"), 0)))
        if "visible" in item:
            field_config["visible"] = bool(item.get("visible"))
        if "color" in item:
            field_config["color"] = normalize_color(item.get("color"), "primary")
        if "align" in item:
            align = str(item.get("align") or "start").strip()
            if align not in FIELD_ALIGNMENTS:
                raise DashboardValidationError("字段对齐方式不在允许范围内")
            field_config["align"] = align
        if "width" in item:
            width = str(item.get("width") or "auto").strip()
            if width not in FIELD_WIDTHS:
                raise DashboardValidationError("字段列宽不在允许范围内")
            field_config["width"] = width
        fields[key] = field_config
    if fields:
        result["fields"] = fields
    return result


def rects_overlap(a, b):
    """判断两个栅格矩形是否重叠。

    Args:
        a: 包含 ``x``、``y``、``w``、``h`` 的第一个矩形字典。
        b: 包含 ``x``、``y``、``w``、``h`` 的第二个矩形字典。

    Returns:
        两个矩形存在正面积交集时返回 True。
    """
    return (
        a["x"] < b["x"] + b["w"]
        and a["x"] + a["w"] > b["x"]
        and a["y"] < b["y"] + b["h"]
        and a["y"] + a["h"] > b["y"]
    )


def has_overlap(items):
    """判断布局项列表中是否存在任意重叠模块。

    Args:
        items: 矩形字典序列。

    Returns:
        至少存在一对重叠项时返回 True，否则返回 False。
    """
    for index, item in enumerate(items):
        for other in items[index + 1:]:
            if rects_overlap(item, other):
                return True
    return False


def validate_no_overlap(items):
    """校验所有仪表盘布局项之间互不重叠。

    Args:
        items: 矩形字典序列。

    Raises:
        DashboardValidationError: 任意两个布局项重叠时抛出。
    """
    for index, item in enumerate(items):
        for other in items[index + 1:]:
            if rects_overlap(item, other):
                raise DashboardValidationError("仪表盘模块之间不能重叠")


def _module_map(definitions):
    """按 ``moduleType`` 为模块定义建立索引。

    Args:
        definitions: 模块定义字典的可迭代对象。

    Returns:
        ``moduleType`` 到模块定义的映射字典。
    """
    return {item["moduleType"]: item for item in definitions}


def _field_map(data_source):
    """按 ``key`` 为数据源字段定义建立索引。

    Args:
        data_source: 数据源定义字典或 None。

    Returns:
        字段键到字段定义字典的映射。
    """
    return {item["key"]: item for item in (data_source or {}).get("fields", [])}


def _sanitize_data_config(raw_config, module_definition, data_source, *, strict=False):
    """校验并规范化单个模块的数据查询配置。

    Args:
        raw_config: 布局输入中的原始 ``dataConfig`` 字典。
        module_definition: 已注册的模块定义字典。
        data_source: 关联的数据源定义字典或 None。
        strict: 为 True 时拒绝未知字段名与过滤条件键。

    Returns:
        净化后的 ``dataConfig`` 字典；无关联数据源时返回空字典。

    Raises:
        DashboardValidationError: 排序字段非法，或严格模式下出现未知字段/过滤条件时抛出。
    """
    raw_config = raw_config if isinstance(raw_config, dict) else {}
    if not data_source:
        return {}

    field_keys = set(_field_map(data_source).keys())
    default_fields = [
        key
        for key in data_source.get("defaultFields", [])
        if key in field_keys
    ]
    selected_fields = raw_config.get("fields")
    if not isinstance(selected_fields, list):
        selected_fields = default_fields
    elif strict:
        unknown_fields = [str(key) for key in selected_fields if str(key) not in field_keys]
        if unknown_fields:
            raise DashboardValidationError("展示字段不在允许范围内")
    selected_fields = [str(key) for key in selected_fields if str(key) in field_keys]
    if not selected_fields:
        selected_fields = default_fields

    filter_keys = {item["key"] for item in data_source.get("filters", [])}
    filters = raw_config.get("filters") if isinstance(raw_config.get("filters"), dict) else {}
    if strict:
        unknown_filters = [str(key) for key in filters.keys() if str(key) not in filter_keys]
        if unknown_filters:
            raise DashboardValidationError("过滤条件不在允许范围内")
    filters = {str(key): value for key, value in filters.items() if str(key) in filter_keys}

    sort_options = {item.get("key") for item in data_source.get("sortOptions", []) if isinstance(item, dict)}
    sort_by = str(raw_config.get("sortBy") or data_source.get("defaultSort") or "").strip()
    if sort_by and sort_by not in sort_options:
        raise DashboardValidationError("排序字段不在允许范围内")

    limit = max(1, min(50, _to_int(raw_config.get("limit"), data_source.get("defaultLimit", 6))))
    return {
        "sourceKey": data_source["sourceKey"],
        "fields": selected_fields,
        "filters": filters,
        "sortBy": sort_by,
        "limit": limit,
    }


def sanitize_layout(raw_layout, module_definitions, data_sources, *, allow_missing=True, strict=False):
    """校验并规范化完整的仪表盘栅格布局负载。

    Args:
        raw_layout: 包含 ``modules`` 列表的原始布局字典。
        module_definitions: 可用模块定义字典列表。
        data_sources: 可用数据源定义字典列表。
        allow_missing: 是否保留未知模块并标记为不可用。
        strict: 是否拒绝重复 ID、越界坐标/尺寸、非法显示模式及未知配置键。

    Returns:
        包含 ``grid`` 与 ``modules`` 的规范化带版本布局字典。

    Raises:
        DashboardValidationError: 违反布局规则、边界或重叠约束时抛出。
    """
    raw_layout = raw_layout if isinstance(raw_layout, dict) else {}
    definitions_by_type = _module_map(module_definitions)
    sources_by_key = {item["sourceKey"]: item for item in data_sources}
    modules = []
    seen = set()
    raw_modules = raw_layout.get("modules") if isinstance(raw_layout.get("modules"), list) else []

    for index, item in enumerate(raw_modules):
        if not isinstance(item, dict):
            continue
        module_id = str(item.get("id") or "").strip() or f"module-{index}"
        if module_id in seen:
            if strict:
                raise DashboardValidationError("模块标识重复，请重新添加模块")
            module_id = f"{module_id}-{index}"
        seen.add(module_id)
        module_type = str(item.get("moduleType") or "").strip()
        definition = definitions_by_type.get(module_type)
        if not definition:
            if allow_missing:
                modules.append({
                    "id": module_id,
                    "moduleType": module_type,
                    "x": max(0, min(GRID_COLUMNS - 1, _to_int(item.get("x"), 0))),
                    "y": max(0, min(GRID_MAX_ROWS - 1, _to_int(item.get("y"), 0))),
                    "w": max(1, min(GRID_COLUMNS, _to_int(item.get("w"), 3))),
                    "h": max(1, min(GRID_MAX_ROWS, _to_int(item.get("h"), 2))),
                    "displayMode": str(item.get("displayMode") or "card").strip(),
                    "displayConfig": item.get("displayConfig") if isinstance(item.get("displayConfig"), dict) else {},
                    "dataConfig": item.get("dataConfig") if isinstance(item.get("dataConfig"), dict) else {},
                    "hidden": bool(item.get("hidden", False)),
                    "unavailable": True,
                })
                continue
            raise DashboardValidationError("模块不存在或不可用")

        constraints = definition["layoutConstraints"]
        if strict:
            raw_w = _strict_int(item.get("w", constraints["defaultW"]), "模块宽度不在允许范围内")
            raw_h = _strict_int(item.get("h", constraints["defaultH"]), "模块高度不在允许范围内")
        else:
            raw_w = _to_int(item.get("w"), constraints["defaultW"])
            raw_h = _to_int(item.get("h"), constraints["defaultH"])
        if strict and not (constraints["minW"] <= raw_w <= constraints["maxW"]):
            raise DashboardValidationError("模块宽度不在允许范围内")
        if strict and not (constraints["minH"] <= raw_h <= constraints["maxH"]):
            raise DashboardValidationError("模块高度不在允许范围内")
        w = max(constraints["minW"], min(constraints["maxW"], raw_w))
        h = max(constraints["minH"], min(constraints["maxH"], raw_h))
        if strict:
            raw_x = _strict_int(item.get("x", 0), "模块不能超出仪表盘边界")
            raw_y = _strict_int(item.get("y", 0), "模块不能超出仪表盘边界")
        else:
            raw_x = _to_int(item.get("x"), 0)
            raw_y = _to_int(item.get("y"), 0)
        if strict and (raw_x < 0 or raw_y < 0 or raw_x + raw_w > GRID_COLUMNS or raw_y + raw_h > GRID_MAX_ROWS):
            raise DashboardValidationError("模块不能超出仪表盘边界")
        x = max(0, min(GRID_COLUMNS - w, raw_x))
        y = max(0, min(GRID_MAX_ROWS - h, raw_y))
        allowed_modes = {mode["mode"] for mode in definition["displayModes"]}
        display_mode = str(item.get("displayMode") or definition.get("presentation", {}).get("defaultDisplayMode") or "").strip()
        if strict and display_mode not in allowed_modes:
            raise DashboardValidationError("显示方式不在允许范围内")
        if display_mode not in allowed_modes:
            display_mode = next(iter(allowed_modes))
        data_source = sources_by_key.get(definition.get("dataSourceKey"))
        modules.append({
            "id": module_id,
            "moduleType": module_type,
            "x": x,
            "y": y,
            "w": w,
            "h": h,
            "displayMode": display_mode,
            "displayConfig": sanitize_display_config(item.get("displayConfig"), definition, data_source),
            "dataConfig": _sanitize_data_config(item.get("dataConfig"), definition, data_source, strict=strict),
            "hidden": bool(item.get("hidden", False)),
        })

    validate_no_overlap(modules)
    for module in modules:
        if module["x"] + module["w"] > GRID_COLUMNS or module["y"] + module["h"] > GRID_MAX_ROWS:
            raise DashboardValidationError("模块不能超出仪表盘边界")
    return {
        "version": 1,
        "grid": deepcopy(DEFAULT_GRID),
        "modules": modules,
    }


def find_open_slot(width, height, placed, preferred=None):
    """在栅格中查找可容纳指定尺寸且不与已有模块重叠的空位。

    Args:
        width: 期望的矩形宽度（列数）。
        height: 期望的矩形高度（行数）。
        placed: 已放置模块的矩形字典序列。
        preferred: 可选的 ``{"x": int, "y": int}`` 偏好锚点，用于按最近距离排序。

    Returns:
        选中空位的 ``{"x": int, "y": int}`` 字典。

    Raises:
        DashboardValidationError: 栅格内不存在满足条件的空位时抛出。
    """
    width = max(1, min(GRID_COLUMNS, int(width)))
    height = max(1, min(GRID_MAX_ROWS, int(height)))
    candidates = []
    for y in range(0, GRID_MAX_ROWS - height + 1):
        for x in range(0, GRID_COLUMNS - width + 1):
            candidate = {"x": x, "y": y, "w": width, "h": height}
            if not any(rects_overlap(candidate, item) for item in placed):
                candidates.append({"x": x, "y": y})
    if not candidates:
        raise DashboardValidationError("当前空间不足，无法放置模块")
    if preferred:
        px = _to_int(preferred.get("x"), 0)
        py = _to_int(preferred.get("y"), 0)
        candidates.sort(key=lambda item: (abs(item["x"] - px) + abs(item["y"] - py), item["y"], item["x"]))
    return candidates[0]
