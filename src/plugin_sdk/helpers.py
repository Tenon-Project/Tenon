"""插件开发者实用工具集。

提供分页、参数校验、DTO 构建、文件上传解析、结构化日志等通用辅助函数。
这些工具不依赖 Django 宿主内部模块，插件可在沙箱内安全使用。

用法:
    from src.plugin_sdk.helpers import (
        paginate_queryset, validate_params, build_dto,
        parse_file_upload, structured_log,
    )
"""

from __future__ import annotations

import math
from typing import Any, Iterable, Mapping, Sequence

from src.plugin_sdk.logger import Log


def paginate_queryset(
    queryset: Any,
    request: Any,
    *,
    default_size: int = 20,
    max_size: int = 100,
) -> tuple[Any, int, int, int]:
    """通用分页工具 — 接收 Django queryset 和 request，返回分页结果。

    从 ``request.GET`` 或 ``request.data`` 中提取 ``page``/``size`` 参数，
    对 ``size`` 做上限约束后执行切片。

    Args:
        queryset: 支持 ``count()`` 和切片的 Django QuerySet 或兼容对象。
        request:  Django ``Request`` 对象（需具备 ``GET`` 属性）。
        default_size: 缺省每页条数，默认 20。
        max_size: 每页条数上限，默认 100。

    Returns:
        ``(page_items, total, page, size)`` 四元组。
    """
    params = _extract_query_params(request)

    page = _coerce_positive_int(params.get("page"), default=1)
    size = _coerce_positive_int(params.get("size"), default=default_size)
    size = min(size, max_size)

    total = int(queryset.count())
    offset = (page - 1) * size
    page_items = queryset[offset: offset + size]

    return page_items, total, page, size


def validate_params(
    request: Any,
    schema: dict[str, tuple],
) -> dict[str, Any]:
    """参数校验 — 按 schema 定义校验并清洗请求参数。

    ``schema`` 格式::

        {
            "field_name": (expected_type, required, default_value),
            # required 为 bool；default_value 在 required=False 时生效
        }

    示例::

        params = validate_params(request, {
            "name":  (str,  True,  None),
            "page":  (int,  False, 1),
            "tags":  (list, False, []),
        })

    Args:
        request: Django ``Request`` 对象。
        schema: 字段校验规则字典。

    Returns:
        清洗后的参数 ``dict``。

    Raises:
        ValueError: 任一必填字段缺失或类型不匹配时抛出，消息为全部问题的汇总。
    """
    params = _extract_query_params(request)
    cleaned: dict[str, Any] = {}
    issues: list[str] = []

    for field, spec in schema.items():
        if not isinstance(spec, (tuple, list)) or len(spec) < 3:
            raise ValueError(f"schema 定义无效: {field} — 需要 (type, required, default) 三元组")

        expected_type, required, default = spec[0], spec[1], spec[2]
        raw = params.get(field)

        if raw is None or raw == "":
            if required:
                issues.append(f"缺少必填字段: {field}")
                continue
            cleaned[field] = default
            continue

        # 类型转换（宽容策略：字符串输入尝试强转）
        if expected_type is not None and not isinstance(raw, expected_type):
            try:
                raw = expected_type(raw)
            except (TypeError, ValueError):
                issues.append(f"字段 {field} 类型错误，期望 {expected_type.__name__}")
                continue

        cleaned[field] = raw

    if issues:
        raise ValueError("; ".join(issues))

    return cleaned


def build_dto(
    data: Mapping[str, Any],
    fields: dict[str, type],
) -> dict[str, Any]:
    """DTO 构建器 — 按字段定义过滤输入字典并执行类型转换。

    未在 ``fields`` 中声明的键将被忽略。

    Args:
        data: 原始输入字典。
        fields: ``{field_name: target_type}`` 映射。

    Returns:
        仅含已声明字段且类型已转换的 ``dict``。
    """
    result: dict[str, Any] = {}
    for field, target_type in fields.items():
        if field not in data:
            continue
        value = data[field]
        if value is not None and target_type is not None and not isinstance(value, target_type):
            try:
                value = target_type(value)
            except (TypeError, ValueError):
                raise ValueError(f"字段 {field} 无法转换为 {target_type.__name__}")
        result[field] = value
    return result


def parse_file_upload(
    request: Any,
    allowed_types: Sequence[str],
    max_size: int,
    *,
    field_name: str = "file",
) -> tuple[Any, str, str]:
    """文件上传解析 — 校验文件类型和大小后返回文件对象。

    Args:
        request: Django ``Request`` 对象（需包含 ``FILES`` 属性）。
        allowed_types: 允许的 MIME 类型白名单（如 ``["image/png", "application/pdf"]``）。
        max_size: 文件最大字节数。
        field_name: 请求中文件字段名，默认 ``"file"``。

    Returns:
        ``(file_obj, filename, content_type)`` 三元组。

    Raises:
        ValueError: 文件缺失、类型不合法或超限时抛出。
    """
    files = request.FILES
    if files is None:
        raise ValueError("请求中未包含文件数据")

    uploaded = files.get(field_name)
    if uploaded is None:
        raise ValueError(f"缺少文件字段: {field_name}")

    filename = uploaded.name or ""
    content_type = uploaded.content_type or ""

    allowed_set = {str(t).lower() for t in allowed_types}
    if content_type.lower() not in allowed_set:
        raise ValueError(
            f"文件类型 {content_type!r} 不在允许列表中: {', '.join(allowed_types)}"
        )

    file_size = uploaded.size
    if file_size is not None and file_size > max_size:
        raise ValueError(
            f"文件大小 {file_size} 字节超过限制 {max_size} 字节"
        )

    return uploaded, filename, content_type


_LOG_LEVELS = {"debug", "info", "warning", "error", "exception"}


def structured_log(level: str, message: str, **fields: Any) -> None:
    """结构化日志辅助 — 格式化输出带上下文的日志。

    委托给 SDK 的 :class:`Log` 门面，自动将附加字段作为 ``**fields`` 传入。

    Args:
        level: 日志级别（``debug``/``info``/``warning``/``error``/``exception``）。
        message: 日志消息。
        **fields: 附加上下文字段。
    """
    level = str(level or "info").lower()
    if level not in _LOG_LEVELS:
        level = "info"

    handlers = {
        "debug": Log.debug,
        "info": Log.info,
        "warning": Log.warning,
        "error": Log.error,
        "exception": Log.exception,
    }
    handlers[level](str(message), **fields)


def _extract_query_params(request: Any) -> dict[str, Any]:
    """从 request 中提取查询参数，合并 GET 和 data。"""
    params: dict[str, Any] = {}

    data = request.data
    if isinstance(data, Mapping):
        params.update(data)

    # request.GET — query string (优先级更高，可覆盖 body)
    get_params = request.GET
    if get_params is not None:
        if isinstance(get_params, Mapping):
            params.update(get_params)

    return params


def _coerce_positive_int(value: Any, default: int = 1) -> int:
    """将值转为正整数，失败时返回 default。"""
    if value is None:
        return default
    try:
        n = int(value)
        return n if n >= 1 else default
    except (TypeError, ValueError):
        return default


__all__ = [
    "build_dto",
    "paginate_queryset",
    "parse_file_upload",
    "structured_log",
    "validate_params",
]
