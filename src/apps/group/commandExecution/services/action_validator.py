"""集群动作参数校验与清理服务。"""
from __future__ import annotations

import os
import shlex
from typing import Any

from src.apps.core.contracts.cluster_actions import ActionParam, ClusterActionSpec


def validate_action_params(
    spec: ClusterActionSpec,
    params: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """校验动作参数。

    - 必填参数检查
    - 类型检查（str/string/int/float/bool/path/choice）
    - 拒绝未知参数
    - choices 检查

    Returns:
        (validated_params, errors) — errors 为空表示校验通过
    """
    errors: list[str] = []
    validated: dict[str, Any] = {}
    known_names: set[str] = {p.name for p in spec.params}

    for key in params:
        if key not in known_names:
            errors.append(f"未知参数: {key}")

    for param_def in spec.params:
        value = params.get(param_def.name)

        if value is None:
            if param_def.required:
                errors.append(f"缺少必填参数: {param_def.name}")
                continue
            validated[param_def.name] = param_def.default
            continue

        coerced, type_error = _coerce_type(value, param_def.type)
        if type_error:
            errors.append(f"参数 '{param_def.name}' 类型错误: {type_error}")
            continue

        if param_def.choices and str(coerced) not in param_def.choices:
            errors.append(
                f"参数 '{param_def.name}' 值 '{coerced}' 不在允许范围: {param_def.choices}"
            )
            continue

        validated[param_def.name] = coerced

    return validated, errors


def sanitize_action_params(
    spec: ClusterActionSpec,
    params: dict[str, Any],
) -> dict[str, Any]:
    """清理动作参数 — 对 shell_safe=True 的参数执行 shlex.quote。"""
    sanitized = dict(params)
    shell_safe_names = {p.name for p in spec.params if p.shell_safe}
    for name in shell_safe_names:
        if name in sanitized and isinstance(sanitized[name], str):
            sanitized[name] = shlex.quote(sanitized[name])
    return sanitized


def _coerce_type(value: Any, target_type: str) -> tuple[Any, str | None]:
    """尝试将 value 转换为目标类型，返回 (值, 错误信息)。"""
    if target_type == "str":
        return str(value), None
    if target_type == "string":
        return str(value), None
    if target_type == "path":
        path = str(value)
        if "\x00" in path:
            return None, "路径包含非法空字节"
        raw_parts = path.replace("\\", "/").split("/")
        if ".." in raw_parts:
            return None, f"路径不允许包含 ..: {value!r}"
        normalized = os.path.normpath(path)
        parts = normalized.split(os.sep)
        if ".." in parts or normalized.startswith(f"..{os.sep}") or normalized == "..":
            return None, f"路径不允许包含 ..: {value!r}"
        return path, None
    if target_type == "choice":
        return str(value), None
    if target_type == "int":
        try:
            return int(value), None
        except (ValueError, TypeError):
            return None, f"无法转换为整数: {value!r}"
    if target_type == "float":
        try:
            return float(value), None
        except (ValueError, TypeError):
            return None, f"无法转换为浮点数: {value!r}"
    if target_type == "bool":
        if isinstance(value, bool):
            return value, None
        if isinstance(value, str):
            if value.lower() in ("true", "1", "yes"):
                return True, None
            if value.lower() in ("false", "0", "no"):
                return False, None
        if isinstance(value, int):
            return bool(value), None
        return None, f"无法转换为布尔值: {value!r}"
    return None, f"不支持的参数类型: {target_type}"
