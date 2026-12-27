"""命令模板渲染与参数校验服务。

模板占位符格式：${param_name}，严格正则，拒绝非法占位符。
所有用户输入通过 shlex.quote 转义，防止命令注入。
"""
from __future__ import annotations

import re
import shlex
from typing import Any

from src.apps.group.playbook.models import CommandTemplate

# 严格占位符正则 —— 仅允许字母、数字、下划线，首字符为字母或下划线
_PARAM_RE = re.compile(r"\$\{([a-zA-Z_][a-zA-Z0-9_]*)\}")

# 类型渲染器 —— 将参数值安全转为Shell字符串
_TYPE_RENDERERS: dict[str, Any] = {
    "string": lambda v: shlex.quote(str(v)),
    "int": lambda v: str(int(v)),
    "path": lambda v: shlex.quote(str(v)),
    "bool": lambda v: "true" if _parse_bool(v) else "false",
    "choice": lambda v: shlex.quote(str(v)),
}
_ALLOWED_SCHEMA_TYPES = set(_TYPE_RENDERERS)
_PARAM_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")


def _parse_bool(v: Any) -> bool:
    """解析布尔值，支持字符串和原生类型。

    Args:
        v: 待解析的原始值。

    Returns:
        对应的布尔值。
    """
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.lower() in ("true", "1", "yes", "on")
    return bool(v)


def _get_param_type(param_def: dict) -> str:
    """从参数定义中获取类型，默认 string。

    Args:
        param_def: 单项参数 schema 字典。

    Returns:
        参数类型字符串。
    """
    return param_def.get("type", "string")


def render_template(
    template: CommandTemplate,
    params: dict[str, Any],
    variables: dict[str, Any] | None = None,
) -> str:
    """安全渲染命令模板。

    Args:
        template: 命令模板实例
        params: 用户提供的参数值
        variables: 运行时变量上下文（步骤注册变量等）

    Returns:
        渲染后的Shell命令字符串

    Raises:
        ValueError: 存在未解析的占位符或参数类型错误
    """
    body = template.body
    variables = variables or {}

    # 合并参数和变量（参数优先）
    context = {**variables, **params}

    schema_map: dict[str, dict] = {}
    for param_def in template.params_schema:
        pname = param_def.get("name", "")
        if pname:
            schema_map[pname] = param_def

    def _replace_param(match: re.Match) -> str:
        """替换单个占位符为经类型校验与安全转义的值。

        Args:
            match: 占位符正则匹配对象。

        Returns:
            安全转义后的参数字符串。

        Raises:
            ValueError: 参数缺失、不在允许值范围内或类型转换失败时抛出。
        """
        name = match.group(1)
        if name not in context:
            raise ValueError(f"参数 '{name}' 未提供")
        value = context[name]
        param_def = schema_map.get(name, {})
        param_type = _get_param_type(param_def)
        if param_type == "choice":
            choices = [str(item) for item in param_def.get("choices") or []]
            if str(value) not in choices:
                raise ValueError(f"参数 '{name}' 不在允许值范围内")
        renderer = _TYPE_RENDERERS.get(param_type, _TYPE_RENDERERS["string"])
        try:
            return renderer(value)
        except (ValueError, TypeError) as e:
            raise ValueError(f"参数 '{name}' 类型转换失败: {e}")

    result = _PARAM_RE.sub(_replace_param, body)

    # 检查是否还有未解析的占位符（用户传入了未在schema中定义的参数）
    remaining = _PARAM_RE.findall(result)
    if remaining:
        raise ValueError(f"模板中存在未定义的占位符: {remaining}")

    return result


def validate_params(template: CommandTemplate, params: dict[str, Any]) -> list[str]:
    """校验参数是否满足模板定义。

    Args:
        template: 命令模板实例
        params: 用户提供的参数值

    Returns:
        错误消息列表，空列表表示校验通过
    """
    errors: list[str] = []
    schema = template.params_schema or []

    used_params = set(_PARAM_RE.findall(template.body))

    for param_def in schema:
        name = param_def.get("name", "")
        required = param_def.get("required", False)
        if required and name not in params:
            errors.append(f"必填参数 '{name}' 未提供")

    # 检查未知参数（用户传入了模板中未使用的参数）
    defined_params = {p.get("name", "") for p in schema if p.get("name")}
    unknown = set(params.keys()) - defined_params - used_params
    if unknown:
        errors.append(f"未知参数: {unknown}")

    for param_def in schema:
        name = param_def.get("name", "")
        if name not in params:
            continue
        param_type = _get_param_type(param_def)
        value = params[name]
        if param_type == "int":
            try:
                int(value)
            except (ValueError, TypeError):
                errors.append(f"参数 '{name}' 必须为整数")
        elif param_type == "bool":
            if not isinstance(value, (bool, str, int)):
                errors.append(f"参数 '{name}' 必须为布尔值")
        elif param_type == "path":
            # 路径安全校验：拒绝 .. 穿越
            import os
            normalized = os.path.normpath(str(value))
            if normalized.startswith("..") or "/.." in normalized or "\\.." in normalized:
                errors.append(f"参数 '{name}' 路径不允许包含 ..")
        elif param_type == "choice":
            choices = [str(item) for item in param_def.get("choices") or []]
            if not choices:
                errors.append(f"参数 '{name}' 缺少 choices 定义")
            elif str(value) not in choices:
                errors.append(f"参数 '{name}' 不在允许值范围内")

    return errors


def validate_params_schema(params_schema: list[dict] | None) -> list[dict]:
    """校验并规范化模板参数 schema，拒绝未知结构和重复参数。

    Args:
        params_schema: 原始参数 schema 列表或 None。

    Returns:
        规范化后的参数 schema 列表。

    Raises:
        ValueError: schema 类型错误、包含未知字段、参数名非法/重复或类型不合法时抛出。
    """
    if params_schema in (None, ""):
        return []
    if not isinstance(params_schema, list):
        raise ValueError("参数 schema 必须为列表")

    normalized: list[dict] = []
    seen: set[str] = set()
    allowed_keys = {"name", "type", "required", "description", "default", "choices"}
    for index, raw_item in enumerate(params_schema):
        if not isinstance(raw_item, dict):
            raise ValueError(f"参数 schema 第 {index + 1} 项必须为对象")
        unknown = set(raw_item) - allowed_keys
        if unknown:
            raise ValueError(f"参数 schema 包含未知字段: {sorted(unknown)}")
        name = str(raw_item.get("name") or "").strip()
        if not _PARAM_NAME_RE.fullmatch(name):
            raise ValueError(f"参数名格式无效: {name or '<empty>'}")
        if name in seen:
            raise ValueError(f"参数名重复: {name}")
        seen.add(name)

        param_type = str(raw_item.get("type") or "string").strip()
        if param_type not in _ALLOWED_SCHEMA_TYPES:
            raise ValueError(f"参数 '{name}' 类型不支持: {param_type}")
        item = {
            "name": name,
            "type": param_type,
            "required": bool(raw_item.get("required", False)),
            "description": str(raw_item.get("description") or ""),
        }
        if "default" in raw_item:
            item["default"] = raw_item.get("default")
        if param_type == "choice":
            choices = raw_item.get("choices")
            if not isinstance(choices, list) or not choices:
                raise ValueError(f"choice 参数 '{name}' 必须提供非空 choices")
            item["choices"] = [str(choice) for choice in choices]
            if "default" in item and str(item["default"]) not in item["choices"]:
                raise ValueError(f"choice 参数 '{name}' 默认值不在 choices 中")
        elif "choices" in raw_item:
            raise ValueError(f"非 choice 参数 '{name}' 不能声明 choices")
        normalized.append(item)
    return normalized


def validate_template_params(
    template: CommandTemplate,
    params: dict[str, Any],
    runtime_context: dict[str, Any] | None = None,
) -> None:
    """结合运行时上下文校验模板参数，失败时抛出异常。

    Args:
        template: 命令模板实例。
        params: 显式传入的参数字典。
        runtime_context: 可选的运行时变量上下文。

    Raises:
        ValueError: 存在参数校验错误时抛出，内容为错误消息拼接字符串。
    """
    candidate = dict(params or {})
    if runtime_context:
        used_params = set(_PARAM_RE.findall(template.body))
        schema_names = {
            item.get("name")
            for item in (template.params_schema or [])
            if isinstance(item, dict) and item.get("name")
        }
        for key, value in runtime_context.items():
            if key in used_params or key in schema_names:
                candidate.setdefault(key, value)
    errors = validate_params(template, candidate)
    if errors:
        raise ValueError("; ".join(errors))
