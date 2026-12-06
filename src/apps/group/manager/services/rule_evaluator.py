"""动态分组规则引擎 — 递归评估节点是否匹配标签/属性规则表达式。

规则表达式结构：
    {"all": [condition, ...]}   — 所有条件均满足
    {"any": [condition, ...]}   — 任一条件满足
    {"not": expression}         — 取反
    condition: {"key": "...", "op": "...", "value": "..."}  — 叶子条件

属性键白名单：system, system_release, architecture, hostname（来自 Node_BaseInfo）
标签键无限制（通过 node_tags 字典传入）。
"""
from __future__ import annotations

from typing import Any

from src.util.logger import Log

# 允许的节点属性访问器（白名单）。显式函数避免按用户输入动态读业务对象属性。
ALLOWED_NODE_ACCESSORS = {
    "system": lambda baseinfo: baseinfo.system,
    "system_release": lambda baseinfo: baseinfo.system_release,
    "architecture": lambda baseinfo: baseinfo.architecture,
    "hostname": lambda baseinfo: baseinfo.hostname,
}

ALLOWED_OPS: set[str] = {"=", "!=", "in", "not_in", "contains", "starts_with", "ends_with"}

MAX_DEPTH = 10


def _resolve_node_attr(node, key: str) -> str | None:
    """安全访问节点属性，仅允许白名单内的字段。

    Args:
        node: Node 实例（需 select_related('node_baseinfo')）
        key: 属性键名
    Returns:
        属性值字符串，或 None（不存在/未加载）
    """
    if key not in ALLOWED_NODE_ACCESSORS:
        return None
    resolver = ALLOWED_NODE_ACCESSORS[key]
    try:
        baseinfo = node.node_baseinfo
    except Exception:
        return None
    val = resolver(baseinfo)
    return str(val) if val is not None else None


def _eval_condition_leaf(
    node,
    condition: dict[str, Any],
    node_tags: dict[str, str],
) -> bool:
    """评估单个叶子条件。

    Args:
        node: Node 实例
        condition: {"key": "...", "op": "...", "value": "..."}
        node_tags: 节点标签键值对 {"key": "value", ...}
    Returns:
        是否匹配
    """
    key = condition.get("key", "")
    op = condition.get("op", "")
    value = condition.get("value", "")

    if op not in ALLOWED_OPS:
        Log.warning(f"规则条件包含不允许的操作符: {op}")
        return False

    # 先查标签，再查节点属性
    actual = node_tags.get(key)
    if actual is None:
        actual = _resolve_node_attr(node, key)
    if actual is None:
        return False

    actual_lower = actual.lower()
    value_str = str(value)

    if op == "=":
        return actual_lower == value_str.lower()
    if op == "!=":
        return actual_lower != value_str.lower()
    if op == "in":
        if isinstance(value, list):
            return actual_lower in [str(v).lower() for v in value]
        return False
    if op == "not_in":
        if isinstance(value, list):
            return actual_lower not in [str(v).lower() for v in value]
        return True
    if op == "contains":
        return value_str.lower() in actual_lower
    if op == "starts_with":
        return actual_lower.startswith(value_str.lower())
    if op == "ends_with":
        return actual_lower.endswith(value_str.lower())

    return False


def evaluate_rule(
    node,
    expression: dict[str, Any],
    node_tags: dict[str, str],
    *,
    max_depth: int = MAX_DEPTH,
) -> bool:
    """递归评估规则表达式。

    支持的组合逻辑：all, any, not
    叶子节点为条件字典（含 key/op/value）。

    Args:
        node: Node 实例
        expression: 规则表达式
        node_tags: 节点标签键值对
        max_depth: 最大递归深度
    Returns:
        节点是否匹配规则
    """
    if max_depth <= 0:
        Log.warning("规则递归深度超过限制，拒绝评估")
        return False
    if not expression:
        return False

    if "all" in expression:
        items = expression["all"]
        if not isinstance(items, list):
            return False
        return all(
            evaluate_rule(node, item, node_tags, max_depth=max_depth - 1)
            if isinstance(item, dict) and ("all" in item or "any" in item or "not" in item)
            else _eval_condition_leaf(node, item, node_tags)
            for item in items
        )

    if "any" in expression:
        items = expression["any"]
        if not isinstance(items, list):
            return False
        return any(
            evaluate_rule(node, item, node_tags, max_depth=max_depth - 1)
            if isinstance(item, dict) and ("all" in item or "any" in item or "not" in item)
            else _eval_condition_leaf(node, item, node_tags)
            for item in items
        )

    if "not" in expression:
        inner = expression["not"]
        if not isinstance(inner, dict):
            return False
        return not evaluate_rule(node, inner, node_tags, max_depth=max_depth - 1)

    return _eval_condition_leaf(node, expression, node_tags)


def evaluate_condition(
    node,
    condition: dict[str, Any],
    node_tags: dict[str, str],
) -> bool:
    """评估单个叶子条件（对外入口）。

    Args:
        node: Node 实例
        condition: {"key": "...", "op": "...", "value": "..."}
        node_tags: 节点标签键值对
    Returns:
        是否匹配
    """
    return _eval_condition_leaf(node, condition, node_tags)


def validate_expression(expression: Any, *, depth: int = 0) -> tuple[bool, str]:
    """验证规则表达式的结构合法性。

    Args:
        expression: 待验证的表达式
        depth: 当前递归深度
    Returns:
        (is_valid, error_message)
    """
    if depth > MAX_DEPTH:
        return False, f"递归深度超过限制（最大 {MAX_DEPTH}）"

    if not isinstance(expression, dict):
        return False, "表达式必须为字典类型"

    for logic_key in ("all", "any"):
        if logic_key in expression:
            items = expression[logic_key]
            if not isinstance(items, list):
                return False, f"'{logic_key}' 的值必须为列表"
            if len(items) == 0:
                return False, f"'{logic_key}' 列表不能为空"
            for i, item in enumerate(items):
                ok, err = validate_expression(item, depth=depth + 1)
                if not ok:
                    return False, f"'{logic_key}'[{i}]: {err}"
            return True, ""

    if "not" in expression:
        inner = expression["not"]
        if not isinstance(inner, dict):
            return False, "'not' 的值必须为字典"
        return validate_expression(inner, depth=depth + 1)

    if "key" in expression and "op" in expression:
        key = expression["key"]
        op = expression["op"]
        if not isinstance(key, str) or not key:
            return False, "条件 'key' 必须为非空字符串"
        if op not in ALLOWED_OPS:
            return False, f"不允许的操作符: {op}，允许: {', '.join(sorted(ALLOWED_OPS))}"
        if "value" not in expression:
            return False, "条件缺少 'value' 字段"
        if op in ("in", "not_in") and not isinstance(expression["value"], list):
            return False, f"操作符 '{op}' 的 value 必须为列表"
        return True, ""

    return False, "表达式必须包含 'all'、'any'、'not' 或条件字段（key/op/value）"
