"""LP 权限节点格式校验、子树/段级通配符匹配与特异度计算。"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
MAX_NODE_LENGTH = 180


class InvalidPermissionNodeError(ValueError):
    """权限节点表达式格式非法时抛出的异常。"""


def parse_signed_node(expr: str) -> tuple[str, bool]:
    """解析带可选 ``-`` 前缀的节点表达式。

    例如 ``-node.power.reboot`` 解析为 ``('node.power.reboot', False)``。

    Args:
        expr: 带或不带否定前缀的权限节点表达式。

    Returns:
        ``(校验后的节点模式, 是否允许)`` 二元组。

    Raises:
        InvalidPermissionNodeError: 表达式为空或格式非法时抛出。
    """
    raw = str(expr or "").strip()
    if not raw:
        raise InvalidPermissionNodeError("权限节点不能为空")
    if raw.startswith("-"):
        return validate_node_pattern(raw[1:]), False
    return validate_node_pattern(raw), True


def validate_node_pattern(node: str) -> str:
    """校验 LP 权限节点表达式。

    支持精确码、子树通配符（``a.b.*``）、段级通配符（``a.*.read``）与全局 ``*``。

    Args:
        node: 原始权限节点表达式。

    Returns:
        去除首尾空白并校验通过的节点表达式。

    Raises:
        InvalidPermissionNodeError: 节点违反长度、通配符或片段规范时抛出。
    """
    cleaned = str(node or "").strip()
    if not cleaned:
        raise InvalidPermissionNodeError("权限节点不能为空")
    if len(cleaned) > MAX_NODE_LENGTH:
        raise InvalidPermissionNodeError(f"权限节点长度超过 {MAX_NODE_LENGTH} 字符")
    if cleaned == "*":
        return "*"
    if cleaned.startswith(".") or cleaned.endswith(".") or ".." in cleaned:
        raise InvalidPermissionNodeError(f"权限节点格式非法: {cleaned}")
    segments = cleaned.split(".")
    if any(seg == "*" and nxt == "*" for seg, nxt in zip(segments, segments[1:])):
        raise InvalidPermissionNodeError(f"权限节点不允许连续通配符: {cleaned}")
    if segments[-1] == "*" and "*" in segments[:-1]:
        raise InvalidPermissionNodeError(f"权限节点不允许同时混用段级与末尾子树通配符: {cleaned}")
    if all(seg == "*" for seg in segments):
        raise InvalidPermissionNodeError(f"请直接使用 '*' 表示全局通配符: {cleaned}")
    for seg in segments:
        if seg == "*":
            continue
        if not _SEGMENT_RE.match(seg):
            raise InvalidPermissionNodeError(f"权限节点包含非法片段 '{seg}': {cleaned}")
    return cleaned


def is_wildcard_node(node: str) -> bool:
    """判断权限节点表达式是否包含通配符段。

    Args:
        node: 权限节点表达式。

    Returns:
        当 ``node`` 为 ``*`` 或包含 ``*`` 段时返回 True。
    """
    return node == "*" or "*" in node.split(".")


def match_node_specificity(pattern: str, target: str) -> int | None:
    """计算 ``pattern`` 对 ``target`` 的匹配特异度。

    特异度分级：
    - 精确匹配（``node.file.delete``）：1000
    - 段级通配符（``node.*.read``、``plugin.example.*.read``，段数相同且含至少一段精确匹配）：
      ``500 + exact_segments * 10``
    - 子树前缀通配符（``node.file.*`` 匹配 ``node.file.read`` 及更深层级）：
      ``100 + prefix_segments * 10``
    - 全局通配符（``*``）：1

    Args:
        pattern: 规则权限节点表达式。
        target: 待匹配的具体权限码。

    Returns:
        正整数特异度分值；不匹配时返回 None。
    """
    if not pattern or not target:
        return None
    if pattern == target:
        return 1000
    if pattern == "*":
        return 1

    pat_parts = pattern.split(".")
    tgt_parts = target.split(".")

    # 1. 段级通配符：长度一致且非纯末尾子树模式，或末尾为 * 但前面也含 *
    if len(pat_parts) == len(tgt_parts) and "*" in pat_parts:
        exact_count = 0
        matched = True
        for p_seg, t_seg in zip(pat_parts, tgt_parts):
            if p_seg == "*":
                continue
            if p_seg != t_seg:
                matched = False
                break
            exact_count += 1
        if matched:
            # 若模式形如 "a.b.*"（仅末尾是 *），它属于子树通配符，走 100+ 档以保证
            # "node.*.read" (520) 高于 "node.*" (110) 且低于 "node.file.read" (1000)。
            is_pure_subtree = pat_parts[-1] == "*" and "*" not in pat_parts[:-1]
            if is_pure_subtree:
                return 100 + (len(pat_parts) - 1) * 10
            return 500 + exact_count * 10

    # 2. 子树前缀通配符：仅末尾段为 "*"，匹配 prefix 下的任意深度子节点
    if pat_parts[-1] == "*" and "*" not in pat_parts[:-1]:
        prefix = pat_parts[:-1]
        if len(tgt_parts) >= len(prefix) + 1 and tgt_parts[: len(prefix)] == prefix:
            return 100 + len(prefix) * 10

    return None


def context_matches(
    rule_contexts: tuple[tuple[str, str], ...],
    query_context: Mapping[str, str],
) -> bool:
    """判断规则上下文是否是查询上下文的子集（全局空上下文恒匹配）。

    Args:
        rule_contexts: 规则上按键排序的上下文键值对元组。
        query_context: 当前权限查询的活动上下文映射。

    Returns:
        规则中的所有键值对均匹配查询上下文时返回 True。
    """
    if not rule_contexts:
        return True
    if not query_context:
        return False
    for key, expected in rule_contexts:
        if query_context.get(key) != expected:
            return False
    return True


def merge_contexts(
    base: tuple[tuple[str, str], ...],
    extra: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...] | None:
    """合并两段上下文（如成员关系上下文与继承边上下文）。

    Args:
        base: 原有按键排序的上下文元组。
        extra: 待合并的额外上下文元组。

    Returns:
        合并后的有序上下文元组；同键不同值（不可满足）时返回 None。
    """
    if not base:
        return extra
    if not extra:
        return base
    merged = dict(base)
    for key, val in extra:
        existing = merged.get(key)
        if existing is not None and existing != val:
            return None
        merged[key] = val
    return tuple(sorted(merged.items()))


def expand_node_against_catalog(pattern: str, catalog_codes: Iterable[str]) -> set[str]:
    """将权限节点表达式按目录展开为所有命中的具体权限码集合。

    Args:
        pattern: 权限节点表达式。
        catalog_codes: 权限目录中的具体权限码可迭代对象。

    Returns:
        被 ``pattern`` 命中的权限码集合。
    """
    matched: set[str] = set()
    for code in catalog_codes:
        if match_node_specificity(pattern, code) is not None:
            matched.add(code)
    return matched
