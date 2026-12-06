"""MCP 声明的有限 JSON Schema 校验。"""
from __future__ import annotations

import json
from collections.abc import Mapping

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

#: 出现即整体拒绝的关键字：要么携带未审查的子 schema（`contentSchema`
#: 的值是任意 schema，其内部的 `$ref`/`pattern` 不经递归检查），要么
#: 是执行侧（Draft202012Validator + 空 registry）不评估但依赖库行为
#: 的注解。宁可拒绝也不把安全性押在第三方库的版本行为上。
REJECTED_KEYWORDS = frozenset({
    "$ref",
    "$dynamicRef",
    "$recursiveRef",
    "pattern",
    "patternProperties",
    "unevaluatedProperties",
    "unevaluatedItems",
    "contentSchema",
    "contentMediaType",
    "contentEncoding",
})

#: 递归下推的子 schema 关键字（值是 schema 或 schema 列表）。
DESCEND_KEYWORDS = frozenset({"properties", "$defs", "definitions", "dependentSchemas"})
DESCEND_LIST_KEYWORDS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
DESCEND_SINGLE_KEYWORDS = frozenset({"items", "additionalProperties", "contains", "if", "then", "else", "not", "propertyNames", "additionalItems"})


def validate_mcp_schema(value: Mapping[str, object]) -> dict[str, object]:
    """只接受有界对象参数，拒绝引用与无界回溯校验。

    强制 2020-12 方言：顶层 `$schema` 一律拒绝——执行侧固定用
    `Draft202012Validator` 构造校验器，声明成 draft-07 会让
    "声明的校验语义"与"实际执行的校验语义"漂移（例如
    `exclusiveMinimum` 布尔 vs 数值在不同方言下判定不同）。
    """
    try:
        schema = json.loads(json.dumps(dict(value), allow_nan=False)) if value else {"type": "object", "properties": {}, "additionalProperties": False}
        encoded = json.dumps(schema, allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("工具参数 Schema 必须是有限 JSON") from error
    if len(encoded.encode()) > 65536 or schema.get("type") != "object":
        raise ValueError("工具参数 Schema 必须是有界对象")
    if "$schema" in schema:
        raise ValueError("工具参数 Schema 不允许指定方言")
    pending: list[tuple[object, int]] = [(schema, 0)]
    nodes = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        if depth > 16 or nodes > 256:
            raise ValueError("工具参数 Schema 嵌套过深")
        if isinstance(item, dict):
            types = item.get("type")
            if types == "object" or isinstance(types, list) and "object" in types or "properties" in item:
                item.setdefault("additionalProperties", False)
            for key, child in item.items():
                if key in REJECTED_KEYWORDS:
                    raise ValueError("工具参数 Schema 包含不支持的校验规则")
                if key == "uniqueItems" and child is True:
                    raise ValueError("工具参数 Schema 不支持无界去重校验")
                if key in DESCEND_KEYWORDS and isinstance(child, dict):
                    pending.extend((subschema, depth + 1) for subschema in child.values())
                elif key in DESCEND_LIST_KEYWORDS and isinstance(child, list):
                    if len(child) > 16:
                        raise ValueError("工具参数 Schema 分支过多")
                    pending.extend((subschema, depth + 1) for subschema in child)
                elif key in DESCEND_SINGLE_KEYWORDS:
                    pending.append((child, depth + 1))
    try:
        Draft202012Validator.check_schema(schema)
    except (SchemaError, RecursionError) as error:
        raise ValueError("工具参数 Schema 无效") from error
    return schema
