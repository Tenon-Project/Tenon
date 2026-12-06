"""受控组件树的严格、有限且可重放的展示契约。"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping

from jsonschema import Draft202012Validator

MAX_ELEMENTS = 64
MAX_DEPTH = 8
MAX_BYTES = 65536
COMPONENT_SCHEMAS: dict[str, dict[str, object]] = json.loads(Path(__file__).with_name("catalog.json").read_text())

ACTION_SCHEMA: dict[str, object] = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "action": {"type": "string", "const": "respond"},
        "params": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "message": {"type": "string", "maxLength": 4096},
                "values": {"type": "object", "additionalProperties": False,
                           "properties": {"$event": {"const": ""}}, "required": ["$event"]},
            },
        },
    },
    "required": ["action"],
}

SPEC_SCHEMA: dict[str, object] = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "root": {"type": "string", "pattern": "^[a-zA-Z][a-zA-Z0-9_-]{0,63}$"},
        "elements": {
            "type": "object", "minProperties": 1, "maxProperties": MAX_ELEMENTS,
            "propertyNames": {"pattern": "^[a-zA-Z][a-zA-Z0-9_-]{0,63}$"},
            "additionalProperties": {
                "oneOf": [
                    {
                        "type": "object", "additionalProperties": False,
                        "properties": {
                            "type": {"const": name}, "props": props,
                            "children": {"type": "array", "maxItems": 32, "uniqueItems": True,
                                         "items": {"type": "string", "maxLength": 64}},
                            "on": {"type": "object", "additionalProperties": False,
                                   "properties": {event: ACTION_SCHEMA for event in ("press", "submit", "confirm", "cancel")}},
                        },
                        "required": ["type", "props"],
                    }
                    for name, props in COMPONENT_SCHEMAS.items()
                ],
            },
        },
    },
    "required": ["root", "elements"],
}
SPEC_VALIDATOR = Draft202012Validator(SPEC_SCHEMA)


def validate_spec(value: object) -> dict[str, object]:
    """拒绝未知属性、外部资源、动作逃逸、循环和超出预算的组件树。"""
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("界面数据必须是有限的 JSON") from error
    if len(encoded.encode()) > MAX_BYTES:
        raise ValueError("界面数据过大")
    errors = list(SPEC_VALIDATOR.iter_errors(value))
    if errors:
        raise ValueError("界面组件、属性或动作不符合展示契约")
    if not isinstance(value, dict) or not isinstance(value["elements"], dict):
        raise ValueError("界面结构无效")
    elements = value["elements"]
    visited: set[str] = set()

    def visit(element_id: str, path: frozenset[str]) -> None:
        """检查可达性、深度、循环及重复引用。"""
        if element_id not in elements or element_id in path or len(path) >= MAX_DEPTH:
            raise ValueError("界面包含无效引用或嵌套过深")
        if element_id in visited:
            raise ValueError("界面组件不能重复挂载")
        visited.add(element_id)
        element = elements[element_id]
        for child in element.get("children", []):
            visit(child, path | {element_id})

    visit(value["root"], frozenset())
    if visited != elements.keys():
        raise ValueError("界面存在不可达组件")
    return json.loads(encoded)
