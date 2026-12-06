"""受控展示组件树的服务端边界回归。"""
from __future__ import annotations

import pytest

from src.apps.agent.ui.schema import validate_spec


def test_accept_bounded_form() -> None:
    """允许声明式表单，返回独立的 JSON 快照。"""
    spec = {"root": "form", "elements": {
        "form": {"type": "Form", "props": {}, "children": ["name"], "on": {"submit": {"action": "respond", "params": {"values": {"$event": ""}}}}},
        "name": {"type": "Input", "props": {"name": "name", "label": "任务名称", "maxLength": 100}},
    }}
    result = validate_spec(spec)
    assert result == spec
    assert result is not spec


@pytest.mark.parametrize("element", [
    {"type": "Image", "props": {"src": "https://example.com/a.png"}},
    {"type": "Text", "props": {"text": "标题", "html": "<script>alert(1)</script>"}},
    {"type": "Input", "props": {"name": "secret", "inputType": "password"}},
    {"type": "Card", "props": {"background": "url(https://example.com)"}},
    {"type": "Button", "props": {"label": "执行"}, "on": {"press": {"action": "execute"}}},
])
def test_reject_untrusted_elements(element: dict[str, object]) -> None:
    """外部资源、未知属性、敏感输入及宿主动作均不可声明。"""
    with pytest.raises(ValueError):
        validate_spec({"root": "x", "elements": {"x": element}})


def test_reject_cycles_duplicates_unreachable_and_budget() -> None:
    """组件树必须有界、唯一挂载并完全可达。"""
    invalid = [
        {"root": "x", "elements": {"x": {"type": "Col", "props": {}, "children": ["x"]}}},
        {"root": "x", "elements": {"x": {"type": "Col", "props": {}, "children": ["y", "y"]}, "y": {"type": "Text", "props": {"text": "y"}}}},
        {"root": "x", "elements": {"x": {"type": "Text", "props": {"text": "visible"}}, "y": {"type": "Text", "props": {"text": "hidden"}}}},
        {"root": "x", "elements": {"x": {"type": "Text", "props": {"text": "x" * 65537}}}},
    ]
    for value in invalid:
        with pytest.raises(ValueError):
            validate_spec(value)
