"""示例插件读取事件必须只经冻结 DTO 字段的静态边界测试。"""
from __future__ import annotations

from pathlib import Path


PLUGIN_ROOT = Path(__file__).resolve().parents[1]


def test_example_plugin_reads_plugin_events_through_frozen_dto_fields_only():
    """后端源码不得用 getattr 动态读取事件属性，只能访问冻结 DTO 字段。"""
    source = (PLUGIN_ROOT / "backend" / "__init__.py").read_text(encoding="utf-8")

    assert "getattr(event," not in source
    assert "event.name" in source
    assert "event.data" in source
