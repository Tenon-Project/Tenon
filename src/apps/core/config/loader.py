"""配置加载：从字段规格生成默认配置值。"""

from __future__ import annotations

from src.apps.core.config.schema import ConfigFieldSpec


def default_config_values(fields: tuple[ConfigFieldSpec, ...]) -> dict[str, object]:
    """按字段规格生成 键 → 默认值 的配置字典。"""
    return {field.key: field.default for field in fields}

