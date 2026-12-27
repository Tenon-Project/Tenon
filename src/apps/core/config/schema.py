"""配置字段规格：声明配置键的类型、默认值与敏感标记。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ConfigFieldSpec:
    """单个配置字段的声明规格。"""

    key: str
    value_type: str
    default: object
    sensitive: bool = False

