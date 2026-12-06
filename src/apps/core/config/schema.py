from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ConfigFieldSpec:
    key: str
    value_type: str
    default: object
    sensitive: bool = False

