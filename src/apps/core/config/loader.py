from __future__ import annotations

from src.apps.core.config.schema import ConfigFieldSpec


def default_config_values(fields: tuple[ConfigFieldSpec, ...]) -> dict[str, object]:
    return {field.key: field.default for field in fields}

