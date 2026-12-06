from __future__ import annotations

SENSITIVE_FIELD_NAMES = {"token", "password", "authorization", "signature", "node_token", "secret"}


def mask_sensitive_value(key: str, value: object) -> object:
    if key.lower() in SENSITIVE_FIELD_NAMES:
        return "***"
    return value

