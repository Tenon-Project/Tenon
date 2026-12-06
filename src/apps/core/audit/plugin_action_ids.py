"""插件动态审计 action_id 编解码。"""
from __future__ import annotations

from urllib.parse import quote, unquote


PREFIX = "plugin:"


def encode_plugin_audit_action_id(plugin_id: str, module: str, action: str) -> str:
    """将插件审计三元组编码为稳定 action_id。"""
    return PREFIX + ":".join(
        quote(str(part), safe="")
        for part in (plugin_id, module, action)
    )


def decode_plugin_audit_action_id(action_id: str) -> tuple[str, str, str] | None:
    """解析插件动态审计 action_id，格式不合法时返回 None。"""
    if not action_id.startswith(PREFIX):
        return None
    parts = action_id[len(PREFIX):].split(":")
    if len(parts) != 3:
        return None
    return tuple(unquote(part) for part in parts)
