"""Validation and dispatch of the plugin node async event."""
from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from asgiref.sync import async_to_sync

from src.util.logger import Log


def _on_plugin_node_action(node_uuid: str, payload: dict[str, Any]) -> None:
    action = str(payload.get("action") or "").strip()
    raw_json = payload.get("payload_json")
    if not action.startswith("plugin:") or len(action) > 200 or not isinstance(raw_json, str):
        Log.warning(f"[GatewayAsync] 忽略非法 plugin node action node={node_uuid}")
        return
    if len(raw_json.encode("utf-8")) > 1024 * 1024:
        Log.warning(f"[GatewayAsync] 忽略超长 plugin node action node={node_uuid}")
        return
    try:
        data = json.loads(raw_json)
    except (TypeError, ValueError):
        Log.warning(f"[GatewayAsync] 忽略无效 JSON plugin node action node={node_uuid}")
        return
    if not isinstance(data, dict):
        Log.warning(f"[GatewayAsync] 忽略非对象 plugin node action node={node_uuid}")
        return
    event_node_uuid = str(data.get("node_uuid") or "").strip()
    if event_node_uuid and event_node_uuid.casefold() != node_uuid.casefold():
        Log.warning(f"[GatewayAsync] 拒绝节点身份不匹配的 plugin node action node={node_uuid}")
        return

    if action.endswith(":output_frame"):
        try:
            from src.apps.node_manager.services.output_envelope import settings_open_output, OutputEnvelopeError
            from src.apps.plugin.core.manager import plugin_manager
            if not node_uuid:
                raise OutputEnvelopeError("missing verified node identity")
            data = settings_open_output(node_uuid, action, data)
            result = async_to_sync(plugin_manager.handle_plugin_action)(
                action, data, authenticated_node_uuid=node_uuid,
            )
        except Exception:
            Log.warning("[GatewayAsync] encrypted reliable output unavailable or rejected")
            return
    else:
        from src.apps.plugin.core.manager import plugin_manager
        result = async_to_sync(plugin_manager.handle_plugin_action)(
            action, data, authenticated_node_uuid=node_uuid,
        )
    if result is None or (isinstance(result, Mapping) and result.get("error")):
        Log.warning(
            f"[GatewayAsync] plugin node action 处理失败 node={node_uuid} action={action}"
        )
