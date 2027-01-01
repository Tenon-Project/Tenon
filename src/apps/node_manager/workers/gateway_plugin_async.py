"""插件节点异步事件的校验与派发。"""
from __future__ import annotations

import json
import threading
from time import monotonic
from collections.abc import Mapping
from typing import Any

from asgiref.sync import async_to_sync

from src.apps.core.business_logs.execution_binding import FRAME_ACTIONS
from src.util.logger import Log
from src.util.cache_keys import CACHE_KEY_UNKNOWN_OUTPUT_WARNING, CACHE_TTL_UNKNOWN_OUTPUT_WARNING


# One bounded local/time gate per worker, one shared TTL key across workers.
_UNKNOWN_OUTPUT_LOCK = threading.Lock()
_unknown_output_next_check = 0.0


def _warn_deferred_unknown_output() -> None:
    """Diagnose absent jobs without dumping content or acknowledging their bytes."""
    global _unknown_output_next_check
    with _UNKNOWN_OUTPUT_LOCK:
        now = monotonic()
        if now < _unknown_output_next_check:
            return
        _unknown_output_next_check = now + CACHE_TTL_UNKNOWN_OUTPUT_WARNING
    try:
        from django.core.cache import cache
        if not cache.add(CACHE_KEY_UNKNOWN_OUTPUT_WARNING, 1, timeout=CACHE_TTL_UNKNOWN_OUTPUT_WARNING):
            return
    except Exception:
        # Redis unavailable: local gate still prevents a warning loop.
        pass
    Log.warning("[GatewayAsync] 任务输出暂缓：任务记录不存在，未确认或删除节点日志；保留重放。")


def _on_plugin_node_action(node_uuid: str, payload: dict[str, Any]) -> None:
    """校验插件节点 action 载荷并派发到插件管理器处理。"""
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

    if action.endswith(":output_batch"):
        # Batches are only admitted via the dedicated authenticated consumer.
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
    if (action in FRAME_ACTIONS
            and result == {'status': 'deferred', 'reason': 'unknown_job'}):
        _warn_deferred_unknown_output()
        return
    if result is None or (isinstance(result, Mapping) and result.get("error")):
        Log.warning(
            f"[GatewayAsync] plugin node action 处理失败 node={node_uuid} action={action}"
        )


def dispatch_output_batch(node_uuid: str, event: dict) -> None:
    from src.apps.node_manager.services.output_envelope import settings_open_output
    from src.apps.plugin.core.manager import plugin_manager

    if not node_uuid or not isinstance(event, dict) or event.get("node_uuid") != node_uuid:
        raise ValueError("invalid node identity")
    message = event["plugin_node_action"]
    action = message["action"]
    if not isinstance(action, str) or not action.startswith("plugin:") or not action.endswith(":output_batch"):
        raise ValueError("invalid batch action")
    frame_action = action.removesuffix(":output_batch") + ":output_frame"
    if frame_action not in FRAME_ACTIONS:
        raise ValueError("unsupported output batch")
    payload = json.loads(message["payload_json"])
    if not isinstance(payload, dict) or set(payload) != {"frames"}:
        raise ValueError("invalid batch envelope")
    batch = payload["frames"]
    if not isinstance(batch, list) or not 1 <= len(batch) <= 8:
        raise ValueError("invalid batch size")
    from src.apps.node_manager.services.output_envelope import registered_output_gap_capable
    allow_gap = registered_output_gap_capable(action.split(":")[1])
    frames = [settings_open_output(node_uuid, frame_action, item, allow_gap=allow_gap) for item in batch]
    if any(frame.get("record_type") == "gap" for frame in frames) and (not allow_gap or len(frames) != 1):
        raise ValueError("capture gap requires its own negotiated output batch")
    first = frames[0]
    for idx, frame in enumerate(frames):
        if (frame["job_id"], frame["request_id"], frame["seq"]) != (
            first["job_id"], first["request_id"], first["seq"] + idx
        ):
            raise ValueError("mixed or unordered batch")
    result = async_to_sync(plugin_manager.handle_plugin_action)(
        action, {"frames": frames}, authenticated_node_uuid=node_uuid,
    )
    if not isinstance(result, Mapping) or type(result.get("ack_global_seq")) is not int or result["ack_global_seq"] < frames[-1]["seq"]:
        raise RuntimeError("output batch receipt pending")
