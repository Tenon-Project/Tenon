from __future__ import annotations

import time

from django.core.cache import cache

from src.util.logger import Log


RESPONSE_TTL_SECONDS = 120


def _node_uuid_from_consumer(consumer) -> str:
    return str(
        consumer._node_client__node_uuid
        or (consumer.scope or {}).get("node_uuid")
        or ""
    ).strip()


def _response_cache_key(node_uuid: str, request_id: str) -> str:
    return f"node_action:{node_uuid}:{request_id}"


@Log.catch
async def action_failed(consumer, data: dict) -> None:
    if not isinstance(data, dict):
        return
    request_id = str(data.get("request_id") or "").strip()
    if not request_id:
        return
    node_uuid = _node_uuid_from_consumer(consumer)
    if not node_uuid:
        return
    result = {
        "request_id": request_id,
        "action": str(data.get("action") or ""),
        "ok": False,
        "error": str(data.get("error") or "node action failed")[:1024],
    }
    cache.set(
        _response_cache_key(node_uuid, request_id),
        {
            "request_id": request_id,
            "node_uuid": node_uuid,
            "status": "failed",
            "result": result,
            "updated_at": int(time.time()),
        },
        timeout=RESPONSE_TTL_SECONDS,
    )
    try:
        from src.apps.core.realtime.pending_result import pending_result_store

        pending_result_store.resolve(request_id, result)
    except Exception as exc:
        Log.warning(f"resolve node action failure result failed request_id={request_id}: {exc}")
