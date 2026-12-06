from asgiref.sync import sync_to_async
from uuid import UUID

from src.apps.node_manager.services.system_operations import NodeSystemOperationService


async def system_operation_result(consumer, data: dict):
    allowed_fields = {"request_id", "status", "error_code", "error_message"}
    if not isinstance(data, dict) or set(data) - allowed_fields:
        return
    try:
        UUID(str(data.get("request_id") or ""))
    except (TypeError, ValueError):
        return
    if data.get("status") not in {"accepted", "executing", "failed"}:
        return
    if not isinstance(data.get("error_code", ""), str) or not isinstance(data.get("error_message", ""), str):
        return
    await sync_to_async(NodeSystemOperationService.handle_node_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )
