from __future__ import annotations

from asgiref.sync import sync_to_async

from src.util.logger import Log


_CAPABILITY_FIELDS = {
    "platform", "version", "distribution", "service_backend", "firewall_backend", "service_operations",
    "firewall_capabilities", "elevated", "restricted", "reasons", "detected_at",
}
_RESULT_FIELDS = {
    "request_id", "ok", "operation", "platform", "backend", "before", "after", "changes", "error_code",
    "message", "raw_error_summary", "rollback_performed", "rollback_ok", "duration_ms",
}


async def capabilities(consumer, data: dict) -> None:
    if not isinstance(data, dict) or set(data) - _CAPABILITY_FIELDS:
        Log.warning("节点系统管理能力 payload 非法")
        return
    from src.apps.node_manager.services.system_management import NodeSystemManagementService
    await sync_to_async(NodeSystemManagementService.handle_capabilities, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


async def result(consumer, data: dict) -> None:
    if not isinstance(data, dict) or set(data) - _RESULT_FIELDS:
        Log.warning("节点系统管理结果 payload 非法")
        return
    from src.apps.node_manager.services.system_management import NodeSystemManagementService
    await sync_to_async(NodeSystemManagementService.handle_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)
