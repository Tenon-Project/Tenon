from __future__ import annotations

from src.apps.node_manager.control.session import TooManyPendingRequests
from src.apps.node_manager.protocol import (
    FILE_MANAGER_CHMOD,
    FILE_MANAGER_DELETE,
    FILE_MANAGER_LIST,
    FILE_MANAGER_MKDIR,
    FILE_MANAGER_READ,
    FILE_MANAGER_RENAME,
    FILE_MANAGER_UPLOAD,
    FILE_MANAGER_WRITE,
)
from src.util.permissions import (
    PERM_MANAGE_NODE_FILE,
    PERM_MANAGE_NODE_FILE_CHMOD,
    PERM_MANAGE_NODE_FILE_DELETE,
    PERM_MANAGE_NODE_FILE_READ,
    PERM_MANAGE_NODE_FILE_UPLOAD,
    PERM_MANAGE_NODE_FILE_WRITE,
)


TOO_MANY_REQUESTS_MESSAGE = {"key": "api.common.tooManyRequests"}


async def file_manager_response(consumer, event):
    payload = event.get("payload") or {}
    consumer._node_control__session.complete_file_request(payload.get("request_id"))
    await consumer.send_action(event.get("action", "node_file:error"), payload)


async def file_manager_list(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_LIST, data, PERM_MANAGE_NODE_FILE)


async def file_manager_read(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_READ, data, PERM_MANAGE_NODE_FILE_READ)


async def file_manager_write(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_WRITE, data, PERM_MANAGE_NODE_FILE_WRITE)


async def file_manager_mkdir(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_MKDIR, data, PERM_MANAGE_NODE_FILE_WRITE)


async def file_manager_delete(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_DELETE, data, PERM_MANAGE_NODE_FILE_DELETE)


async def file_manager_rename(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_RENAME, data, PERM_MANAGE_NODE_FILE_WRITE)


async def file_manager_chmod(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_CHMOD, data, PERM_MANAGE_NODE_FILE_CHMOD)


async def file_manager_upload(consumer, data):
    await send_file_manager_action(consumer, FILE_MANAGER_UPLOAD, data, PERM_MANAGE_NODE_FILE_UPLOAD)


async def send_file_manager_action(consumer, action: str, data: dict | None, required_permission: str):
    if not await consumer.has_permission(required_permission):
        await consumer.send_action("node_file:error", {
            "request_id": (data or {}).get("request_id"),
            "ok": False,
            "message": {"key": "api.common.permissionDenied"},
            "code": "PERMISSION_DENIED",
        })
        return
    try:
        payload = consumer._node_control__session.register_file_request(
            action=action,
            payload=data,
            user_id=consumer._node_control__userID,
        )
    except TooManyPendingRequests as exc:
        return await consumer.send_action("node_file:error", {
            "request_id": exc.request_id,
            "ok": False,
            "message": TOO_MANY_REQUESTS_MESSAGE,
            "code": "TOO_MANY_PENDING_REQUESTS",
        })
    await consumer.send_to_node(
        "file_manager_action",
        payload=payload,
        payload_key="data",
        action=action,
        sender_channel=consumer.channel_name,
    )


FILE_MANAGER_ACTIONS = {
    "node_file:list": file_manager_list,
    "node_file:read": file_manager_read,
    "node_file:write": file_manager_write,
    "node_file:mkdir": file_manager_mkdir,
    "node_file:delete": file_manager_delete,
    "node_file:rename": file_manager_rename,
    "node_file:chmod": file_manager_chmod,
    "node_file:upload": file_manager_upload,
}
