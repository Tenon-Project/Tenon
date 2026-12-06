from __future__ import annotations

from asgiref.sync import sync_to_async

from src.apps.container_image.api.registry_account_manager import (
    resolve_registry_auth_by_account_id,
    resolve_registry_auth_for_node,
)
from src.apps.node_manager.api.docker_manager import (
    normalize_docker_action,
    required_docker_permission,
)
from src.apps.node_manager.control.files import TOO_MANY_REQUESTS_MESSAGE
from src.apps.node_manager.control.session import TooManyPendingRequests


async def docker_manager_response(consumer, event):
    payload = event.get("payload") or {}
    consumer._node_control__session.complete_docker_request(payload.get("request_id"))
    await consumer.send_action(event.get("action", "docker:error"), payload)


async def docker_manager_request(consumer, data):
    request_id = (data or {}).get("request_id")

    async def send_error(msg: str, msg_key: str | None = None):
        await consumer.send_action("docker:error", {
            "request_id": request_id,
            "ok": False,
            "message": {"key": msg_key} if msg_key else msg,
            "code": "ERROR",
        })

    node_base_info = consumer._node_control__node_base_info
    if not node_base_info or not node_base_info.online:
        return await send_error("节点未在线，无法执行Docker管理操作", "api.node.dockerNodeOffline")
    resource, operation, node_action = normalize_docker_action(
        (data or {}).get("resource"),
        (data or {}).get("operation"),
    )
    if not node_action:
        return await send_error("不支持的Docker管理操作", "api.node.dockerActionUnsupported")
    required_perm = required_docker_permission(operation)
    has_permission = await consumer.has_permission(required_perm)
    if not has_permission:
        return await send_error("当前无Docker管理权限", "api.node.dockerPermissionDenied")
    payload = dict(data or {})
    payload["resource"] = resource
    payload["operation"] = operation
    # 前端发送的 registry_auth 视为不可信，统一由面板后端签发
    payload.pop("registry_auth", None)
    registry_auth = await sync_to_async(_resolve_registry_auth)(
        payload, resource, operation, consumer._node_control__node_uuid,
    )
    if registry_auth:
        payload["registry_auth"] = registry_auth
    # 容器创建时补齐内置仓库镜像的临时拉取凭证
    if resource == "container" and operation == "create":
        from src.apps.node_manager.services.docker_registry_auth import prepare_container_create_payload
        payload = await sync_to_async(prepare_container_create_payload)(
            payload, creator=consumer._node_control__user,
        )
    await send_docker_manager_action(consumer, node_action, payload)


def _resolve_registry_auth(payload: dict, resource: str, operation: str, node_uuid: str) -> dict | None:
    """根据 payload 中的仓库账户 ID 或镜像引用解析认证信息。

    优先使用显式指定的 registry_account_id，其次根据镜像引用自动匹配。

    Args:
        payload: 请求 payload。
        resource: 规范化后的资源类型。
        operation: 规范化后的操作类型。
        node_uuid: 目标节点 UUID。

    Returns:
        Docker AuthConfig 字典或 None。
    """
    # 仅在镜像拉取和容器创建时注入
    if not ((resource == "image" and operation == "pull") or (resource == "container" and operation == "create")):
        return None

    # 优先使用显式指定的仓库账户 ID
    account_id = payload.get("registry_account_id")
    if account_id:
        try:
            account_id = int(account_id)
        except (TypeError, ValueError):
            account_id = None
        if account_id:
            auth = resolve_registry_auth_by_account_id(account_id, node_uuid=str(node_uuid))
            if auth:
                return auth

    # 根据镜像引用自动匹配仓库账户
    repository = payload.get("repository", "")
    if not repository and resource == "container":
        repository = payload.get("image", "")
    if repository:
        auth = resolve_registry_auth_for_node(node_uuid, repository)
        if auth:
            return auth

    return None


async def send_docker_manager_action(consumer, action: str, data: dict | None):
    try:
        payload = consumer._node_control__session.register_docker_request(
            action=action,
            payload=data,
            user_id=consumer._node_control__userID,
        )
    except TooManyPendingRequests as exc:
        return await consumer.send_action("docker:error", {
            "request_id": exc.request_id,
            "ok": False,
            "message": TOO_MANY_REQUESTS_MESSAGE,
            "code": "TOO_MANY_PENDING_REQUESTS",
        })
    await consumer.send_to_node(
        "docker_action",
        payload=payload,
        payload_key="data",
        action=action,
        sender_channel=consumer.channel_name,
        request_user_id=consumer._node_control__userID,
    )
