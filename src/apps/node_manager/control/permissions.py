"""节点控制 WebSocket 权限校验服务与异步 action 装饰器（支持节点与节点组上下文）。"""
from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from functools import wraps
from typing import Any, Literal

from asgiref.sync import sync_to_async

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.core.contracts.auth import PermissionContextInput


def _build_node_contexts(node_uuid: Any, node_group_ids: Sequence[int] | None = None) -> list[dict[str, str]] | None:
    if not node_uuid:
        return None
    uuid_str = str(node_uuid)
    contexts: list[dict[str, str]] = [{"node": uuid_str}]
    group_ids = list(node_group_ids) if node_group_ids is not None else []
    if node_group_ids is None:
        try:
            from src.apps.group.manager.models import NodeGroupMembership

            group_ids = list(
                NodeGroupMembership.objects.filter(node__uuid=uuid_str).values_list("group_id", flat=True)
            )
        except Exception:
            group_ids = []
    for gid in group_ids:
        contexts.append({"node": uuid_str, "node_group": str(gid)})
    return contexts


class NodeControlPermissionService:
    async def has_permission(
        self,
        user,
        permission: str | Sequence[str],
        *,
        mode: Literal["any", "all"] = "any",
        node_uuid: Any = None,
        node_group_ids: Sequence[int] | None = None,
        context: PermissionContextInput = None,
    ) -> bool:
        def _check() -> bool:
            if node_uuid is not None:
                from src.apps.core.authz.resource import default_resource_authz_service

                codes = [permission] if isinstance(permission, str) else list(permission)
                if mode == "all":
                    return all(default_resource_authz_service.can_node(user, node_uuid, c) for c in codes)
                return any(default_resource_authz_service.can_node(user, node_uuid, c) for c in codes)
            return authz.check_user_permission(user, permission, mode=mode, context=context)

        return await sync_to_async(_check)()


def ws_action_permission(
    permission: str | Sequence[str],
    *,
    mode: Literal["any", "all"] = "any",
    context_from_consumer: Callable[[Any], PermissionContextInput] | None = None,
    error_action: str = "error:permission_denied",
):
    """WebSocket action 异步处理器权限校验装饰器。"""

    def decorator(func):
        @wraps(func)
        async def wrapper(consumer, *args, **kwargs):
            user = getattr(consumer, "user", None) or getattr(consumer, "_node_control__user", None)
            if user is None:
                await consumer.send(json.dumps({"action": error_action, "data": {"reason": "unauthenticated"}}))
                return
            ctx = context_from_consumer(consumer) if context_from_consumer is not None else None
            node_uuid = None if ctx is not None else (
                getattr(consumer, "node_uuid", None) or getattr(consumer, "_node_control__node_uuid", None)
            )
            allowed = await permission_service.has_permission(
                user,
                permission,
                mode=mode,
                node_uuid=node_uuid,
                context=ctx,
            )
            if not allowed:
                await consumer.send(json.dumps({"action": error_action, "data": {"permission": permission}}))
                return
            return await func(consumer, *args, **kwargs)

        return wrapper

    return decorator


permission_service = NodeControlPermissionService()
