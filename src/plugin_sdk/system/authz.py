"""插件 SDK 资源作用域鉴权客户端（ctx.authz）。"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal


class AuthzClient:
    """挂接在 ``ctx.authz`` 上，供插件与 SDK 声明式装饰器调用宿主权威资源鉴权。"""

    def __init__(self, gateway: Any):
        self._gateway = gateway

    def check_global(self, permission: str, *, user_id: int | None = None) -> bool:
        return bool(
            self._gateway.call(
                "authz.check_global",
                {"permission": str(permission), "user_id": user_id},
            )
        )

    def require_global(self, permission: str, *, user_id: int | None = None) -> None:
        if not self.check_global(permission, user_id=user_id):
            raise PermissionError(f"缺少权限: {permission}")

    def can_node(self, node_uuid: str, permission: str, *, user_id: int | None = None) -> bool:
        return bool(
            self._gateway.call(
                "authz.can_node",
                {"node_uuid": str(node_uuid), "permission": str(permission), "user_id": user_id},
            )
        )

    def require_node(self, node_uuid: str, permission: str, *, user_id: int | None = None) -> None:
        if not self.can_node(node_uuid, permission, user_id=user_id):
            raise PermissionError(f"无权对节点 {node_uuid} 执行 {permission}")

    def can_group(self, group_id: int | str, permission: str, *, user_id: int | None = None) -> bool:
        return bool(
            self._gateway.call(
                "authz.can_group",
                {"group_id": str(group_id), "permission": str(permission), "user_id": user_id},
            )
        )

    def require_group(self, group_id: int | str, permission: str, *, user_id: int | None = None) -> None:
        if not self.can_group(group_id, permission, user_id=user_id):
            raise PermissionError(f"无权对集群 {group_id} 执行 {permission}")

    def filter_node_uuids(
        self,
        node_uuids: Sequence[str],
        permission: str = "node.view",
        *,
        mode: Literal["filter", "all"] = "filter",
        user_id: int | None = None,
    ) -> tuple[list[str], int]:
        res = self._gateway.call(
            "authz.filter_node_uuids",
            {
                "node_uuids": [str(u) for u in node_uuids],
                "permission": str(permission),
                "mode": mode,
                "user_id": user_id,
            },
        )
        return list(res.get("authorized", [])), int(res.get("skipped", 0))

    def effective_node_permissions(self, node_uuid: str, *, user_id: int | None = None) -> list[str]:
        res = self._gateway.call(
            "authz.effective_node_permissions",
            {"node_uuid": str(node_uuid), "user_id": user_id},
        )
        return list(res.get("permissions", []))
