"""插件 SDK 资源作用域鉴权客户端（ctx.authz）。"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal


class AuthzClient:
    """挂接在 ``ctx.authz`` 上，供插件与 SDK 声明式装饰器调用宿主权威资源鉴权。"""

    def __init__(self, gateway: Any):
        """保存宿主注入的鉴权网关。"""
        self._gateway = gateway

    def check_global(self, permission: str, *, user_id: int | None = None) -> bool:
        """检查用户是否拥有全局权限。

        Args:
            permission: 全局权限码。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Returns:
            拥有该权限返回 ``True``，否则返回 ``False``。
        """
        return bool(
            self._gateway.call(
                "authz.check_global",
                {"permission": str(permission), "user_id": user_id},
            )
        )

    def require_global(self, permission: str, *, user_id: int | None = None) -> None:
        """要求全局权限，缺失时抛出异常。

        Args:
            permission: 全局权限码。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Raises:
            PermissionError: 用户缺少该全局权限时抛出。
        """
        if not self.check_global(permission, user_id=user_id):
            raise PermissionError(f"缺少权限: {permission}")

    def can_node(self, node_uuid: str, permission: str, *, user_id: int | None = None) -> bool:
        """检查用户是否拥有指定节点的权限。

        Args:
            node_uuid: 节点 UUID。
            permission: 节点权限码。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Returns:
            拥有该权限返回 ``True``，否则返回 ``False``。
        """
        return bool(
            self._gateway.call(
                "authz.can_node",
                {"node_uuid": str(node_uuid), "permission": str(permission), "user_id": user_id},
            )
        )

    def require_node(self, node_uuid: str, permission: str, *, user_id: int | None = None) -> None:
        """要求节点权限，缺失时抛出异常。

        Args:
            node_uuid: 节点 UUID。
            permission: 节点权限码。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Raises:
            PermissionError: 用户无权对该节点执行该操作时抛出。
        """
        if not self.can_node(node_uuid, permission, user_id=user_id):
            raise PermissionError(f"无权对节点 {node_uuid} 执行 {permission}")

    def can_group(self, group_id: int | str, permission: str, *, user_id: int | None = None) -> bool:
        """检查用户是否拥有指定集群的权限。

        Args:
            group_id: 集群 ID。
            permission: 集群权限码。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Returns:
            拥有该权限返回 ``True``，否则返回 ``False``。
        """
        return bool(
            self._gateway.call(
                "authz.can_group",
                {"group_id": str(group_id), "permission": str(permission), "user_id": user_id},
            )
        )

    def require_group(self, group_id: int | str, permission: str, *, user_id: int | None = None) -> None:
        """要求集群权限，缺失时抛出异常。

        Args:
            group_id: 集群 ID。
            permission: 集群权限码。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Raises:
            PermissionError: 用户无权对该集群执行该操作时抛出。
        """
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
        """按权限过滤节点 UUID 列表。

        Args:
            node_uuids: 待过滤的节点 UUID 序列。
            permission: 用于判定的节点权限码，默认 ``node.view``。
            mode: ``filter`` 仅返回有权限的节点，``all`` 返回全部节点。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Returns:
            二元组 ``(有权限的节点列表, 跳过的节点数量)``。
        """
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
        """返回用户在指定节点上的有效权限码列表。

        Args:
            node_uuid: 节点 UUID。
            user_id: 目标用户 ID；缺省时按当前最终用户判定。

        Returns:
            该用户在此节点上生效的权限码列表。
        """
        res = self._gateway.call(
            "authz.effective_node_permissions",
            {"node_uuid": str(node_uuid), "user_id": user_id},
        )
        return list(res.get("permissions", []))
