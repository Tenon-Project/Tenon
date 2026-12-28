"""插件宿主侧强制资源安全守卫（PluginResourceGuard）。

核心原则（Host-Enforced by Default）：
- 所有节点可用性、存在性、可见性过滤、集群继承、时间窗/过期判定以及通用节点
  操作鉴权全部由宿主自动强制执行，绝不依赖插件开发者手工编写；
- 永远以宿主 ``trusted_plugin_invocation_identity`` 的 ``final_user_id`` 为准，
  绝不信任插件自报的 ``is_superuser`` 或 ``allowed_nodes``；
- 后台任务（worker/scheduler 且无最终用户）必须通过受控后台服务能力校验并落审计日志，
  禁止伪造 ``user_id=1`` 超管。
"""
from __future__ import annotations

from src.plugin_sdk.optional_member import read_optional_member
from collections.abc import Sequence
from typing import Any
from uuid import UUID

from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.core.authz.service import AuthorizationDenied
from src.apps.plugin.core.invocation import trusted_plugin_invocation_identity
from src.apps.user_manager.models import User
from src.util.logger import Log

_BACKGROUND_SOURCES = frozenset({"worker", "scheduler", "system", "event"})


class PluginResourceGuard:
    """宿主侧插件资源鉴权统一守卫。"""

    @staticmethod
    def resolve_trusted_user(plugin_id: str) -> tuple[User | None, str, int | None]:
        """从宿主可信 invocation 上下文解析 (真实 User 对象, 调用来源, 原始 final_user_id)。"""
        identity = trusted_plugin_invocation_identity(plugin_id)
        source = str(read_optional_member(identity, lambda member: member.source, '') or "").strip().lower()
        final_user_id = read_optional_member(identity, lambda member: member.final_user_id, None)
        if final_user_id is None:
            return None, source, None
        user = User.objects.filter(id=int(final_user_id), disable=False).first()
        return user, source, int(final_user_id)

    @staticmethod
    def _is_authorized_background_call(
        plugin_id: str,
        source: str,
        plugin_capabilities: Sequence[str] | None,
        required_background_capability: str,
        *,
        final_user_id: int | None = None,
    ) -> bool:
        """判断后台无最终用户的调用是否命中受控后台服务能力而放行。"""
        # 只要上下文中绑定了 final_user_id（即使对应用户已禁用/不存在），绝不允许回退到后台能力放行
        if final_user_id is not None:
            return False
        if source not in _BACKGROUND_SOURCES:
            return False
        if not required_background_capability:
            return False
        caps = {str(c).strip() for c in (plugin_capabilities or ()) if str(c).strip()}
        if required_background_capability in caps:
            Log.info(
                f"[PluginResourceGuard] 后台受控服务放行 plugin={plugin_id} "
                f"source={source} cap={required_background_capability}"
            )
            return True
        return False

    @classmethod
    def authorize_node(
        cls,
        plugin_id: str,
        node_uuid: str | UUID,
        permission_code: str = "node.view",
        *,
        plugin_capabilities: Sequence[str] | None = None,
        background_capability: str = "",
        explicit_user: User | None = None,
    ) -> User | None:
        """校验当前插件调用对指定节点的权限；无权抛 AuthorizationDenied。"""
        clean_uuid = str(node_uuid or "").strip()
        if not clean_uuid:
            raise AuthorizationDenied("missing_node_uuid")

        if explicit_user is not None:
            user, source, final_user_id = explicit_user, "explicit", explicit_user.id
        else:
            user, source, final_user_id = cls.resolve_trusted_user(plugin_id)

        if user is None:
            if cls._is_authorized_background_call(
                plugin_id,
                source,
                plugin_capabilities,
                background_capability,
                final_user_id=final_user_id,
            ):
                return None
            raise AuthorizationDenied(f"plugin_node_access_denied:{permission_code}")

        default_resource_authz_service.require_node(user, clean_uuid, permission_code)
        return user

    @classmethod
    def authorize_group(
        cls,
        plugin_id: str,
        group_id: int | str,
        permission_code: str = "cluster.group.read",
        *,
        plugin_capabilities: Sequence[str] | None = None,
        background_capability: str = "",
        explicit_user: User | None = None,
    ) -> User | None:
        """校验当前插件调用对指定集群的权限；无权抛 AuthorizationDenied。"""
        clean_gid = str(group_id or "").strip()
        if not clean_gid:
            raise AuthorizationDenied("missing_group_id")

        if explicit_user is not None:
            user, source, final_user_id = explicit_user, "explicit", explicit_user.id
        else:
            user, source, final_user_id = cls.resolve_trusted_user(plugin_id)

        if user is None:
            if cls._is_authorized_background_call(
                plugin_id,
                source,
                plugin_capabilities,
                background_capability,
                final_user_id=final_user_id,
            ):
                return None
            raise AuthorizationDenied(f"plugin_group_access_denied:{permission_code}")

        default_resource_authz_service.require_group(user, clean_gid, permission_code)
        return user

    @classmethod
    def filter_visible_nodes(
        cls,
        plugin_id: str,
        permission_code: str = "node.view",
        *,
        base_qs=None,
        plugin_capabilities: Sequence[str] | None = None,
        background_capability: str = "",
        explicit_user: User | None = None,
    ):
        """返回当前插件调用可见的节点 QuerySet（SQL 索引下推）。"""
        from src.apps.node_manager.models import Node

        qs = base_qs if base_qs is not None else Node.objects.all()
        if explicit_user is not None:
            user, source, final_user_id = explicit_user, "explicit", explicit_user.id
        else:
            user, source, final_user_id = cls.resolve_trusted_user(plugin_id)

        if user is None:
            if cls._is_authorized_background_call(
                plugin_id,
                source,
                plugin_capabilities,
                background_capability,
                final_user_id=final_user_id,
            ):
                return qs
            return qs.none()
        return default_resource_authz_service.filter_nodes(user, permission_code, base_qs=qs)

    @classmethod
    def filter_visible_groups(
        cls,
        plugin_id: str,
        permission_code: str = "cluster.group.read",
        *,
        base_qs=None,
        plugin_capabilities: Sequence[str] | None = None,
        background_capability: str = "",
        explicit_user: User | None = None,
    ):
        """返回当前插件调用可见的集群 QuerySet（SQL 索引下推）。"""
        from src.apps.group.manager.models import Node_Group

        qs = base_qs if base_qs is not None else Node_Group.objects.all()
        if explicit_user is not None:
            user, source, final_user_id = explicit_user, "explicit", explicit_user.id
        else:
            user, source, final_user_id = cls.resolve_trusted_user(plugin_id)

        if user is None:
            if cls._is_authorized_background_call(
                plugin_id,
                source,
                plugin_capabilities,
                background_capability,
                final_user_id=final_user_id,
            ):
                return qs
            return qs.none()
        return default_resource_authz_service.filter_groups(user, permission_code, base_qs=qs)

    @classmethod
    def filter_node_uuids(
        cls,
        plugin_id: str,
        node_uuids: Sequence[str | UUID],
        permission_code: str = "node.view",
        *,
        mode: str = "filter",
        explicit_user: User | None = None,
    ) -> tuple[list[str], int]:
        """按方案 A 过滤批量节点 UUID，返回 (有权 UUID 列表, 跳过无权数)。"""
        clean_list = [str(u).strip() for u in node_uuids if str(u or "").strip()]
        if not clean_list:
            return [], 0
        qs = cls.filter_visible_nodes(
            plugin_id,
            permission_code,
            explicit_user=explicit_user,
        )
        allowed_set = {str(u) for u in qs.filter(uuid__in=clean_list).values_list("uuid", flat=True)}
        allowed = [u for u in clean_list if u in allowed_set]
        skipped = len(clean_list) - len(allowed)
        if mode == "all" and skipped > 0:
            raise AuthorizationDenied(f"strict_nodes_permission_denied:{permission_code}")
        if not allowed:
            raise AuthorizationDenied(f"no_authorized_nodes:{permission_code}")
        return allowed, skipped
