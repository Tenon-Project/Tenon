"""统一节点选择器 — 替代 GroupUtil.get_node_list() 的直接调用。

支持多种节点来源（静态组、动态规则、显式 UUID 列表、联邦），并落实
“有集群权、无部分/全部节点权”的方案 A：
- 校验用户对目标集群的权限（默认 ``cluster.group.read``，可按业务传 ``cluster.command.execute`` 等）；
- 对组内每个目标节点按 ``required_node_permission`` 求交集（防止集群权穿透单节点显式 deny）；
- 0 台目标节点有权：抛 ``PermissionError``（调用方返回 403，绝不创建空任务）；
- 部分节点无权：
  - 普通批量操作（``strict_all_targets=False``）：仅对有权子集执行并准确记录 ``denied_count``；
  - 强一致性编排（``strict_all_targets=True``，如联邦变更）：缺一即抛 ``PermissionError`` 整批拒绝。
"""
from __future__ import annotations

from enum import Enum
from typing import Sequence
import uuid as _uuid

from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.core.guard.contracts import TargetRef
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
from src.apps.node_manager.models import Node
from src.util.logger import Log


class ResolveTarget(Enum):
    """节点选择来源类型"""
    GROUP = "group"
    NODE_LIST = "node_list"
    DYNAMIC_RULE = "dynamic_rule"
    FEDERATION = "federation"


class NodeSelection:
    """不可变的节点选择结果。"""

    __slots__ = ("nodes", "source", "source_ref", "excluded_count", "denied_count")

    def __init__(
        self,
        nodes: tuple[Node, ...],
        source: ResolveTarget,
        source_ref: str = "",
        excluded_count: int = 0,
        denied_count: int = 0,
    ):
        """初始化节点选择结果。

        Args:
            nodes: 最终允许操作的节点元组。
            source: 节点选择来源类型。
            source_ref: 来源标识字符串。
            excluded_count: 被显式排除的节点数量。
            denied_count: 因权限不足被剔除的节点数量。
        """
        self.nodes = nodes
        self.source = source
        self.source_ref = source_ref
        self.excluded_count = excluded_count
        self.denied_count = denied_count

    def __repr__(self) -> str:
        """返回便于调试的选择结果字符串表示。

        Returns:
            节点数量与来源统计摘要。
        """
        return (
            f"NodeSelection(nodes={len(self.nodes)}, source={self.source.value}, "
            f"source_ref={self.source_ref!r}, excluded={self.excluded_count}, denied={self.denied_count})"
        )


def _intersect_nodes_with_permission(
    nodes: Sequence[Node],
    user,
    *,
    required_node_permission: str = "node.view",
    strict_all_targets: bool = False,
) -> tuple[tuple[Node, ...], int]:
    """按用户单节点权限求交集，实现方案 A。

    Args:
        nodes: 候选节点序列。
        user: 待鉴权用户实例。
        required_node_permission: 所需单节点权限码。
        strict_all_targets: 为 ``True`` 时任意节点无权即整体拒绝。

    Returns:
        由有权节点元组与被拒节点数量组成的二元组。

    Raises:
        PermissionError: 严格模式下存在无权节点，或全部节点均无权时抛出。
    """
    node_list = list(nodes)
    if not node_list:
        return (), 0
    permitted_uuids = {
        str(u)
        for u in node_membership_repo.filter_nodes_by_permission(
            [n.uuid for n in node_list], user, permission_code=required_node_permission
        )
    }
    allowed = tuple(n for n in node_list if str(n.uuid) in permitted_uuids)
    denied_count = len(node_list) - len(allowed)
    if strict_all_targets and denied_count > 0:
        raise PermissionError(f"严格模式拒绝：目标集合中有 {denied_count} 台节点无 {required_node_permission} 权限")
    if len(node_list) > 0 and len(allowed) == 0:
        raise PermissionError(f"用户对目标集群内的所有节点均无 {required_node_permission} 权限")
    return allowed, denied_count


class GroupResolver:
    """统一节点选择器，静态方法集合。"""

    @staticmethod
    def from_group(
        group: Node_Group,
        *,
        user,
        exclude: Sequence[Node] = (),
        required_cluster_permission: str = "cluster.group.read",
        required_node_permission: str = "node.view",
        strict_all_targets: bool = False,
    ) -> NodeSelection:
        """从静态节点组成员关系解析有权目标节点。

        Args:
            group: 目标节点组实例。
            user: 待鉴权用户实例。
            exclude: 需排除的节点序列。
            required_cluster_permission: 所需集群权限码。
            required_node_permission: 所需单节点权限码。
            strict_all_targets: 为 ``True`` 时任意节点无权即整体拒绝。

        Returns:
            节点选择结果对象。

        Raises:
            ValueError: 未传入 ``user`` 时抛出。
            PermissionError: 用户缺少集群权限或节点权限校验失败时抛出。
        """
        if user is None:
            raise ValueError("from_group 必须传入 user 参数，拒绝无鉴权上下文调用")

        if not default_resource_authz_service.can_group(user, group.id, required_cluster_permission):
            raise PermissionError(f"用户无权访问节点组 {group.id} ({required_cluster_permission})")

        all_nodes = list(node_membership_repo.get_nodes_by_group(group))
        exclude_set = {n.uuid for n in exclude}
        candidates = [n for n in all_nodes if n.uuid not in exclude_set]
        allowed, denied_count = _intersect_nodes_with_permission(
            candidates,
            user,
            required_node_permission=required_node_permission,
            strict_all_targets=strict_all_targets,
        )
        return NodeSelection(
            nodes=allowed,
            source=ResolveTarget.GROUP,
            source_ref=str(group.id),
            excluded_count=len(all_nodes) - len(candidates),
            denied_count=denied_count,
        )

    @staticmethod
    def from_node_list(
        node_uuids: list[str],
        user,
        exclude: Sequence[Node] = (),
        *,
        required_node_permission: str = "node.view",
        strict_all_targets: bool = False,
    ) -> NodeSelection:
        """从显式节点 UUID 列表解析有权目标节点。

        Args:
            node_uuids: 目标节点 UUID 列表。
            user: 待鉴权用户实例。
            exclude: 需排除的节点序列。
            required_node_permission: 所需单节点权限码。
            strict_all_targets: 为 ``True`` 时任意节点无权即整体拒绝。

        Returns:
            节点选择结果对象。

        Raises:
            ValueError: 未传入 ``user`` 时抛出。
            PermissionError: 严格模式下存在无权节点时抛出。
        """
        if user is None:
            raise ValueError("from_node_list 必须传入 user 参数，拒绝无鉴权上下文调用")

        permitted_uuids = node_membership_repo.filter_nodes_by_permission(
            node_uuids, user, permission_code=required_node_permission
        )
        denied_count = len(node_uuids) - len(permitted_uuids)
        if strict_all_targets and denied_count > 0:
            raise PermissionError(f"严格模式拒绝：请求的节点列表中有 {denied_count} 台节点无权限")

        if not permitted_uuids:
            Log.warning(f"用户 {getattr(user, 'userName', user)} 对请求的节点列表均无权限")
            return NodeSelection(
                nodes=(),
                source=ResolveTarget.NODE_LIST,
                source_ref="explicit",
                denied_count=denied_count,
            )

        nodes = list(Node.objects.filter(uuid__in=permitted_uuids).select_related("node_baseinfo"))
        exclude_set = {n.uuid for n in exclude}
        seen: set = set()
        unique_nodes: list[Node] = []
        for n in nodes:
            if n.uuid not in seen and n.uuid not in exclude_set:
                seen.add(n.uuid)
                unique_nodes.append(n)

        return NodeSelection(
            nodes=tuple(unique_nodes),
            source=ResolveTarget.NODE_LIST,
            source_ref="explicit",
            excluded_count=len(exclude),
            denied_count=denied_count,
        )

    @staticmethod
    def from_group_or_nodes(
        group: Node_Group | None = None,
        node_uuids: list[str] | None = None,
        exclude: Sequence[Node] = (),
        user=None,
        *,
        required_cluster_permission: str = "cluster.group.read",
        required_node_permission: str = "node.view",
        strict_all_targets: bool = False,
    ) -> NodeSelection:
        """优先按节点组解析目标节点，否则按显式节点 UUID 列表解析。

        Args:
            group: 可选的目标节点组实例。
            node_uuids: 可选的目标节点 UUID 列表。
            exclude: 需排除的节点序列。
            user: 待鉴权用户实例。
            required_cluster_permission: 所需集群权限码。
            required_node_permission: 所需单节点权限码。
            strict_all_targets: 为 ``True`` 时任意节点无权即整体拒绝。

        Returns:
            节点选择结果对象；组和列表均为空时返回空结果。
        """
        if group:
            return GroupResolver.from_group(
                group,
                exclude=exclude,
                user=user,
                required_cluster_permission=required_cluster_permission,
                required_node_permission=required_node_permission,
                strict_all_targets=strict_all_targets,
            )
        if node_uuids:
            return GroupResolver.from_node_list(
                node_uuids,
                exclude=exclude,
                user=user,
                required_node_permission=required_node_permission,
                strict_all_targets=strict_all_targets,
            )
        return NodeSelection(nodes=(), source=ResolveTarget.NODE_LIST)

    @staticmethod
    def from_dynamic_rule(
        group: Node_Group,
        *,
        user,
        exclude: Sequence[Node] = (),
        required_cluster_permission: str = "cluster.group.read",
        required_node_permission: str = "node.view",
        strict_all_targets: bool = False,
    ) -> NodeSelection:
        """从动态规则物化结果中解析有权目标节点。

        Args:
            group: 目标节点组实例。
            user: 待鉴权用户实例。
            exclude: 需排除的节点序列。
            required_cluster_permission: 所需集群权限码。
            required_node_permission: 所需单节点权限码。
            strict_all_targets: 为 ``True`` 时任意节点无权即整体拒绝。

        Returns:
            节点选择结果对象。

        Raises:
            ValueError: 未传入 ``user`` 时抛出。
            PermissionError: 用户缺少集群权限或节点权限校验失败时抛出。
        """
        if user is None:
            raise ValueError("from_dynamic_rule 必须传入 user 参数，拒绝无鉴权上下文调用")

        if not default_resource_authz_service.can_group(user, group.id, required_cluster_permission):
            raise PermissionError(f"用户无权访问节点组 {group.id} ({required_cluster_permission})")

        from src.apps.group.manager.models import NodeGroupResolution

        resolutions = NodeGroupResolution.objects.filter(
            group=group, source="rule"
        ).select_related("node__node_baseinfo").order_by("resolved_at", "node_id")

        exclude_set = {n.uuid for n in exclude}
        candidates = [r.node for r in resolutions if r.node.uuid not in exclude_set]
        allowed, denied_count = _intersect_nodes_with_permission(
            candidates,
            user,
            required_node_permission=required_node_permission,
            strict_all_targets=strict_all_targets,
        )
        return NodeSelection(
            nodes=allowed,
            source=ResolveTarget.DYNAMIC_RULE,
            source_ref=f"group:{group.id}",
            excluded_count=len(exclude),
            denied_count=denied_count,
        )

    @staticmethod
    def resolve(
        group: Node_Group,
        *,
        user,
        exclude: Sequence[Node] = (),
        requested_node_uuids: Sequence[str] | None = None,
        required_cluster_permission: str = "cluster.group.read",
        required_node_permission: str = "node.view",
        strict_all_targets: bool = False,
    ) -> NodeSelection:
        """按节点组类型（静态或动态）统一解析目标节点，并可选收窄至指定 UUID。

        Args:
            group: 目标节点组实例。
            user: 待鉴权用户实例。
            exclude: 需排除的节点序列。
            requested_node_uuids: 可选的显式节点 UUID 子集过滤条件。
            required_cluster_permission: 所需集群权限码。
            required_node_permission: 所需单节点权限码。
            strict_all_targets: 为 ``True`` 时任意节点无权即整体拒绝。

        Returns:
            节点选择结果对象。
        """
        from src.apps.group.manager.models import NodeGroupRule

        try:
            rule = group.dynamic_rule
            if rule.kind == "dynamic":
                selection = GroupResolver.from_dynamic_rule(
                    group,
                    user=user,
                    exclude=exclude,
                    required_cluster_permission=required_cluster_permission,
                    required_node_permission=required_node_permission,
                    strict_all_targets=strict_all_targets,
                )
            else:
                selection = GroupResolver.from_group(
                    group,
                    user=user,
                    exclude=exclude,
                    required_cluster_permission=required_cluster_permission,
                    required_node_permission=required_node_permission,
                    strict_all_targets=strict_all_targets,
                )
        except NodeGroupRule.DoesNotExist:
            selection = GroupResolver.from_group(
                group,
                user=user,
                exclude=exclude,
                required_cluster_permission=required_cluster_permission,
                required_node_permission=required_node_permission,
                strict_all_targets=strict_all_targets,
            )

        if requested_node_uuids is None:
            return selection

        wanted = {str(uuid) for uuid in requested_node_uuids}
        narrowed = tuple(node for node in selection.nodes if str(node.uuid) in wanted)
        return NodeSelection(
            nodes=narrowed,
            source=selection.source,
            source_ref=selection.source_ref,
            excluded_count=selection.excluded_count + (len(selection.nodes) - len(narrowed)),
            denied_count=selection.denied_count,
        )

    @staticmethod
    def from_federation(
        federation,
        *,
        user,
        roles: list[str] | None = None,
        exclude: Sequence[Node] = (),
        required_cluster_permission: str = "cluster.group.read",
        required_node_permission: str = "node.view",
        strict_all_targets: bool = True,
    ) -> list[tuple[Node_Group, NodeSelection]]:
        """按联邦成员顺序解析各组节点，并去重跨组重复节点。

        联邦编排默认采用 ``strict_all_targets=True``（强一致性，缺一即整批拒绝）。

        Args:
            federation: 集群联邦实例。
            user: 待鉴权用户实例。
            roles: 可选的成员角色过滤列表。
            exclude: 初始需排除的节点序列。
            required_cluster_permission: 所需集群权限码。
            required_node_permission: 所需单节点权限码。
            strict_all_targets: 为 ``True`` 时任意节点无权即整体拒绝。

        Returns:
            按执行顺序排列的 ``(节点组, 选择结果)`` 列表。

        Raises:
            ValueError: 未传入 ``user`` 时抛出。
            PermissionError: 任一成员组或目标节点无权限时抛出。
        """
        if user is None:
            raise ValueError("from_federation 必须传入 user 参数，拒绝无鉴权上下文调用")

        from src.apps.group.manager.models import FederationMember

        members_qs = FederationMember.objects.filter(
            federation=federation
        ).select_related("group").order_by("order")

        if roles:
            members_qs = members_qs.filter(role__in=roles)

        exclude_set = {n.uuid for n in exclude}
        exclude_seq = list(exclude)
        result: list[tuple[Node_Group, NodeSelection]] = []

        for member in members_qs:
            group = member.group
            selection = GroupResolver.resolve(
                group,
                user=user,
                exclude=exclude_seq,
                required_cluster_permission=required_cluster_permission,
                required_node_permission=required_node_permission,
                strict_all_targets=strict_all_targets,
            )
            new_excluded = [n for n in selection.nodes if n.uuid not in exclude_set]
            for n in new_excluded:
                exclude_set.add(n.uuid)
                exclude_seq.append(n)
            result.append((group, selection))

        return result


def _user_can_access_group(user, group: Node_Group) -> bool:
    """检查用户是否有权访问指定节点组。

    Args:
        user: 待鉴权用户实例。
        group: 目标节点组实例。

    Returns:
        是否允许访问。
    """
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    return GroupAccessRepository.can_access_group(user, group)


def resolve_group_preview_targets(
    group_id: object,
    node_uuids: object = (),
    *,
    limit: int = 50,
    user=None,
) -> tuple[str, tuple[TargetRef, ...], int]:
    """仅从 DB 只读解析属于目标集群的节点摘要（绝不发节点 RPC，防跨组泄露）。

    Args:
        group_id: 目标节点组 ID。
        node_uuids: 可选的节点 UUID 子集过滤集合。
        limit: 最多返回的节点摘要数量。
        user: 可选的待鉴权用户实例。

    Returns:
        由 ``(节点组名称, 节点目标引用元组, 总匹配数)`` 组成的三元组。
    """
    try:
        gid = int(group_id)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "", (), 0
    if gid <= 0:
        return "", (), 0
    if user is not None and not default_resource_authz_service.can_group(
        user, gid, "cluster.group.read"
    ):
        return "", (), 0
    group = Node_Group.objects.filter(id=gid).only("id", "name").first()
    if group is None:
        return "", (), 0

    from src.apps.group.manager.models import NodeGroupRule

    is_dynamic = NodeGroupRule.objects.filter(group_id=gid, kind="dynamic").exists()
    if is_dynamic:
        queryset = Node.objects.filter(
            group_resolutions__group_id=gid,
            group_resolutions__source="rule",
        )
    else:
        queryset = Node.objects.filter(group_memberships__group_id=gid)

    if isinstance(node_uuids, (list, tuple, set, frozenset)) and len(node_uuids) > 0:
        parsed_uuids: list[_uuid.UUID] = []
        for raw_uuid in node_uuids:
            try:
                parsed_uuids.append(_uuid.UUID(str(raw_uuid)))
            except (TypeError, ValueError, AttributeError):
                continue
        if not parsed_uuids:
            return str(group.name or ""), (), 0
        queryset = queryset.filter(uuid__in=parsed_uuids)

    if user is not None:
        candidate_uuids = list(queryset.distinct().values_list("uuid", flat=True))
        permitted = node_membership_repo.filter_nodes_by_permission(
            candidate_uuids, user, permission_code="node.view"
        )
        if not permitted:
            return str(group.name or ""), (), 0
        queryset = queryset.filter(uuid__in=list(permitted))

    total = queryset.distinct().count()
    rows = list(
        queryset.distinct()
        .order_by("name", "uuid")
        .values("uuid", "name", "node_baseinfo__online")[: max(1, int(limit))]
    )
    items: list[TargetRef] = []
    for row in rows:
        online = row.get("node_baseinfo__online")
        if online is True:
            status = "online"
        elif online is False:
            status = "offline"
        else:
            status = "unknown"
        items.append(
            TargetRef(
                id=str(row["uuid"]),
                label=str(row["name"]),
                status=status,
            )
        )
    return str(group.name or ""), tuple(items), total


group_resolver = GroupResolver()
