"""集群联邦用例服务：统一权限、对象范围和事务边界。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping
from uuid import UUID

from django.db import IntegrityError, transaction

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.group.manager.models import ClusterFederation, FederationMember, Node_Group
from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
from src.util.logger import Log


def _write_federation_audit(action_id: str, actor, content: str, payload: dict) -> None:
    """写入集群联邦审计记录，失败时仅记录告警。

    Args:
        action_id: 已注册的审计动作标识。
        actor: 操作用户实例。
        content: 审计描述文本。
        payload: 审计附带字段字典。
    """
    try:
        from src.apps.core.audit.actions import write_registered_audit

        write_registered_audit(
            action_id=action_id,
            actor=actor,
            content=content,
            payload=payload,
        )
    except Exception as exc:
        Log.warning(f"联邦审计写入失败 action={action_id}: {exc}")


class FederationNotFoundError(LookupError):
    """集群联邦不存在时抛出的异常。"""
    pass


class FederationConflictError(ValueError):
    """集群联邦存在命名或状态冲突时抛出的异常。"""
    pass


@dataclass(frozen=True)
class FederationMemberSpec:
    """联邦成员定义的值对象。"""
    group_id: int
    role: str
    order: int


@dataclass(frozen=True)
class FederationMutationSpec:
    """联邦创建或更新参数的值对象。"""
    name: str
    description: str
    abort_policy: str
    members: tuple[FederationMemberSpec, ...]

    @classmethod
    def from_validated(cls, payload: Mapping[str, object]) -> "FederationMutationSpec":
        """从已校验请求负载构建联邦变更规格。

        Args:
            payload: 经过序列化器校验的参数映射。

        Returns:
            不可变的 ``FederationMutationSpec`` 实例。
        """
        member_rows = payload.get("members") or []
        members = tuple(
            FederationMemberSpec(
                group_id=int(row["group_id"]),
                role=str(row.get("role") or "production"),
                order=int(row.get("order") if row.get("order") is not None else index),
            )
            for index, row in enumerate(member_rows)
        )
        return cls(
            name=str(payload.get("name") or "").strip(),
            description=str(payload.get("description") or ""),
            abort_policy=str(payload.get("abort_policy") or "on_failure"),
            members=members,
        )


class FederationService:
    """集群联邦管理领域服务。"""

    @staticmethod
    def _parse_uuid(federation_uuid: str) -> UUID:
        """解析联邦 UUID 字符串。

        Args:
            federation_uuid: 联邦 UUID 字符串。

        Returns:
            解析后的 ``UUID`` 对象。

        Raises:
            FederationNotFoundError: 字符串不是合法 UUID 时抛出。
        """
        try:
            return UUID(str(federation_uuid))
        except (TypeError, ValueError, AttributeError) as exc:
            raise FederationNotFoundError("联邦不存在") from exc

    @staticmethod
    def _require_permission(actor, permission: str) -> None:
        """校验操作用户是否具备指定联邦权限。

        Args:
            actor: 操作用户实例。
            permission: 权限码。

        Raises:
            PermissionError: 用户为空或缺少指定权限时抛出。
        """
        if not actor or (
            not authz.is_superuser(actor)
            and not authz.check_user_permission(actor, permission)
        ):
            raise PermissionError(f"缺少权限: {permission}")

    @staticmethod
    def _queryset():
        """返回预加载创建者与成员节点组的联邦查询集。

        Returns:
            预加载关联数据的 ``QuerySet``。
        """
        return (
            ClusterFederation.objects
            .select_related("creator")
            .prefetch_related("members__group")
        )

    @staticmethod
    def _can_access_federation(actor, federation: ClusterFederation) -> bool:
        """判断用户是否有权访问指定联邦。

        Args:
            actor: 操作用户实例。
            federation: 集群联邦实例。

        Returns:
            是否允许访问。
        """
        if authz.is_superuser(actor) or authz.check_user_permission(actor, "cluster.group.edit"):
            return True
        members = list(federation.members.all())
        if not members:
            return federation.creator_id == getattr(actor, "id", None)
        visible_ids = GroupAccessRepository.visible_group_ids_for_user(actor)
        return all(member.group_id in visible_ids for member in members)

    @classmethod
    def list_for_user(cls, actor) -> list[ClusterFederation]:
        """列出用户有权访问的全部集群联邦。

        Args:
            actor: 操作用户实例。

        Returns:
            按创建时间倒序排列的联邦实例列表。
        """
        cls._require_permission(actor, "cluster.federation.read")
        return [
            federation
            for federation in cls._queryset().order_by("-created_at")
            if cls._can_access_federation(actor, federation)
        ]

    @classmethod
    def get_for_user(cls, actor, federation_uuid: str, permission: str = "cluster.federation.read") -> ClusterFederation:
        """按权限与对象范围获取单个集群联邦。

        Args:
            actor: 操作用户实例。
            federation_uuid: 联邦 UUID 字符串。
            permission: 需要校验的联邦权限码。

        Returns:
            匹配的 ``ClusterFederation`` 实例。

        Raises:
            FederationNotFoundError: 联邦不存在时抛出。
            PermissionError: 用户无权限访问该联邦时抛出。
        """
        cls._require_permission(actor, permission)
        federation = cls._queryset().filter(uuid=cls._parse_uuid(federation_uuid)).first()
        if federation is None:
            raise FederationNotFoundError("联邦不存在")
        if not cls._can_access_federation(actor, federation):
            raise PermissionError("当前无权限访问该联邦")
        return federation

    @staticmethod
    def _resolve_member_groups(actor, members: Iterable[FederationMemberSpec]) -> dict[int, Node_Group]:
        """校验并解析联邦成员对应的节点组映射。

        Args:
            actor: 操作用户实例。
            members: 联邦成员规格集合。

        Returns:
            以节点组 ID 为键的 ``Node_Group`` 映射。

        Raises:
            ValueError: 成员组重复或节点组不存在时抛出。
            PermissionError: 用户无权访问任一成员组时抛出。
        """
        members = tuple(members)
        group_ids = [member.group_id for member in members]
        if len(set(group_ids)) != len(group_ids):
            raise ValueError("联邦成员组不能重复")
        groups = {group.id: group for group in Node_Group.objects.filter(id__in=group_ids)}
        missing = [group_id for group_id in group_ids if group_id not in groups]
        if missing:
            raise ValueError(f"节点组不存在: {missing}")
        for group in groups.values():
            if not GroupAccessRepository.can_access_group(actor, group):
                raise PermissionError(f"无权访问节点组 [{group.name}]")
        return groups

    @classmethod
    def create(cls, actor, spec: FederationMutationSpec) -> ClusterFederation:
        """创建集群联邦及其成员关系。

        Args:
            actor: 操作用户实例。
            spec: 联邦创建规格。

        Returns:
            新建并重新加载关联后的 ``ClusterFederation`` 实例。

        Raises:
            ValueError: 联邦名称为空或成员校验失败时抛出。
            FederationConflictError: 联邦名称已存在时抛出。
        """
        cls._require_permission(actor, "cluster.federation.write")
        if not spec.name:
            raise ValueError("联邦名称不能为空")
        groups = cls._resolve_member_groups(actor, spec.members)
        try:
            with transaction.atomic():
                federation = ClusterFederation.objects.create(
                    name=spec.name,
                    description=spec.description,
                    creator=actor,
                    abort_policy=spec.abort_policy,
                )
                FederationMember.objects.bulk_create([
                    FederationMember(
                        federation=federation,
                        group=groups[member.group_id],
                        role=member.role,
                        order=member.order,
                    )
                    for member in spec.members
                ])
                transaction.on_commit(lambda: _write_federation_audit(
                    "cluster_federation.created",
                    actor,
                    f"创建联邦 [{federation.name}]",
                    {"federation_uuid": str(federation.uuid), "member_group_ids": sorted(groups)},
                ))
        except IntegrityError as exc:
            raise FederationConflictError(f"联邦名称 [{spec.name}] 已存在") from exc
        return cls._queryset().get(uuid=federation.uuid)

    @classmethod
    def update(cls, actor, federation_uuid: str, spec: FederationMutationSpec) -> ClusterFederation:
        """更新集群联邦配置与成员列表。

        Args:
            actor: 操作用户实例。
            federation_uuid: 联邦 UUID 字符串。
            spec: 联邦更新规格。

        Returns:
            更新后的 ``ClusterFederation`` 实例。

        Raises:
            ValueError: 联邦名称为空或成员校验失败时抛出。
            FederationNotFoundError: 联邦不存在时抛出。
            PermissionError: 用户无权修改该联邦时抛出。
            FederationConflictError: 联邦名称与其他联邦冲突时抛出。
        """
        cls._require_permission(actor, "cluster.federation.write")
        if not spec.name:
            raise ValueError("联邦名称不能为空")
        groups = cls._resolve_member_groups(actor, spec.members)
        try:
            with transaction.atomic():
                federation = (
                    ClusterFederation.objects.select_for_update()
                    .filter(uuid=cls._parse_uuid(federation_uuid))
                    .first()
                )
                if federation is None:
                    raise FederationNotFoundError("联邦不存在")
                # 锁定后再校验旧对象，避免在权限检查和写入之间替换成员。
                locked = cls._queryset().get(uuid=federation.uuid)
                if not cls._can_access_federation(actor, locked):
                    raise PermissionError("当前无权限修改该联邦")
                federation.name = spec.name
                federation.description = spec.description
                federation.abort_policy = spec.abort_policy
                federation.save(update_fields=["name", "description", "abort_policy"])
                FederationMember.objects.filter(federation=federation).delete()
                FederationMember.objects.bulk_create([
                    FederationMember(
                        federation=federation,
                        group=groups[member.group_id],
                        role=member.role,
                        order=member.order,
                    )
                    for member in spec.members
                ])
                transaction.on_commit(lambda: _write_federation_audit(
                    "cluster_federation.updated",
                    actor,
                    f"更新联邦 [{federation.name}]",
                    {"federation_uuid": str(federation.uuid), "member_group_ids": sorted(groups)},
                ))
        except IntegrityError as exc:
            raise FederationConflictError(f"联邦名称 [{spec.name}] 已存在") from exc
        return cls._queryset().get(uuid=federation.uuid)

    @classmethod
    def delete(cls, actor, federation_uuid: str) -> str:
        """删除指定集群联邦。

        Args:
            actor: 操作用户实例。
            federation_uuid: 联邦 UUID 字符串。

        Returns:
            被删除联邦的名称。

        Raises:
            FederationNotFoundError: 联邦不存在时抛出。
            PermissionError: 用户无权删除该联邦时抛出。
        """
        cls._require_permission(actor, "cluster.federation.write")
        with transaction.atomic():
            federation = (
                ClusterFederation.objects.select_for_update()
                .filter(uuid=cls._parse_uuid(federation_uuid))
                .first()
            )
            if federation is None:
                raise FederationNotFoundError("联邦不存在")
            locked = cls._queryset().get(uuid=federation.uuid)
            if not cls._can_access_federation(actor, locked):
                raise PermissionError("当前无权限删除该联邦")
            name = federation.name
            deleted_uuid = str(federation.uuid)
            federation.delete()
            transaction.on_commit(lambda: _write_federation_audit(
                "cluster_federation.deleted",
                actor,
                f"删除联邦 [{name}]",
                {"federation_uuid": deleted_uuid},
            ))
        return name

    @staticmethod
    def serialize(federation: ClusterFederation) -> dict:
        """将联邦模型及成员序列化为响应字典。

        Args:
            federation: 集群联邦实例。

        Returns:
            包含联邦信息与有序成员列表的字典。
        """
        members = sorted(federation.members.all(), key=lambda member: member.order)
        return {
            "uuid": str(federation.uuid),
            "name": federation.name,
            "description": federation.description,
            "creator_id": federation.creator_id,
            "creator_name": federation.creator.userName if federation.creator else "",
            "abort_policy": federation.abort_policy,
            "created_at": federation.created_at,
            "members": [
                {
                    "group_id": member.group_id,
                    "group_name": member.group.name if member.group else "",
                    "role": member.role,
                    "order": member.order,
                }
                for member in members
            ],
        }
