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
    pass


class FederationConflictError(ValueError):
    pass


@dataclass(frozen=True)
class FederationMemberSpec:
    group_id: int
    role: str
    order: int


@dataclass(frozen=True)
class FederationMutationSpec:
    name: str
    description: str
    abort_policy: str
    members: tuple[FederationMemberSpec, ...]

    @classmethod
    def from_validated(cls, payload: Mapping[str, object]) -> "FederationMutationSpec":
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
    @staticmethod
    def _parse_uuid(federation_uuid: str) -> UUID:
        try:
            return UUID(str(federation_uuid))
        except (TypeError, ValueError, AttributeError) as exc:
            raise FederationNotFoundError("联邦不存在") from exc

    @staticmethod
    def _require_permission(actor, permission: str) -> None:
        if not actor or (
            not authz.is_superuser(actor)
            and not authz.check_user_permission(actor, permission)
        ):
            raise PermissionError(f"缺少权限: {permission}")

    @staticmethod
    def _queryset():
        return (
            ClusterFederation.objects
            .select_related("creator")
            .prefetch_related("members__group")
        )

    @staticmethod
    def _can_access_federation(actor, federation: ClusterFederation) -> bool:
        if authz.is_superuser(actor) or authz.check_user_permission(actor, "cluster.group.edit"):
            return True
        members = list(federation.members.all())
        if not members:
            return federation.creator_id == getattr(actor, "id", None)
        visible_ids = GroupAccessRepository.visible_group_ids_for_user(actor)
        return all(member.group_id in visible_ids for member in members)

    @classmethod
    def list_for_user(cls, actor) -> list[ClusterFederation]:
        cls._require_permission(actor, "cluster.federation.read")
        return [
            federation
            for federation in cls._queryset().order_by("-created_at")
            if cls._can_access_federation(actor, federation)
        ]

    @classmethod
    def get_for_user(cls, actor, federation_uuid: str, permission: str = "cluster.federation.read") -> ClusterFederation:
        cls._require_permission(actor, permission)
        federation = cls._queryset().filter(uuid=cls._parse_uuid(federation_uuid)).first()
        if federation is None:
            raise FederationNotFoundError("联邦不存在")
        if not cls._can_access_federation(actor, federation):
            raise PermissionError("当前无权限访问该联邦")
        return federation

    @staticmethod
    def _resolve_member_groups(actor, members: Iterable[FederationMemberSpec]) -> dict[int, Node_Group]:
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
