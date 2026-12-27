"""LP 权限目录、内置权限组与默认轨道播种服务。"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from django.db import transaction
from django.db.models import F

from src.apps.core.modules.registry import ModuleManifestRegistry
from src.apps.permission_manager.default_roles import (
    DEFAULT_GROUPS,
    DEFAULT_RESOURCE_ROLE_TEMPLATES,
    DEFAULT_TRACKS,
)
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    PermissionTrack,
    PermissionTrackStep,
    ResourceRoleTemplate,
    UserGroupMembership,
    canonicalize_contexts,
    compute_context_hash,
)
from src.util.logger import Log


class PermissionSeedService:
    """从各模块 manifest 同步 LP 权限目录，并初始化内置权限组与轨道。"""

    def __init__(self, registry: ModuleManifestRegistry | None = None):
        """初始化播种服务。

        Args:
            registry: 可选的模块清单注册表；缺省创建新的 ``ModuleManifestRegistry``。
        """
        self._registry = registry or ModuleManifestRegistry()

    def invalidate_all_permission_cache(self) -> None:
        """清理所有用户的权限缓存，供迁移或初始化命令在提交后调用。"""
        from src.apps.auth.service import invalidate_all as invalidate_all_permission_cache

        invalidate_all_permission_cache()

    @staticmethod
    def _ensure_wildcard_permission(permission_by_code: dict[str, PermissionCode]) -> None:
        """确保全局 ``*`` 权限目录行存在且处于启用状态。

        Args:
            permission_by_code: 权限码到 ``PermissionCode`` 行的可变映射缓存。
        """
        if "*" in permission_by_code:
            return
        current = PermissionCode.objects.select_for_update().filter(code="*").first()
        if (
            current and current.active and current.module_id == "permission_manager"
            and current.category_id == "system" and current.label_key == "permission.all"
            and current.description_key == "permission.all.desc" and current.risk_level == "danger"
        ):
            permission_by_code["*"] = current
            return
        permission, _ = PermissionCode.objects.update_or_create(
            code="*",
            defaults={
                "module_id": "permission_manager",
                "category_id": "system",
                "label_key": "permission.all",
                "description_key": "permission.all.desc",
                "risk_level": "danger",
                "active": True,
            },
        )
        permission_by_code["*"] = permission

    def sync_tables(self, *, apply_default_groups: bool = True) -> None:
        """同步 manifest 声明的权限目录与内置权限组、继承关系和默认轨道。

        Args:
            apply_default_groups: 是否按内置蓝图重置内置组属性、继承边、节点与轨道。
                首装安装管线与 ``admin permissions sync --reset-defaults`` 需为 True；
                日常启动增量同步（``sync_system_state``）必须为 False，避免覆盖管理员手工调整。
        """
        from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock

        with transaction.atomic():
            _acquire_inheritance_graph_lock()
            self._sync_tables_locked(apply_default_groups=apply_default_groups)

    def _sync_tables_locked(self, *, apply_default_groups: bool = True) -> None:
        """在持有继承图锁的前提下执行权限目录与内置蓝图同步。

        Args:
            apply_default_groups: 是否按内置蓝图重置内置默认配置。
        """
        permission_by_code = PermissionCode.objects.select_for_update().in_bulk(
            [spec.code for manifest in self._registry.manifests for spec in manifest.permissions],
            field_name="code",
        )
        managed_module_ids = {manifest.module_id for manifest in self._registry.manifests}
        for manifest in self._registry.manifests:
            for spec in manifest.permissions:
                current = permission_by_code.get(spec.code)
                if (
                    current and current.active
                    and current.module_id == spec.module_id
                    and current.category_id == spec.category_id
                    and current.label_key == spec.label_key
                    and current.description_key == spec.description_key
                    and current.risk_level == spec.risk_level
                    and current.scopes == list(spec.scopes)
                    and current.default_resource_roles == list(spec.default_resource_roles)
                ):
                    continue
                fields = {
                    "module_id": spec.module_id,
                    "category_id": spec.category_id,
                    "label_key": spec.label_key,
                    "description_key": spec.description_key,
                    "risk_level": spec.risk_level,
                    "scopes": list(spec.scopes),
                    "default_resource_roles": list(spec.default_resource_roles),
                    "active": True,
                }
                permission_by_code[spec.code], _ = PermissionCode.objects.update_or_create(
                    code=spec.code, defaults=fields,
                )

        if any(blueprint.include_all for blueprint in DEFAULT_GROUPS):
            self._ensure_wildcard_permission(permission_by_code)

        group_by_key: dict[str, PermissionGroup] = {}
        for blueprint in DEFAULT_GROUPS:
            if apply_default_groups:
                group, _ = PermissionGroup.objects.update_or_create(
                    key=blueprint.key,
                    defaults={
                        "name": blueprint.name,
                        "name_key": blueprint.label_key,
                        "weight": blueprint.weight,
                        "badge_color": blueprint.badge_color,
                        "disable": False,
                        "builtin": True,
                    },
                )
            else:
                group, _ = PermissionGroup.objects.get_or_create(
                    key=blueprint.key,
                    defaults={
                        "name": blueprint.name,
                        "name_key": blueprint.label_key,
                        "weight": blueprint.weight,
                        "badge_color": blueprint.badge_color,
                        "disable": False,
                        "builtin": True,
                    },
                )
            group_by_key[blueprint.key] = group

        if apply_default_groups:
            for blueprint in DEFAULT_GROUPS:
                child = group_by_key.get(blueprint.key)
                if child is None:
                    continue
                for parent_key in blueprint.parents:
                    parent = group_by_key.get(parent_key)
                    if parent is None:
                        continue
                    GroupInheritance.objects.get_or_create(
                        child=child,
                        parent=parent,
                        context_hash="global",
                        defaults={"contexts": {}},
                    )
                for node_expr, allowed in blueprint.nodes:
                    GroupPermissionNode.objects.update_or_create(
                        group=child,
                        node=node_expr,
                        context_hash="global",
                        defaults={"value": allowed, "contexts": {}},
                    )
                PermissionGroup.objects.filter(id=child.id).update(revision=F("revision") + 1)

            for track_bp in DEFAULT_TRACKS:
                track, _ = PermissionTrack.objects.update_or_create(
                    key=track_bp.key,
                    defaults={
                        "name": track_bp.name,
                        "name_key": track_bp.label_key,
                        "description": track_bp.description,
                        "builtin": True,
                    },
                )
                PermissionTrackStep.objects.filter(track=track).delete()
                for idx, gkey in enumerate(track_bp.group_keys, start=1):
                    group = group_by_key.get(gkey)
                    if group is not None:
                        PermissionTrackStep.objects.create(track=track, group=group, order=idx)
        else:
            # 增量模式仅在默认轨道完全不存在时补建，不覆盖管理员修改。
            for track_bp in DEFAULT_TRACKS:
                if not PermissionTrack.objects.filter(key=track_bp.key).exists():
                    track = PermissionTrack.objects.create(
                        key=track_bp.key,
                        name=track_bp.name,
                        name_key=track_bp.label_key,
                        description=track_bp.description,
                        builtin=True,
                    )
                    for idx, gkey in enumerate(track_bp.group_keys, start=1):
                        group = group_by_key.get(gkey)
                        if group is not None:
                            PermissionTrackStep.objects.create(track=track, group=group, order=idx)

        if managed_module_ids:
            PermissionCode.objects.filter(module_id__in=managed_module_ids).exclude(
                code__in=permission_by_code.keys()
            ).delete()

        # 旧版扁平权限码已由 legacy_mapping 迁移为点分节点，目录行本身没有授权语义；
        # 保留 active 会让角色编辑器展示一批永远无法生效的伪权限。
        retired_legacy_rows = PermissionCode.objects.filter(module_id="legacy", active=True).update(active=False)
        if retired_legacy_rows:
            Log.info(f"已停用旧版权限目录行 {retired_legacy_rows} 条")

        # 同步内置 6 套资源角色模板（增量模式仅补建缺失项）
        for rtpl in DEFAULT_RESOURCE_ROLE_TEMPLATES:
            if apply_default_groups:
                ResourceRoleTemplate.objects.update_or_create(
                    key=rtpl.key,
                    defaults={
                        "name": rtpl.name,
                        "name_key": rtpl.name_key,
                        "description": rtpl.description,
                        "scope_kind": rtpl.scope_kind,
                        "permission_codes": list(rtpl.permission_codes),
                        "implied_node_role_key": rtpl.implied_node_role_key,
                        "include_plugin_role_hooks": True,
                        "builtin": True,
                    },
                )
            else:
                ResourceRoleTemplate.objects.get_or_create(
                    key=rtpl.key,
                    defaults={
                        "name": rtpl.name,
                        "name_key": rtpl.name_key,
                        "description": rtpl.description,
                        "scope_kind": rtpl.scope_kind,
                        "permission_codes": list(rtpl.permission_codes),
                        "implied_node_role_key": rtpl.implied_node_role_key,
                        "include_plugin_role_hooks": True,
                        "builtin": True,
                    },
                )

    def get_group(self, group_key: str) -> PermissionGroup:
        """按唯一键查询权限组。

        Args:
            group_key: 权限组键。

        Returns:
            匹配的 ``PermissionGroup`` 实例。

        Raises:
            ValueError: ``group_key`` 为空或对应权限组不存在时抛出。
        """
        normalized_key = str(group_key or "").strip()
        if not normalized_key:
            raise ValueError("权限组 key 不能为空")
        group = PermissionGroup.objects.filter(key=normalized_key).first()
        if group is None:
            raise ValueError(f"权限组不存在: {normalized_key}")
        return group

    def assign_user_group(
        self,
        user,
        group_key: str,
        *,
        contexts: Mapping[str, object] | None = None,
        expires_at: datetime | None = None,
    ) -> PermissionGroup:
        """为用户分配或更新指定权限组成员关系。

        Args:
            user: 目标用户实例。
            group_key: 待分配的权限组键。
            contexts: 可选的上下文限定映射。
            expires_at: 可选的成员关系过期时间。

        Returns:
            已分配的 ``PermissionGroup`` 实例。

        Raises:
            ValueError: 用户缺失/未保存或权限组键不存在时抛出。
        """
        if user is None or not user.pk:
            raise ValueError("用户不存在，无法分配权限组")
        group = self.get_group(group_key)
        norm_ctx = canonicalize_contexts(contexts)
        ctx_hash = compute_context_hash(norm_ctx)
        from django.db import transaction as dj_transaction
        from src.apps.permission_manager.models import UserPermissionRevision
        from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock

        with dj_transaction.atomic():
            _acquire_inheritance_graph_lock()
            UserGroupMembership.objects.update_or_create(
                user=user,
                group=group,
                context_hash=ctx_hash,
                defaults={"contexts": norm_ctx, "expires_at": expires_at},
            )
            updated = UserPermissionRevision.objects.filter(user_id=user.id).update(revision=F("revision") + 1)
            if updated == 0:
                UserPermissionRevision.objects.get_or_create(user_id=user.id, defaults={"revision": 2})
        return group
