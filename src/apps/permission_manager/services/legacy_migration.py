"""从旧版扁平角色表（role / role_permission_assignment / user_role_assignment）幂等迁移到 LP 权限表。"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from django.db import connection, transaction

from src.apps.permission_manager.default_roles import DEFAULT_GROUPS
from src.apps.permission_manager.legacy_mapping import map_legacy_permission_code
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionGroup,
    PermissionMigrationState,
    UserGroupMembership,
)
from src.apps.user_manager.models import User
from src.util.logger import Log

LEGACY_TABLES = ("role", "role_permission_assignment", "user_role_assignment")
#: 旧权限数据迁移状态键（同一数据库只允许成功执行一次）。
MIGRATION_STATE_KEY = "legacy_role_v1_to_lp"
_DEFAULT_WEIGHT_BY_KEY = {bp.key: bp.weight for bp in DEFAULT_GROUPS}
_DEFAULT_BADGE_BY_KEY = {bp.key: bp.badge_color for bp in DEFAULT_GROUPS}


@dataclass(frozen=True)
class LegacyMigrationResult:
    """旧权限迁移结果。"""

    detected: bool
    migrated: bool
    groups_migrated: int = 0
    nodes_migrated: int = 0
    memberships_migrated: int = 0
    dropped_legacy_tables: bool = False
    source_digest: str = ""
    skipped_reason: str = ""


def has_legacy_permission_tables() -> bool:
    """判断当前数据库是否仍存在旧版 ``role`` 表。

    Returns:
        存在旧版 ``role`` 表时返回 True。
    """
    existing = set(connection.introspection.table_names())
    return "role" in existing


def _source_digest(
    legacy_roles: list[tuple[Any, ...]],
    legacy_role_perms: list[tuple[Any, ...]],
    legacy_user_roles: list[tuple[Any, ...]],
) -> str:
    """计算旧权限源数据摘要（用于审计与重复迁移诊断）。

    Args:
        legacy_roles: 从旧版 ``role`` 表读取的行。
        legacy_role_perms: 从旧版 ``role_permission_assignment`` 表读取的行。
        legacy_user_roles: 从旧版 ``user_role_assignment`` 表读取的行。

    Returns:
        SHA-256 十六进制摘要字符串。
    """
    payload = json.dumps(
        {
            "roles": [list(row) for row in legacy_roles],
            "role_permissions": [list(row) for row in legacy_role_perms],
            "user_roles": [list(row) for row in legacy_user_roles],
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def migrate_legacy_permissions_to_lp(
    *,
    dry_run: bool = False,
    drop_legacy: bool = False,
    force: bool = False,
) -> LegacyMigrationResult:
    """幂等将旧版 role / role_permission_assignment / user_role_assignment 迁移至 LP 新表。

    迁移状态记录在 ``PermissionMigrationState``：一旦成功完成过迁移，后续调用（包括每次启动触发的
    系统同步）不再回放旧表数据，避免旧数据被打回后重新授予已撤销的权限。

    Args:
        dry_run: 仅汇总将要迁移的数量，不写入任何数据。
        drop_legacy: 迁移成功后删除旧表。
        force: 忽略已完成状态强制重放（仅供运维手工修复使用）。

    Returns:
        包含迁移计数与跳过原因（如有）的 ``LegacyMigrationResult``。
    """
    existing_tables = set(connection.introspection.table_names())
    if "role" not in existing_tables:
        return LegacyMigrationResult(detected=False, migrated=False)

    with connection.cursor() as cursor:
        cursor.execute("SELECT id, key, name, name_key, creator_id, disable, builtin FROM role ORDER BY id")
        legacy_roles = cursor.fetchall()

        legacy_role_perms: list[tuple[int, str]] = []
        if "role_permission_assignment" in existing_tables and "permission_code" in existing_tables:
            cursor.execute(
                """
                SELECT rpa.role_id, pc.code, pc.active
                FROM role_permission_assignment rpa
                INNER JOIN permission_code pc ON pc.id = rpa.permission_code_id
                """
            )
            legacy_role_perms = [
                (int(rid), str(code))
                for rid, code, active in cursor.fetchall()
                if active
            ]

        legacy_user_roles: list[tuple[int, int]] = []
        if "user_role_assignment" in existing_tables:
            cursor.execute("SELECT user_id, role_id FROM user_role_assignment")
            legacy_user_roles = cursor.fetchall()

    digest = _source_digest(legacy_roles, legacy_role_perms, legacy_user_roles)

    if dry_run:
        return LegacyMigrationResult(
            detected=True,
            migrated=False,
            groups_migrated=len(legacy_roles),
            nodes_migrated=sum(len(map_legacy_permission_code(code)) for _, code in legacy_role_perms),
            memberships_migrated=len(legacy_user_roles),
            source_digest=digest,
            skipped_reason="dry_run",
        )

    if not force and PermissionMigrationState.objects.filter(key=MIGRATION_STATE_KEY).exists():
        Log.info("[LP迁移] 旧权限数据迁移已完成，跳过重放")
        return LegacyMigrationResult(
            detected=True,
            migrated=False,
            source_digest=digest,
            skipped_reason="already_completed",
        )

    valid_user_ids = set(User.objects.values_list("id", flat=True))
    groups_count = 0
    nodes_count = 0
    memberships_count = 0

    with transaction.atomic():
        role_id_to_group: dict[int, PermissionGroup] = {}
        for role_id, key, name, name_key, creator_id, disable, builtin in legacy_roles:
            clean_key = str(key or "").strip() or f"group_{role_id}"
            clean_name = str(name or "").strip() or clean_key
            weight = _DEFAULT_WEIGHT_BY_KEY.get(clean_key, 200)
            badge = _DEFAULT_BADGE_BY_KEY.get(clean_key, "")
            group = PermissionGroup.objects.filter(key=clean_key).first()
            if group is None:
                # 避免名称与已存在组冲突
                if PermissionGroup.objects.filter(name=clean_name).exists():
                    clean_name = f"{clean_name} ({clean_key})"
                group = PermissionGroup.objects.create(
                    key=clean_key,
                    name=clean_name,
                    name_key=str(name_key or ""),
                    weight=weight,
                    badge_color=badge,
                    creator_id=creator_id if creator_id in valid_user_ids else None,
                    disable=bool(disable),
                    builtin=bool(builtin) or clean_key in _DEFAULT_WEIGHT_BY_KEY,
                )
                groups_count += 1
            role_id_to_group[int(role_id)] = group

        for role_id, code in legacy_role_perms:
            group = role_id_to_group.get(int(role_id))
            if group is None:
                continue
            for lp_node in map_legacy_permission_code(code):
                _, created = GroupPermissionNode.objects.get_or_create(
                    group=group,
                    node=lp_node,
                    context_hash="global",
                    defaults={"value": True, "contexts": {}},
                )
                if created:
                    nodes_count += 1

        for user_id, role_id in legacy_user_roles:
            if int(user_id) not in valid_user_ids:
                continue
            group = role_id_to_group.get(int(role_id))
            if group is None:
                continue
            _, created = UserGroupMembership.objects.get_or_create(
                user_id=int(user_id),
                group=group,
                context_hash="global",
                defaults={"contexts": {}},
            )
            if created:
                memberships_count += 1

        dropped = False
        if drop_legacy:
            with connection.cursor() as cursor:
                for table in ("user_role_assignment", "role_permission_assignment", "role"):
                    if table in existing_tables:
                        cursor.execute(f"DROP TABLE IF EXISTS {table}")
            dropped = True

        summary = {
            "groups": groups_count,
            "nodes": nodes_count,
            "memberships": memberships_count,
            "dropped_legacy": dropped,
        }
        PermissionMigrationState.objects.filter(key=MIGRATION_STATE_KEY).delete()
        PermissionMigrationState.objects.create(
            key=MIGRATION_STATE_KEY,
            source_digest=digest,
            summary=summary,
        )

    Log.info(
        f"[LP迁移] 完成旧权限数据迁移: groups={groups_count}, nodes={nodes_count}, "
        f"memberships={memberships_count}, dropped_legacy={dropped}"
    )
    return LegacyMigrationResult(
        detected=True,
        migrated=True,
        groups_migrated=groups_count,
        nodes_migrated=nodes_count,
        memberships_migrated=memberships_count,
        dropped_legacy_tables=dropped,
        source_digest=digest,
    )
