from __future__ import annotations

from django.core.management.base import BaseCommand

from src.apps.permission_manager.services.legacy_migration import migrate_legacy_permissions_to_lp
from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService


class Command(BaseCommand):
    """将旧版扁平角色表幂等迁移到 LuckPerms 架构权限表。"""

    help = "将旧版扁平角色权限表幂等迁移到 LuckPerms 架构权限表。"

    def add_arguments(self, parser):
        """注册 ``--dry-run`` 与 ``--drop-legacy`` 命令选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="只统计待迁移数据，不写入数据库。",
        )
        parser.add_argument(
            "--drop-legacy",
            action="store_true",
            help="迁移完成后删除旧的 role / role_permission_assignment / user_role_assignment 表。",
        )

    def handle(self, *args, **options):
        """调用旧版到 LP 权限迁移服务并同步权限表。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``dry_run`` 和 ``drop_legacy`` 的已解析选项。
        """
        dry_run = bool(options.get("dry_run"))
        drop_legacy = bool(options.get("drop_legacy"))
        result = migrate_legacy_permissions_to_lp(dry_run=dry_run, drop_legacy=drop_legacy)
        if not result.detected:
            self.stdout.write(self.style.SUCCESS("未检测到旧权限表，无需迁移。"))
            return
        if dry_run:
            self.stdout.write(
                f"[dry-run] 检测到旧表: groups={result.groups_migrated}, "
                f"nodes={result.nodes_migrated}, memberships={result.memberships_migrated}"
            )
            return
        seed = PermissionSeedService()
        seed.sync_tables(apply_default_groups=False)
        seed.invalidate_all_permission_cache()
        self.stdout.write(
            self.style.SUCCESS(
                f"迁移完成: groups={result.groups_migrated}, nodes={result.nodes_migrated}, "
                f"memberships={result.memberships_migrated}, dropped_legacy={result.dropped_legacy_tables}"
            )
        )
