"""将 Node.group 外键数据迁移到 NodeGroupMembership 表。

迁移逻辑：
- 读取每个 Node.group，创建对应的 NodeGroupMembership 记录
- 若节点有 group，则标记为 primary=True
- 幂等：已存在的 (node, group) 记录会跳过
- 支持 --dry-run 预览
"""
from django.core.management.base import BaseCommand
from django.db import transaction

from src.apps.group.manager.models import NodeGroupMembership
from src.apps.node_manager.models import Node


class Command(BaseCommand):
    """根据遗留的 ``Node.group`` 外键回填 ``NodeGroupMembership`` 记录。"""

    help = "将 Node.group 外键数据迁移到 NodeGroupMembership 表"

    def add_arguments(self, parser):
        """注册 ``--dry-run`` 与 ``--batch-size`` 命令选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            "--dry-run", action="store_true", help="仅预览，不写入数据库"
        )
        parser.add_argument(
            "--batch-size", type=int, default=500, help="每批写入数量"
        )

    def handle(self, *args, **options):
        """在事务内批量补齐缺失的主组 ``NodeGroupMembership`` 记录。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``dry_run`` 和 ``batch_size`` 的已解析选项。
        """
        dry_run = options["dry_run"]
        batch_size = options["batch_size"]

        nodes_with_group = Node.objects.filter(group__isnull=False).values_list("uuid", "group_id")
        total = nodes_with_group.count()
        self.stdout.write(f"待迁移节点数: {total}")

        if total == 0:
            self.stdout.write(self.style.SUCCESS("无需迁移"))
            return

        existing_pairs = set(
            NodeGroupMembership.objects.values_list("node_id", "group_id")
        )
        to_create = []
        skipped = 0
        created = 0

        with transaction.atomic():
            for node_id, group_id in nodes_with_group.iterator(chunk_size=batch_size):
                if (node_id, group_id) in existing_pairs:
                    skipped += 1
                    continue
                to_create.append(
                    NodeGroupMembership(node_id=node_id, group_id=group_id, primary=True)
                )
                created += 1

                if len(to_create) >= batch_size:
                    if not dry_run:
                        NodeGroupMembership.objects.bulk_create(to_create, ignore_conflicts=True)
                    to_create.clear()

            if to_create and not dry_run:
                NodeGroupMembership.objects.bulk_create(to_create, ignore_conflicts=True)

        action = "将创建" if dry_run else "已创建"
        self.stdout.write(self.style.SUCCESS(
            f"完成: {action} {created} 条记录, 跳过 {skipped} 条已有记录"
        ))

        if dry_run:
            self.stdout.write(self.style.WARNING("dry-run 模式，未写入任何数据"))
