"""从 JSON 导入节点组访问数据到 v1 模型。"""
import json
from django.db import transaction
from django.core.management.base import BaseCommand
from src.apps.group.manager.models import Node_Group, NodeGroupMembership, GroupAccessPolicy
from src.apps.node_manager.models import Node
from src.apps.user_manager.models import User


class Command(BaseCommand):
    """将导出的节点组成员关系与访问策略导入 v1 数据表。"""

    help = "从 JSON 导入节点组访问数据到 v1 模型"

    def add_arguments(self, parser):
        """注册 ``--input`` 与 ``--dry-run`` 命令选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument("--input", required=True, help="输入 JSON 文件路径")
        parser.add_argument("--dry-run", action="store_true", help="只预览不写入")

    def handle(self, *args, **options):
        """加载导出的 JSON 数据并补齐缺失的 v1 成员关系与策略记录。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``input`` 和 ``dry_run`` 的已解析命令选项。
        """
        with open(options["input"], encoding="utf-8") as f:
            data = json.load(f)

        if options["dry_run"]:
            self.stdout.write(f"[dry-run] 节点: {len(data.get('nodes', []))}")
            self.stdout.write(f"[dry-run] 组: {len(data.get('groups', []))}")
            self.stdout.write(f"[dry-run] 用户访问: {len(data.get('user_access', []))}")
            return

        stats = {"memberships": 0, "policies": 0, "errors": []}

        with transaction.atomic():
            for group_data in data.get("groups", []):
                group_id = group_data["id"]
                try:
                    group = Node_Group.objects.get(id=group_id)
                except Node_Group.DoesNotExist:
                    stats["errors"].append(f"组 {group_id} 不存在")
                    continue

                for node_uuid in group_data.get("node_uuids", []):
                    try:
                        node = Node.objects.get(uuid=node_uuid)
                        _, created = NodeGroupMembership.objects.get_or_create(
                            node=node, group=group, defaults={"primary": True}
                        )
                        if created:
                            stats["memberships"] += 1
                    except Node.DoesNotExist:
                        stats["errors"].append(f"节点 {node_uuid} 不存在")

                for policy in group_data.get("policies", []):
                    for user_id in policy.get("user_ids", []):
                        try:
                            user = User.objects.get(id=user_id)
                            _, created = GroupAccessPolicy.objects.get_or_create(
                                group=group, user=user,
                                defaults={
                                    "monday": policy.get("monday", True),
                                    "tuesday": policy.get("tuesday", True),
                                    "wednesday": policy.get("wednesday", True),
                                    "thursday": policy.get("thursday", True),
                                    "friday": policy.get("friday", True),
                                    "saturday": policy.get("saturday", True),
                                    "sunday": policy.get("sunday", True),
                                    "start_time": policy.get("start_time"),
                                    "end_time": policy.get("end_time"),
                                },
                            )
                            if created:
                                stats["policies"] += 1
                        except User.DoesNotExist:
                            stats["errors"].append(f"用户 {user_id} 不存在")

        for k, v in stats.items():
            if k != "errors":
                self.stdout.write(f"  {k}: {v}")
        if stats["errors"]:
            self.stdout.write(self.style.WARNING(f"  错误: {len(stats['errors'])}"))
            for e in stats["errors"][:10]:
                self.stdout.write(f"    - {e}")
