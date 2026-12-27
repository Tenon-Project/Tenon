"""验证节点组访问迁移正确性。"""
import json
import sys
from django.core.management.base import BaseCommand
from src.apps.group.manager.models import NodeGroupMembership, GroupAccessPolicy
from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
from src.apps.user_manager.models import User


class Command(BaseCommand):
    """对比旧数据导出的节点可见性与 v1 访问仓储结果。"""

    help = "验证节点组访问迁移正确性"

    def add_arguments(self, parser):
        """注册必填的 ``--legacy`` 旧数据导出 JSON 路径参数。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument("--legacy", required=True, help="旧数据导出 JSON 路径")

    def handle(self, *args, **options):
        """检查每个用户在迁移后是否仍保留原有的全部节点可见性。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``legacy`` 的已解析选项。

        Raises:
            SystemExit: 当存在用户缺失或节点可见性丢失时以退出码 1 退出。
        """
        with open(options["legacy"], encoding="utf-8") as f:
            legacy = json.load(f)

        errors = []

        for ua in legacy.get("user_access", []):
            user_id = ua["user_id"]
            try:
                user = User.objects.get(id=user_id)
            except User.DoesNotExist:
                errors.append(f"用户 {user_id} 不存在")
                continue

            old_visible = set()
            for group_id in ua.get("visible_group_ids", []):
                for node_data in legacy.get("groups", []):
                    if node_data["id"] == group_id:
                        old_visible.update(node_data.get("node_uuids", []))

            old_created = set(str(u) for u in ua.get("created_node_uuids", []))
            old_all = old_visible | old_created

            if old_all:
                new_visible = GroupAccessRepository.visible_node_uuids_for_user(user)
                new_visible_str = set(str(u) for u in new_visible)

                missing = old_all - new_visible_str
                if missing:
                    errors.append(
                        f"用户 {ua['username']}: 旧可见但新不可见 {len(missing)} 个节点"
                    )

        if errors:
            self.stdout.write(self.style.ERROR(f"错误 ({len(errors)}):"))
            for e in errors:
                self.stdout.write(self.style.ERROR(f"  - {e}"))
            sys.exit(1)
        else:
            self.stdout.write(self.style.SUCCESS("验证通过"))
