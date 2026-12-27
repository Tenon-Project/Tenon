"""seed_playbook_templates — 填充默认命令模板（薄壳命令）。

模板数据与播种逻辑位于
``apps/group/playbook/services/seed_templates.py``。
"""

from django.core.management.base import BaseCommand

from src.apps.group.playbook.services.seed_templates import seed_default_templates


class Command(BaseCommand):
    """填充默认 Playbook 命令模板的管理命令。"""

    help = "填充默认 Playbook 命令模板"

    def handle(self, *args, **options):
        """执行命令模板播种并输出统计结果。

        Args:
            *args: 位置参数（未使用）。
            **options: 命令选项（未使用）。
        """
        self.stdout.write("开始填充默认命令模板...")
        created, skipped = seed_default_templates()
        self.stdout.write(
            self.style.SUCCESS(f"完成：新建 {created} 个，跳过 {skipped} 个已存在模板")
        )
