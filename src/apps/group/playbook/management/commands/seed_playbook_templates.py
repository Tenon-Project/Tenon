"""seed_playbook_templates — 填充默认命令模板（薄壳命令）。

模板数据与播种逻辑位于
``apps/group/playbook/services/seed_templates.py``。
"""

from django.core.management.base import BaseCommand

from src.apps.group.playbook.services.seed_templates import seed_default_templates


class Command(BaseCommand):
    help = "填充默认 Playbook 命令模板"

    def handle(self, *args, **options):
        self.stdout.write("开始填充默认命令模板...")
        created, skipped = seed_default_templates()
        self.stdout.write(
            self.style.SUCCESS(f"完成：新建 {created} 个，跳过 {skipped} 个已存在模板")
        )
