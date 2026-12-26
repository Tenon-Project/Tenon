import os

from django.core.management import call_command
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "检查面板运行环境、迁移数据库并同步系统状态"
    requires_system_checks = []

    def handle(self, *args, **options):
        call_command("check_environment")
        call_command("migrate", interactive=False, skip_checks=False)

        from src.apps.install.services.system_sync import sync_system_state_with_outcome

        outcome = sync_system_state_with_outcome()
        if os.environ.get("RUNTIME_PANEL_LOCAL_BOOTSTRAP") == "true":
            call_command("sync_panel_local_runtime", skip_checks=False)
        if outcome.result is None:
            raise SystemExit(75)
