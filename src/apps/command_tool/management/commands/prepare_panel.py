import os

from django.core.management import call_command
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    """在面板启动前执行环境检查、数据库迁移和系统状态同步。"""

    help = "检查面板运行环境、迁移数据库并同步系统状态"
    requires_system_checks = []

    def handle(self, *args, **options):
        """依次执行前置检查、数据库迁移和系统状态同步。

        Args:
            *args: 未使用的位置参数。
            **options: 未使用的已解析选项。

        Raises:
            SystemExit: 当系统状态同步未返回结果时以退出码 75 退出。
        """
        call_command("check_environment")
        call_command("migrate", interactive=False, skip_checks=False)

        from src.apps.plugin.core.host_grant_policy import assert_deployment_policy_from_environment
        assert_deployment_policy_from_environment()

        from src.apps.install.services.system_sync import sync_system_state_with_outcome

        outcome = sync_system_state_with_outcome()
        if os.environ.get("RUNTIME_PANEL_LOCAL_BOOTSTRAP") == "true":
            call_command("sync_panel_local_runtime", skip_checks=False)
        if outcome.result is None:
            raise SystemExit(75)
