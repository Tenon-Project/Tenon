"""check_environment — 启动前外部环境检查管理命令。

在 panel / worker / scheduler 进程启动前核验外部依赖（数据库、Redis、
TDengine、对象存储）可用性。必需依赖失败时以非零码退出，使容器编排的
入口脚本与开发启动链路 fail-fast，避免环境未就绪就带伤上线。

用法:
    python manage.py check_environment          # 执行全部检查，打印报告
    SKIP_ENVIRONMENT_CHECK=1 python manage.py check_environment  # 跳过

退出码:
    0  检查通过（或整体跳过）
    1  存在必需依赖失败
"""
from django.core.management.base import BaseCommand, CommandError

from src.apps.core.preflight import PreflightBlockingError, ensure_preflight_passed, format_report


class Command(BaseCommand):
    """执行启动前外部环境检查的管理命令。"""

    help = "启动前外部环境检查：核验数据库/Redis/TDengine/对象存储并报告"

    # 纯依赖探测命令自身不需要数据库/缓存可用，禁掉默认 system checks，
    # 避免"检查器本身先于被检查对象失败"的递归式报错。
    requires_system_checks = []
    allows_migrations = True

    def handle(self, *args, **options) -> None:
        """执行环境检查：通过时打印报告，必需依赖失败时以非零码退出。"""
        try:
            report = ensure_preflight_passed()
        except PreflightBlockingError as exc:
            # 必需依赖失败：报告进 stderr 以醒目区分，再以 CommandError 令进程退出码非 0，
            # 供 docker-entrypoint 的 set -eu 与开发启动链路 fail-fast。
            self.stderr.write(format_report(exc.report))
            raise CommandError(str(exc)) from exc
        self.stdout.write(format_report(report))
