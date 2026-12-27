from django.core.management.base import BaseCommand, CommandError

from src.apps.command_tool.admin_cli import AdminCLIError, execute_admin_command, format_admin_command_result
from src.apps.command_tool.admin_parser import build_admin_parser


class Command(BaseCommand):
    """Server Manager 管理 CLI 的 Django 管理命令包装器。"""

    help = "Server Manager Admin CLI"

    def add_arguments(self, parser):
        """将全部管理 CLI 子命令挂载到参数解析器。

        Args:
            parser: Django 管理命令参数解析器。
        """
        build_admin_parser(parser)

    def handle(self, *args, **options):
        """执行请求的管理 CLI 命令并输出格式化结果。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``resource`` 和 ``action`` 的已解析 CLI 选项。

        Raises:
            CommandError: 当 ``execute_admin_command`` 抛出 ``AdminCLIError`` 时抛出。
        """
        try:
            result = execute_admin_command(
                resource=options["resource"],
                action=options["action"],
                options=options,
            )
        except AdminCLIError as exc:
            raise CommandError(str(exc)) from exc

        result = dict(result or {})
        ordered_result = {
            "ok": True,
            "resource": options["resource"],
            "action": options["action"],
        }
        ordered_result.update(result)
        self.stdout.write(format_admin_command_result(ordered_result, json_output=bool(options.get("json"))))
