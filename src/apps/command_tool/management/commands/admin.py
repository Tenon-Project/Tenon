from django.core.management.base import BaseCommand, CommandError

from src.apps.command_tool.admin_cli import AdminCLIError, execute_admin_command, format_admin_command_result
from src.apps.command_tool.admin_parser import build_admin_parser


class Command(BaseCommand):
    help = "Server Manager Admin CLI"

    def add_arguments(self, parser):
        build_admin_parser(parser)

    def handle(self, *args, **options):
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
