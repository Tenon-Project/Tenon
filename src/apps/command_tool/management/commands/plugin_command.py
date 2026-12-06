"""执行插件清单显式声明的管理命令。"""

from __future__ import annotations

import argparse

from django.core.management.base import BaseCommand

from src.apps.plugin.core.management_commands import execute_plugin_management_command


class Command(BaseCommand):
    """通过通用宿主入口调用已启用插件的本地管理命令。"""

    help = '执行插件清单显式声明的管理命令'

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        """注册插件 ID、命令名和透传参数。"""
        parser.add_argument('plugin_id')
        parser.add_argument('plugin_command_name')
        parser.add_argument('command_args', nargs=argparse.REMAINDER)

    def handle(self, *args: object, **options: object) -> object:
        """校验插件启用状态和清单后执行插件命令。"""
        del args
        from src.apps.plugin.core.manager import plugin_manager

        command_args = tuple(str(item) for item in options.get('command_args') or ())
        return execute_plugin_management_command(
            manager=plugin_manager,
            plugin_id=str(options.get('plugin_id') or ''),
            command_name=str(options.get('plugin_command_name') or ''),
            command_args=command_args,
            stdout=self.stdout,
            stderr=self.stderr,
        )
