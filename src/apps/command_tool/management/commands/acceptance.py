"""``manage.py acceptance`` 薄壳：转发到 src.acceptance CLI。

验收框架是宿主中性 QA 工具，不依赖 Django 运行期（数据库/应用就绪前即可
使用，如 ``acceptance env``）。本命令只做 argv 转发，保持单一实现；
子命令语法与 ``python3 -m src.acceptance`` 完全一致::

    python3 manage.py acceptance env --param run_name=sm1
    python3 manage.py acceptance run --suite host --param browser_headless=true
"""
import argparse

from django.core.management.base import BaseCommand, CommandError

from src.acceptance.cli import main


class Command(BaseCommand):
    """将 ``manage.py acceptance`` 参数转发给 ``src.acceptance.cli.main``。"""

    help = ('验收框架（测试点级浏览器验收 + 统一参数/依赖/历史）：'
            'env/discover/suites/stack/node/run/report/history')

    def add_arguments(self, parser) -> None:
        """注册用于透传的 ``REMAINDER`` 参数列表。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument('args', nargs=argparse.REMAINDER,
                            help='子命令与参数（原样转发，语法同 -m src.acceptance）')

    def handle(self, *argv, **options) -> None:
        """将剩余位置参数原样转发给 ``src.acceptance.cli.main``。

        Args:
            *argv: Django ``run_from_argv`` 传入的子命令与参数。
            **options: 未使用的已解析命令选项。

        Raises:
            CommandError: 当缺少子命令或 ``main`` 返回非零退出码时抛出。
        """
        # Django run_from_argv 把 REMAINDER 列表作为位置参数传入
        # （execute(*args, **cmd_options)），不在 options 里。
        argv = [str(item) for item in argv]
        if not argv:
            raise CommandError(
                '缺少子命令：env / discover / suites / stack / node / run / report / history'
                '（用法：manage.py acceptance <子命令> ...）')
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
        if code:
            raise CommandError(f'acceptance 退出码 {code}')
