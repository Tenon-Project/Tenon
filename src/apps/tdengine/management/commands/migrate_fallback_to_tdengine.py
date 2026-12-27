"""将降级期写入主库的遥测回迁到 TDengine。

TDengine 不可用期间，6 族遥测（节点使用率、CPU 核心、网络、加速器、
按进程加速器、插件指标）降级写入 ``apps.tdengine.models`` 的降级表。
本命令在 TDengine 恢复后按原时间戳重放这些数据（幂等覆盖），成功即删
除降级行。等价于调度任务 ``tdengine.recovery_migrate`` 的手工触发版。
"""

import asyncio

from django.core.management.base import BaseCommand, CommandError

from src.apps.scheduler.locks import JobLock
from src.apps.tdengine import degradation, recovery
from src.util.logger import Log


class Command(BaseCommand):
    """手工将 TDengine 降级表中的遥测数据回迁到 TDengine 的管理命令。"""

    help = '将 TDengine 降级表（主库）中的遥测数据回迁到 TDengine'

    def add_arguments(self, parser):
        """注册命令行参数。

        Args:
            parser: argparse 参数解析器。
        """
        parser.add_argument(
            '--batch-size',
            type=int,
            default=recovery.DEFAULT_BATCH_SIZE,
            help='每族每轮回迁的行数上限',
        )
        parser.add_argument(
            '--dry-run',
            action='store_true',
            help='只统计待回迁行数，不写入 TDengine',
        )

    def handle(self, *args, **options):
        """执行降级表回迁或 dry-run 统计。

        Args:
            *args: 位置参数。
            **options: 命令选项字典。

        Raises:
            CommandError: 回迁锁被占用、回迁超时或 TDengine 不可用。
        """
        if not degradation.is_tdengine_enabled():
            self.stdout.write(self.style.WARNING(
                '未配置 TDengine（TDENGINE_URL 为空），遥测固定写主库，无需回迁'
            ))
            return
        if options['dry_run']:
            results = asyncio.run(recovery.migrate_pending(batch_size=options['batch_size'], dry_run=True))
        else:
            with JobLock('tdengine.recovery_migrate').guard() as acquired:
                if not acquired:
                    raise CommandError('TDengine 回迁正在执行')
                results = self._migrate(options['batch_size'])
        self._report(results, dry_run=options['dry_run'])

    def _migrate(self, batch_size: int) -> list[recovery.FamilyMigrationResult]:
        """获取与调度任务相同的任务锁后执行回迁。

        Args:
            batch_size: 每族每轮回迁的行数上限。

        Returns:
            各遥测族的回迁结果列表。

        Raises:
            CommandError: 本轮回迁超时或 TDengine 当前不可用。
        """
        try:
            results = asyncio.run(recovery.recover_batch(batch_size))
        except TimeoutError as exc:
            raise CommandError('TDengine 本轮回迁超时，待迁数据将继续重试') from exc
        if results is None:
            raise CommandError('TDengine 当前不可用，回迁中止')
        return results

    def _report(self, results: list[recovery.FamilyMigrationResult], *, dry_run: bool) -> None:
        """输出本批行数与迁移结果。

        Args:
            results: 各遥测族的回迁结果列表。
            dry_run: 是否仅为演练统计模式。

        Raises:
            SystemExit: 存在回迁失败的行时以退出码 1 结束。
        """
        if not results:
            self.stdout.write(self.style.SUCCESS('没有待回迁的降级数据'))
            return
        for item in results:
            if item.failed:
                self.stdout.write(self.style.ERROR(
                    f'{item.family}: 待回迁 {item.read} 行，回迁失败 {item.failed} 行'
                ))
            elif dry_run:
                self.stdout.write(f'{item.family}: 待回迁 {item.read} 行（dry-run）')
            else:
                self.stdout.write(self.style.SUCCESS(
                    f'{item.family}: 已回迁 {item.written}/{item.read} 行'
                ))
        failed = sum(item.failed for item in results)
        if failed:
            raise SystemExit(1)
        Log.info('TDengine 降级表回迁命令执行完成')
