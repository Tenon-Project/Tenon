"""将 USE_TZ=False 遗留的本地 naive datetime 转换为 UTC 存储。"""
from __future__ import annotations

from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from src.apps.core.persistence.timezone_migration import (
    TimezoneDataMigrationRunner,
    TimezoneMigrationError,
    discover_datetime_columns,
)


MIGRATION_KEY = "use-tz-true-v1"


class Command(BaseCommand):
    """预览或将遗留的 naive datetime 列转换为 UTC。"""

    help = (
        "预览或转换 USE_TZ=False 遗留的 naive datetime；默认仅预览，"
        "使用 --apply 后才写入。"
    )

    def add_arguments(self, parser):
        """注册时区转换 CLI 选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            "--apply",
            action="store_true",
            help="确认写入转换后的 UTC 值，并记录不可重复执行的迁移标记。",
        )
        parser.add_argument(
            "--database",
            default="default",
            help="要转换的数据库连接别名（默认 default）。",
        )
        parser.add_argument(
            "--source-time-zone",
            default=settings.TIME_ZONE,
            help="旧 naive 值使用的时区（默认当前 TIME_ZONE）。",
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=500,
            help="每批读取的行数（默认 500）。",
        )
        parser.add_argument(
            "--migration-key",
            default=MIGRATION_KEY,
            help="数据库中的幂等迁移标记；只有确实恢复备份后才应改为新值重跑。",
        )

    def handle(self, *args, **options):
        """发现 datetime 列并执行时区迁移预览或写入。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``apply``、``database``、``source_time_zone``、
                ``batch_size`` 与 ``migration_key`` 的已解析选项。

        Raises:
            CommandError: 当时区名称无效或迁移执行器失败时抛出。
        """
        source_name = str(options["source_time_zone"]).strip()
        try:
            source_timezone = ZoneInfo(source_name)
        except ZoneInfoNotFoundError as exc:
            raise CommandError(f"无效的 --source-time-zone: {source_name!r}") from exc

        try:
            columns = discover_datetime_columns(using=options["database"])
            runner = TimezoneDataMigrationRunner(
                using=options["database"],
                source_timezone=source_timezone,
                migration_key=options["migration_key"],
                batch_size=options["batch_size"],
            )
            report = runner.run(columns, apply=options["apply"])
        except (TimezoneMigrationError, KeyError) as exc:
            raise CommandError(str(exc)) from exc

        if report.backend_skipped:
            self.stdout.write(self.style.SUCCESS(
                "PostgreSQL 会以 UTC 存储 datetime，无需执行数据重写。"
            ))
            return
        if report.already_applied:
            self.stdout.write(self.style.SUCCESS(
                f"迁移标记 {options['migration_key']!r} 已完成，未重复转换数据。"
            ))
            return

        action = "转换完成" if options["apply"] else "预览完成"
        self.stdout.write(self.style.SUCCESS(
            f"{action}: datetime 列={len(columns)}，含值表={report.tables_processed}，"
            f"扫描={report.rows_scanned}，待转换={report.rows_converted}，"
            f"源时区={source_timezone.key}。"
        ))
        if not options["apply"]:
            self.stdout.write(self.style.WARNING(
                "预览模式未写入数据。完成数据库备份后，请使用 --apply 执行转换。"
            ))
