"""收敛长期无人订阅的用户会话撤销积压事实。

场景：identity.user_sessions_revoked 的唯一消费方插件被长期停用时，
撤销事实会一直停留在 pending 并被调度器按 5 分钟封顶反复重推，worker 侧则表现为
持续输出幂等 skip 日志。本命令把超过指定年龄的 pending 事实收敛为 discarded 终态，
调度器不再追赶，历史事实保留在库中可查；之后重新启用消费插件不影响新事件正常投递。
"""
from django.core.management.base import BaseCommand, CommandError

from src.apps.auth.services.session_revocation_events import (
    discard_stale_user_session_revocations,
    stale_pending_user_session_revocations,
)


class Command(BaseCommand):
    """将超龄的 pending 用户会话撤销事件标记为 discarded。"""

    help = "把长期无人订阅的用户会话撤销 pending 事实标记为 discarded，停止调度器重推"

    def add_arguments(self, parser):
        """注册 ``--days`` 与 ``--dry-run`` 命令选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            "--days",
            type=int,
            default=1,
            help="仅收敛发生时间早于该天数之前的 pending 事实（默认 1）",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="只预览将被收敛的记录，不写入",
        )

    def handle(self, *args, **options):
        """预览或将过期的 pending 会话撤销记录标记为 discarded。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``days`` 和 ``dry_run`` 的已解析选项。

        Raises:
            CommandError: 当 ``--days`` 为负数时抛出。
        """
        days = options["days"]
        if days < 0:
            raise CommandError("--days 不能为负数")

        if options["dry_run"]:
            queryset = stale_pending_user_session_revocations(days).order_by(
                "occurred_at"
            )
            total = queryset.count()
            self.stdout.write(
                f"[dry-run] 命中 {total} 条 pending 事实（发生时间早于 {days} 天前），未写入"
            )
            for record in queryset[:10]:
                self.stdout.write(
                    f"  event_id={record.event_id} user_id={record.user_id} "
                    f"reason={record.reason} attempts={record.attempt_count} "
                    f"occurred_at={record.occurred_at:%Y-%m-%d %H:%M} "
                    f"last_error={record.last_error_code or '-'}"
                )
            if total > 10:
                self.stdout.write(f"  ... 其余 {total - 10} 条省略")
            return

        result = discard_stale_user_session_revocations(older_than_days=days)
        self.stdout.write(
            self.style.SUCCESS(
                f"已把 {result['discarded']} 条会话撤销事实标记为 discarded，调度器不再重推"
            )
        )
