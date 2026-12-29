"""在发布回滚前检查或排空持久化审计投递队列。"""
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from django.db.models import Min, Max
from django.utils import timezone

from src.apps.audit.models import AuditDelivery
from src.apps.audit.services.delivery import consume_batch


class Command(BaseCommand):
    """管理命令：检查持久化审计投递积压或排空就绪事件（不删除未匹配记录）。"""

    help = "Show durable audit backlog or drain ready events (never delete unmatched records)."

    def add_arguments(self, parser):
        """注册命令参数：--drain 排空开关与 --max-batches 最大批次数。"""
        parser.add_argument("--drain", action="store_true")
        parser.add_argument("--max-batches", type=int, default=500)

    def handle(self, *args, **options):
        """执行检查或排空：drain 模式按批消费就绪事件，最后输出积压统计。

        Args:
            *args: 未使用的位置参数。
            **options: 解析后的命令选项（drain、max_batches）。

        Raises:
            CommandError: 数据库非 PostgreSQL、参数非法或排空后仍有未投递记录。
        """
        if connection.vendor != "postgresql":
            raise CommandError("Durable audit queue requires PostgreSQL")
        if options["max_batches"] < 1:
            raise CommandError("max-batches must be positive")
        materialized = 0
        if options["drain"]:
            for _ in range(options["max_batches"]):
                count = consume_batch()
                materialized += count
                if count == 0:
                    break
        pending = AuditDelivery.objects.count()
        state = AuditDelivery.objects.aggregate(oldest=Min("occurred_at"), max_attempts=Max("attempts"))
        oldest = state["oldest"]
        lag = max(0, (timezone.now() - oldest).total_seconds()) if oldest else 0
        self.stdout.write(f"pending={pending} oldest_seconds={lag:.1f} max_attempts={state['max_attempts'] or 0} materialized={materialized}")
        if options["drain"] and pending:
            raise CommandError("Undelivered audit records remain; do not remove the durable queue.")
