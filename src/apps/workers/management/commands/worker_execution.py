"""管理命令：worker_execution——列出未完成执行记录或核对后解除阻塞。"""

from uuid import UUID

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from src.apps.workers.execution import _transition_key
from src.apps.workers.models import WorkerExecution
from src.util.logger import Log


class Command(BaseCommand):
    """列出未完成的执行记录，或在停止旧执行进程并核对业务结果后解除阻塞。"""

    help = "列出未完成的执行记录，或在停止旧执行进程并核对业务结果后解除阻塞"

    def add_arguments(self, parser):
        """声明命令行参数：任务/持有者过滤、核对结果与队列清空检查。"""
        parser.add_argument("--task-id", type=UUID)
        parser.add_argument("--owner", type=UUID)
        parser.add_argument("--outcome", choices=("completed", "not-applied", "transition-ended"))
        parser.add_argument("--confirm-stopped", action="store_true")
        parser.add_argument("--check-drained", action="store_true")
        parser.add_argument("--queue", action="append", default=[])

    def handle(self, *args, **options):
        """执行主流程：队列清空检查 / 列出未完成记录 / 核对并落账。"""
        pending = WorkerExecution.objects.filter(completed_at=None)
        task_id, owner = options["task_id"], options["owner"]
        if options["check_drained"]:
            if task_id or owner or options["outcome"] or options["confirm_stopped"]:
                raise CommandError("清空检查不能与执行核对同时使用")
            from src.apps.workers.keys import worker_claimed_queue_key, worker_delayed_queue_key, worker_queue_key
            from src.apps.workers.runtime import DEFAULT_EMBEDDED_QUEUES, DEFAULT_STANDALONE_QUEUES
            from src.apps.workers.task_queue import _redis
            queues = sorted(set(DEFAULT_EMBEDDED_QUEUES + DEFAULT_STANDALONE_QUEUES).union(options["queue"]))
            with _redis().pipeline(transaction=True) as pipe:
                for queue in queues:
                    pipe.llen(worker_queue_key(queue))
                    pipe.zcard(worker_claimed_queue_key(queue))
                    pipe.zcard(worker_delayed_queue_key(queue))
                counts = pipe.execute()
            for index, queue in enumerate(queues):
                ready, claimed, delayed = counts[index * 3:index * 3 + 3]
                if ready or claimed or delayed:
                    self.stdout.write(f"{queue} ready={ready} claimed={claimed} delayed={delayed}")
            unresolved = pending.count()
            if any(counts) or unresolved:
                raise CommandError(f"尚有排队或未确认的任务，未完成执行记录 {unresolved} 条")
            self.stdout.write("指定队列已清空，无未完成的执行记录")
            return
        if options["queue"]:
            raise CommandError("--queue 只能用于清空检查")
        if task_id:
            pending = pending.filter(task_id=task_id)
        if not options["outcome"]:
            for row in pending.order_by("started_at")[:100]:
                kind = "lifecycle" if row.fingerprint == _transition_key(row.plugin_id) else "execution"
                self.stdout.write(f"{row.task_id} {row.owner} {row.started_at.isoformat()} {kind} {row.plugin_id}")
            return
        if not (task_id and owner and options["confirm_stopped"]):
            raise CommandError("必须指定任务和持有者，并确认原进程已停止")
        outcome = options["outcome"]
        with transaction.atomic():
            row = pending.select_for_update().filter(owner=owner).first()
            if not row:
                raise CommandError("执行记录已变化或不存在")
            if (row.fingerprint == _transition_key(row.plugin_id)) != (outcome == "transition-ended"):
                raise CommandError("核对结果与执行类型不匹配")
            if outcome == "completed":
                row.completed_at = timezone.now()
                row.save(update_fields=["completed_at"])
            else:
                row.delete()
        Log.warning("Worker 执行核对 task_id={} owner={} outcome={}", task_id, owner, outcome)
        self.stdout.write(f"{task_id} {outcome}")
