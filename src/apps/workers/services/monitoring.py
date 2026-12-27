from __future__ import annotations

from src.apps.workers.degradation import degradation_snapshot
from src.apps.workers.dead_letter import DeadLetterQueue
from src.apps.workers.retry import retry_policy_snapshot
from src.apps.workers.runtime import get_worker_runtime_snapshot
from src.apps.workers.task_queue import TaskQueue, get_all_handlers


DEFAULT_MONITORED_QUEUES = (
    "telemetry",
    "node-results",
    "command_dispatch",
    "cluster_actions",
    "group_task",
    "drift",
    "file_distribution",
    "playbook",
    "approval",
    "default",
)


def get_worker_stats() -> dict:
    """返回有界的 Worker 运行态计数与快照，供管理 API 展示。

    Returns:
        包含队列积压、处理器列表、死信概况、运行模式、重试策略与降级状态的字典。
    """
    recent_dlq = DeadLetterQueue.list_recent(5)
    queues = _known_queues(recent_dlq)
    handlers = sorted(get_all_handlers())
    return {
        "queues": [
            {
                "name": queue,
                "pending": TaskQueue.queue_length(queue),
            }
            for queue in queues
        ],
        "handler_count": len(handlers),
        "handlers": handlers,
        "dlq": {
            "count": DeadLetterQueue.count(),
            "recent": recent_dlq,
        },
        "runtime": get_worker_runtime_snapshot(),
        "retry_policies": retry_policy_snapshot(),
        "degradation": degradation_snapshot(),
    }


def _known_queues(recent_dlq: list[dict]) -> tuple[str, ...]:
    """合并默认监控队列与最近死信记录中出现过的队列名称。

    Args:
        recent_dlq: 最近的死信记录字典列表。

    Returns:
        保序去重后的队列名称元组。
    """
    names = [*DEFAULT_MONITORED_QUEUES]
    for record in recent_dlq:
        queue = record.get("queue")
        if isinstance(queue, str) and queue:
            names.append(queue)
    return tuple(dict.fromkeys(names))
