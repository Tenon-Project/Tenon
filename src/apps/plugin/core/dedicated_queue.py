"""宿主专属的专用队列授权解析：授权只来自宿主授权表，不接受插件声明或请求值。"""
from __future__ import annotations

# 实际的 worker 运行时配置预留了这些队列。即使授权表为空或数据库
# 不可用，也保持固定预留集合不变。
SHARED_PLUGIN_LANES = frozenset({"plugin-execution", "plugin-cleanup", "plugin-materialization"})
DEDICATED_LANES = frozenset({
    "workspace-renewals", "workspace-preview-operations",
    "workspace-preview-renewals", "workspace-previews",
})


def _grant_queue(*, plugin_id: str, kind: str, task_type: str, job_id: str) -> str | None:
    """按宿主授权记录查询专属队列；未命中授权返回 None，队列非法时拒绝。"""
    from src.apps.plugin.core.sandbox import host_runtime_context, trusted_internal_imports

    with trusted_internal_imports(), host_runtime_context():
        from src.apps.plugin.models import PluginDedicatedQueueGrant
        queue = PluginDedicatedQueueGrant.objects.filter(owner_plugin_id=plugin_id,
            kind=kind, task_type=task_type, job_id=job_id).values_list("queue", flat=True).first()
    if queue is not None and queue not in DEDICATED_LANES:
        raise PermissionError("Invalid dedicated queue grant")
    return queue


def require_reserved_worker_queue_access(plugin_id: str, queue: object, task_type: object) -> None:
    """校验 worker 任务未占用宿主保留队列、内部键或浏览器推送通道。

    Args:
        plugin_id: 发起任务的插件标识。
        queue: 任务声明的目标队列。
        task_type: 任务类型标识。

    Raises:
        PermissionError: 命中保留集合、缺少精确任务标识或授权记录不匹配。
    """
    normalized = str(queue or "").strip()
    # 浏览器推送保持为仅宿主可用的队列与 handler 命名空间。
    if (normalized == "message-browser-push" or normalized.startswith("message-browser-push:")
            or str(task_type or "").strip() in ("message.browser_push_fanout", "message.browser_push_deliver")):
        raise PermissionError("Browser push queue and handlers are reserved")
    if any(normalized.startswith(f"{lane}:") for lane in DEDICATED_LANES | SHARED_PLUGIN_LANES):
        raise PermissionError("Dedicated queue internal keys are reserved")
    from src.apps.plugin.core.sandbox import host_runtime_context, trusted_internal_imports

    with trusted_internal_imports(), host_runtime_context():
        from src.apps.workers.runtime import DEFAULT_STANDALONE_QUEUES
        from src.apps.workers.task_queue import get_handler, get_handler_owner, handler_lane

        if type(task_type) is not str or type(queue) is not str:
            raise PermissionError("Invalid worker destination")
        owner = get_handler_owner(task_type)
        if not owner and get_handler(task_type.strip()) is not None:
            raise PermissionError("Host worker task is reserved")
        lane = handler_lane(task_type.strip())
    if lane and (lane != queue or task_type.strip() != task_type):
        raise PermissionError("Plugin worker queue mismatch")
    if owner and owner != plugin_id:
        raise PermissionError("Plugin task owner mismatch")
    if normalized in DEFAULT_STANDALONE_QUEUES and normalized not in DEDICATED_LANES and not task_type.startswith(
        (f"{plugin_id}.", f"{plugin_id.replace('-', '_')}.")
    ):
        raise PermissionError("Plugin task namespace mismatch")
    if normalized in SHARED_PLUGIN_LANES:
        if not owner or lane != normalized or queue != normalized or task_type != task_type.strip():
            raise PermissionError("Plugin task requires a registered owner")
        return
    if normalized not in DEDICATED_LANES:
        return
    if type(task_type) is not str:
        raise PermissionError("Dedicated queue requires an exact task")
    try:
        grant = _grant_queue(plugin_id=plugin_id, kind="worker", task_type=task_type, job_id="")
    except Exception as exc:
        raise PermissionError("Dedicated queue grant unavailable") from exc
    if grant != normalized:
        raise PermissionError("Dedicated control queue is reserved")


def scheduler_queue_grant(spec) -> str | None:
    """在注册时解析宿主分配的队列；任何插件都不得自行选择通道。

    Args:
        spec: 调度任务注册规格，含 plugin_id、task_type 与 job_id。

    Returns:
        宿主授权的队列名；未授权时返回 None。
    """
    return _grant_queue(plugin_id=spec.plugin_id, kind="scheduler", task_type=spec.task_type, job_id=spec.job_id)
