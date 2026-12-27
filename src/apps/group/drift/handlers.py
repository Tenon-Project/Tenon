"""漂移检测任务处理器注册。"""
from src.apps.workers.task_queue import task_handler
from src.util.logger import Log


@task_handler("drift:dispatch_run")
def handle_drift_dispatch_run(payload: dict):
    """下发漂移检测运行到节点。

    Args:
        payload: 任务载荷字典，包含 ``run_uuid`` 与可选的 ``actor_id``

    Returns:
        表示派发状态或错误信息的字典
    """
    run_uuid = payload.get("run_uuid")
    actor_id = payload.get("actor_id", 0)
    if not run_uuid:
        Log.error("[DriftHandler] drift:dispatch_run 缺少 run_uuid")
        return {"error": "missing run_uuid"}

    from src.apps.group.drift.services.drift_service import DriftService
    DriftService.dispatch_run(run_uuid, actor_id)
    return {"dispatched": True}


@task_handler("drift:dispatch_baseline")
def handle_drift_dispatch_baseline(payload: dict):
    """下发基线采集请求到节点。

    Args:
        payload: 任务载荷字典，包含 ``request_uuid``

    Returns:
        表示派发状态或错误信息的字典
    """
    request_uuid = payload.get("request_uuid")
    if not request_uuid:
        Log.error("[DriftHandler] drift:dispatch_baseline 缺少 request_uuid")
        return {"error": "missing request_uuid"}

    from src.apps.group.drift.services.baseline_service import BaselineService
    BaselineService.dispatch_baseline_request(request_uuid)
    return {"dispatched": True}
