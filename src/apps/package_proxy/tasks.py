"""pip 中央代理 worker 任务注册（T10）。

预热任务由 Worker 独立执行：解析、回源、下载、校验与写 S3 都在
Worker 进程内完成，不经网关。队列契约遵循 ``apps.workers.task_queue``。
"""

from __future__ import annotations

from src.apps.package_proxy.services.preheat_download import run_preheat_job
from src.apps.workers.task_queue import task_handler
from src.util.logger import Log

PACKAGE_PROXY_PREHEAT_TASK_TYPE = "package_proxy:preheat"


@task_handler(PACKAGE_PROXY_PREHEAT_TASK_TYPE)
def handle_preheat_task(payload: dict) -> dict:
    """执行预热任务并返回终态事实。

    Args:
        payload: 队列载荷（只含 job_id）。

    Returns:
        含 job_id 与最终状态的字典（worker 框架记录结果）。

    Raises:
        ValueError: 载荷缺 job_id（拒绝处理，不静默跳过）。
    """
    job_id = str(payload.get("job_id") or "").strip()
    if not job_id:
        raise ValueError("预热任务载荷缺 job_id")
    final_status = run_preheat_job(job_id)
    Log.info(f"pip 预热任务完成: {job_id} -> {final_status}")
    return {"job_id": job_id, "final_status": final_status}
