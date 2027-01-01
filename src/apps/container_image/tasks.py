"""容器镜像 worker 任务注册。

定义 Trivy 漏洞扫描的入队助手与 worker 端 handler，遵循
``apps.workers.task_queue`` 队列契约。
"""
from __future__ import annotations

from django.db import transaction

from src.apps.container_image.services.scan_service import scan as run_scan
from src.apps.workers.task_queue import TaskQueue, task_handler
from src.util.logger import Log

CONTAINER_IMAGE_SCAN_TASK_TYPE = "container_image:scan"
CONTAINER_IMAGE_BUILD_TASK_TYPE = "container_image:build"
CONTAINER_IMAGE_QUEUE = "container_image"


@task_handler("container_image.auto_push_reconcile")
def handle_auto_push_reconcile(payload: dict) -> dict:
    from src.apps.container_image.services.auto_push import reconcile_pending_pushes
    return {"success": True, "synced": reconcile_pending_pushes()}


def enqueue_image_scan(image_id: str) -> str | None:
    """将镜像扫描任务投递到 worker 队列。

    任何 Redis/序列化异常都会被吞掉并降级为同步 fallback（单独线程），
    以确保即使队列不可用，``ready`` 状态切换也不会失败。

    Args:
        image_id: 目标容器镜像 ID。

    Returns:
        入队成功时返回任务 ID，回退到本地线程时返回 ``None``。
    """
    image_id_str = str(image_id)
    try:
        return TaskQueue.enqueue(
            CONTAINER_IMAGE_QUEUE,
            CONTAINER_IMAGE_SCAN_TASK_TYPE,
            {"image_id": image_id_str},
            idempotency_key=f"scan:{image_id_str}",
        )
    except Exception as exc:  # noqa: BLE001 - 不允许影响主流程
        Log.warning(f"镜像扫描任务入队失败，回退到本地线程: {exc}")
        _run_scan_in_thread(image_id_str)
        return None


def enqueue_build_task(task_id: str) -> str | None:
    """将容器镜像构建任务投递到 worker 队列。

    Args:
        task_id: 容器镜像构建任务 ID。

    Returns:
        入队成功时返回任务 ID，失败时返回 ``None``。
    """
    task_id_str = str(task_id)
    try:
        return TaskQueue.enqueue(
            CONTAINER_IMAGE_QUEUE,
            CONTAINER_IMAGE_BUILD_TASK_TYPE,
            {"task_id": task_id_str},
            idempotency_key=f"build:{task_id_str}",
        )
    except Exception as exc:  # noqa: BLE001
        Log.warning(f"镜像构建任务入队失败: {exc}")
        return None


def schedule_image_scan_after_commit(image_id: str) -> None:
    """事务提交后再投递扫描任务，避免 worker 读到尚未可见的数据。

    Args:
        image_id: 目标容器镜像 ID。
    """
    image_id_str = str(image_id)
    transaction.on_commit(lambda: enqueue_image_scan(image_id_str))


def _run_scan_in_thread(image_id: str) -> None:
    """在后台守护线程中执行镜像漏洞扫描。

    Args:
        image_id: 目标容器镜像 ID。
    """
    import threading

    thread = threading.Thread(
        target=run_scan,
        args=(image_id,),
        name=f"container-image-scan-{image_id}",
        daemon=True,
    )
    thread.start()


@task_handler(CONTAINER_IMAGE_SCAN_TASK_TYPE)
def handle_container_image_scan(payload: dict) -> dict:
    """处理容器镜像漏洞扫描 worker 任务。

    Args:
        payload: 包含 ``image_id`` 的任务负载字典。

    Returns:
        扫描执行结果字典，包含 ``success`` 标记与扫描汇总字段。
    """
    image_id = (payload or {}).get("image_id")
    if not image_id:
        return {"success": False, "message": "缺少 image_id"}
    result = run_scan(str(image_id))
    return {"success": result.get("scan_status") in {"completed", "skipped"}, **result}


@task_handler(CONTAINER_IMAGE_BUILD_TASK_TYPE)
def handle_container_image_build(payload: dict) -> dict:
    """执行容器镜像构建任务。

    Args:
        payload: 包含 ``task_id`` 的任务负载字典。

    Returns:
        构建任务执行结果字典。
    """
    from src.apps.container_image.services.build_service import run_build_task

    task_id = (payload or {}).get("task_id")
    if not task_id:
        return {"success": False, "message": "缺少 task_id"}
    return run_build_task(str(task_id))


CONTAINER_IMAGE_BUILD_CONTEXT_VERSION_TASK_TYPE = "container_image.build_context.version"


@task_handler(CONTAINER_IMAGE_BUILD_CONTEXT_VERSION_TASK_TYPE)
def handle_container_image_build_context_version(payload: dict) -> dict:
    """物化 Build Context 版本（pending → ready/failed）。

    由 ``build_context_service.enqueue_context_version_task`` 投递到
    ``default`` 队列；此前该 task_type 无 handler，worker 消费后静默丢弃，
    导致版本对象永久停留在 pending。

    Args:
        payload: 包含 ``version_id`` 的任务负载字典。

    Returns:
        物化执行结果字典。
    """
    from src.apps.container_image.services.build_context_service import materialize_context_version

    version_id = str((payload or {}).get("version_id") or "").strip()
    if not version_id:
        return {"success": False, "message": "缺少 version_id"}
    return materialize_context_version(version_id)
