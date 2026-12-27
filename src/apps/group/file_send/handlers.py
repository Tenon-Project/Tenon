"""file_send 模块拥有的 Worker handler 声明。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable
from uuid import UUID

from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
from src.apps.group.file_send.upload_cleanup import cleanup_stale_temp_upload_objects


@dataclass(frozen=True)
class DispatchFileBundlePayload:
    """V2 文件包异步派发载荷。"""

    task_uuid: str
    generation: int

    @classmethod
    def parse(cls, payload: dict) -> "DispatchFileBundlePayload":
        """解析并验证文件包派发载荷。"""
        if not isinstance(payload, dict):
            raise ValueError("dispatch_file_bundle payload 必须是对象")
        unknown_fields = set(payload) - {"task_uuid", "generation"}
        if unknown_fields:
            raise ValueError(
                "dispatch_file_bundle payload 包含未知字段: "
                + ", ".join(sorted(unknown_fields))
            )
        raw_task_uuid = payload.get("task_uuid")
        if not isinstance(raw_task_uuid, str) or not raw_task_uuid.strip():
            raise ValueError("dispatch_file_bundle payload 缺少 task_uuid")
        try:
            task_uuid = str(UUID(raw_task_uuid.strip()))
        except (TypeError, ValueError) as error:
            raise ValueError("dispatch_file_bundle task_uuid 非法") from error
        generation = payload.get("generation")
        if type(generation) is not int or not 0 <= generation <= 2_147_483_647:
            raise ValueError("dispatch_file_bundle generation 非法")
        return cls(task_uuid=task_uuid, generation=generation)


def handle_dispatch_file_bundle(payload: dict) -> dict[str, object]:
    """消费 V2 文件包派发任务。"""

    task = DispatchFileBundlePayload.parse(payload)
    dispatched = FileSendServiceV2.dispatch_task(
        task.task_uuid,
        task.generation,
    )
    return {
        "task_uuid": task.task_uuid,
        "generation": task.generation,
        "dispatched": dispatched,
    }


@dataclass(frozen=True)
class CleanupTempUploadsPayload:
    """临时 S3存储 上传对象清理的有界 Worker 载荷。"""

    limit: int

    @classmethod
    def parse(cls, payload: dict) -> "CleanupTempUploadsPayload":
        """解析并验证临时上传清理载荷。"""
        if not isinstance(payload, dict):
            raise ValueError("cleanup_file_send_temp_uploads payload 必须是对象")
        unknown_fields = set(payload) - {"limit"}
        if unknown_fields:
            raise ValueError(
                "cleanup_file_send_temp_uploads payload 包含未知字段: "
                + ", ".join(sorted(unknown_fields))
            )
        limit = payload.get("limit")
        if type(limit) is not int:
            raise ValueError("cleanup_file_send_temp_uploads limit 必须是整数")
        return cls(limit=limit)


def handle_cleanup_file_send_temp_uploads(payload: dict) -> dict[str, int]:
    """清理用户未完成的核心文件分发直传对象。"""

    task = CleanupTempUploadsPayload.parse(payload)
    result = cleanup_stale_temp_upload_objects(limit=task.limit)
    return {
        "scanned": result.scanned,
        "deleted": result.deleted,
        "recent_skipped": result.recent_skipped,
        "invalid_timestamp_skipped": result.invalid_timestamp_skipped,
        "failed": result.failed,
    }


@dataclass(frozen=True)
class FileSendWorkerHandlerSpec:
    """file_send 模块的本地 Worker handler 声明。"""

    task_type: str
    handler: Callable[[dict], dict[str, object]]


FILE_SEND_WORKER_HANDLERS = (
    FileSendWorkerHandlerSpec(
        task_type="dispatch_file_bundle",
        handler=handle_dispatch_file_bundle,
    ),
    FileSendWorkerHandlerSpec(
        task_type="cleanup_file_send_temp_uploads",
        handler=handle_cleanup_file_send_temp_uploads,
    ),
)
