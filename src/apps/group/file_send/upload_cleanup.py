"""文件分发临时对象的 Worker 清理服务。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as datetime_timezone
from itertools import islice

from django.utils import timezone
from minio.error import S3Error

from src.util.logger import Log
from src.util.s3Utils import get_s3_bucket, get_s3_client


TEMP_UPLOAD_OBJECT_PREFIX = "tmp/uploads/"
TEMP_UPLOAD_TTL = timedelta(hours=24)
DEFAULT_TEMP_UPLOAD_CLEANUP_LIMIT = 100
MAX_TEMP_UPLOAD_CLEANUP_LIMIT = 500
MAX_TEMP_UPLOAD_CLEANUP_SCAN = 1_000


@dataclass(frozen=True)
class TempUploadCleanupResult:
    """一次临时对象清理的可观测结果。"""

    scanned: int = 0
    deleted: int = 0
    recent_skipped: int = 0
    invalid_timestamp_skipped: int = 0
    failed: int = 0


def _normalize_limit(limit: int) -> int:
    """校验单轮清理数量上限，非法取值抛出 ValueError。"""
    if type(limit) is not int or not 1 <= limit <= MAX_TEMP_UPLOAD_CLEANUP_LIMIT:
        raise ValueError(
            "limit 必须是 1 到 "
            f"{MAX_TEMP_UPLOAD_CLEANUP_LIMIT} 之间的整数"
        )
    return limit


def _normalize_timestamp(value: object) -> datetime | None:
    """将时间对象归一为 UTC 时区；非时间对象返回 None。"""
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=datetime_timezone.utc)
    return value.astimezone(datetime_timezone.utc)


def cleanup_stale_temp_upload_objects(
    *,
    now: datetime | None = None,
    limit: int = DEFAULT_TEMP_UPLOAD_CLEANUP_LIMIT,
) -> TempUploadCleanupResult:
    """删除核心文件分发命名空间中超过 24 小时的未完成上传对象。

    只扫描 ``tmp/uploads/``，不会触及 ``plugin/<plugin_id>/`` 命名空间；
    插件必须通过自己的 worker/scheduler 保留各自的生命周期与所有权边界。
    """

    normalized_limit = _normalize_limit(limit)
    observed_at = now or timezone.now()
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=datetime_timezone.utc)
    cutoff = observed_at.astimezone(datetime_timezone.utc) - TEMP_UPLOAD_TTL
    client = get_s3_client()
    bucket = get_s3_bucket()
    scanned = deleted = recent_skipped = invalid_timestamp_skipped = failed = 0

    try:
        objects = client.list_objects(
            bucket,
            prefix=TEMP_UPLOAD_OBJECT_PREFIX,
            recursive=True,
        )
        for obj in islice(objects, MAX_TEMP_UPLOAD_CLEANUP_SCAN):
            object_name = str(getattr(obj, "object_name", "") or "")
            if not object_name.startswith(TEMP_UPLOAD_OBJECT_PREFIX):
                continue
            scanned += 1
            last_modified = _normalize_timestamp(getattr(obj, "last_modified", None))
            if last_modified is None:
                invalid_timestamp_skipped += 1
                Log.warning(
                    "跳过缺少有效 last_modified 的文件分发临时对象 "
                    f"object={object_name}"
                )
                continue
            if last_modified >= cutoff:
                recent_skipped += 1
                continue
            if deleted >= normalized_limit:
                break
            try:
                client.remove_object(bucket, object_name)
                deleted += 1
            except S3Error as exc:
                failed += 1
                Log.warning(
                    "删除过期文件分发临时对象失败 "
                    f"object={object_name}: {exc}"
                )
    except S3Error as exc:
        raise RuntimeError("列举文件分发临时对象失败") from exc

    return TempUploadCleanupResult(
        scanned=scanned,
        deleted=deleted,
        recent_skipped=recent_skipped,
        invalid_timestamp_skipped=invalid_timestamp_skipped,
        failed=failed,
    )


def enqueue_temp_upload_cleanup() -> str:
    """由 scheduler 投递有界 Worker 清理，避免在调度线程执行 S3存储 I/O。"""

    from src.apps.workers.task_queue import TaskQueue

    now_bucket = int(timezone.now().timestamp() // (15 * 60))
    return TaskQueue.enqueue(
        "default",
        "cleanup_file_send_temp_uploads",
        {"limit": DEFAULT_TEMP_UPLOAD_CLEANUP_LIMIT},
        idempotency_key=f"file-send:temp-upload-cleanup:{now_bucket}",
    )


__all__ = [
    "DEFAULT_TEMP_UPLOAD_CLEANUP_LIMIT",
    "MAX_TEMP_UPLOAD_CLEANUP_LIMIT",
    "TEMP_UPLOAD_OBJECT_PREFIX",
    "TEMP_UPLOAD_TTL",
    "TempUploadCleanupResult",
    "cleanup_stale_temp_upload_objects",
    "enqueue_temp_upload_cleanup",
]
