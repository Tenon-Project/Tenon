"""S3 降级期间本地存储对象的回迁逻辑。

S3 恢复后，将 ``S3FallbackObject`` 登记行对应的本地对象上传回 S3，校验
SHA-256 后标记为 ``migrated`` 并删除本地副本。由调度任务 ``s3.recovery_migrate`` 周期调用。

上传失败（S3 再次不可用）时保持 ``pending`` 以便重试；连续失败达到
``MAX_ATTEMPTS`` 次后标记为 ``failed`` 等待人工排查。
"""

from __future__ import annotations

from dataclasses import dataclass

from src.apps.s3_storage import local_backend, state
from src.apps.s3_storage.models import S3FallbackObject
from src.util.logger import Log

# 单轮回迁对象数上限，避免拖垮调度线程或 S3。
DEFAULT_BATCH_SIZE = 100
# 单对象连续失败次数上限，达到后标记为 failed 等待人工介入。
MAX_ATTEMPTS = 5


@dataclass(frozen=True)
class MigrationResult:
    """单轮回迁执行的结果计数。"""

    read: int
    migrated: int
    failed: int
    skipped: int


def run_reconcile_job() -> dict:
    """登记自愈调度任务入口。

    补登遗漏的本地孤儿文件并清理失效的待回迁登记行。纯本地模式（未配置 S3）
    不跟踪回迁记录，直接跳过。

    Returns:
        dict: 包含对账计数或错误信息的状态字典。
    """
    if state.current_mode().mode == state.MODE_LOCAL_ONLY:
        return {"status": "local_only"}
    try:
        return reconcile_registrations()
    except Exception as exc:
        Log.warning(f"S3 登记自愈任务失败: {exc}")
        return {"status": "error", "error": str(exc)}


def run_recovery_job() -> dict:
    """恢复探测与有界回迁调度任务入口。

    先执行回迁再调用 ``mark_ok()``，避免待迁对象尚未上传完成时业务读流量提前切回 S3。

    Returns:
        dict: 包含任务状态与回迁统计的结果字典。
    """
    mode = state.current_mode()
    if mode.mode == state.MODE_LOCAL_ONLY:
        return {"status": "local_only"}
    if mode.degraded:
        # 降级态下先做恢复探测；仍不可达则跳过本轮回迁。
        from src.util.s3Utils import get_s3_client

        try:
            from src.util.s3Utils import ensure_bucket_exists

            ensure_bucket_exists(get_s3_client(connect_timeout=3, read_timeout=5, retries=0))
        except Exception:
            state.refresh_degraded_ttl()
            return {"status": "degraded"}
    try:
        # 回迁直连已通过探测的 S3，期间业务读请求仍走本地。
        result = migrate_pending(ignore_routing=True)
    except Exception as exc:
        Log.warning(f"S3 回迁任务失败: {exc}")
        return {"status": "error", "error": str(exc)}

    # 仅在本轮无失败且实时模式仍为降级时切回 S3，避免覆盖回迁期间新触发的降级标记。
    remaining = S3FallbackObject.objects.filter(bucket=_bucket(), status=S3FallbackObject.STATUS_PENDING).exists()
    if mode.degraded and result.failed == 0 and (not remaining or result.migrated == result.read) and state.current_mode().degraded:
        state.mark_ok()
    status = "partial" if result.failed or remaining else "ok"
    return {
        "status": status,
        "migrated": result.migrated,
        "failed": result.failed,
        "read": result.read,
    }


def _bucket() -> str:
    """返回当前配置的 S3 存储桶名称。

    Returns:
        str: 来自 ``s3Utils.get_s3_bucket()`` 的活动存储桶名称。
    """
    from django.conf import settings

    from src.util.s3Utils import get_s3_bucket
    return get_s3_bucket()


def migrate_pending(
    batch_size: int = DEFAULT_BATCH_SIZE,
    *,
    ignore_routing: bool = False,
) -> MigrationResult:
    """同步回迁一批待迁对象至 S3。

    Args:
        batch_size: 本轮最多处理的登记行数。
        ignore_routing: 忽略本地读分流标记（供 ``run_recovery_job`` 探测恢复后、``mark_ok()`` 前使用）。

    Returns:
        MigrationResult: 读取、迁成、失败与跳过计数。
    """
    from src.util.s3Utils import S3StorageUnavailable

    rows = list(
        S3FallbackObject.objects.filter(
            status=S3FallbackObject.STATUS_PENDING,
            # 仅处理当前存储桶，避免把旧桶对象错误上传到新桶并删掉旧副本。
            bucket=_bucket(),
        )
        .order_by("created_at")[: max(1, int(batch_size))]
    )
    if not rows:
        return MigrationResult(read=0, migrated=0, failed=0, skipped=0)

    storage_root = local_backend.local_root()
    if not storage_root.parent.is_dir():
        Log.error(
            f"S3 本地存储路径不可用（疑似卷未挂载），中止整轮回迁: {storage_root}",
        )
        return MigrationResult(read=len(rows), migrated=0, failed=len(rows), skipped=0)

    migrated = failed = skipped = 0
    for row in rows:
        if not ignore_routing and state.current_mode().use_local:
            Log.warning("S3 回迁期间再次降级，中止本轮（保留待迁对象下轮重试）")
            break
        try:
            with local_backend.object_lock(row.bucket, row.object_key):
                current = S3FallbackObject.objects.filter(id=row.id, status=S3FallbackObject.STATUS_PENDING).first()
                if current is None:
                    skipped += 1
                elif _migrate_one(current):
                    migrated += 1
                else:
                    failed += 1
        except S3StorageUnavailable as exc:
            state.mark_degraded(str(exc))
            break
        except (local_backend.LocalStorageError, OSError) as exc:
            _record_failure(row, f"本地对象不可访问: {exc}")
            failed += 1
    return MigrationResult(read=len(rows), migrated=migrated, failed=failed, skipped=skipped)


def _migrate_one(row: S3FallbackObject) -> bool:
    """回迁单个对象：上传 S3、校验 SHA-256、标记 migrated，再删除本地副本。

    先更新数据库状态再删本地文件，确保更新失败时本地副本仍在，便于下轮安全重试。

    Args:
        row: 待回迁的 ``S3FallbackObject`` 登记行。

    Returns:
        bool: 回迁成功（或已被并发处理）返回 ``True``，否则返回 ``False``。

    Raises:
        S3StorageUnavailable: 上传期间 S3 不可达时向上传播。
    """
    from src.util import s3Utils

    bucket = row.bucket
    key = row.object_key
    try:
        info = local_backend.stat(bucket, key)
        if info is None:
            return _handle_missing_local_file(row)
        expected = info.sha256
        with local_backend.open_read(bucket, key) as handle:
            # force_remote=True 保证上传直达 S3；失败时保留本地对象与 pending 状态。
            ok = s3Utils.upload_stream_to_s3(
                handle,
                key,
                length=info.size,
                content_type=row.content_type or 'application/octet-stream',
                force_remote=True,
            )
    except FileNotFoundError:
        return _handle_missing_local_file(row)
    except s3Utils.S3StorageUnavailable:
        raise
    except Exception as exc:
        return _record_failure(row, f"读取本地对象失败: {exc}")

    if not ok:
        return _record_failure(row, "上传 S3 失败")

    actual = s3Utils.calculate_s3_object_sha256(key, force_remote=True)
    if actual != expected:
        return _record_failure(row, "S3 侧 sha256 读取失败" if actual is None else "S3 侧 sha256 校验不一致")

    # 先落库状态再删本地文件，避免更新失败时丢失唯一副本。
    claimed = S3FallbackObject.objects.filter(
        id=row.id, status=S3FallbackObject.STATUS_PENDING,
    ).update(
        status=S3FallbackObject.STATUS_MIGRATED,
        size=info.size,
        sha256=expected,
        migrated_at=_now(),
        attempts=row.attempts + 1,
        last_error="",
    )
    if not claimed:
        # 已被并发执行者处理；本次上传虽冗余但数据一致。
        Log.debug(f"S3 回迁对象已被并发处理，跳过: {bucket}/{key}")
        return True
    _delete_local_if_unchanged(bucket, key, expected)
    return True


def _delete_local_if_unchanged(bucket: str, key: str, expected_sha256: str) -> None:
    """仅当本地文件 SHA-256 仍与已上传版本一致时删除本地副本。

    上传期间若有新降级写入原子覆盖了同一 key，无条件删除会永久丢失新版本。

    Args:
        bucket: 存储桶名称。
        key: 对象键。
        expected_sha256: 已上传至 S3 的摘要；为空时保守保留本地文件。
    """
    try:
        current = local_backend.stat(bucket, key)
        if current is None:
            return
        if not expected_sha256:
            # 缺少摘要无法证明本地内容与已上传版本一致，保守保留交由下轮处理。
            Log.warning(
                f"S3 回迁缺少摘要，保守保留本地对象不删除: {bucket}/{key}",
            )
            return
        if current.sha256 != expected_sha256:
            Log.warning(
                f"S3 回迁期间本地对象已被新内容覆盖，保留新版本不删除: {bucket}/{key}",
            )
            # 新内容仍需回迁，重置为 pending 等待下一轮处理。
            S3FallbackObject.objects.update_or_create(
                bucket=bucket,
                object_key=key,
                defaults={
                    "size": current.size,
                    "sha256": current.sha256,
                    "content_type": current.content_type,
                    "status": S3FallbackObject.STATUS_PENDING,
                    "attempts": 0,
                    "last_error": "",
                    "migrated_at": None,
                },
            )
            return
    except Exception as exc:
        Log.warning(f"S3 回迁删除前比对失败，保守跳过删除: {bucket}/{key}: {exc}")
        return
    try:
        local_backend.delete(bucket, key)
    except Exception as exc:
        # 删除失败不阻塞收敛：登记行已为 migrated，对账任务不会将其重置回 pending。
        Log.warning(f"S3 回迁后删除本地对象失败（忽略）: {bucket}/{key}: {exc}")


def _handle_missing_local_file(row: S3FallbackObject) -> bool:
    """处理待回迁登记行对应的本地文件缺失情形。

    不采用 ``attempts > 0`` 推断已上传，仅在远端 S3 存在且 SHA-256 校验匹配时
    标记为 ``migrated``，否则记录失败并告警。

    Args:
        row: 待检查的 ``S3FallbackObject`` 登记行。

    Returns:
        bool: 远端校验确认存在正确副本时返回 ``True``，否则返回 ``False``。

    Raises:
        S3StorageUnavailable: 远端校验期间 S3 不可达时向上传播。
    """
    key = row.object_key
    expected = str(row.sha256 or '')
    if expected:
        try:
            from src.util import s3Utils

            actual = s3Utils.calculate_s3_object_sha256(key, force_remote=True)
        except s3Utils.S3StorageUnavailable:
            raise
        except Exception as exc:
            Log.warning(f"S3 回迁核对远端对象失败（按丢失处理）: {key}: {exc}")
            actual = None
        if actual and actual == expected:
            # 远端已有匹配副本，说明本地文件缺失属良性遗留。
            S3FallbackObject.objects.filter(
                id=row.id, status=S3FallbackObject.STATUS_PENDING,
            ).update(
                status=S3FallbackObject.STATUS_MIGRATED,
                migrated_at=_now(),
                attempts=row.attempts + 1,
                last_error="本地文件已缺失（远端校验通过）",
            )
            return True

    # 无法证明远端有正确副本，记录失败提醒人工排查，绝不掩盖数据丢失。
    Log.error(
        f"S3 回迁发现本地对象缺失且远端无正确副本（数据可能已丢失）: "
        f"{row.bucket}/{key}",
    )
    _record_failure(row, "本地对象缺失（远端校验不通过，数据可能已丢失）")
    return False


def _record_failure(row: S3FallbackObject, reason: str) -> bool:
    """记录单对象回迁失败并在达到重试上限后标记为 ``failed``。

    Args:
        row: 待更新的 ``S3FallbackObject`` 登记行。
        reason: 失败原因（截断至 256 字符）。

    Returns:
        bool: 恒返回 ``False``，便于调用方直接返回。
    """
    attempts = row.attempts + 1
    status = S3FallbackObject.STATUS_PENDING if attempts < MAX_ATTEMPTS else S3FallbackObject.STATUS_FAILED
    S3FallbackObject.objects.filter(id=row.id, status=S3FallbackObject.STATUS_PENDING).update(
        status=status,
        attempts=attempts,
        last_error=str(reason)[:256],
    )
    if status == S3FallbackObject.STATUS_FAILED:
        Log.error(f"S3 回迁连续失败已达上限（{attempts} 次），标记 failed: {row.bucket}/{row.object_key}: {reason}")
        _publish_migration_failed(row, attempts, reason)
    return False


def _publish_migration_failed(row: S3FallbackObject, attempts: int, reason: str) -> None:
    """在对象回迁耗尽重试次数时发布域事件通知管理员。

    Args:
        row: 失败的 ``S3FallbackObject`` 登记行。
        attempts: 累计尝试次数。
        reason: 最近一次失败原因。
    """
    try:
        from src.apps.core.contracts.events import DomainEvent
        from src.apps.core.events.bus import default_event_bus

        default_event_bus.publish(DomainEvent(
            event_id=f"s3.migration_failed:{row.bucket}:{row.object_key}",
            event_type="s3.migration_failed",
            occurred_at=_now(),
            actor=None,
            payload={
                "bucket": row.bucket,
                "object_key": row.object_key,
                "attempts": int(attempts),
                "reason": str(reason)[:256],
            },
        ))
    except Exception as exc:
        Log.debug(f"S3 回迁失败事件发布失败（忽略）: {exc}")


def reconcile_registrations() -> dict:
    """扫描本地文件系统并对账 ``S3FallbackObject`` 登记行。

    补登漏写数据库的本地对象，并仅在远端 S3 摘要校验通过时将缺失本地文件的
    ``pending`` 行标记为 ``migrated``。已有登记行一律不重置状态。

    Returns:
        dict: 对账结果字典 ``{"added": n, "removed": n, "local": n, "skipped": n}``。
    """
    from django.conf import settings

    from src.util.s3Utils import get_s3_bucket
    bucket = get_s3_bucket()
    root = local_backend.local_root() / bucket
    local_keys = {path.relative_to(root).as_posix() for path in local_backend.iter_prefix_files(bucket, '')}

    # 仅查询当前存储桶的全部状态行：既有行不得重置，且避免将旧桶记录误判为本地缺失。
    existing_rows = {
        row.object_key: row
        for row in S3FallbackObject.objects.filter(bucket=bucket)
    }
    existing = {key: row.status for key, row in existing_rows.items()}
    added = 0
    skipped = 0
    for key in local_keys:
        if key in existing:
            # 保留已有登记行（含 failed 和 migrated），不修改状态。
            skipped += 1
            continue
        with local_backend.object_lock(bucket, key):
            info = local_backend.stat(bucket, key)
            if info is None:
                continue
            _, created = S3FallbackObject.objects.get_or_create(
                bucket=bucket, object_key=key,
                defaults={"size": info.size, "sha256": info.sha256, "content_type": info.content_type},
            )
            added += int(created)
    removed = 0
    for key, status in existing.items():
        if key in local_keys:
            continue
        if status != S3FallbackObject.STATUS_PENDING:
            # migrated 和 failed 行无本地文件属于正常终态。
            continue
        # 整个桶目录缺失（疑似卷未挂载）时禁止批量标记 migrated。
        if not root.is_dir():
            continue
        # 必须经远端摘要校验通过后才允许标记为 migrated。
        with local_backend.object_lock(bucket, key):
            row = S3FallbackObject.objects.filter(bucket=bucket, object_key=key, status=S3FallbackObject.STATUS_PENDING).first()
            if row is not None and not local_backend.exists(bucket, key) and _remote_object_matches(row):
                S3FallbackObject.objects.filter(id=row.id).update(
                    status=S3FallbackObject.STATUS_MIGRATED, migrated_at=_now(),
                    last_error="本地对象已缺失（远端校验通过）",
                )
                removed += 1
    return {
        "added": added,
        "removed": removed,
        "local": len(local_keys),
        "skipped": skipped,
    }


def run_retention_job() -> dict:
    """清理超过保留期的终态登记行（``migrated`` 和 ``failed``）。

    默认保留 ``migrated`` 7 天、``failed`` 30 天。纯本地模式同样执行，以清理历史配置残留行。

    Returns:
        dict: 包含任务状态与删除计数（``deleted_migrated``、``deleted_failed``）的字典。
    """
    from datetime import timedelta

    from django.conf import settings
    from django.utils import timezone

    retention = settings.S3.get('FALLBACK_RETENTION_DAYS') or {}
    migrated_days = int(retention.get('migrated', 7) or 7)
    failed_days = int(retention.get('failed', 30) or 30)
    now = timezone.now()
    deleted_migrated = 0
    deleted_failed = 0
    try:
        migrated_rows = S3FallbackObject.objects.filter(
            status=S3FallbackObject.STATUS_MIGRATED,
            migrated_at__lt=now - timedelta(days=migrated_days),
        )
        for row in migrated_rows.iterator():
            with local_backend.object_lock(row.bucket, row.object_key):
                if not migrated_rows.filter(id=row.id).exists():
                    continue
                if local_backend.exists(row.bucket, row.object_key):
                    if local_backend.object_sha256(row.bucket, row.object_key) != row.sha256:
                        continue
                    local_backend.delete(row.bucket, row.object_key)
                count, _ = migrated_rows.filter(id=row.id).delete()
                deleted_migrated += count
        failed_rows = S3FallbackObject.objects.filter(
            status=S3FallbackObject.STATUS_FAILED,
            created_at__lt=now - timedelta(days=failed_days),
        )
        for row in failed_rows.iterator():
            with local_backend.object_lock(row.bucket, row.object_key):
                if not local_backend.exists(row.bucket, row.object_key):
                    count, _ = failed_rows.filter(id=row.id).delete()
                    deleted_failed += count
    except Exception as exc:
        Log.warning(f"S3 降级登记保留清理失败: {exc}")
        return {"status": "error", "error": str(exc)}
    if deleted_migrated or deleted_failed:
        Log.info(
            f"S3 降级登记清理完成: migrated {deleted_migrated} 行、"
            f"failed {deleted_failed} 行",
        )
    return {
        "status": "ok",
        "deleted_migrated": deleted_migrated,
        "deleted_failed": deleted_failed,
    }


def _remote_object_matches(row) -> bool:
    """检查 S3 远端是否已存在与登记行 SHA-256 摘要一致的对象。

    缺失摘要或远端校验失败时均返回 ``False``，避免将数据丢失误判为良性删除。

    Args:
        row: 待核验的 ``S3FallbackObject`` 登记行；为 ``None`` 时返回 ``False``。

    Returns:
        bool: 远端对象存在且与 ``row.sha256`` 匹配时返回 ``True``。
    """
    if row is None:
        return False
    expected = str(row.sha256 or '')
    if not expected:
        # 缺少已登记摘要时无法证明远端完整性。
        return False
    try:
        from src.util import s3Utils

        actual = s3Utils.calculate_s3_object_sha256(row.object_key, force_remote=True)
    except Exception as exc:
        Log.warning(f"S3 对账核对远端对象失败: {row.object_key}: {exc}")
        return False
    return bool(actual) and actual == expected


def _now():
    """返回当前带时区的 UTC 时间，供时间戳列写入使用。

    Returns:
        datetime: 当前 UTC 时间。
    """
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


__all__ = [
    "MigrationResult",
    "migrate_pending",
    "reconcile_registrations",
    "run_reconcile_job",
    "run_recovery_job",
    "run_retention_job",
]
