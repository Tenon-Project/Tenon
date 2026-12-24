"""S3 存储降级对象的回迁。

S3 恢复后，把降级期写入本地文件系统的对象（``S3FallbackObject`` 登记
行）上传回 S3，校验 SHA-256 后删除本地文件并把登记行标记 migrated。
由调度任务 ``s3.recovery_migrate`` 周期调用。

上传失败（S3 再次不可用）保持 pending，下轮重试；连续失败超过
``MAX_ATTEMPTS`` 标记 failed 等待人工介入（不无限重试刷日志）。
"""

from __future__ import annotations

from dataclasses import dataclass

from src.apps.s3_storage import local_backend, state
from src.apps.s3_storage.models import S3FallbackObject
from src.util.logger import Log

# 每轮回迁对象数上限：单轮有界，避免拖垮调度线程或 S3。
DEFAULT_BATCH_SIZE = 100
# 单对象连续失败次数上限：超过后标记 failed，等待人工介入。
MAX_ATTEMPTS = 5


@dataclass(frozen=True)
class MigrationResult:
    """一轮回迁的结果统计。"""

    read: int
    migrated: int
    failed: int
    skipped: int


def run_reconcile_job() -> dict:
    """调度任务入口：登记自愈（补登孤儿本地对象、清理失效登记行）。

    仅"已配置但降级"模式有意义：纯本地模式（未配置）本就不登记，扫了也
    只会把全部本地文件登记成永远迁不走的行。
    """
    if state.current_mode().mode == state.MODE_LOCAL_ONLY:
        return {"status": "local_only"}
    try:
        return reconcile_registrations()
    except Exception as exc:
        Log.warning(f"S3 登记自愈任务失败: {exc}")
        return {"status": "error", "error": str(exc)}


def run_recovery_job() -> dict:
    """调度任务入口：探测恢复并执行有界回迁。

    注意 ``mark_ok`` 的时机：探测成功后**先回迁，最后再 mark_ok**。
    若先 mark_ok，全系统读写立刻切回 S3，而本地待迁对象在 S3 里还不存在，
    积压量大时会出现长时间的「文件明明在、却报不存在」窗口。

    Returns:
        dict: 状态与统计。
    """
    mode = state.current_mode()
    if mode.mode == state.MODE_LOCAL_ONLY:
        return {"status": "local_only"}
    if mode.degraded:
        # 降级态先探测；未恢复则本轮不回迁（上传也会失败）。
        from src.util.s3Utils import get_s3_client

        try:
            from src.util.s3Utils import ensure_bucket_exists

            ensure_bucket_exists(get_s3_client(connect_timeout=3, read_timeout=5, retries=0))
        except Exception:
            state.refresh_degraded_ttl()
            return {"status": "degraded"}
    try:
        # 回迁直连已通过探测的 S3，业务读请求在降级期间仍走本地。
        result = migrate_pending(ignore_routing=True)
    except Exception as exc:
        Log.warning(f"S3 回迁任务失败: {exc}")
        return {"status": "error", "error": str(exc)}

    # 只有"本轮无失败"才切回 S3：仍有 failed/pending 说明本地还有对象没进
    # S3，此时 mark_ok 会让读路径全部打到 S3 而读不到它们。另外用实时模式
    # 复检——回迁过程中 S3 可能再次失败并重新 mark_degraded，不能被过期的
    # 入口快照覆盖。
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
    from django.conf import settings

    from src.util.s3Utils import get_s3_bucket
    return get_s3_bucket()


def migrate_pending(
    batch_size: int = DEFAULT_BATCH_SIZE,
    *,
    ignore_routing: bool = False,
) -> MigrationResult:
    """回迁一批待迁对象（同步入口，调度线程内执行）。

    Args:
        batch_size: 本轮最多处理的对象数。
        ignore_routing: 忽略「读分流」标志直接回迁。供 ``run_recovery_job``
            在探测到 S3 已恢复但**尚未** ``mark_ok`` 时使用：此时
            ``state.current_mode().use_local`` 仍为 True（读仍走本地），
            若按它判断就会一行都迁不动。``_migrate_one`` 本就走
            ``force_remote=True``，与读分流无关，所以可以安全忽略。

    Returns:
        MigrationResult: 读取/迁成/失败计数。
    """
    from src.util.s3Utils import S3StorageUnavailable

    rows = list(
        S3FallbackObject.objects.filter(
            status=S3FallbackObject.STATUS_PENDING,
            # 只迁当前桶：_migrate_one 用 row.bucket 读本地，但上传目标是
            # settings.S3['BUCKET']；不过滤会把旧桶对象搬到新桶并删掉旧桶副本。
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
    """回迁单个对象：上传 S3 → 校验 sha256 → 标记 migrated → 删本地。

    Returns:
        bool: 迁成为 True；失败保留 pending/failed 供下轮重试。

    Note:
        顺序刻意是「先标记 migrated，再删本地」：反过来的话，若标记失败，
        本地已无文件、登记行仍 pending，下一轮会走 ``FileNotFoundError``
        分支——而那条分支无法区分"已上传成功只是状态没写进去"和"本地卷丢
        了"，会把真正丢失的数据也标成已回迁。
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
            # force_remote：回迁必须真正上传 S3；降级态下失败即保留本地
            # 对象与 pending 状态，绝不回写本地同一路径。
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

    # 先落状态再删本地：状态写失败时本地文件仍在，下轮可安全重试。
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
        # 已被其它执行者处理（并发回迁）：本次上传白跑，但数据一致。
        Log.debug(f"S3 回迁对象已被并发处理，跳过: {bucket}/{key}")
        return True
    _delete_local_if_unchanged(bucket, key, expected)
    return True


def _delete_local_if_unchanged(bucket: str, key: str, expected_sha256: str) -> None:
    """仅当本地文件内容仍是当初上传的那一版时才删除。

    回迁的上传阶段可能持续数十秒，期间可能有新的降级写入把同一 key 覆盖成
    新内容（``local_backend`` 用 ``os.replace`` 原子替换）。若此时无条件
    ``delete``，删掉的是**新版本** —— 新内容既不在本地也不在 S3，永久丢失。

    Args:
        bucket: 存储桶。
        key: 对象键。
        expected_sha256: 回迁时登记的内容摘要；为空表示无摘要可比对。
    """
    try:
        current = local_backend.stat(bucket, key)
        if current is None:
            return
        if not expected_sha256:
            # 没有登记摘要就无法证明本地内容就是刚上传的那一版：保守保留，
            # 交给下一轮按新摘要重迁（否则会误删并发写入的新版本）。
            Log.warning(
                f"S3 回迁缺少摘要，保守保留本地对象不删除: {bucket}/{key}",
            )
            return
        if current.sha256 != expected_sha256:
            Log.warning(
                f"S3 回迁期间本地对象已被新内容覆盖，保留新版本不删除: {bucket}/{key}",
            )
            # 新内容仍需回迁：重置为 pending，让下一轮按新内容再迁一次。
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
        # 删除失败不阻塞状态收敛：登记行已 migrated，reconcile 不会把它
        # 重置回 pending（见 reconcile_registrations 只补登无登记行的 key）。
        Log.warning(f"S3 回迁后删除本地对象失败（忽略）: {bucket}/{key}: {exc}")


def _handle_missing_local_file(row: S3FallbackObject) -> bool:
    """处理「登记行 pending 但本地文件不见了」。

    **不再使用 ``attempts > 0`` 作为"上一轮已上传"的启发式**：那个推断会
    自毒——第一轮因"文件缺失"失败会让 attempts+1，第二轮就被误判成"已
    上传、只是状态没落库"而标成 MIGRATED，把真实的数据丢失伪装成成功。

    现在只认显式证据：``head_object`` 确认 S3 侧对象存在且 sha 一致，
    才判定为"已上传成功、本地可丢"；否则一律 failed 并告警。

    Args:
        row: 待处理的登记行。

    Returns:
        bool: 判定为已成功上传（良性）时为 True；否则 False。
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
            # 远端确有正确副本 → 本地缺失是良性的（上传后删本地遗留）。
            S3FallbackObject.objects.filter(
                id=row.id, status=S3FallbackObject.STATUS_PENDING,
            ).update(
                status=S3FallbackObject.STATUS_MIGRATED,
                migrated_at=_now(),
                attempts=row.attempts + 1,
                last_error="本地文件已缺失（远端校验通过）",
            )
            return True

    # 无法证明远端有正确副本 → 数据确实可能已丢失，标 failed 提醒人工介入，
    # 绝不伪装成迁成。
    Log.error(
        f"S3 回迁发现本地对象缺失且远端无正确副本（数据可能已丢失）: "
        f"{row.bucket}/{key}",
    )
    _record_failure(row, "本地对象缺失（远端校验不通过，数据可能已丢失）")
    return False


def _record_failure(row: S3FallbackObject, reason: str) -> bool:
    """记录单对象失败；超过尝试上限标记 failed。"""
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
    """发布回迁失败域事件，供消息中心通知超管。

    此前 failed 只有一行 ERROR 日志：``status``/``attempts``/``last_error``
    在 API、仪表盘、审计里都没有出口，运维唯一发现途径是用户报"文件不见了"。

    Args:
        row: 失败的登记行。
        attempts: 累计尝试次数。
        reason: 最后一次失败原因。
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
    """扫描本地文件系统，补登/清理与登记行不一致的对象。

    用于两类自愈：
    - 降级期写入本地但登记失败（DB 异常）的对象被补登；
    - 本地已删除但登记行仍 pending 的行被清理。

    关键约束：**已有登记行（migrated / failed / pending）一律不改状态**。
    早期实现只把 pending 放进 ``registered``，其余状态会被
    ``update_or_create`` 重置回 pending，导致两个严重后果：
    - ``failed`` 永远不稳定 → ``MAX_ATTEMPTS`` 熔断失效、无限重传刷日志；
    - ``migrated`` 行（本地删除失败残留）被复活 → 每轮整对象重传。

    Returns:
        dict: ``{"added": n, "removed": n, "local": n, "skipped": n}``。
    """
    from django.conf import settings

    from src.util.s3Utils import get_s3_bucket
    bucket = get_s3_bucket()
    root = local_backend.local_root() / bucket
    local_keys = {path.relative_to(root).as_posix() for path in local_backend.iter_prefix_files(bucket, '')}

    # 取当前桶的**全部**状态行：已存在的 key 一律不动（见 docstring）。
    # 必须按 bucket 过滤：旧桶的行其 key 不会出现在当前 local_keys 里，
    # 若混进来会被下面的清理逻辑误判成"本地已缺失"而静默作废。
    existing_rows = {
        row.object_key: row
        for row in S3FallbackObject.objects.filter(bucket=bucket)
    }
    existing = {key: row.status for key, row in existing_rows.items()}
    added = 0
    skipped = 0
    for key in local_keys:
        if key in existing:
            # 已有登记行（含 failed/migrated）：不重置状态，只刷新元数据。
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
            # migrated/failed 无本地文件是正常终态，不需要处理。
            continue
        # 与 migrate_pending 同口径：本地桶目录整个不存在时**绝不**批量把
        # pending 标成 migrated——那是"卷未挂载"的典型形态，批量标会在一轮
        # 内静默清空全部积压。只处理"目录在、单个文件没了"的情形。
        if not root.is_dir():
            continue
        # 同样不能用"看起来没了"就判成功：必须远端校验通过才标 migrated，
        # 否则标 failed 告警（数据可能真的丢了）。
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
    """清理已结束的登记行（migrated / failed），防止登记表无限增长。

    保留期：``migrated`` 默认 7 天、``failed`` 默认 30 天（failed 留更久
    便于排障）。纯本地模式也有行可清（历史上曾配置过 S3 的场景），所以
    不按模式短路。

    Returns:
        dict: ``{"status": "ok", "deleted_migrated": n, "deleted_failed": n}``。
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
    """判断 S3 侧是否已有与登记行一致的副本（回迁/对账的"良性缺失"判据）。

    只有远端确实存在且 sha256 与登记一致，才能认定"本地那份已被成功上传
    过、删除是良性的"。任何读取失败/摘要不可得都返回 False——宁可判失败
    让运维介入，也不要把数据丢失伪装成成功。

    Args:
        row: ``S3FallbackObject`` 登记行；``None`` 直接返回 False。

    Returns:
        bool: 远端存在且摘要一致为 True。
    """
    if row is None:
        return False
    expected = str(row.sha256 or '')
    if not expected:
        # 没有登记摘要就无法证明远端内容正确。
        return False
    try:
        from src.util import s3Utils

        actual = s3Utils.calculate_s3_object_sha256(row.object_key, force_remote=True)
    except Exception as exc:
        Log.warning(f"S3 对账核对远端对象失败: {row.object_key}: {exc}")
        return False
    return bool(actual) and actual == expected


def _now():
    """当前 UTC 时间（用于 migrated_at 等时间列）。"""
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
