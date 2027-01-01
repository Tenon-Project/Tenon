"""业务日志手动历史迁移服务（页面与 CLI 共用同一任务状态、权限与幂等引擎）。

约束：
- 只复制数据，绝不删除任何源端表或对象存储文件。
- 互斥：通过锁定 ``LogRouting(id=1)`` 单行设置 ``active_migration_id``，仅
  ``completed`` 与 ``cancelled`` 释放切换锁；``paused`` 与 ``failed`` 继续锁定切换。
- 幂等：按 ``(requested_by, idempotency_key)`` 唯一，同键同 ``request_hash`` 复用任务，
  同键不同参数抛 ``MigrationConflictError``（409）。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from django.db.models import Exists, OuterRef, Q
from hashlib import sha256
import json
import time
from typing import Any, Callable, Iterable, Sequence
import uuid

from django.db import transaction
from django.utils import timezone as dj_timezone

from src.apps.core.business_logs.adapters.base import LogStorageAdapter, build_adapter
from src.apps.core.business_logs.contracts import LogEventV1, LogQueryFilter, LogScope
from src.apps.core.business_logs.deletion import active_deletion_rules, event_is_deleted
from src.apps.core.business_logs.models import LogBackendProfile, LogMigration, LogMigrationPart, LogRouting
from src.apps.core.business_logs.routing import RoutingSnapshot, get_routing_snapshot, profile_snapshot

MAX_MIGRATION_BATCH_EVENTS = 256
MAX_VERIFY_CHUNK_EVENTS = 16
MAX_VERIFY_CHUNK_BYTES = 4 * 1024 * 1024
MIGRATION_VERIFY_SECONDS = 12.0
VL_SOURCE_VISIBILITY_SECONDS = 3
VL_SOURCE_CONFIRM_SECONDS = 2
MAX_VL_SOURCE_RESTARTS = 3

TERMINAL_RELEASE_STATES: frozenset[str] = frozenset({"completed", "cancelled"})
ALLOWED_SOURCE_KINDS: frozenset[str] = frozenset({
    "legacy_audit",
    "legacy_output",
    "django",
    "clickhouse",
    "victorialogs",
})


class MigrationError(RuntimeError):
    """迁移业务错误。"""

    def __init__(self, code: str, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class MigrationConflictError(MigrationError):
    """版本冲突、幂等参数不一致或切换互斥（409）。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(code, message, status_code=409)


@dataclass(frozen=True)
class MigrationSpec:
    """迁移任务请求参数（已排除 OTP 与一次性 Guard 回执）。"""

    source_ref: str
    source_kind: str
    expected_epoch: int
    time_from: datetime | None = None
    time_to: datetime | None = None
    kinds: tuple[str, ...] = ()
    dry_run: bool = False

    def to_filter_snapshot(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "from": self.time_from.astimezone(timezone.utc).isoformat() if self.time_from else None,
            "to": self.time_to.astimezone(timezone.utc).isoformat() if self.time_to else None,
            "kinds": list(self.kinds),
            "dry_run": bool(self.dry_run),
        }

    def request_hash(self) -> str:
        canonical = json.dumps(
            {
                "source_ref": self.source_ref,
                "expected_epoch": int(self.expected_epoch),
                "filter_snapshot": self.to_filter_snapshot(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return sha256(canonical.encode("utf-8")).hexdigest()


from src.apps.core.business_logs.legacy_execution import read_page as legacy_execution_read_page


SourceReaderFn = Callable[[LogMigration, dict[str, Any] | None, int], tuple[list[LogEventV1], dict[str, Any] | None]]


def _default_legacy_audit_reader(
    job: LogMigration,
    cursor: dict[str, Any] | None,
    limit: int,
) -> tuple[list[LogEventV1], dict[str, Any] | None]:
    """只读读取旧版 Audit 表转换为确定性 UUID 的 LogEventV1。"""
    from src.apps.audit.services.events import audit_event, KINDS, SOURCES
    fs = job.filter_snapshot or {}
    position = (cursor or {}).get("source", 0)
    last_id = int((cursor or {}).get("last_audit_id", 0))
    sources = list(SOURCES)
    while position < len(sources):
        source = sources[position]
        model, _, related, _ = SOURCES[source]
        qs = model.objects.select_related(*related).filter(pk__gt=last_id, time__lte=job.created_at).order_by("pk")
        if fs.get("from"):
            qs = qs.filter(time__gte=datetime.fromisoformat(fs["from"]))
        if fs.get("to"):
            qs = qs.filter(time__lt=datetime.fromisoformat(fs["to"]))
        if not fs.get("kinds") or KINDS[source] in fs["kinds"]:
            rows = list(qs[:limit])
            if rows:
                return [audit_event(source, row, legacy=True) for row in rows], {
                    "source": position, "last_audit_id": rows[-1].pk,
                }
        position += 1
        last_id = 0
    return [], None


def _default_django_reader(
    job: LogMigration,
    cursor: dict[str, Any] | None,
    limit: int,
) -> tuple[list[LogEventV1], dict[str, Any] | None]:
    """只读读取 Django DB 现有日志（不删除源）。"""
    from src.apps.core.business_logs.adapters.django_db import DjangoDBLogAdapter
    from src.apps.core.business_logs.models import DjangoLogRecord

    fs = job.filter_snapshot or {}
    edge = cursor or {}
    qs = DjangoLogRecord.objects.filter(accepted_at__lte=job.created_at).order_by("occurred_at", "id")
    if edge:
        stamp = datetime.fromisoformat(edge["occurred_at"])
        qs = qs.filter(Q(occurred_at__gt=stamp) | Q(occurred_at=stamp, id__gt=edge["last_record_id"]))
    if fs.get("from"):
        qs = qs.filter(occurred_at__gte=datetime.fromisoformat(fs["from"]))
    if fs.get("to"):
        qs = qs.filter(occurred_at__lt=datetime.fromisoformat(fs["to"]))
    if fs.get("kinds"):
        qs = qs.filter(kind__in=tuple(fs["kinds"]))
    rows = list(qs[:limit])
    if not rows:
        return [], None
    adapter = DjangoDBLogAdapter()
    events = adapter._hydrate_records(rows, include_body=True)
    next_cursor = {"last_record_id": str(rows[-1].id), "occurred_at": rows[-1].occurred_at.isoformat()} if len(rows) == limit else None
    return events, next_cursor


def _external_profile(kind, ref):
    try:
        profile_id = uuid.UUID(ref)
    except (ValueError, TypeError, AttributeError) as exc:
        raise MigrationError("INVALID_PARAMS", "invalid source profile") from exc
    profile = LogBackendProfile.objects.filter(id=profile_id, driver=kind, enabled=1).first()
    if profile is None:
        raise MigrationError("PROFILE_NOT_FOUND", "source profile unavailable", status_code=404)
    return profile


def _external_reader(job, cursor, limit):
    fs = job.filter_snapshot
    profile = _external_profile(fs["source_kind"], job.source_ref)
    if profile.revision != fs["source_revision"]:
        raise MigrationConflictError("PROFILE_VERSION_MISMATCH", "source profile changed")
    adapter = build_adapter(profile_snapshot(profile))
    start = datetime.fromisoformat(fs["from"]) if fs.get("from") else None
    end = datetime.fromisoformat(fs["to"]) if fs.get("to") else None
    events, following = adapter.migration_page(
        cursor or {}, limit, accepted_through=job.created_at,
        time_from=start, time_to=end, kinds=tuple(fs.get("kinds") or ()),
    )
    return [
        event for event in events
        if event.accepted_at <= job.created_at and (not start or event.occurred_at >= start)
        and (not end or event.occurred_at < end)
        and (not fs.get("kinds") or event.kind in fs["kinds"])
    ], following


def _external_source_count(job: LogMigration) -> int:
    fs = job.filter_snapshot
    source = _external_profile(fs["source_kind"], job.source_ref)
    if source.revision != fs["source_revision"]:
        raise MigrationConflictError("PROFILE_VERSION_MISMATCH", "source profile changed")
    adapter = build_adapter(profile_snapshot(source))
    return adapter.migration_count(
        accepted_through=job.created_at,
        time_from=datetime.fromisoformat(fs["from"]) if fs.get("from") else None,
        time_to=datetime.fromisoformat(fs["to"]) if fs.get("to") else None,
        kinds=tuple(fs.get("kinds") or ()),
    )


def _canonical_event(event: LogEventV1) -> str:
    payload = event.to_envelope_dict()
    # Optional textual fields have identical null/empty semantics across adapters.
    for key in ("actor_ref", "execution_id", "stream"):
        payload[key] = payload[key] or None
    # The adapter has verified and materialized the body. Its digest plus
    # byte length is sufficient for the rolling normalized event checksum.
    payload.pop("body_b64")
    return sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def _chain_digest(events: Sequence[LogEventV1], previous: str | None) -> str:
    if not events and previous:
        return previous
    digest = sha256((previous or "").encode("ascii"))
    for event in sorted(events, key=lambda item: item.identity_key):
        digest.update(_canonical_event(event).encode("ascii"))
    return digest.hexdigest()


def _verification_chunks(events: Sequence[LogEventV1]):
    batch: list[LogEventV1] = []
    size = 0
    for event in events:
        if batch and (len(batch) >= MAX_VERIFY_CHUNK_EVENTS or size + event.byte_len > MAX_VERIFY_CHUNK_BYTES):
            yield tuple(batch)
            batch = []
            size = 0
        batch.append(event)
        size += event.byte_len
    if batch:
        yield tuple(batch)


def _verify_migration_target(adapter, events: Sequence[LogEventV1]) -> list[LogEventV1]:
    """Read back bounded identity batches; allow only finite visibility retries."""
    verified = []
    deadline = time.monotonic() + MIGRATION_VERIFY_SECONDS
    for batch in _verification_chunks(events):
        expected = {event.identity_key: _canonical_event(event) for event in batch}
        if len(expected) != len(batch):
            raise MigrationError("VERIFY_DUPLICATE_SOURCE", "migration batch contains duplicate identities")
        found = {}
        retries = (0, .25, .5, 1.0, 2.0) if adapter.driver == "victorialogs" else (0,)
        for delay in retries:
            if time.monotonic() + delay >= deadline:
                break
            if delay:
                time.sleep(delay)
            for event in adapter.lookup_migration_events(batch):
                fingerprint = _canonical_event(event)
                if expected.get(event.identity_key) != fingerprint:
                    raise MigrationError("VERIFY_EVENT_MISMATCH", "migration target event identity or digest mismatch")
                found[event.identity_key] = event
            if found.keys() == expected.keys():
                break
        if found.keys() != expected.keys():
            raise MigrationError("VERIFY_EVENT_MISSING", "migration target event not visible within verification budget")
        verified.extend(found.values())
    return verified


class LogMigrationService:
    """统一迁移任务服务（HTTP 与 CLI 共用）。"""

    def __init__(
        self,
        *,
        adapter_factory: Callable[[RoutingSnapshot], LogStorageAdapter] | None = None,
        source_readers: dict[str, SourceReaderFn] | None = None,
    ) -> None:
        self._adapter_factory = adapter_factory
        self._readers: dict[str, SourceReaderFn] = {
            "legacy_audit": _default_legacy_audit_reader,
            "legacy_output": legacy_execution_read_page,
            "django": _default_django_reader,
            "clickhouse": _external_reader,
            "victorialogs": _external_reader,
        }
        if source_readers:
            self._readers.update(source_readers)

    def create_migration(
        self,
        spec: MigrationSpec,
        *,
        requested_by: str,
        idempotency_key: str,
    ) -> tuple[LogMigration, bool]:
        """创建迁移任务并锁定 ``LogRouting.active_migration_id``（dry_run 不锁路由）。

        Returns:
            ``(job, created)``
        """
        if spec.source_kind not in ALLOWED_SOURCE_KINDS:
            raise MigrationError("INVALID_SOURCE_KIND", f"unsupported source_kind: {spec.source_kind}")
        if not idempotency_key or not requested_by:
            raise MigrationError("IDEMPOTENCY_KEY_REQUIRED", "requested_by and idempotency_key are required")

        req_hash = spec.request_hash()
        now = dj_timezone.now().astimezone(timezone.utc)

        with transaction.atomic():
            existing = LogMigration.objects.filter(
                requested_by=requested_by,
                idempotency_key=idempotency_key,
            ).first()
            if existing is not None:
                if existing.request_hash != req_hash:
                    raise MigrationConflictError(
                        "IDEMPOTENCY_CONFLICT",
                        "idempotency key already used with different migration parameters",
                    )
                return existing, False

            routing = LogRouting.objects.select_for_update().filter(id=1).first()
            if routing is None:
                raise MigrationError("ROUTING_NOT_INITIALIZED", "log routing singleton missing", status_code=503)
            if int(routing.epoch) != int(spec.expected_epoch):
                raise MigrationConflictError(
                    "EPOCH_MISMATCH",
                    f"expected epoch {spec.expected_epoch} does not match current {routing.epoch}",
                )
            if not spec.dry_run and routing.active_migration_id is not None:
                raise MigrationConflictError(
                    "MIGRATION_ACTIVE",
                    "another historical migration is already holding the switch lock",
                )

            snapshot = spec.to_filter_snapshot()
            if self._readers.get(spec.source_kind) is _external_reader:
                source = _external_profile(spec.source_kind, spec.source_ref)
                target = routing.profile
                if not spec.dry_run and source.driver == target.driver and (
                    (source.endpoint or "").rstrip("/"), source.database_name, source.tenant_ref
                ) == ((target.endpoint or "").rstrip("/"), target.database_name, target.tenant_ref):
                    raise MigrationError("INVALID_PARAMS", "source and target must differ")
                snapshot["source_revision"] = source.revision

            job = LogMigration.objects.create(
                id=uuid.uuid4(),
                source_ref=spec.source_ref,
                target_epoch=routing.epoch,
                filter_snapshot=snapshot,
                state="queued",
                version=1,
                requested_by=requested_by,
                idempotency_key=idempotency_key,
                request_hash=req_hash,
                created_at=now,
            )
            LogMigrationPart.objects.create(
                id=uuid.uuid4(),
                job=job,
                part_no=0,
                cursor_json=None,
                high_watermark={"frozen_at": now.isoformat()},
                copied=0,
                duplicates=0,
                excluded=0,
                failed=0,
            )
            if not spec.dry_run:
                routing.active_migration = job
                routing.updated_by = requested_by
                routing.updated_at = now
                routing.save(update_fields=["active_migration", "updated_by", "updated_at"])
            return job, True

    def get_job(self, job_id: str | uuid.UUID) -> LogMigration:
        try:
            uid = uuid.UUID(str(job_id))
        except ValueError as exc:
            raise MigrationError("INVALID_JOB_ID", "invalid migration job id") from exc
        job = LogMigration.objects.filter(id=uid).first()
        if job is None:
            raise MigrationError("MIGRATION_NOT_FOUND", "migration job not found", status_code=404)
        return job

    def serialize_job(self, job: LogMigration) -> dict[str, Any]:
        part = LogMigrationPart.objects.filter(job=job, part_no=0).first()
        fs = job.filter_snapshot or {}
        dry_run = bool(fs.get("dry_run", False))
        data: dict[str, Any] = {
            "id": str(job.id),
            "source_ref": job.source_ref,
            "source_kind": fs.get("source_kind", ""),
            "target_epoch": str(job.target_epoch),
            "dry_run": dry_run,
            "state": job.state,
            "version": str(job.version),
            "copied": str(part.copied if part else 0),
            "duplicates": str(part.duplicates if part else 0),
            "excluded": str(part.excluded if part else 0),
            "failed": str(part.failed if part else 0),
            "checkpoint": part.cursor_json if part else None,
            "source_digest": part.source_digest if part else None,
            "target_digest": part.target_digest if part else None,
            "created_at": job.created_at.astimezone(timezone.utc).isoformat(),
            "finished_at": job.finished_at.astimezone(timezone.utc).isoformat() if job.finished_at else None,
            "errors": ([str(part.high_watermark.get("last_error_code"))]
                       if part and part.high_watermark.get("last_error_code") else []),
        }
        if dry_run:
            data["eligible"] = str(part.copied if part else 0)
            data["warnings"] = []
        return data

    def transition(
        self,
        job_id: str | uuid.UUID,
        *,
        action: str,
        expected_version: int,
        actor: str,
    ) -> LogMigration:
        """执行状态流转：pause / resume / cancel / retry。"""
        now = dj_timezone.now().astimezone(timezone.utc)
        allowed_map: dict[str, tuple[set[str], str]] = {
            "pause": ({"queued", "running", "verifying"}, "paused"),
            "resume": ({"paused"}, "queued"),
            "cancel": ({"queued", "running", "verifying", "pausing", "paused", "failed"}, "cancelled"),
            "retry": ({"failed"}, "queued"),
        }
        if action not in allowed_map:
            raise MigrationError("INVALID_ACTION", f"unsupported migration action: {action}")
        valid_from, next_state = allowed_map[action]

        with transaction.atomic():
            job = LogMigration.objects.select_for_update().filter(id=uuid.UUID(str(job_id))).first()
            if job is None:
                raise MigrationError("MIGRATION_NOT_FOUND", "migration job not found", status_code=404)
            if int(job.version) != int(expected_version):
                raise MigrationConflictError("VERSION_CONFLICT", "migration version mismatch")
            if job.state not in valid_from:
                raise MigrationConflictError(
                    "INVALID_STATE_TRANSITION",
                    f"cannot {action} migration from state '{job.state}'",
                )
            part = LogMigrationPart.objects.select_for_update().filter(job=job).first()
            if part and part.lease_id and part.lease_until and part.lease_until > now:
                if action in {"pause", "cancel"}:
                    next_state = "pausing" if action == "pause" else "cancelling"
                else:
                    raise MigrationConflictError("MIGRATION_BUSY", "迁移批次尚未完成")
            if part and part.lease_id is None:
                part.lease_until = None
                if action == "retry":
                    watermark = dict(part.high_watermark or {})
                    watermark.pop("last_error_code", None)
                    watermark.pop("source_restarts", None)
                    part.high_watermark = watermark
                part.save(update_fields=["lease_until", "high_watermark"])
            job.state = next_state
            job.version = int(job.version) + 1
            if next_state in TERMINAL_RELEASE_STATES:
                job.finished_at = now
            job.save(update_fields=["state", "version", "finished_at"])

            # 仅 completed / cancelled 释放 active_migration_id；paused 与 failed 保持切换锁
            if next_state in TERMINAL_RELEASE_STATES:
                LogRouting.objects.filter(id=1, active_migration=job).update(
                    active_migration=None,
                    updated_by=actor,
                    updated_at=now,
                )
        return job

    def _fail_step(self, job, lease, code="MIGRATION_STEP_FAILED"):
        with transaction.atomic():
            changed = LogMigration.objects.filter(pk=job.pk, version=job.version).update(
                state="failed", version=job.version + 1,
            )
            part = LogMigrationPart.objects.select_for_update().filter(job=job, lease_id=lease).first()
            if part is not None:
                part.lease_id = None
                part.lease_until = None
                if changed:
                    part.failed += 1
                    part.high_watermark = {**(part.high_watermark or {}), "last_error_code": code}
                part.save(update_fields=["lease_id", "lease_until", "failed", "high_watermark"])
        return self.get_job(job.id)

    def run_pending(self):
        with transaction.atomic():
            ready = LogMigrationPart.objects.filter(job_id=OuterRef("pk"), part_no=0).filter(
                Q(lease_until__isnull=True) | Q(lease_until__lte=dj_timezone.now())
            )
            waiting = LogMigration.objects.select_for_update().filter(
                Exists(ready), state__in=("pausing", "cancelling")
            ).order_by("created_at", "pk").first()
            if waiting:
                waiting.state = "paused" if waiting.state == "pausing" else "cancelled"
                if waiting.state == "cancelled":
                    waiting.finished_at = dj_timezone.now()
                    LogRouting.objects.filter(id=1, active_migration=waiting).update(active_migration=None)
                waiting.version += 1
                waiting.save()
        eligible = LogMigrationPart.objects.filter(job__state__in=("queued", "running")).filter(
            Q(lease_until__isnull=True) | Q(lease_until__lte=dj_timezone.now())
        ).order_by("job__created_at").values_list("job_id", flat=True).first()
        if eligible:
            self.run_step(eligible)

    def run_step(
        self,
        job_id: str | uuid.UUID,
        *,
        batch_size: int = 200,
    ) -> LogMigration:
        """Copy one bounded source page; verify target before committing its checkpoint."""
        routing = get_routing_snapshot(force_refresh=True)
        with transaction.atomic():
            job = LogMigration.objects.select_for_update().filter(id=uuid.UUID(str(job_id))).first()
            if job is None:
                raise MigrationError("MIGRATION_NOT_FOUND", "migration job not found", status_code=404)
            if job.state not in {"queued", "running"}:
                return job
            part = LogMigrationPart.objects.select_for_update().filter(job=job, part_no=0).first()
            if part is None:
                raise MigrationError("MIGRATION_PART_MISSING", "migration part missing")
            now = dj_timezone.now()
            if part.lease_until and part.lease_until > now:
                return job
            fs = dict(job.filter_snapshot or {})
            source_kind = str(fs.get("source_kind", ""))
            reader = self._readers.get(source_kind)
            source_vl = source_kind == "victorialogs" and reader is _external_reader
            watermark = dict(part.high_watermark or {})
            if source_vl and now < job.created_at + timedelta(seconds=VL_SOURCE_VISIBILITY_SECONDS):
                # External ingestion success may precede sorted query visibility.
                part.lease_id = None
                part.lease_until = job.created_at + timedelta(seconds=VL_SOURCE_VISIBILITY_SECONDS)
                part.save(update_fields=["lease_id", "lease_until"])
                return job
            if (part.copied or part.duplicates or part.excluded) and not part.source_digest:
                # Upgrade of an in-progress job predating target verification:
                # replay from the frozen start; target writes remain idempotent.
                part.cursor_json = None
                part.copied = part.duplicates = part.excluded = 0
                part.target_digest = None
                watermark.pop("terminal_confirmation", None)
            lease = uuid.uuid4()
            part.lease_id = lease
            part.lease_until = now + timedelta(minutes=5)
            part.high_watermark = watermark
            part.save(update_fields=["lease_id", "lease_until", "cursor_json", "copied", "duplicates", "excluded", "target_digest", "high_watermark"])
            job.state = "running"
            job.version = int(job.version) + 1
            job.save(update_fields=["state", "version"])
            cursor_before = dict(part.cursor_json) if part.cursor_json else None
            processed_before = part.copied + part.duplicates + part.excluded
            source_before = part.source_digest
            target_before = part.target_digest
            checking_terminal = source_vl and bool(watermark.get("terminal_confirmation"))

        if routing.epoch != job.target_epoch or not 1 <= batch_size <= 5000 or reader is None:
            return self._fail_step(job, lease)
        batch_size = min(batch_size, MAX_MIGRATION_BATCH_EVENTS)
        try:
            events, next_cursor = ([], None) if checking_terminal else reader(job, cursor_before, batch_size)
        except Exception as exc:
            return self._fail_step(job, lease, getattr(exc, "code", "MIGRATION_SOURCE_READ_FAILED"))

        rules_cache: dict[tuple[str, str], tuple] = {}
        live_events: list[LogEventV1] = []
        excluded = 0
        for ev in events:
            key = (ev.owner, ev.scope_id)
            if key not in rules_cache:
                rules_cache[key] = active_deletion_rules(ev.owner, ev.scope_id)
            if event_is_deleted(ev, rules_cache[key]):
                excluded += 1
            else:
                live_events.append(ev)

        copied = 0
        duplicates = 0
        failed = 0
        dry_run = bool(fs.get("dry_run", False))
        verified = []
        if dry_run:
            copied = len(live_events)
        elif live_events:
            adapter = self._adapter_factory(routing) if self._adapter_factory else build_adapter(routing.profile)
            try:
                batch_res = adapter.write_batch(live_events, epoch=job.target_epoch)
                if (
                    batch_res.backend_epoch != job.target_epoch
                    or len(batch_res.items) != len(live_events)
                    or any(item.event_id != event.event_id for item, event in zip(batch_res.items, live_events))
                ):
                    raise MigrationError("INCOMPLETE_BATCH", "迁移响应与目标版本或事件身份不匹配")
                for item in batch_res.items:
                    if item.status == "accepted":
                        copied += 1
                    elif item.status == "duplicate":
                        duplicates += 1
                    else:
                        failed += 1
                if not failed:
                    verified = _verify_migration_target(adapter, live_events)
            except Exception as exc:
                return self._fail_step(job, lease, getattr(exc, "code", "MIGRATION_TARGET_VERIFY_FAILED"))

        confirm_pending = restart_source = False
        if source_vl and not failed and next_cursor is None:
            try:
                source_count = _external_source_count(job)
            except Exception as exc:
                return self._fail_step(job, lease, getattr(exc, "code", "MIGRATION_SOURCE_COUNT_FAILED"))
            processed = processed_before + copied + duplicates + excluded
            restart_source = source_count != processed
            confirm_pending = not restart_source and not checking_terminal

        source_digest = _chain_digest(live_events, source_before)
        target_digest = None if dry_run else _chain_digest(verified, target_before)
        if not failed and not dry_run and source_digest != target_digest:
            return self._fail_step(job, lease, "VERIFY_DIGEST_MISMATCH")

        now = dj_timezone.now().astimezone(timezone.utc)
        with transaction.atomic():
            job_locked = LogMigration.objects.select_for_update().get(id=job.id)
            part_locked = LogMigrationPart.objects.select_for_update().get(job=job_locked, part_no=0)
            if part_locked.lease_id != lease:
                return job_locked
            part_locked.lease_id = None
            part_locked.lease_until = None
            watermark = dict(part_locked.high_watermark or {})
            watermark.pop("last_error_code", None)
            if failed:
                copied = duplicates = excluded = 0
                next_cursor = cursor_before
                watermark["last_error_code"] = "MIGRATION_TARGET_WRITE_FAILED"
            else:
                part_locked.source_digest = source_digest
                part_locked.target_digest = target_digest
            part_locked.copied += copied
            part_locked.duplicates += duplicates
            part_locked.excluded += excluded
            part_locked.failed += failed
            part_locked.cursor_json = next_cursor

            if restart_source:
                retries = int(watermark.get("source_restarts", 0)) + 1
                watermark["source_restarts"] = retries
                watermark.pop("terminal_confirmation", None)
                # The source's stable count disagreed with the scanned set.
                # Replay the original fixed watermark, not just the last page,
                # because newly visible rows can precede its cursor.
                part_locked.cursor_json = None
                part_locked.copied = part_locked.duplicates = part_locked.excluded = 0
                part_locked.source_digest = part_locked.target_digest = None
                if retries >= MAX_VL_SOURCE_RESTARTS:
                    part_locked.failed += 1
                    failed += 1
                    watermark["last_error_code"] = "MIGRATION_SOURCE_VISIBILITY_UNSTABLE"
                else:
                    part_locked.lease_until = now + timedelta(seconds=VL_SOURCE_VISIBILITY_SECONDS)
            elif confirm_pending:
                watermark["terminal_confirmation"] = True
                part_locked.lease_until = now + timedelta(seconds=VL_SOURCE_CONFIRM_SECONDS)
            elif checking_terminal:
                watermark.pop("terminal_confirmation", None)

            part_locked.high_watermark = watermark
            part_locked.save(update_fields=[
                "lease_id", "lease_until", "copied", "duplicates", "excluded", "failed", "cursor_json",
                "source_digest", "target_digest", "high_watermark",
            ])

            if job_locked.state in {"pausing", "cancelling"}:
                job_locked.state = "paused" if job_locked.state == "pausing" else "cancelled"
                if job_locked.state == "cancelled":
                    job_locked.finished_at = now
                    LogRouting.objects.filter(id=1, active_migration=job_locked).update(active_migration=None)
            elif failed > 0:
                job_locked.state = "failed"
            elif next_cursor is None and not confirm_pending and not restart_source:
                job_locked.state = "completed"
                job_locked.finished_at = now
                if not dry_run:
                    LogRouting.objects.filter(id=1, active_migration=job_locked).update(
                        active_migration=None, updated_at=now,
                    )
            job_locked.version = int(job_locked.version) + 1
            job_locked.save(update_fields=["state", "version", "finished_at"])
        return job_locked


class MigrationConsumer:
    def __init__(self):
        from threading import Event
        self.stopped = Event()

    def stop(self):
        self.stopped.set()

    def run(self):
        from django.db import close_old_connections
        from src.util.logger import Log
        service = LogMigrationService()
        while not self.stopped.wait(1):
            try:
                close_old_connections()
                service.run_pending()
            except Exception as exc:
                Log.warning("[BusinessLogs] migration deferred: {}", type(exc).__name__)
            finally:
                close_old_connections()
