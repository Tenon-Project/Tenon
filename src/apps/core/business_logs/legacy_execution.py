"""Read-only import of Execution provider's historical, verified output."""
from .execution_binding import BINDING as B, OWNER, RUNNERS
from datetime import datetime
from hashlib import sha256
import re
from uuid import NAMESPACE_URL, UUID, uuid5

from django.db.models import Q

from src.apps.core.business_logs.contracts import LogEventV1, MAX_EVENT_BODY_BYTES
from src.apps.plugin.core.database import PluginModelRegistry

_HANDLE = r"[A-Za-z0-9_-]{1,128}"
_DIGEST = r"[a-f0-9]{64}"
_MAX_LEGACY_CHUNK = 2 * 1024 * 1024
_PAGE_BYTES = 4 * 1024 * 1024


def _model(name):
    model = PluginModelRegistry.get(OWNER, name)
    if model is None:
        raise ValueError("Execution provider history schema is unavailable")
    return model


def _storage():
    from src.apps.plugin.core.manager import plugin_manager

    plugin = plugin_manager.registry.get_plugin(OWNER)
    if plugin is None:
        raise ValueError("Execution provider history storage is unavailable")
    return plugin._bound_sdk_context().object_storage


def _key(row):
    job, stream, key = str(row.job_id), row.stream if hasattr(row, "stream") else row.level, row.object_key
    if stream not in {"stdout", "stderr"}:
        raise ValueError("unsupported legacy output stream")
    prefix = r"jobs/" + re.escape(job) + r"/"
    streams = re.escape(stream) + "/"
    formal = re.fullmatch("guarded/" + prefix + f"executions/({_HANDLE})/reliable-logs/" + streams + f"({_DIGEST})/([0-9]{{20}})[.]bin", key)
    if formal:
        return "formal", formal[1], formal[2], int(formal[3])
    prep = re.fullmatch("guarded/" + prefix + f"executions/({_HANDLE})/platform-logs/(prep|collection-{_DIGEST})/" + streams + f"({_DIGEST})/([0-9]{{20}})[.]bin", key)
    if prep:
        return prep[2], prep[1], prep[3], int(prep[4])
    legacy = re.fullmatch(prefix + f"executions/({_HANDLE})/logs/" + streams + f"({_DIGEST})/([0-9]{{20}})[.]bin", key)
    if legacy:
        return "legacy", legacy[1], legacy[2], int(legacy[3])
    simple = re.fullmatch(prefix + "logs/" + streams + r"([0-9]{1,20})[.]bin", key)
    if simple:
        return "legacy", None, None, int(simple[1])
    raise ValueError("legacy output object does not belong to this job and stream")


def _body(row, digest):
    size = row.byte_size
    if type(size) is not int or not 0 <= size <= _MAX_LEGACY_CHUNK:
        raise ValueError("legacy output exceeds event size")
    def valid(data):
        return isinstance(data, bytes) and len(data) == size and (digest is None or sha256(data).hexdigest() == digest)
    hot = row.content_text.encode("utf-8") if isinstance(row.content_text, str) else None
    if digest is not None and valid(hot):
        return hot
    if row.object_key.startswith("guarded/"):
        raw = _storage().read_immutable(row.object_key, expected_sha256=digest, expected_size=size)
    else:
        raw = _storage().read(row.object_key, "rb", max_bytes=max(1, size))
    if not valid(raw):
        raise ValueError("legacy output content failed verification")
    return raw


def _frame_receipt(row, cursor, jobs):
    source, handle, digest, offset = _key(row)
    if (source != "formal" or cursor is None or cursor.job_id != row.job_id or cursor.project_id != row.project_id
            or jobs.get(row.job_id) != row.project_id or cursor.exec_handle_id != handle
            or row.stream_offset != offset or row.redacted_digest != digest
            or not 0 <= row.sequence < cursor.next_sequence):
        raise ValueError("legacy output receipt identity mismatch")
    body = _body(row, digest)
    return LogEventV1(
        event_id=str(uuid5(NAMESPACE_URL, f"{B.frame_prefix}{row.project_id}:{row.job_id}:{handle}:{row.sequence}")),
        owner=OWNER, scope_id=str(row.project_id), kind="output", resource_type=B.resource, resource_id=str(row.job_id),
        execution_id=handle, stream=row.stream, seq=row.sequence, source_offset=offset, stored_offset=offset,
        occurred_at=row.created_at, accepted_at=row.created_at, record_type="fragment", body=body,
    )


def read_page(job, cursor, limit):
    fs = job.filter_snapshot
    if fs.get("kinds") and "output" not in fs["kinds"]:
        return [], None
    edge = cursor or {}
    phase = edge.get("phase", "chunks")
    if phase not in {"chunks", "receipts"}:
        raise ValueError("invalid legacy output cursor")
    receipts = _model(B.receipt)
    model = _model(B.chunk) if phase == "chunks" else receipts
    qs = model.objects.filter(created_at__lte=job.created_at).exclude(object_key__startswith="business-log:")
    if phase == "receipts":
        qs = qs.filter(state="committed")
    if fs.get("from"):
        qs = qs.filter(created_at__gte=datetime.fromisoformat(fs["from"]))
    if fs.get("to"):
        qs = qs.filter(created_at__lt=datetime.fromisoformat(fs["to"]))
    if edge.get("time"):
        stamp = datetime.fromisoformat(edge["time"])
        qs = qs.filter(Q(created_at__gt=stamp) | Q(created_at=stamp, pk__gt=edge["pk"]))
    size = min(limit, 64)
    ordered = qs.order_by("created_at", "pk")
    candidates = list(ordered.values_list("pk", "byte_size")[:size+1])
    ids, weight = [], 0
    for pk, nbytes in candidates[:size]:
        if type(nbytes) is not int or not 0 <= nbytes <= _MAX_LEGACY_CHUNK:
            raise ValueError("invalid legacy source row size")
        if ids and weight + nbytes > _PAGE_BYTES:
            break
        ids.append(pk)
        weight += nbytes
    rows = list(ordered.filter(pk__in=ids))
    if len(ids) != len(rows):
        raise ValueError("legacy source changed during a frozen migration page")
    jobs = dict(_model(B.job).objects.filter(pk__in={row.job_id for row in rows}).values_list("pk", "project_id"))
    events = []
    if phase == "receipts":
        cursors = _model(B.cursor).objects.in_bulk({row.cursor_id for row in rows})
        events = [_frame_receipt(row, cursors.get(row.cursor_id), jobs) for row in rows]
    else:
        formal_keys = {row.object_key for row in rows if "/reliable-logs/" in row.object_key}
        witness = {}
        if formal_keys:
            for receipt in receipts.objects.filter(state="committed", object_key__in=formal_keys).values_list(
                "object_key", "job_id", "project_id", "log_sequence", "stream", "byte_size"
            ):
                witness.setdefault(receipt[0], set()).add(receipt[1:])
        for row in rows:
            if jobs.get(row.job_id) != row.project_id:
                raise ValueError("legacy output project mismatch")
            source, handle, digest, offset = _key(row)
            if source == "formal":
                if witness.get(row.object_key) != {(row.job_id, row.project_id, row.seq, row.level, row.byte_size)}:
                    raise ValueError("unresolved legacy chunk/receipt relationship")
                continue
            body = _body(row, digest)
            base_id = uuid5(NAMESPACE_URL, f"{B.legacy_chunk}{row.job_id}:{row.pk}")
            for position in range(0, max(1, len(body)), MAX_EVENT_BODY_BYTES):
                # Parts retain the original logical sequence; adjacent stable
                # UUIDs order them identically in adapters using seq + ID.
                event_id = base_id
                if len(body) > MAX_EVENT_BODY_BYTES:
                    seed = uuid5(NAMESPACE_URL, f"{B.legacy_parts}{row.job_id}:{row.pk}")
                    event_id = UUID(int=(seed.int & ~1) + (position // MAX_EVENT_BODY_BYTES))
                events.append(LogEventV1(
                    event_id=str(event_id), owner=OWNER, scope_id=str(row.project_id), kind="output",
                    resource_type=B.resource, resource_id=str(row.job_id), execution_id=handle, stream=row.level,
                    seq=row.seq, source_offset=offset+position, stored_offset=offset+position,
                    occurred_at=row.created_at, accepted_at=row.created_at, record_type="fragment",
                    body=body[position:position+MAX_EVENT_BODY_BYTES], attrs={"legacy_source": source},
                ))
    if rows and len(rows) < len(candidates):
        return events, {"phase": phase, "time": rows[-1].created_at.isoformat(), "pk": str(rows[-1].pk)}
    return events, ({"phase": "receipts"} if phase == "chunks" else None)
