"""Read-only execution output view bound to the authenticated route actor and task."""
from .execution_binding import BINDING as B, OWNER, RUNNERS
from collections import deque
from dataclasses import asdict, replace
from uuid import UUID
from time import monotonic

from django.utils import timezone

from .contracts import LogQueryFilter, LogScope
from .models import LogMigration
from .routing import get_routing_snapshot
from .service import BusinessLogService
from .text_search import _StreamAssembler, _VisibleLine, stream_event_end


_MAX_HANDLES = 64
_SCAN_BUDGET = 8 * 1024 * 1024
_ACTIONS = {
    "metadata": B.history,
    "capture_status": B.history,
    "search": B.history,
    "context": B.context,
}


def _model(name):
    from src.apps.plugin.core.database import PluginModelRegistry
    model = PluginModelRegistry.get(OWNER, name)
    if model is None:
        raise RuntimeError("Execution provider data is not ready")
    return model


def _coverage(job_id, epoch):
    # Only an unfiltered completed transfer into this epoch covers legacy rows.
    jobs = LogMigration.objects.filter(state="completed", target_epoch=epoch,
                                      filter_snapshot__source_kind="legacy_output").order_by("-created_at")
    cutoff = next((timestamp for timestamp, filt in jobs.values_list("created_at", "filter_snapshot")[:20]
                   if not filt.get("dry_run") and not filt.get("from") and not filt.get("to") and
                   (not filt.get("kinds") or "output" in filt["kinds"])), None)
    all_chunks = _model(B.chunk).objects.filter(job_id=job_id)
    if all_chunks.filter(object_key__startswith="business-log:platform:").exists():
        # Discrete platform stage/collection events belong to global history, not continuous execution bytes.
        return "incomplete"
    qs = all_chunks.exclude(object_key__startswith="business-log:")
    if qs.exclude(object_key__contains="/reliable-logs/").exists():
        return "incomplete"
    if cutoff is not None:
        qs = qs.filter(created_at__gt=cutoff)
    if qs.exists():
        return "unmigrated" if cutoff is None else "incomplete"
    return "full"


def _seek_context(service, scope, qf, anchor):
    """Find an authoritative sequence before a deep anchor without reading earlier bodies."""
    if anchor < _SCAN_BUDGET // 2:
        return qf, False
    projection = replace(qf, direction="older", include_body=False)
    last = service.query(scope, projection, limit=1)
    if not last.items or last.coverage == "pending_only":
        return qf, False
    high = last.items[0].seq
    if high is None or high <= 0:
        return qf, False
    target = anchor-_SCAN_BUDGET//4
    low, start = 0, 0
    deadline = monotonic() + 1.0
    # A stream can have holes in its global sequence (the other stream).
    # Seeking by the newest *existing* visible event never assumes dense seqs.
    while low <= high and monotonic() < deadline:
        mid = (low+high)//2
        page = service.query(scope, replace(projection, seq_to=mid+1), limit=1)
        if page.coverage == "pending_only":
            break
        if not page.items:
            low = mid+1
            continue
        event = page.items[0]
        if event.stored_offset is None or event.seq is None:
            break
        if event.stored_offset <= target:
            start = max(start, event.seq)
            low = mid+1
        else:
            high = event.seq-1
    return (replace(qf, seq_from=start), True) if start > 0 else (qf, False)


def _context(service, scope, qf, execution_id, stream, anchor, before, after, refresh_index=None):
    qf, sought = _seek_context(service, scope, qf, anchor)
    assembler = _StreamAssembler(execution_id, stream)
    state = {"coverage": "complete", "bytes": 0}
    def lines():
        previous_end = None
        for page in service._pages(scope, qf, size=32):
            if page.coverage != "complete":
                state["coverage"] = page.coverage
            for event in page.items:
                if event.record_type == "gap":
                    state["coverage"] = "partial"
                if state["bytes"] + event.byte_len > _SCAN_BUDGET:
                    state["coverage"] = "partial"
                    return
                if previous_end is not None and previous_end != event.stored_offset:
                    state["coverage"] = "partial"
                    yield from assembler.reset_for_gap(event.stored_offset)
                previous_end = stream_event_end(event)
                state["bytes"] += event.byte_len
                yield from assembler.feed(event)
        yield from assembler.finish()
    history = deque(maxlen=before)
    found = []
    discarded = sought
    first = True
    has_after = False
    for line in lines():
        if first and sought and line.line_start > 0:
            # The first fragment after a seek may start mid-line. Never
            # invent its logical start or display it as complete context.
            first = False
            if line.line_start <= anchor < line.line_start + max(1, len(line.raw_bytes)):
                state["coverage"] = "partial"
                break
            continue
        first = False
        if not found and not (line.line_start <= anchor < line.line_start + max(1, len(line.raw_bytes))
                              and (refresh_index is None or refresh_index == line.refresh_index)):
            if len(history) == before:
                discarded = True
            history.append(line)
            continue
        if len(found) == after + 1:
            has_after = True
            break
        found.append(line)
    items = []
    if found:
        for line in (*history, *found):
            rendered = _VisibleLine(line.raw_bytes)
            text, segment, continued = rendered.context_window(anchor-line.line_start if line is found[0] else None)
            items.append(dict(execution_id=line.execution_id, stream=line.stream, seq_start=str(line.seq_start),
                              seq_end=str(line.seq_end), line_start=str(line.line_start), text=text,
                              segment_start=str(line.line_start+segment), continued=continued, refresh_index=line.refresh_index))
    return {"items": items, "has_before": discarded if found else False, "has_after": has_after,
            "coverage": state["coverage"]}


def authorize_execution_output(owner, *, job_id, execution_id="", allowed_routes):
    """Resolve task membership and actual output executions from a host-bound route actor."""
    from src.apps.auth.service import is_super_admin_user
    from src.apps.plugin.core.invocation import get_current_invocation
    invocation = get_current_invocation()
    if (owner != OWNER or invocation is None or
            invocation.caller_plugin_id != "system" or invocation.target_plugin_id != owner or
            invocation.capability != "plugin.route" or invocation.callable_name not in allowed_routes or
            type(invocation.actor_user_id) is not int or invocation.actor_user_id <= 0):
        raise PermissionError("authenticated execution log route required")
    jid = UUID(str(job_id))
    project_id = _model(B.job).objects.filter(pk=jid).values_list("project_id", flat=True).first()
    uid = invocation.actor_user_id
    if project_id is None or not (
        is_super_admin_user(uid) or _model(B.project).objects.filter(pk=project_id, owner_user_id=uid).exists()
        or _model(B.membership).objects.filter(project_id=project_id, user_id=uid).exists()
    ):
        raise PermissionError("execution task unavailable")
    cursors = _model(B.cursor).objects.filter(job_id=jid, project_id=project_id)
    if execution_id:
        cursors = cursors.filter(exec_handle_id=execution_id)
    handles = list(cursors.order_by("exec_handle_id").values_list("exec_handle_id", flat=True).distinct()[:_MAX_HANDLES + 1])
    if execution_id and not handles:
        raise PermissionError("execution execution unavailable")
    truncated = len(handles) > _MAX_HANDLES
    handles = handles[:_MAX_HANDLES]
    scope = LogScope(owner, str(project_id), ("output",), actor_ref=str(uid),
                     allowed_resource_ids=(str(jid),), allowed_execution_ids=tuple(handles))
    return jid, uid, scope, handles, truncated


def execution_bounds(scope, job_id, handles):
    """Read the acknowledged prefix only; conflicting duplicate cursors use the shorter prefix."""
    bounds, gaps = dict.fromkeys(handles, 0), set()
    seen = set()
    rows = _model(B.cursor).objects.filter(
        project_id=scope.scope_id, job_id=job_id, exec_handle_id__in=handles,
    ).values_list("exec_handle_id", "next_sequence", "capture_incomplete")
    for handle, value, incomplete in rows:
        end = max(0, int(value or 0))
        bounds[handle] = min(bounds[handle], end) if handle in seen else end
        seen.add(handle)
        if incomplete:
            gaps.add(handle)
    return bounds, gaps


def _execution_options(jid, project_id, handles):
    options = {handle: {"id": handle} for handle in handles}
    rows = _model(B.attempt).objects.filter(
        job_id=jid, project_id=project_id, runner_exec_handle__in=handles,
    ).values_list("runner_exec_handle", "attempt_no", "started_at")
    seen = set()
    for handle, number, started in rows:
        if handle in seen:
            options[handle] = {"id": handle}
            continue
        seen.add(handle)
        if type(number) is int and number > 0:
            options[handle]["attempt"] = number
        if started is not None:
            options[handle]["started_at"] = started.isoformat()
    return list(options.values())


def read_execution_view(owner, *, job_id, action, execution_id="", stream=None, keyword="", limit=100,
                       byte_start=0, before=20, after=20, refresh_index=None):
    if action not in _ACTIONS:
        raise ValueError("unsupported read operation")
    jid, uid, scope, handles, truncated = authorize_execution_output(
        owner, job_id=job_id, execution_id=execution_id, allowed_routes=(_ACTIONS[action],))
    if stream not in (None, "stdout", "stderr") or type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("invalid execution log stream or limit")
    if action == "context" and (not execution_id or not stream or type(byte_start) is not int or byte_start < 0
                                or (refresh_index is not None and (type(refresh_index) is not int or not 0 <= refresh_index < 2**31))
                                or any(type(x) is not int or not 0 <= x <= 100 for x in (before, after))):
        raise ValueError("invalid execution log anchor")
    if action == "search" and (not isinstance(keyword, str) or not 1 <= len(keyword) <= 256):
        raise ValueError("invalid execution log keyword")
    as_of = timezone.now()
    bounds, gaps = execution_bounds(scope, jid, handles)
    gap_info = {"log_viewer_gap": True, "coverage": "partial", "history_status": "incomplete"} if gaps else {}
    if action == "capture_status":
        return gap_info
    epoch = get_routing_snapshot().epoch
    history = "incomplete" if gaps else _coverage(jid, epoch)
    service = BusinessLogService()
    qf = LogQueryFilter(kinds=("output",), resource_type=B.resource, resource_id=str(jid), accepted_before=as_of, time_to=as_of,
                        execution_id=execution_id or None, stream=stream, direction="newer")
    base = {"backend_epoch": str(epoch), "as_of": as_of.isoformat(), "next_cursor": None,
            "history_status": history}
    if action == "metadata":
        # Probe only backend availability, without retrieving a speculative frame body.
        probe = service.query(scope, replace(qf, seq_to=0, include_body=False), limit=1)
        if probe.coverage == "pending_only" or probe.backend_epoch != epoch:
            return {}
        if not any(bounds.values()) and history == "full":
            base["history_status"] = "uncollected"
        return {**base, "log_viewer_contract": 1, "log_viewer_executions": _execution_options(jid, scope.scope_id, handles),
                "coverage": "partial" if truncated or history != "full" else probe.coverage, **gap_info}
    if action == "context":
        result = _context(service, scope, replace(qf, seq_to=bounds[execution_id]), execution_id, stream, byte_start, before, after, refresh_index)
    else:
        items, scanned = [], 0
        deadline = monotonic() + 1.5
        budget_exhausted = False
        for handle in handles:
            if len(items) >= limit or scanned >= _SCAN_BUDGET or monotonic() >= deadline:
                budget_exhausted = len(items) < limit
                truncated = True
                break
            res = service.search_execution(scope, execution_id=handle, stream=stream, keyword=keyword,
                                           limit=limit - len(items), max_scanned_bytes=_SCAN_BUDGET - scanned, accepted_before=as_of, deadline=deadline, seq_to=bounds[handle])
            budget_exhausted |= res.budget_exhausted
            scanned += res.scanned_bytes
            items.extend(asdict(hit) for hit in res.hits)
            truncated |= res.coverage != "complete"
            if budget_exhausted:
                break
        if budget_exhausted:
            from .execution_search import create_resume_token
            token = create_resume_token(scope, job_id=str(jid), execution_id=execution_id, stream=stream,
                                        keyword=keyword, direction="newer", limit=limit, as_of=as_of, epoch=epoch, watermarks=bounds)
            return {**base, "async_required": True, "resume_token": token, "items": [], "coverage": "partial"}
        result = {"items": items, "coverage": "partial" if truncated else "complete"}
    if history != "full" or get_routing_snapshot().epoch != epoch:
        result["coverage"] = "partial"
    return {**base, **result, **gap_info}
