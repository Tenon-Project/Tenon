"""Read immutable confirmed execution output only for the dedicated metric worker."""
from .execution_binding import BINDING as B, OWNER, RUNNERS
from hashlib import sha256
from uuid import UUID, NAMESPACE_URL, uuid5

from django.db.models import F

from .contracts import LogQueryFilter, LogScope
from .service import BusinessLogService
from .execution_output import _identity, _model, stream_offset


MAX_RANGE_FRAMES = 32
MAX_PENDING_CURSORS = 16
_WORKER = B.metrics_worker
_TERMINAL = ('completed', 'failed', 'cancelled', 'preempted')


def _worker_identity(owner):
    invocation = _identity(owner)
    if (
        invocation.capability != 'plugin.worker'
        or invocation.callable_name != _WORKER
        or invocation.caller_plugin_id != OWNER
        or invocation.actor_user_id is not None
    ):
        raise PermissionError('execution metric worker required')
    return invocation


def _uuid(value):
    if type(value) is not str or str(UUID(value)) != value:
        raise ValueError('noncanonical cursor id')
    return UUID(value)


def execution_pending_metric_cursors(owner, *, limit, after_id=''):
    """Return only ids of migrated cursors with a confirmed, unprocessed range."""
    invocation = _worker_identity(owner)
    if type(limit) is not int or not 1 <= limit <= MAX_PENDING_CURSORS:
        raise ValueError('invalid pending metric cursor limit')
    if type(after_id) is not str:
        raise ValueError('invalid pending metric position')
    pending = _model(B.cursor).objects.filter(
        old_last_seq__isnull=False,
        metric_next_sequence__lt=F('next_sequence'),
    )
    if invocation.project_ids:
        pending = pending.filter(project_id__in=invocation.project_ids)
    if after_id:
        pending = pending.filter(pk__gt=_uuid(after_id))
    ids = [str(value) for value in pending.order_by('pk').values_list('pk', flat=True)[:limit + 1]]
    return {'cursor_ids': ids[:limit], 'next_after_id': ids[limit - 1] if len(ids) > limit else ''}


def _execution_is_bound(cursor, job):
    if (
        cursor.project_id != job.project_id
        or cursor.runner_kind not in ('venv', 'docker')
        or not cursor.exec_handle_id
        or not cursor.node_uuid
    ):
        return False
    if (
        job.runner_kind == cursor.runner_kind
        and job.runner_exec_handle == cursor.exec_handle_id
        and tuple(str(value) for value in job.assigned_node_uuids_json or ()) == (cursor.node_uuid,)
    ):
        return True
    if cursor.terminal_final_sequence is None:
        return False
    candidates = list(_model(B.attempt).objects.filter(
        job_id=job.pk, project_id=job.project_id, experiment_id=job.experiment_id,
        runner_exec_handle=cursor.exec_handle_id, runner_kind=cursor.runner_kind, state__in=_TERMINAL,
    ).values_list('assigned_node_uuids_json', flat=True)[:2])
    return len(candidates) == 1 and tuple(str(value) for value in candidates[0] or ()) == (cursor.node_uuid,)


def execution_read_confirmed_range(owner, *, cursor_id, start, end):
    """Read the current left-closed confirmed range; never depend on receipt retention."""
    invocation = _worker_identity(owner)
    key = _uuid(cursor_id)
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= 2**63 - 1 or end - start > MAX_RANGE_FRAMES:
        raise ValueError('invalid confirmed metric range')
    cursor = _model(B.cursor).objects.filter(pk=key).first()
    if cursor is None:
        raise PermissionError('execution metric cursor unavailable')
    if invocation.project_ids and str(cursor.project_id) not in invocation.project_ids:
        raise PermissionError('execution metric project mismatch')
    if (
        cursor.old_last_seq is None
        or start < cursor.old_last_seq + 1
        or start != cursor.metric_next_sequence
        or end > cursor.next_sequence
    ):
        raise PermissionError('execution metric range is not confirmed and pending')
    job = _model(B.job).objects.filter(pk=cursor.job_id).first()
    if job is None or not _execution_is_bound(cursor, job):
        raise PermissionError('execution metric execution binding invalid')
    project_id, job_id, execution_id = str(cursor.project_id), str(cursor.job_id), cursor.exec_handle_id
    scope = LogScope(OWNER, project_id, ('output',), allowed_resource_ids=(job_id,), allowed_execution_ids=(execution_id,))
    query = LogQueryFilter(
        kinds=('output',), resource_type=B.resource, resource_id=job_id, execution_id=execution_id,
        seq_from=start, seq_to=end, direction='newer', include_body=True,
    )
    page = BusinessLogService().query(scope, query, limit=end - start)
    if page.has_more or len(page.items) != end - start or any(type(item.seq) is not int for item in page.items):
        raise RuntimeError('confirmed metric range unavailable')
    events = sorted(page.items, key=lambda event: event.seq)
    result = []
    next_offsets = {}
    for sequence, event in zip(range(start, end), events, strict=True):
        event_id = str(uuid5(NAMESPACE_URL, f'{B.frame_prefix}{project_id}:{job_id}:{execution_id}:{sequence}'))
        stream = event.stream
        offset = event.stored_offset
        if (
            event.event_id != event_id or event.seq != sequence or not scope.permits(event)
            or event.resource_type != B.resource or event.kind != 'output'
            or stream not in ('stdout', 'stderr') or type(offset) is not int or offset < 0
            or event.source_offset != offset or type(event.body) is not bytes
            or sha256(event.body).hexdigest() != event.digest
            or stream in next_offsets and offset != next_offsets[stream]
            or type(event.attrs.get('history_only', False)) is not bool
        ):
            raise RuntimeError('confirmed metric frame binding mismatch')
        row = {'sequence': sequence, 'stream': stream, 'offset': offset, 'body': event.body,
               'history_only': event.attrs.get('history_only', False)}
        if event.record_type == 'gap':
            size = event.attrs.get('gap_size')
            started = event.attrs.get('observed_from_ms')
            finished = event.attrs.get('observed_to_ms')
            if (
                set(event.attrs) != {'history_only', 'gap_size', 'observed_from_ms', 'observed_to_ms'}
                or event.byte_len != 0 or type(size) is not int or not 0 < size <= 2**53 - 1
                or offset + size > 2**53 - 1
                or type(started) is not int or type(finished) is not int
                or not 0 < started <= finished <= 253402300799999
            ):
                raise RuntimeError('confirmed metric gap binding mismatch')
            row['gap_size'] = size
            advance = size
        elif event.record_type == 'fragment' and 0 < event.byte_len <= 8192:
            advance = event.byte_len
        else:
            raise RuntimeError('confirmed metric frame binding mismatch')
        if offset + advance > stream_offset(cursor, stream):
            raise RuntimeError('confirmed metric frame exceeds stored stream offset')
        next_offsets[stream] = offset + advance
        result.append(row)
    return {'frames': result}
