"""Authenticated reliable-execution output append and exact receipt re-read."""
from .execution_binding import BINDING as B, OWNER, RUNNERS
from hashlib import sha256
from uuid import UUID, uuid5, NAMESPACE_URL

from .contracts import LogEventV1, LogQueryFilter, LogScope
from .service import BusinessLogService

PREFIX="business-log:"


def stream_offset(cursor, stream):
    if stream == "stdout":
        return cursor.stdout_offset
    if stream == "stderr":
        return cursor.stderr_offset
    raise ValueError("invalid output stream")


def _model(name):
    from src.apps.plugin.core.database import PluginModelRegistry
    model=PluginModelRegistry.get(OWNER,name)
    if model is None:
        raise RuntimeError("Execution provider data unavailable")
    return model


def _identity(owner):
    from src.apps.plugin.core.invocation import get_current_invocation
    invocation=get_current_invocation()
    if owner!=OWNER or invocation is None or invocation.target_plugin_id!=OWNER:
        raise PermissionError("execution output invocation required")
    return invocation


def _binding(receipt_id):
    receipt=_model(B.receipt).objects.filter(pk=UUID(str(receipt_id))).first()
    if receipt is None:
        raise PermissionError("execution output receipt unavailable")
    cursor=_model(B.cursor).objects.filter(pk=receipt.cursor_id).first()
    job=_model(B.job).objects.filter(pk=receipt.job_id).first()
    if (cursor is None or job is None or cursor.job_id!=receipt.job_id
            or cursor.project_id!=receipt.project_id or job.project_id!=receipt.project_id
            or receipt.stream not in ("stdout","stderr")
            or not 0<=receipt.sequence<2**63-1 or not 0<receipt.byte_size<=8192):
        raise PermissionError("execution receipt binding invalid")
    event_id=str(uuid5(NAMESPACE_URL,f"{B.frame_prefix}{receipt.project_id}:{receipt.job_id}:{cursor.exec_handle_id}:{receipt.sequence}"))
    if receipt.object_key!=PREFIX+event_id:
        raise PermissionError("execution output reference mismatch")
    return receipt,cursor,job,event_id


def _node_identity(invocation,cursor,job):
    from src.apps.plugin.core.invocation import get_authenticated_node_action_origin
    origin=get_authenticated_node_action_origin()
    caller=invocation.caller_plugin_id
    if (invocation.capability!="plugin.api" or invocation.callable_name not in (B.commit_frame,B.commit_batch,B.commit_gap)
            or (invocation.callable_name == B.commit_gap and caller != B.process_runner)
            or caller not in RUNNERS or origin is None or origin.node_uuid!=cursor.node_uuid
            or origin.action!=f"plugin:{caller}:output_"+("batch" if invocation.callable_name in (B.commit_batch,B.commit_gap) else "frame") or RUNNERS[caller]!=cursor.runner_kind):
        raise PermissionError("authenticated runner output required")
    if invocation.project_ids and str(job.project_id) not in invocation.project_ids:
        raise PermissionError("execution output project mismatch")
    assigned=tuple(str(v) for v in job.assigned_node_uuids_json or ())
    if (job.runner_kind==cursor.runner_kind and job.runner_exec_handle==cursor.exec_handle_id
            and assigned==(cursor.node_uuid,)):
        return
    if cursor.terminal_final_sequence is None:
        raise PermissionError("historical execution is unsealed")
    attempts=_model(B.attempt).objects.filter(job_id=job.pk,project_id=job.project_id,
        experiment_id=job.experiment_id,runner_exec_handle=cursor.exec_handle_id,runner_kind=cursor.runner_kind,
        state__in=("completed","failed","cancelled","preempted"))
    candidates=list(attempts[:2])
    if len(candidates)!=1 or tuple(str(v) for v in candidates[0].assigned_node_uuids_json or ())!=(cursor.node_uuid,):
        raise PermissionError("historical execution binding invalid")


def _scope(receipt,cursor):
    return LogScope(OWNER,str(receipt.project_id),("output",),allowed_resource_ids=(str(receipt.job_id),),
                    allowed_execution_ids=(cursor.exec_handle_id,))


def commit_execution_frame(owner,*,receipt_id,body):
    invocation=_identity(owner)
    if invocation.callable_name!=B.commit_frame:raise PermissionError("single frame invocation required")
    receipt,cursor,job,event_id=_binding(receipt_id)
    _node_identity(invocation,cursor,job)
    if (receipt.state not in ("pending","committed") or
            (receipt.state=="pending" and cursor.next_sequence!=receipt.sequence) or
            (cursor.terminal_final_sequence is not None and receipt.sequence>cursor.terminal_final_sequence)
            or type(body) is not bytes or len(body)!=receipt.byte_size or sha256(body).hexdigest()!=receipt.redacted_digest):
        raise PermissionError("execution output receipt or body mismatch")
    event=LogEventV1(event_id=event_id,owner=OWNER,scope_id=str(receipt.project_id),kind="output",
        resource_type=B.resource,resource_id=str(receipt.job_id),execution_id=cursor.exec_handle_id,
        stream=receipt.stream,seq=receipt.sequence,source_offset=receipt.stream_offset,stored_offset=receipt.stream_offset,
        occurred_at=receipt.created_at,accepted_at=receipt.created_at,record_type="fragment",body=body)
    result=BusinessLogService().append_batch(_scope(receipt,cursor),(event,),prefer_queue=False,fallback_to_staging=True)
    if len(result.items)!=1 or result.items[0].event_id!=event_id:
        raise RuntimeError("execution output batch acknowledgement mismatch")
    return {"event_id":event_id,"status":result.items[0].status}


def commit_execution_batch(owner,*,batch_id,bodies):
    invocation=_identity(owner)
    # The old authenticated output_frame entry may be routed to length-one
    # batch after cursor cutover; larger batches require the batch action.
    if (type(bodies) not in (tuple,list) or not 1<=len(bodies)<=8
            or any(type(b) is not bytes or len(b)>8192 for b in bodies)
            or sum(map(len,bodies))>65536
            or invocation.callable_name not in (B.commit_frame,B.commit_batch,B.commit_gap)
            or invocation.callable_name==B.commit_frame and len(bodies)!=1):
        raise PermissionError("invalid reliable execution batch invocation")
    row=_model(B.batch).objects.filter(pk=UUID(str(batch_id))).first()
    if row is None:
        raise PermissionError("execution batch claim unavailable")
    cursor=_model(B.cursor).objects.filter(pk=row.cursor_id).first()
    job=_model(B.job).objects.filter(pk=cursor.job_id).first() if cursor else None
    if (cursor is None or job is None or cursor.project_id!=job.project_id
            or cursor.old_last_seq is None or row.first_seq!=cursor.next_sequence
            or row.last_seq!=row.first_seq+row.frame_count-1 or type(row.frame_meta) is not list
            or len(row.frame_meta)!=row.frame_count or len(bodies)>row.frame_count
            or not 1<=row.frame_count<=8):
        raise PermissionError("invalid execution batch claim binding")
    _node_identity(invocation,cursor,job)
    from datetime import datetime
    events=[]
    fields={"sequence","stream","stream_offset","byte_size","prefix_length","prefix_digest","tail_digest",
            "raw_digest","redacted_digest","reference","occurred_at","history_only","state","log_sequence"}
    gap_fields={"sequence","stream","stream_offset","record_type","gap_size","observed_from_ms","observed_to_ms",
                "reference","occurred_at","history_only","state","log_sequence"}
    for idx,(meta,body) in enumerate(zip(row.frame_meta,bodies)):
        if type(meta) is dict and meta.get("record_type")=="gap":
            if (set(meta)!=gap_fields or len(bodies)!=1 or row.frame_count!=1 or body
                    or invocation.callable_name!=B.commit_gap or meta["state"]!="pending"
                    or meta["log_sequence"] is not None or type(meta["history_only"]) is not bool
                    or meta["sequence"]!=row.first_seq or meta["stream"] not in ("stdout","stderr")
                    or type(meta["stream_offset"]) is not int or meta["stream_offset"]!=stream_offset(cursor, meta["stream"])
                    or type(meta["gap_size"]) is not int or not 0<meta["gap_size"]<=2**53-1
                    or meta["stream_offset"]+meta["gap_size"]>2**53-1
                    or type(meta["observed_from_ms"]) is not int or type(meta["observed_to_ms"]) is not int
                    or not 0<meta["observed_from_ms"]<=meta["observed_to_ms"]<=253402300799999
                    or cursor.terminal_final_sequence is not None and meta["sequence"]>cursor.terminal_final_sequence):
                raise PermissionError("invalid execution gap claim")
            event_id=str(uuid5(NAMESPACE_URL,f"{B.frame_prefix}{cursor.project_id}:{cursor.job_id}:{cursor.exec_handle_id}:{meta['sequence']}"))
            if meta["reference"]!=PREFIX+event_id:raise PermissionError("invalid execution gap identity")
            stamp=datetime.fromisoformat(meta["occurred_at"])
            events.append(LogEventV1(event_id=event_id,owner=OWNER,scope_id=str(cursor.project_id),kind="output",
                resource_type=B.resource,resource_id=str(cursor.job_id),execution_id=cursor.exec_handle_id,
                stream=meta["stream"],seq=meta["sequence"],source_offset=meta["stream_offset"],
                stored_offset=meta["stream_offset"],occurred_at=stamp,accepted_at=stamp,record_type="gap",
                attrs={k:meta[k] for k in ("history_only","gap_size","observed_from_ms","observed_to_ms")}))
            continue
        if (invocation.callable_name==B.commit_gap or type(meta) is not dict or set(meta)!=fields or meta["state"]!="pending" or meta["log_sequence"] is not None
                or type(meta["history_only"]) is not bool or meta["sequence"]!=row.first_seq+idx
                or meta["stream"] not in ("stdout","stderr") or type(meta["stream_offset"]) is not int
                or meta["stream_offset"]<0 or meta["byte_size"]!=len(body)
                or not body or meta["redacted_digest"]!=sha256(body).hexdigest()
                or cursor.terminal_final_sequence is not None and meta["sequence"]>cursor.terminal_final_sequence):
            raise PermissionError("invalid execution batch frame claim")
        event_id=str(uuid5(NAMESPACE_URL,f"{B.frame_prefix}{cursor.project_id}:{cursor.job_id}:{cursor.exec_handle_id}:{meta['sequence']}"))
        if meta["reference"]!=PREFIX+event_id:
            raise PermissionError("invalid execution batch event identity")
        stamp=datetime.fromisoformat(meta["occurred_at"])
        events.append(LogEventV1(event_id=event_id,owner=OWNER,scope_id=str(cursor.project_id),kind="output",
            resource_type=B.resource,resource_id=str(cursor.job_id),execution_id=cursor.exec_handle_id,
            stream=meta["stream"],seq=meta["sequence"],source_offset=meta["stream_offset"],
            stored_offset=meta["stream_offset"],occurred_at=stamp,accepted_at=stamp,record_type="fragment",
            attrs={"history_only":meta["history_only"]},body=body))
    scope=LogScope(OWNER,str(cursor.project_id),("output",),allowed_resource_ids=(str(cursor.job_id),),
                   allowed_execution_ids=(cursor.exec_handle_id,))
    result=BusinessLogService().append_batch(scope,tuple(events),prefer_queue=False,fallback_to_staging=True)
    if (len(result.items)!=len(events) or tuple(item.event_id for item in result.items)!=tuple(e.event_id for e in events)):
        raise RuntimeError("execution batch acknowledgement mismatch")
    return [{"event_id":item.event_id,"status":item.status} for item in result.items]


def read_execution_frame(owner,*,job_id,reference):
    invocation=_identity(owner)
    if type(reference) is not str or not reference.startswith(PREFIX):
        raise ValueError("invalid execution log reference")
    if reference.startswith(PREFIX+"platform:"):
        from .execution_platform import read_execution_platform
        event_id=str(UUID(reference[len(PREFIX+"platform:"):]))
        if reference!=PREFIX+"platform:"+event_id:raise ValueError("noncanonical platform log reference")
        result=read_execution_platform(invocation,job_id=job_id,reference=reference)
        if result is None:raise PermissionError("execution platform reference unavailable")
        return result
    event_id=str(UUID(reference[len(PREFIX):]))
    if reference!=PREFIX+event_id:
        raise ValueError("noncanonical execution log reference")
    rows=list(_model(B.receipt).objects.filter(job_id=UUID(str(job_id)),
        object_key=reference,state="committed").values_list("pk",flat=True)[:2])
    if len(rows)>1:
        raise PermissionError("execution output reference is ambiguous")
    if not rows:
        return _read_compacted_batch_frame(invocation,job_id=job_id,event_id=event_id,reference=reference)
    receipt,cursor,job,actual=_binding(rows[0])
    if actual!=event_id or cursor.next_sequence<=receipt.sequence:
        raise PermissionError("execution output reference unconfirmed")
    _authorize_read(invocation,cursor,job)
    query=LogQueryFilter(kinds=("output",),resource_type=B.resource,resource_id=str(receipt.job_id),
        execution_id=cursor.exec_handle_id,stream=receipt.stream,seq_from=receipt.sequence,seq_to=receipt.sequence+1)
    page=BusinessLogService().query(_scope(receipt,cursor),query,limit=2)
    if len(page.items)!=1:
        raise RuntimeError("confirmed execution output unavailable")
    event=page.items[0]
    if (event.event_id!=event_id or event.owner!=OWNER or event.scope_id!=str(receipt.project_id)
            or event.resource_id!=str(receipt.job_id) or event.resource_type!=B.resource
            or event.execution_id!=cursor.exec_handle_id or event.kind!="output" or event.record_type!="fragment"
            or event.digest!=receipt.redacted_digest or event.byte_len!=receipt.byte_size
            or event.source_offset!=receipt.stream_offset or event.stored_offset!=receipt.stream_offset
            or event.stream!=receipt.stream or event.seq!=receipt.sequence):
        raise RuntimeError("execution output digest mismatch")
    return {"body":event.body,"digest":event.digest,"stream":event.stream,"offset":event.stored_offset,
            "exec_handle_id":event.execution_id,"sequence":event.seq}


def _authorize_read(invocation,cursor,job):
    if invocation.capability=="plugin.api":
        _node_identity(invocation,cursor,job)
    elif invocation.capability=="plugin.worker" and invocation.caller_plugin_id in ("system",OWNER) and invocation.callable_name in (
            B.publisher,B.outbox_worker,B.observe_worker,B.archive_worker):
        pass
    elif invocation.capability=="plugin.route" and invocation.caller_plugin_id=="system" and invocation.callable_name in (
            B.history,B.export):
        from src.apps.auth.service import is_super_admin_user
        uid=invocation.actor_user_id;project=job.project_id
        if type(uid) is not int or uid<=0 or not (is_super_admin_user(uid)
                or _model(B.project).objects.filter(pk=project,owner_user_id=uid).exists()
                or _model(B.membership).objects.filter(project_id=project,user_id=uid).exists()):
            raise PermissionError("execution output read outside project")
    else:
        raise PermissionError("execution output reader is not authorized")

def _read_compacted_batch_frame(invocation,*,job_id,event_id,reference):
    job=_model(B.job).objects.filter(pk=UUID(str(job_id))).first()
    if job is None:raise PermissionError("execution output reference unavailable")
    # Authorize the job before any external query. A plugin API read must
    # additionally bind to its exact authenticated node and execution.
    cursors=list(_model(B.cursor).objects.filter(job_id=job.pk,project_id=job.project_id,
        old_last_seq__isnull=False)[:65])
    if not cursors or len(cursors)>64:raise PermissionError("execution batch execution scope unavailable")
    allowed=[]
    for cursor in cursors:
        try:
            _authorize_read(invocation,cursor,job)
        except PermissionError:
            continue
        allowed.append(cursor)
    if not allowed:raise PermissionError("execution batch read outside scope")
    scope=LogScope(OWNER,str(job.project_id),("output",),allowed_resource_ids=(str(job.pk),),
        allowed_execution_ids=tuple(c.exec_handle_id for c in allowed))
    page=BusinessLogService().query(scope,LogQueryFilter(kinds=("output",),event_id=event_id,
        resource_type=B.resource,resource_id=str(job.pk)),limit=2)
    if len(page.items)!=1:raise RuntimeError("confirmed execution batch output unavailable")
    event=page.items[0]
    matches=[c for c in allowed if c.exec_handle_id==event.execution_id]
    if (len(matches)!=1 or event.owner!=OWNER or event.scope_id!=str(job.project_id) or event.resource_id!=str(job.pk)
            or event.resource_type!=B.resource or event.kind!="output" or event.record_type not in ("fragment","gap")
            or event.event_id!=event_id or event.seq is None or not matches[0].old_last_seq<event.seq<matches[0].next_sequence
            or reference!=PREFIX+str(uuid5(NAMESPACE_URL,
                f"{B.frame_prefix}{job.project_id}:{job.pk}:{event.execution_id}:{event.seq}"))
            or event.source_offset!=event.stored_offset or sha256(event.body).hexdigest()!=event.digest):
        raise RuntimeError("execution batch output identity mismatch")
    if event.record_type=="gap":
        gap_size=event.attrs.get("gap_size")
        if (type(gap_size) is not int or not 0<gap_size<=2**53-1 or event.byte_len
                or event.stream not in ("stdout","stderr") or type(event.stored_offset) is not int
                or event.stored_offset<0 or event.stored_offset+gap_size>stream_offset(matches[0], event.stream)
                or type(event.attrs.get("observed_from_ms")) is not int or type(event.attrs.get("observed_to_ms")) is not int
                or not 0<event.attrs["observed_from_ms"]<=event.attrs["observed_to_ms"]<=253402300799999):
            raise RuntimeError("execution output gap invalid")
        gap={"record_type":"gap","gap_size":gap_size}
    else:
        gap={}
    return {"body":event.body,"digest":event.digest,"stream":event.stream,"offset":event.stored_offset,
            "exec_handle_id":event.execution_id,"sequence":event.seq,**gap}


def execution_export_fence(owner,*,job_id):
    invocation=_identity(owner)
    if (invocation.capability!="plugin.route" or invocation.callable_name!=B.export
            or invocation.caller_plugin_id!="system"):
        raise PermissionError("authenticated execution export route required")
    job=_model(B.job).objects.filter(pk=UUID(str(job_id))).first()
    if job is None:raise PermissionError("execution export task unavailable")
    _authorize_read(invocation,None,job)
    from .deletion import current_deletion_revision
    from .routing import get_routing_snapshot
    return {"deletion_revision":current_deletion_revision(OWNER,str(job.project_id)),
            "backend_epoch":get_routing_snapshot().epoch}


def read_execution_export_range(owner,*,job_id,execution_id,start,end,stream):
    """Return only unindexed historical late output from a complete confirmed interval."""
    invocation=_identity(owner)
    if (invocation.capability!="plugin.route" or invocation.callable_name!=B.export
            or invocation.caller_plugin_id!="system" or type(execution_id) is not str or not execution_id
            or stream not in ("all","stdout","stderr") or type(start) is not int or type(end) is not int
            or not 0<=start<end<=2**63-1 or end-start>100):
        raise PermissionError("authenticated execution export route required")
    job=_model(B.job).objects.filter(pk=UUID(str(job_id))).first()
    if job is None:raise PermissionError("execution export task unavailable")
    cursors=list(_model(B.cursor).objects.filter(job_id=job.pk,
        project_id=job.project_id,exec_handle_id=execution_id)[:2])
    if len(cursors)!=1:raise PermissionError("execution export execution unavailable")
    cursor=cursors[0]
    _authorize_read(invocation,cursor,job)
    from .execution_metric_range import _execution_is_bound
    if (not _execution_is_bound(cursor,job) or cursor.old_last_seq is None
            or not cursor.old_last_seq<start<end<=cursor.next_sequence
            or cursor.terminal_final_sequence is None or job.runner_exec_handle==execution_id):
        raise PermissionError("execution export historical range invalid")
    scope=LogScope(OWNER,str(job.project_id),("output",),actor_ref=str(invocation.actor_user_id),
        allowed_resource_ids=(str(job.pk),),allowed_execution_ids=(execution_id,))
    page=BusinessLogService().query(scope,LogQueryFilter(kinds=("output",),resource_type=B.resource,
        resource_id=str(job.pk),execution_id=execution_id,seq_from=start,seq_to=end,direction="newer"),limit=end-start)
    if page.coverage!="complete" or page.has_more or len(page.items)!=end-start:
        raise RuntimeError("execution export confirmed range unavailable")
    items=[]
    references={PREFIX+event.event_id for event in page.items}
    indexed=set(_model(B.chunk).objects.filter(job_id=job.pk,project_id=job.project_id,
        object_key__in=references).values_list("object_key",flat=True))
    unindexed=references-indexed
    if unindexed:
        # A durable global-push intent is the transaction proof for an active
        # frame. Missing matching global metadata is an integrity error, not
        # an excuse to append the same frame again under a history heading.
        from django.db.models import Q
        predicate=Q()
        for reference in unindexed:
            predicate|=Q(payload_json__frames__contains=[{"reference":reference}])
        if _model(B.outbox).objects.filter(predicate,aggregate_id=job.pk,project_id=job.project_id,
                event_type=B.committed).exists():
            raise RuntimeError("execution export history/global index conflict")
    for expected,event in zip(range(start,end),sorted(page.items,key=lambda x:x.seq if type(x.seq) is int else -1),strict=True):
        event_id=str(uuid5(NAMESPACE_URL,f"{B.frame_prefix}{job.project_id}:{job.pk}:{execution_id}:{expected}"))
        if (event.seq!=expected or event.event_id!=event_id or not scope.permits(event)
                or event.resource_type!=B.resource or event.kind!="output" or event.execution_id!=execution_id
                or event.stream not in ("stdout","stderr") or type(event.stored_offset) is not int
                or event.stored_offset<0 or event.stored_offset!=event.source_offset
                or type(event.body) is not bytes or sha256(event.body).hexdigest()!=event.digest
                or type(event.attrs.get("history_only",False)) is not bool):
            raise RuntimeError("execution export record identity mismatch")
        gap_size=0
        if event.record_type=="gap":
            gap_size=event.attrs.get("gap_size")
            if (type(gap_size) is not int or gap_size<=0 or event.byte_len
                    or type(event.attrs.get("observed_from_ms")) is not int or type(event.attrs.get("observed_to_ms")) is not int
                    or not 0<event.attrs["observed_from_ms"]<=event.attrs["observed_to_ms"]<=253402300799999):
                raise RuntimeError("execution export gap invalid")
        elif event.record_type!="fragment" or not 0<event.byte_len<=8192:
            raise RuntimeError("execution export fragment invalid")
        if event.stored_offset+event.byte_len+gap_size>stream_offset(cursor, event.stream):
            raise RuntimeError("execution export exceeds confirmed offset")
        # The cursor CAS and global chunk/outbox transaction are authoritative.
        # Reassignment can happen after the external append but before cursor
        # commit, so claim-time history_only is not an immutable classification.
        reference=PREFIX+event_id
        if reference in unindexed and stream in ("all",event.stream):
            items.append({"seq":expected,"reference":reference,"body":event.body,"digest":event.digest,
                "stream":event.stream,"offset":event.stored_offset,"record_type":event.record_type,"gap_size":gap_size})
    return {"items":items}


def read_execution_history(owner,*,job_id,execution_id,stream,limit,max_bytes):
    invocation=_identity(owner)
    if (invocation.capability!="plugin.route" or invocation.callable_name!=B.history
            or invocation.caller_plugin_id!="system" or type(execution_id) is not str or not execution_id
            or stream not in ("all","stdout","stderr") or type(limit) is not int or not 1<=limit<=1000
            or type(max_bytes) is not int or not 1<=max_bytes<=8*1024*1024):
        raise PermissionError("authenticated execution history route required")
    job=_model(B.job).objects.filter(pk=UUID(str(job_id))).first()
    if job is None:raise PermissionError("execution task unavailable")
    cursors=list(_model(B.cursor).objects.filter(job_id=job.pk,
        project_id=job.project_id,exec_handle_id=execution_id)[:2])
    if len(cursors)!=1:raise PermissionError("execution execution unavailable")
    cursor=cursors[0]
    _authorize_read(invocation,cursor,job)
    from .execution_metric_range import _execution_is_bound
    if not _execution_is_bound(cursor,job):raise PermissionError("execution execution binding invalid")
    if cursor.old_last_seq is None or cursor.next_sequence<=cursor.old_last_seq+1:
        return {"items":[],"total":0,"total_exact":True,"truncated":False,"coverage":"complete"}
    scope=LogScope(OWNER,str(job.project_id),("output",),actor_ref=str(invocation.actor_user_id),
        allowed_resource_ids=(str(job.pk),),allowed_execution_ids=(execution_id,))
    start,end=cursor.old_last_seq+1,cursor.next_sequence
    page=BusinessLogService().query(scope,LogQueryFilter(kinds=("output",),resource_type=B.resource,
        resource_id=str(job.pk),execution_id=execution_id,stream=None if stream=="all" else stream,
        seq_from=start,seq_to=end,direction="tail"),limit=limit)
    ordered=sorted(page.items,key=lambda event:-event.seq if type(event.seq) is int else 1)
    references={PREFIX+event.event_id for event in ordered}
    indexed=set(_model(B.chunk).objects.filter(job_id=job.pk,project_id=job.project_id,
        object_key__in=references).values_list("object_key",flat=True))
    current=(job.runner_exec_handle==cursor.exec_handle_id and job.runner_kind==cursor.runner_kind
             and tuple(str(x) for x in job.assigned_node_uuids_json or ())==(cursor.node_uuid,))
    if current and indexed!=references:
        raise RuntimeError("execution history current output index missing")
    items=[];used=0;truncated=page.has_more;seen=set()
    for event in ordered:
        if (type(event.seq) is not int or event.seq in seen or not start<=event.seq<end
                or not scope.permits(event) or event.resource_type!=B.resource or event.kind!="output"
                or event.execution_id!=execution_id or event.stream not in ("stdout","stderr")
                or stream!="all" and event.stream!=stream
                or event.event_id!=str(uuid5(NAMESPACE_URL,
                    f"{B.frame_prefix}{job.project_id}:{job.pk}:{execution_id}:{event.seq}"))
                or type(event.stored_offset) is not int or event.stored_offset<0
                or event.source_offset!=event.stored_offset or type(event.body) is not bytes
                or sha256(event.body).hexdigest()!=event.digest or type(event.attrs.get("history_only",False)) is not bool):
            raise RuntimeError("execution history identity mismatch")
        seen.add(event.seq)
        gap_size=0
        if event.record_type=="gap":
            gap_size=event.attrs.get("gap_size")
            if (type(gap_size) is not int or gap_size<=0 or event.byte_len or
                    type(event.attrs.get("observed_from_ms")) is not int or type(event.attrs.get("observed_to_ms")) is not int
                    or not 0<event.attrs["observed_from_ms"]<=event.attrs["observed_to_ms"]<=253402300799999):
                raise RuntimeError("invalid execution history gap")
        elif event.record_type!="fragment" or not 0<event.byte_len<=8192:
            raise RuntimeError("invalid execution history fragment")
        if event.stored_offset+event.byte_len+gap_size>stream_offset(cursor, event.stream):
            raise RuntimeError("execution history exceeds confirmed offset")
        if used+event.byte_len>max_bytes:
            truncated=True;break
        used+=event.byte_len
        items.append({"seq":event.seq,"stream":event.stream,"offset":event.stored_offset,"body":event.body,
                      "record_type":event.record_type,"gap_size":gap_size,"created_at":event.occurred_at.isoformat(),
                      "history_only":PREFIX+event.event_id not in indexed})
    coverage=page.coverage
    if stream=="all" and len(ordered)<min(limit,end-start) and coverage=="complete":
        coverage="partial"
    exact=stream=="all" or not page.has_more and coverage=="complete"
    total=end-start if stream=="all" else len(ordered)+int(page.has_more)
    return {"items":items,"total":total,"total_exact":exact,"truncated":truncated or coverage!="complete",
            "coverage":coverage}


def commit_execution_gap(owner,*,outbox_id):
    invocation=_identity(owner)
    if (invocation.capability!="plugin.worker" or invocation.caller_plugin_id not in ("system",OWNER)
            or invocation.callable_name not in (B.publisher,B.outbox_worker)):
        raise PermissionError("execution output gap worker required")
    row=_model(B.outbox).objects.filter(pk=UUID(str(outbox_id)),
        event_type=B.gap,published=False).first()
    if (row is None or not row.publish_claim_token or row.publish_claimed_at is None
            or type(row.payload_json) is not dict or set(row.payload_json)!={"cursor_id"}):
        raise PermissionError("execution output gap intent missing")
    cursor=_model(B.cursor).objects.filter(pk=UUID(row.payload_json["cursor_id"]),
        job_id=row.aggregate_id,project_id=row.project_id,capture_incomplete=True).first()
    job=_model(B.job).objects.filter(pk=row.aggregate_id,project_id=row.project_id).first()
    if cursor is None or job is None or cursor.terminal_final_sequence is None:
        raise PermissionError("execution output gap has no confirmed terminal proof")
    event_id=str(uuid5(NAMESPACE_URL,f"{B.gap_prefix}{cursor.project_id}:{cursor.job_id}:{cursor.exec_handle_id}"))
    event=LogEventV1(event_id=event_id,owner=OWNER,scope_id=str(cursor.project_id),kind="output",
        resource_type=B.resource,resource_id=str(cursor.job_id),execution_id=cursor.exec_handle_id,
        occurred_at=row.created_at,accepted_at=row.created_at,record_type="gap",
        attrs={"reason":"capture_incomplete","terminal_final_sequence":cursor.terminal_final_sequence})
    scope=LogScope(OWNER,str(cursor.project_id),("output",),allowed_resource_ids=(str(cursor.job_id),),
        allowed_execution_ids=(cursor.exec_handle_id,))
    result=BusinessLogService().append_batch(scope,(event,),prefer_queue=False,fallback_to_staging=True)
    if len(result.items)!=1 or result.items[0].event_id!=event_id:
        raise RuntimeError("execution output gap acknowledgement mismatch")
    return {"event_id":event_id,"status":result.items[0].status}


def delete_execution_output(owner,*,outbox_id):
    invocation=_identity(owner)
    if (invocation.capability!="plugin.worker" or invocation.caller_plugin_id not in ("system",OWNER)
            or invocation.callable_name not in (B.publisher,B.outbox_worker)):
        raise PermissionError("execution output retention worker required")
    row=_model(B.outbox).objects.filter(pk=UUID(str(outbox_id)),
        event_type=B.remove,published=False).first()
    if row is None or not row.publish_claim_token or row.publish_claimed_at is None:
        raise PermissionError("committed execution output deletion intent missing")
    expected={"job_id":str(row.aggregate_id),"project_id":str(row.project_id)}
    payload=row.payload_json
    if (type(payload) is not dict or any(payload.get(k)!=v for k,v in expected.items())
            or _model(B.job).objects.filter(pk=row.aggregate_id).exists()):
        raise PermissionError("execution output deletion scope invalid")
    if set(payload)==set(expected):
        proof=_model(B.outbox).objects.filter(aggregate_id=row.aggregate_id,project_id=row.project_id,
              event_type=B.deleted,idempotency_key=f"job-deleted:{row.aggregate_id}").first()
        if (proof is None or proof.payload_json.get("job_id")!=expected["job_id"]
                or proof.payload_json.get("project_id")!=expected["project_id"]
                or not proof.payload_json.get("approval_id")):
            raise PermissionError("approved job deletion proof missing")
    elif set(payload)==set(expected)|{"deletion_scope"}:
        scope=payload["deletion_scope"]
        if type(scope) is not dict or set(scope)!={"type","id","approval_id"} or scope["type"] not in ("project","experiment"):
            raise PermissionError("invalid cascade deletion scope")
        try:
            scope_id=str(UUID(scope["id"]));approval_id=str(UUID(scope["approval_id"]))
        except (ValueError,TypeError,AttributeError) as exc:
            raise PermissionError("invalid cascade deletion identity") from exc
        if scope_id!=scope["id"] or approval_id!=scope["approval_id"]:
            raise PermissionError("invalid cascade deletion identity")
        binding="\0".join((expected["project_id"],expected["job_id"],scope["type"],scope_id,approval_id))
        if row.idempotency_key!="business-output-delete:"+sha256(binding.encode()).hexdigest():
            raise PermissionError("cascade deletion intent binding mismatch")
        intents=_model(B.outbox).objects.filter(aggregate_id=UUID(scope_id),project_id=row.project_id,
            event_type=f"{B.namespace}.{scope['type']}.deleted",payload_json__approval_id=approval_id)
        if scope["type"]=="project":
            if scope_id!=expected["project_id"] or _model(B.project).objects.filter(pk=scope_id).exists():
                raise PermissionError("invalid project deletion scope")
            key="project-deleted:"+sha256(f"{scope_id}\0{approval_id}".encode()).hexdigest()
            intents=intents.filter(idempotency_key=key)
            parent_field="project_id"
        else:
            if _model(B.experiment).objects.filter(pk=scope_id,project_id=row.project_id).exists():
                raise PermissionError("invalid experiment deletion scope")
            intents=intents.filter(idempotency_key__startswith=f"experiment-deleted:{scope_id}:")
            parent_field="experiment_id"
        proofs=list(intents[:2])
        if (len(proofs)!=1 or proofs[0].payload_json.get(parent_field)!=scope_id
                or proofs[0].payload_json.get("project_id")!=expected["project_id"]
                or proofs[0].payload_json.get("approval_id")!=approval_id):
            raise PermissionError("approved cascade deletion proof missing")
    else:
        raise PermissionError("execution output deletion scope invalid")
    from .contracts import LogDeletionSelector
    from .models import LogDeletionRule
    resource_ref=B.resource+":"+expected["job_id"]
    scope=LogScope(OWNER,expected["project_id"],("output",),allowed_resource_ids=(expected["job_id"],))
    if LogDeletionRule.objects.filter(owner=OWNER,scope_id=scope.scope_id,kind="output",
            selector_type="resource",resource_ref=resource_ref).exists():
        return {"logically_deleted":True,"physically_deleted":False}
    return BusinessLogService().delete_scope(scope,LogDeletionSelector(kind="output",
        selector_type="resource",resource_ref=resource_ref),created_by=OWNER)
