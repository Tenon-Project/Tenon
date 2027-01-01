"""Authorized audit lifecycle notifications and resumable read-only cast tails."""
from __future__ import annotations

import asyncio
import json
import time
from contextlib import closing,aclosing
from django.core.cache import cache
from django.http import HttpResponseForbidden,StreamingHttpResponse
from django.views import View
from channels.db import database_sync_to_async
from rest_framework.views import APIView

from src.apps.core.authz.service import default_authorization_service
from src.apps.plugin.core.static_access_cache import verify_static_user_and_session
from src.apps.node_manager.models import Node,Node_TerminalRecord
from src.apps.node_manager.services.terminal_record_io import UUID_RE,read_cast_chunk,session_status
from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_VIEW_AUDIT
from src.util.cache_keys import CACHE_PREFIX_JWT_BLACKLIST
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_success,api_fail
from src.util.sse_stream import (_async_event_iterator,_event_iterator,_format_sse_event,
    ensure_sse_bridge_listener,publish_compatible_sse_event)
from src.util.ticketUtils import issue_ws_ticket,consume_ws_ticket

PATH="/api/audit/terminal-records/live/sse"
PURPOSE="terminal_audit_live"
LIFECYCLE_EVENT="terminal.audit.changed"
STREAM_SECONDS=300
CHECK_SECONDS=2
TAIL_POLL_SECONDS=0.8


def node_channel(node_uuid: str) -> str:
    return "terminal-audit-"+node_uuid


def publish_terminal_lifecycle(node_uuid: str) -> None:
    """Notify only the node's interested auditors; never publish recorded text."""
    if UUID_RE.fullmatch(node_uuid):
        publish_compatible_sse_event(node_channel(node_uuid),LIFECYCLE_EVENT,{"node_uuid":node_uuid})


def _valid_auth(uid, auth):
    if not isinstance(auth,dict) or set(auth)!={"login_session","jti","exp"}:
        return False
    session, jti, exp=(auth.get(k) for k in ("login_session","jti","exp"))
    if (session is not None and (type(session) is not str or not UUID_RE.fullmatch(session))
            or type(jti) is not str or not jti or len(jti)>64
            or type(exp) not in (float,int) or not time.time()<exp):
        return False
    try:
        if cache.get(f"{CACHE_PREFIX_JWT_BLACKLIST}{jti}"):
            return False
        if session is not None:
            from src.apps.auth.models import UserLoginDevice
            return UserLoginDevice.objects.filter(session_id=session,user_id=uid,
                revoked_at__isnull=True,user__disable=False,access_jti=jti).exists()
        return verify_static_user_and_session(uid,None)[0]
    except Exception:
        return False


def _actor(uid,auth=None):
    if auth is not None and not _valid_auth(uid,auth):
        return None
    actor=get_user_by_id(uid)
    if not actor or actor.disable or not default_authorization_service.check_user_permission(actor,PERM_VIEW_AUDIT):
        return None
    return actor


def _visible_nodes(uid,auth=None):
    actor=_actor(uid,auth)
    if actor is None:return None
    return frozenset(str(value) for value in filter_user_available_nodes(actor).values_list("uuid",flat=True))


def _session(uid,node_uuid,session_uuid,record_owner=None,auth=None):
    actor=_actor(uid,auth)
    if actor is None:return None
    if not filter_user_available_nodes(actor,base=Node.objects.filter(pk=node_uuid)).exists():return None
    records=list(Node_TerminalRecord.objects.filter(node_id=node_uuid,session_id=session_uuid)[:2])
    if len(records)!=1 or record_owner is not None and records[0].user_id!=record_owner:return None
    return records[0]


class TerminalAuditLiveTicketAPIView(APIView):
    @api_permission(PERM_VIEW_AUDIT)
    def post(self,request):
        data=request.data
        mode=data.get("mode")
        uid=get_user_id_from_request(request)
        verified=getattr(request,"jwt_payload",None)
        if verified is None or verified.is_node or verified.user_id!=uid or verified.token_type!="access":
            return api_fail(message="Terminal audit authentication unavailable",http_status=403)
        auth={"login_session":verified.session_id,"jti":verified.jti,"exp":verified.exp}
        if _actor(uid,auth) is None:
            return api_fail(message="Terminal audit authentication unavailable",http_status=403)
        if mode=="tree" and set(data)=={"mode"}:
            payload={"mode":"tree","user_id":uid}
            session_id="tree"
        elif mode=="session" and set(data)=={"mode","node_uuid","session_uuid","offset"}:
            node,session,offset=data.get("node_uuid"),data.get("session_uuid"),data.get("offset")
            if (type(node) is not str or not UUID_RE.fullmatch(node)
                    or type(session) is not str or not UUID_RE.fullmatch(session)
                    or type(offset) is not int or not 0<=offset<=2**53-1):
                return api_fail(message="Invalid terminal audit target",http_status=400)
            record=_session(uid,node,session,auth=auth)
            if record is None:
                return api_fail(message="Terminal audit target unavailable",http_status=403)
            payload={"mode":"session","user_id":uid,"node_uuid":str(record.node_id),
                "session_uuid":record.session_id,"record_owner":record.user_id,"offset":offset}
            session_id=record.session_id
        else:
            return api_fail(message="Invalid terminal audit mode",http_status=400)
        ticket=issue_ws_ticket({**payload,"auth":auth},purpose=PURPOSE,path=PATH,session_id=session_id)
        response=api_success(data={"url":f"{PATH}?ws_ticket={ticket}"})
        response["Cache-Control"]="private, no-store"
        return response


def _tree_event(frame,nodes):
    # Only the host's fixed lifecycle metadata reaches this stream.
    if not frame.startswith(f"event: {LIFECYCLE_EVENT}\n"):return None
    try:
        payload=json.loads(next(line[6:] for line in frame.splitlines() if line.startswith("data: ")))
        node_uuid=payload.get("node_uuid")
    except (ValueError,StopIteration,AttributeError):return None
    return node_uuid if node_uuid in nodes else None


def _tree_sync(uid,nodes,auth):
    deadline=time.monotonic()+STREAM_SECONDS
    checked=0.0;last_sync=time.monotonic()
    ensure_sse_bridge_listener()
    with closing(_event_iterator(tuple(node_channel(n) for n in nodes),20,poll_seconds=1)) as source:
        next(source)  # subscribe before the client loads its current tree
        yield _format_sse_event("ready",{})
        for frame in source:
            now=time.monotonic()
            if now>=deadline:return
            changed=_tree_event(frame,nodes)
            if changed or now-checked>=CHECK_SECONDS:
                current=_visible_nodes(uid,auth);checked=now
                if current is None:
                    yield _format_sse_event("revoked",{});return
                if current!=nodes:
                    yield _format_sse_event("scope_changed",{});return
            if changed:
                yield _format_sse_event("changed",{"node_uuid":changed})
            elif now-last_sync>=30:
                last_sync=now
                yield _format_sse_event("sync",{})
            elif frame.startswith(":"):
                yield ": keep-alive\n\n"


async def _tree_async(uid,nodes,auth):
    deadline=time.monotonic()+STREAM_SECONDS
    checked=0.0;last_sync=time.monotonic()
    ensure_sse_bridge_listener()
    async with aclosing(_async_event_iterator(tuple(node_channel(n) for n in nodes),20,poll_seconds=1)) as source:
        await anext(source)  # subscribe before the client loads its current tree
        yield _format_sse_event("ready",{})
        async for frame in source:
            now=time.monotonic()
            if now>=deadline:return
            changed=_tree_event(frame,nodes)
            if changed or now-checked>=CHECK_SECONDS:
                current=await database_sync_to_async(_visible_nodes)(uid,auth);checked=now
                if current is None:
                    yield _format_sse_event("revoked",{});return
                if current!=nodes:
                    yield _format_sse_event("scope_changed",{});return
            if changed:
                yield _format_sse_event("changed",{"node_uuid":changed})
            elif now-last_sync>=30:
                last_sync=now
                yield _format_sse_event("sync",{})
            elif frame.startswith(":"):
                yield ": keep-alive\n\n"


def _tail_tick(uid,node,session,owner,offset,auth=None):
    record=_session(uid,node,session,owner,auth)
    if record is None:return "revoked",{}
    status=session_status(record)
    try:chunk=read_cast_chunk(node,session,offset)
    except ValueError:return "reset",{}
    except OSError:return "unavailable",{}
    if chunk is None:
        return ("closed",{"offset":offset}) if status=="closed" else ("keep-alive",{})
    if chunk["lines"]:
        # Check again after I/O before returning protected bytes.
        if _session(uid,node,session,owner,auth) is None:return "revoked",{}
        return "cast",{"offset":chunk["offset"],"next_offset":chunk["next_offset"],"lines":chunk["lines"],"status":status}
    if status=="closed":
        if not chunk["eof"]:
            return "unavailable",{}  # never silently skip an incomplete final line
        return "closed",{"offset":offset}
    return "keep-alive",{}


def _tail_sync(uid,node,session,owner,offset,auth):
    deadline=time.monotonic()+STREAM_SECONDS
    yield _format_sse_event("ready",{"offset":offset})
    while time.monotonic()<deadline:
        event,data=_tail_tick(uid,node,session,owner,offset,auth)
        if event=="cast":offset=data["next_offset"]
        yield _format_sse_event(event,data)
        if event in ("revoked","reset","unavailable","closed"):return
        if event=="keep-alive":time.sleep(TAIL_POLL_SECONDS)


async def _tail_async(uid,node,session,owner,offset,auth):
    deadline=time.monotonic()+STREAM_SECONDS
    yield _format_sse_event("ready",{"offset":offset})
    while time.monotonic()<deadline:
        event,data=await database_sync_to_async(_tail_tick)(uid,node,session,owner,offset,auth)
        if event=="cast":offset=data["next_offset"]
        yield _format_sse_event(event,data)
        if event in ("revoked","reset","unavailable","closed"):return
        if event=="keep-alive":await asyncio.sleep(TAIL_POLL_SECONDS)


class TerminalAuditLiveSSEView(View):
    def get(self,request):
        ticket=consume_ws_ticket(request.GET.get("ws_ticket",""),expected_path=PATH,expected_purpose=PURPOSE)
        if not ticket:return HttpResponseForbidden("invalid terminal audit ticket")
        uid=ticket.get("user_id")
        auth=ticket.get("auth")
        if not _valid_auth(uid,auth):return HttpResponseForbidden("terminal audit unavailable")
        is_async=hasattr(request,"scope")
        if ticket.get("mode")=="tree" and ticket.get("session_id")=="tree":
            nodes=_visible_nodes(uid,auth)
            if nodes is None:return HttpResponseForbidden("terminal audit unavailable")
            iterator=_tree_async(uid,nodes,auth) if is_async else _tree_sync(uid,nodes,auth)
        elif ticket.get("mode")=="session" and ticket.get("session_id")==ticket.get("session_uuid"):
            node,session,owner,offset=(ticket.get(k) for k in ("node_uuid","session_uuid","record_owner","offset"))
            if (type(node) is not str or not UUID_RE.fullmatch(node)
                    or type(session) is not str or not UUID_RE.fullmatch(session)
                    or type(owner) is not int or type(offset) is not int or not 0<=offset<=2**53-1
                    or _session(uid,node,session,owner,auth) is None):
                return HttpResponseForbidden("terminal audit unavailable")
            iterator=_tail_async(uid,node,session,owner,offset,auth) if is_async else _tail_sync(uid,node,session,owner,offset,auth)
        else:
            return HttpResponseForbidden("invalid terminal audit ticket")
        response=StreamingHttpResponse(iterator,content_type="text/event-stream")
        response["Cache-Control"]="private, no-store"
        response["X-Accel-Buffering"]="no"
        return response
