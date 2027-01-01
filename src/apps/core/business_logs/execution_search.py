"""Host-owned, bounded incremental searches over authorized execution output."""
from __future__ import annotations

from .execution_binding import BINDING as B, OWNER, RUNNERS
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from hashlib import sha256
import json
import re
import time
from uuid import uuid4

from django.core import signing
from django.core.cache import cache
from django.utils import timezone

from .contracts import LogQueryFilter, SearchHit
from .deletion import current_deletion_revision
from .routing import get_routing_snapshot
from .service import BusinessLogService
from .text_search import _CONTROLS, _StreamAssembler, _VisibleLine, stream_event_end
from .execution_view import authorize_execution_output, _coverage, execution_bounds

_CREATE = B.create
_EVENTS = B.events
_CANCEL = B.cancel
_PERMISSION = B.permission
_TTL = 600
_GRACE = 30.0
_LEASE = 15.0
_MAX_ACTIVE = 8
_MAX_BYTES = 64 * 1024 * 1024
_MAX_LINE = 1024 * 1024
_MAX_MATCHES = 4096
_MAX_EVENTS = 2048
_SCAN_SECONDS = 45
_SALT = B.salt

_EXECUTION_LOG_ROUTES = {
    ("GET", B.path): B.history,
    ("GET", B.path + "/export"): B.export,
    ("GET", B.path + "/context"): B.context,
    ("POST", B.path + "/searches"): _CREATE,
    ("GET", B.path + "/searches/<str:search_id>/events"): _EVENTS,
    ("DELETE", B.path + "/searches/<str:search_id>"): _CANCEL,
}


def trusted_execution_log_route_name(routes, handler, request, route_kwargs):
    """Bind host capability names to the registered authenticated route, not SDK wrapper names."""
    from src.apps.plugin.api.plugin_api import _match_plugin_route
    prefix = f"/api/plugins/{OWNER}/"
    path = getattr(request, "path_info", "")
    if not isinstance(path, str) or not path.startswith(prefix):
        return None
    actual_path = path[len(prefix):].strip("/")
    method = str(getattr(request, "method", "")).upper()
    for route in routes:
        name = _EXECUTION_LOG_ROUTES.get((method, route.get("path")))
        if (name is None or route.get("handler") is not handler or method not in route.get("methods", ())
                or route.get("authentication") != "user" or route.get("required_permission") != _PERMISSION
                or route.get("resource_scope")):
            continue
        matched = _match_plugin_route(route["path"], actual_path)
        if matched is not None and {k: str(v) for k, v in matched.items()} == {k: str(v) for k, v in route_kwargs.items()}:
            return name
    return None


class SearchError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status, self.code = status, code


@dataclass(frozen=True, slots=True)
class SearchStreamRequest:
    """Opaque host result; only the matching authenticated route may materialize it."""
    search_id: str
    job_id: str
    last_event_id: int


def _key(suffix):
    from src.util.cache_keys import CACHE_PREFIX_BUSINESS_LOGS_SEARCH
    return CACHE_PREFIX_BUSINESS_LOGS_SEARCH + OWNER + ":v1:" + suffix


def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def _lock(suffix):
    from src.util.redis_client import get_redis_client
    return get_redis_client(write=True).lock(_key("lock:" + suffix), timeout=10, blocking_timeout=1)


def _params(execution_id="", stream=None, keyword="", direction="newer", limit=100):
    if not isinstance(execution_id, str) or len(execution_id) > 160:
        raise SearchError(400, "INVALID_EXECUTION")
    if stream not in (None, "stdout", "stderr"):
        raise SearchError(400, "INVALID_STREAM")
    if not isinstance(keyword, str) or not 1 <= len(keyword) <= 256:
        raise SearchError(400, "INVALID_KEYWORD")
    try:
        keyword.encode("utf-8")
    except UnicodeError:
        raise SearchError(400, "INVALID_KEYWORD") from None
    if direction != "newer" or type(limit) is not int or not 1 <= limit <= 1000:
        raise SearchError(400, "INVALID_SEARCH_OPTIONS")
    return dict(execution_id=execution_id, stream=stream, keyword=keyword, direction=direction, limit=limit)


def _permission_version(uid):
    from src.apps.auth.service import current_user_permission_version
    return current_user_permission_version(uid)


def _snapshot(scope, job_id, params, as_of, epoch, watermarks=None):
    handles = list(scope.allowed_execution_ids or ())
    if watermarks is None:
        watermarks, _ = execution_bounds(scope, job_id, handles)
    if set(handles) != set(watermarks) or any(type(v) is not int or v < 0 for v in watermarks.values()):
        raise SearchError(409, "SEARCH_VERSION_INVALID")
    return dict(
        actor=str(scope.actor_ref), project=scope.scope_id, job=str(job_id),
        query=_digest(params), epoch=int(epoch), as_of=as_of.isoformat(),
        deletion=current_deletion_revision(scope.owner, scope.scope_id),
        permission=_permission_version(int(scope.actor_ref)),
        handles=handles, watermarks=watermarks,
    )


def create_resume_token(scope, *, job_id, execution_id="", stream=None, keyword,
                        direction="newer", limit=100, as_of, epoch, watermarks=None):
    """Bind a restart at the first full line to a fixed protected-output snapshot."""
    params = _params(execution_id, stream, keyword, direction, limit)
    return signing.dumps(_snapshot(scope, job_id, params, as_of, epoch, watermarks), salt=_SALT)


def _read_resume(token, scope, jid, params, epoch):
    if not isinstance(token, str) or len(token) > 16384:
        raise SearchError(409, "SEARCH_RESUME_INVALID")
    try:
        saved = signing.loads(token, salt=_SALT, max_age=_TTL)
        as_of = datetime.fromisoformat(saved["as_of"])
        current = _snapshot(scope, jid, params, as_of, epoch)
        fixed = saved["watermarks"]
        if (any(type(n) is not int or n < 0 or n > current["watermarks"].get(h, -1) for h, n in fixed.items()) or
                set(fixed) != set(current["watermarks"]) or {**current, "watermarks": fixed} != saved or as_of > timezone.now()):
            raise ValueError
    except (signing.BadSignature, TypeError, ValueError, KeyError):
        raise SearchError(409, "SEARCH_RESUME_INVALID") from None
    return saved


def _state(search_id):
    if not isinstance(search_id, str) or not re.fullmatch(r"[0-9a-f]{32}", search_id):
        raise SearchError(410, "SEARCH_EXPIRED")
    value = cache.get(_key("state:" + search_id))
    if not isinstance(value, dict):
        raise SearchError(410, "SEARCH_EXPIRED")
    return value


def _save(state):
    cache.set(_key("state:" + state["id"]), state, timeout=_TTL)


def _terminal(state):
    return state["state"] in ("completed", "failed", "cancelled")


def _terminal_payload(state, outcome, error_code=None):
    payload = dict(search_id=state["id"], state=outcome, scanned_bytes=str(state["scanned"]),
                   matched=str(state["matched"]), total_bytes=None, items=[], coverage="partial",
                   history_status=state["history_status"], next_cursor=None)
    if error_code:
        payload["error_code"] = error_code
    return payload


def _finish_state(state, outcome, error_code=None):
    if _terminal(state):
        return
    state["state"], state["coverage"] = outcome, "partial"
    payload = _terminal_payload(state, outcome, error_code)
    state["terminal_payload"] = payload
    state["frames"].append(_frame_digest("done", payload))
    _save(state)


def _expire_idle(state):
    if not _terminal(state) and state["lease_until"] < time.time() and state["idle_until"] < time.time():
        _finish_state(state, "cancelled")


def _public(state):
    return dict(search_id=state["id"], state=state["state"], backend_epoch=str(state["snapshot"]["epoch"]),
                as_of=state["snapshot"]["as_of"])


def _auth(owner, jid, route, execution_id=""):
    return authorize_execution_output(owner, job_id=jid, execution_id=execution_id, allowed_routes=(route,))


def _check_permission(uid):
    from src.apps.core.authz.service import default_authorization_service
    from src.apps.user_manager.models import User
    user = User.objects.filter(pk=uid).first()
    if user is None or user.disable or not default_authorization_service.check_user_permission(user, _PERMISSION):
        raise PermissionError("execution search unavailable")


def _check_state(state, owner, job_id, route):
    jid, uid, scope, handles, _ = _auth(owner, job_id, route, state["params"]["execution_id"])
    saved = state["snapshot"]
    if str(jid) != saved["job"] or str(uid) != saved["actor"] or scope.scope_id != saved["project"]:
        raise PermissionError("execution search unavailable")
    _check_permission(uid)
    if (_permission_version(uid) != saved["permission"] or
            get_routing_snapshot().epoch != saved["epoch"] or
            current_deletion_revision(owner, scope.scope_id) != saved["deletion"] or
            not set(saved["handles"]).issubset(handles)):
        raise SearchError(409, "SEARCH_VERSION_INVALID")
    current, _ = execution_bounds(scope, jid, saved["handles"])
    if any(current.get(h, -1) < n for h, n in saved["watermarks"].items()):
        raise SearchError(409, "SEARCH_VERSION_INVALID")
    return replace(scope, allowed_execution_ids=tuple(saved["handles"]))


def _create(owner, job_id, idempotency_key, body):
    allowed = {"execution_id", "stream", "keyword", "direction", "limit", "resume_token"}
    if not isinstance(body, dict) or set(body) - allowed:
        raise SearchError(400, "INVALID_SEARCH_OPTIONS")
    params = _params(**{k: v for k, v in body.items() if k != "resume_token"})
    jid, uid, scope, handles, truncated = _auth(owner, job_id, _CREATE, params["execution_id"])
    _check_permission(uid)
    if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
        raise SearchError(400, "IDEMPOTENCY_KEY_REQUIRED")
    epoch = get_routing_snapshot().epoch
    token = body.get("resume_token")
    request_hash = _digest([params, token])
    idem = _key("idem:" + _digest([str(uid), str(jid), idempotency_key]))

    def reuse(old):
        state = _state(old)
        if state["request_hash"] != request_hash:
            raise SearchError(409, "IDEMPOTENCY_CONFLICT")
        _check_state(state, owner, job_id, _CREATE)
        if not _terminal(state) and max(state["lease_until"], state["idle_until"]) < time.time():
            with _lock("state:" + state["id"]):
                state = _state(state["id"])
                _expire_idle(state)
        return _public(state)

    old = cache.get(idem)
    if old:
        return reuse(old)
    as_of = timezone.now()
    watermarks, gaps = execution_bounds(scope, jid, handles)
    snapshot = _read_resume(token, scope, jid, params, epoch) if token is not None else _snapshot(scope, jid, params, as_of, epoch, watermarks)
    history = "incomplete" if gaps else _coverage(jid, epoch)
    with _lock("admission"):
        old = cache.get(idem)
        if old:
            # The first caller committed a state while this request prepared.
            return reuse(old)
        active = []
        for search_id in cache.get(_key("active"), []):
            try:
                current = _state(search_id)
            except SearchError:
                continue
            if not _terminal(current) and max(current["idle_until"], current["lease_until"]) >= time.time():
                active.append(search_id)
                if current["snapshot"]["actor"] == str(uid):
                    raise SearchError(429, "SEARCH_BUSY")
        if len(active) >= _MAX_ACTIVE:
            raise SearchError(429, "SEARCH_BUSY")
        minute = str(int(time.time()) // 60)
        rate_keys = [(_key("rate:user:" + str(uid) + ":" + minute), 30),
                     (_key("rate:all:" + minute), 300)]
        for key, maximum in rate_keys:
            if int(cache.get(key, 0)) >= maximum:
                raise SearchError(429, "SEARCH_BUSY")
        for key, _ in rate_keys:
            cache.add(key, 0, timeout=120)
            cache.incr(key)
        search_id = uuid4().hex
        state = dict(id=search_id, request_hash=request_hash, params=params,
                     snapshot=snapshot, history_status=history,
                     truncated=truncated, state="queued", frames=[], scanned=0, matched=0,
                     coverage="partial", lease="", lease_until=0.0, idle_until=time.time()+_GRACE)
        _save(state)
        cache.set(idem, search_id, timeout=_TTL)
        cache.set(_key("active"), active+[search_id], timeout=_TTL)
    return _public(state)


def _last_id(value):
    if value in (None, ""):
        return 0
    if isinstance(value, str) and len(value) <= 10 and value.isdecimal():
        return int(value)
    raise SearchError(400, "INVALID_EVENT_ID")


def _cancel(owner, job_id, search_id):
    # Authorize before any state transition, including repeated cancellation.
    _auth(owner, job_id, _CANCEL)
    _check_state(_state(search_id), owner, job_id, _CANCEL)
    with _lock("state:" + search_id):
        state = _state(search_id)
        _expire_idle(state)
        _finish_state(state, "cancelled")
        return dict(search_id=search_id, state=state["state"], matched=str(state["matched"]))


def dispatch(owner, *, action, job_id, **kwargs):
    """Trusted SDK bridge; errors carry stable codes, never request/body text."""
    try:
        if action == "create":
            return dict(http_status=202, data=_create(owner, job_id, kwargs.get("idempotency_key"), kwargs.get("body")))
        if action == "cancel":
            return dict(http_status=200, data=_cancel(owner, job_id, kwargs.get("search_id")))
        if action == "events":
            _auth(owner, job_id, _EVENTS)
            state = _state(kwargs.get("search_id"))
            _check_state(state, owner, job_id, _EVENTS)
            last = _last_id(kwargs.get("last_event_id"))
            if last > len(state["frames"]):
                raise SearchError(409, "EVENT_ID_INVALID")
            return SearchStreamRequest(state["id"], str(job_id), last)
        raise SearchError(400, "INVALID_SEARCH_ACTION")
    except SearchError as exc:
        return dict(http_status=exc.status, code=exc.code)
    except PermissionError:
        return dict(http_status=403, code="SEARCH_FORBIDDEN")
    except Exception:
        return dict(http_status=503, code="SEARCH_UNAVAILABLE")


def _line_hits(line, keyword):
    raw = line.raw_bytes
    needle = keyword.encode("utf-8")
    if needle not in raw and not _CONTROLS.search(raw) and b"\b" not in raw and b"\xef\xbf\xbd" not in needle:
        return
    visible = _VisibleLine(raw)
    start = 0
    while True:
        pos = visible.text.find(keyword, start)
        if pos < 0:
            return
        end = pos + len(keyword)
        a, b = visible.raw_range(pos, end)
        sample, u, v, segment, continued = visible.display_window(pos, end)
        yield asdict(SearchHit(
            execution_id=line.execution_id, stream=line.stream, seq_start=str(line.seq_start),
            seq_end=str(line.seq_end), line_start=str(line.line_start), match_start=str(line.line_start+a),
            match_end=str(line.line_start+b), text=sample, refresh_index=line.refresh_index,
            display_ranges=((u, v),), segment_start=str(line.line_start+segment), continued=continued))
        start = end


def _scan(state, scope, authorize):
    """Produce bounded frames using one protected page at a time; never persist bodies."""
    params, snap = state["params"], state["snapshot"]
    scanned = matched = 0
    coverage = "partial" if state["truncated"] or state["history_status"] != "full" else "complete"
    begun = time.monotonic()
    done = False
    def frame(event, items=(), terminal=False, error_code=None):
        out = dict(search_id=state["id"], state="completed" if terminal else "running",
                   scanned_bytes=str(scanned), matched=str(matched), total_bytes=str(scanned) if terminal and coverage=="complete" else None,
                   items=list(items))
        if terminal:
            out.update(coverage=coverage, history_status=state["history_status"], next_cursor=None)
        if error_code:
            out.update(state="failed", error_code=error_code, coverage="partial", total_bytes=None)
        return event, out
    service = BusinessLogService()
    for handle in snap["handles"]:
        for stream in ((params["stream"],) if params["stream"] else ("stdout", "stderr")):
            assembler = _StreamAssembler(handle, stream)
            previous = None
            filt = LogQueryFilter(kinds=("output",), resource_type=B.resource, resource_id=snap["job"],
                                  execution_id=handle, stream=stream, direction="newer", seq_to=snap["watermarks"][handle],
                                  accepted_before=datetime.fromisoformat(snap["as_of"]),
                                  time_to=datetime.fromisoformat(snap["as_of"]))
            def lines():
                nonlocal scanned, coverage, done, previous
                pages = iter(service._pages(scope, filt, size=8))
                while True:
                    authorize()
                    try:
                        page = next(pages)
                    except StopIteration:
                        break
                    authorize()
                    if page.coverage != "complete":
                        coverage = "partial"
                    for event in page.items:
                        if scanned + event.byte_len > _MAX_BYTES or time.monotonic()-begun > _SCAN_SECONDS:
                            coverage, done = "partial", True
                            return
                        if previous is not None and previous != event.stored_offset:
                            coverage = "partial"
                            yield from assembler.reset_for_gap(event.stored_offset)
                        if event.stored_offset is not None:
                            previous = stream_event_end(event)
                        if event.record_type == "gap":
                            coverage = "partial"
                            yield from assembler.reset_for_gap(previous)
                            scanned += event.byte_len
                            continue
                        if event.record_type == "end":
                            yield from assembler.finish()
                        else:
                            for off in range(0, event.byte_len, 8192):
                                authorize(light=True)
                                if time.monotonic()-begun > _SCAN_SECONDS:
                                    coverage, done = "partial", True
                                    return
                                chunk = event.body[off:off+8192]
                                scanned += len(chunk)
                                part = replace(event, body=chunk, digest="", stored_offset=(event.stored_offset or 0)+off)
                                for line in assembler.feed(part):
                                    if len(line.raw_bytes) > _MAX_LINE:
                                        coverage, done = "partial", True
                                        return
                                    yield line
                                if len(assembler._buf) > _MAX_LINE:
                                    coverage, done = "partial", True
                                    return
                    yield None  # honest progress even when no match
                yield from assembler.finish()
            pending = []
            for line in lines():
                if line is None:
                    if pending:
                        yield frame("matches", pending)
                        pending = []
                    yield frame("progress")
                    continue
                for hit in _line_hits(line, params["keyword"]):
                    matched += 1
                    pending.append(hit)
                    if matched == 1 or len(pending) >= min(32, params["limit"]):
                        yield frame("matches", pending)
                        pending = []
                    if matched >= _MAX_MATCHES:
                        coverage, done = "partial", True
                        break
                if done:
                    break
            if pending:
                yield frame("matches", pending)
            if done:
                yield frame("done", terminal=True)
                return
    yield frame("done", terminal=True)


def _frame_digest(event, payload):
    return _digest([event, {**payload, "items": [
        {k: v for k, v in hit.items() if k not in ("text", "display_ranges")}
        for hit in payload["items"]]}])


def _encode(event_id, event, payload):
    return ("id: %d\nevent: %s\ndata: %s\n\n" % (
        event_id, event, json.dumps(payload, ensure_ascii=False, separators=(",", ":")))).encode()


def _stream_slot(lease, actor, *, renew=False, release=False):
    """Bound active scans including replayed completed searches across all host processes."""
    key = _key("stream_slots")
    with _lock("stream-admission"):
        now = time.time()
        entries = [(token, uid, expires) for token, uid, expires in cache.get(key, ()) if expires > now]
        found = any(token == lease and uid == actor for token, uid, _ in entries)
        entries = [(token, uid, expires) for token, uid, expires in entries if token != lease]
        if not release:
            if renew and not found:
                raise SearchError(409, "SEARCH_STREAM_EXPIRED")
            if not found and (len(entries) >= _MAX_ACTIVE or any(uid == actor for _, uid, _ in entries)):
                raise SearchError(429, "SEARCH_BUSY")
            entries.append((lease, actor, now + _LEASE))
        cache.set(key, entries, timeout=_TTL)


def _stream(owner, job_id, search_id, last, invocation, ensure_session=lambda: None):
    from src.apps.plugin.core.invocation import InvocationContextManager
    lease = uuid4().hex
    actor = str(invocation.actor_user_id)
    slot = False
    replay_terminal = False
    def authorize(*, light=False):
        session = _state(search_id)
        if (session["lease"] != lease or (session["state"] == "cancelled" and not replay_terminal)
                or session["lease_until"] < time.time()):
            raise SearchError(409, "SEARCH_STOPPED")
        if light:
            return None
        ensure_session()
        with InvocationContextManager(invocation):
            scope = _check_state(session, owner, job_id, _EVENTS)
        return scope
    try:
        # Replays consume the same bounded global/user scan budget as new searches.
        _stream_slot(lease, actor)
        slot = True
        with _lock("state:" + search_id):
            state = _state(search_id)
            _expire_idle(state)
            if state["lease_until"] > time.time():
                raise SearchError(409, "SEARCH_ALREADY_STREAMING")
            state["lease"] = lease
            state["lease_until"] = time.time()+_LEASE
            state["idle_until"] = time.time()+_GRACE
            if state["state"] == "queued":
                state["state"] = "running"
            _save(state)
        if _terminal(state) and last >= len(state["frames"]):
            return
        replay_terminal = state["state"] in ("cancelled", "failed")
        terminal_at = len(state["frames"]) if replay_terminal else 0
        if replay_terminal and last >= terminal_at - 1:
            ensure_session()
            with InvocationContextManager(invocation):
                _check_state(state, owner, job_id, _EVENTS)
            yield _encode(terminal_at, "done", state["terminal_payload"])
            return
        scope = authorize()
        # Frame numbers are deterministic on the fixed snapshot. Re-read bodies instead of caching them.
        for event_id, (event, payload) in enumerate(_scan(state, scope, authorize), start=1):
            authorize()
            _stream_slot(lease, actor, renew=True)
            if replay_terminal and event_id == terminal_at:
                event, payload = "done", state["terminal_payload"]
            if event_id >= _MAX_EVENTS and event != "done":
                event = "done"
                payload.update(state="failed", coverage="partial", error_code="SEARCH_EVENT_LIMIT", total_bytes=None, items=[])
            digest = _frame_digest(event, payload)
            with _lock("state:" + search_id):
                current = _state(search_id)
                if current["lease"] != lease or (current["state"] == "cancelled" and not replay_terminal):
                    raise SearchError(409, "SEARCH_STOPPED")
                frames = current["frames"]
                if event_id <= len(frames):
                    if frames[event_id-1] != digest:
                        raise SearchError(409, "SEARCH_VERSION_INVALID")
                else:
                    if _terminal(current):
                        raise SearchError(409, "SEARCH_VERSION_INVALID")
                    frames.append(digest)
                    current["scanned"], current["matched"] = int(payload["scanned_bytes"]), int(payload["matched"])
                    if event == "done":
                        current["state"], current["coverage"] = payload["state"], payload["coverage"]
                        current["terminal_payload"] = payload
                current["lease_until"] = time.time()+_LEASE
                current["idle_until"] = time.time()+_GRACE
                _save(current)
            if event_id > last:
                yield _encode(event_id, event, payload)
            if event == "done":
                return
    except PermissionError:
        # Revoked actor: never send additional protected content (including counts).
        return
    except Exception as exc:
        if not slot:
            # Admission failure must not mutate another subscriber's search.
            try:
                ensure_session()
                with InvocationContextManager(invocation):
                    current = _state(search_id)
                    _check_state(current, owner, job_id, _EVENTS)
                yield _encode(last+1, "done", _terminal_payload(current, "failed",
                    exc.code if isinstance(exc, SearchError) else "SEARCH_UNAVAILABLE"))
            except Exception:
                pass
            return
        try:
            ensure_session()
            with InvocationContextManager(invocation):
                current = _state(search_id)
                _check_state(current, owner, job_id, _EVENTS)
            with _lock("state:" + search_id):
                current = _state(search_id)
                if current["lease"] != lease:
                    return
                _finish_state(current, "failed", exc.code if isinstance(exc, SearchError) else "SEARCH_UNAVAILABLE")
                invalid_replay = current["state"] == "completed"
                payload = (_terminal_payload(current, "failed", "SEARCH_VERSION_INVALID") if invalid_replay
                           else current.get("terminal_payload") or _terminal_payload(current, current["state"]))
                terminal_id = len(current["frames"]) + int(invalid_replay)
            if terminal_id > last:
                yield _encode(terminal_id, "done", payload)
        except Exception:
            return
    finally:
        if slot:
            try:
                _stream_slot(lease, actor, release=True)
            except Exception:
                pass
        try:
            with _lock("state:" + search_id):
                state = _state(search_id)
                if state["lease"] == lease:
                    state["lease"], state["lease_until"] = "", 0
                    state["idle_until"] = time.time()+_GRACE
                    _save(state)
        except Exception:
            pass


def materialize_search_stream(result, *, registry, owner, invocation, request, route_kwargs):
    """Build the host SSE response only for the exact authorized search route."""
    from django.http import StreamingHttpResponse, JsonResponse
    from django.core.handlers.asgi import ASGIRequest
    from django.db import connections
    from asgiref.sync import sync_to_async
    from src.apps.plugin.core.invocation import InvocationContextManager
    if (type(result) is not SearchStreamRequest or owner != OWNER
            or invocation.callable_name != _EVENTS or str(route_kwargs.get("job_id")) != result.job_id
            or str(route_kwargs.get("search_id")) != result.search_id
            or _last_id(request.headers.get("Last-Event-ID")) != result.last_event_id):
        raise PermissionError("invalid host execution search stream")
    try:
        with InvocationContextManager(invocation):
            state = _state(result.search_id)
            _check_state(state, owner, result.job_id, _EVENTS)
        if state["lease_until"] > time.time():
            raise SearchError(409, "SEARCH_ALREADY_STREAMING")
    except SearchError as exc:
        return JsonResponse({"status":0,"code":exc.code,"message":exc.code},status=exc.status)
    actual_request = getattr(request, "_request", request)
    payload = getattr(actual_request, "jwt_payload", None)
    runtime = registry.get_context(owner) if registry is not None else None

    def ensure_session():
        # Read-only confirmation; unlike normal middleware session validation this
        # does not touch last_seen for each streaming frame.
        if registry is None:  # direct isolated host tests
            return
        from src.apps.auth.models import UserLoginDevice
        from src.apps.plugin.models import Plugin
        from src.util.jwtUtils import TokenPayload
        from src.util.cache_keys import CACHE_PREFIX_JWT_BLACKLIST
        if (type(payload) is not TokenPayload or payload.is_node or payload.token_type != "access"
                or payload.user_id != invocation.actor_user_id or payload.exp <= time.time()
                or cache.get(f"{CACHE_PREFIX_JWT_BLACKLIST}{payload.jti}")
                or runtime is None or registry.get_context(owner) is not runtime
                or not Plugin.objects.filter(name=owner,status="enabled").exists()):
            raise PermissionError("search session unavailable")
        if payload.session_id and not UserLoginDevice.objects.filter(
                session_id=payload.session_id,user_id=payload.user_id,revoked_at__isnull=True,
                access_jti=payload.jti).exists():
            raise PermissionError("search session unavailable")

    source = _stream(owner, result.job_id, result.search_id, result.last_event_id, invocation, ensure_session)
    def next_frame():
        try:
            return next(source, None)
        finally:
            connections.close_all()
    def close():
        try:
            source.close()
        finally:
            connections.close_all()
    if isinstance(actual_request, ASGIRequest):
        async def body():
            try:
                while True:
                    chunk = await sync_to_async(next_frame, thread_sensitive=True)()
                    if chunk is None:
                        return
                    yield chunk
            finally:
                await sync_to_async(close, thread_sensitive=True)()
    else:
        def body():
            try:
                while True:
                    chunk = next_frame()
                    if chunk is None:
                        return
                    yield chunk
            finally:
                close()
    response = StreamingHttpResponse(body(), content_type="text/event-stream")
    response["Cache-Control"] = "no-store"
    response["X-Accel-Buffering"] = "no"
    response["X-Content-Type-Options"] = "nosniff"
    return response
