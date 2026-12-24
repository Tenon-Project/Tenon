"""Host-owned bounded file iterator; every plugin next/close runs in authenticated sandbox."""
from __future__ import annotations
import re
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from django.http import StreamingHttpResponse
from django.core.handlers.asgi import ASGIRequest
from asgiref.sync import sync_to_async,async_to_sync
from src.apps.plugin.core.invocation import InvocationContextManager
from src.util.download_ticket_paths import registered_download_stream_route

MAX_CHUNK=524288
MAX_TOTAL=1024**3

_ROUTE_REQUEST=ContextVar('declared_download_stream_route_request',default=None)

@contextmanager
def bind_download_ticket_request(request):
    token=_ROUTE_REQUEST.set(request)
    try:yield
    finally:_ROUTE_REQUEST.reset(token)


def issue_bound_download_ticket(request,path):
    from src.apps.plugin.core.invocation import get_current_invocation
    from src.apps.plugin.api.plugin_api import _user_has_permission
    from src.util.requestUtils import get_user_id_from_request
    from src.util.ticketUtils import issue_guarded_stream_download_ticket,DOWNLOAD_TICKET_TTL
    from urllib.parse import quote
    inv=get_current_invocation()
    route=registered_download_stream_route(path)
    payload=getattr(request,'jwt_payload',None)
    actor=get_user_id_from_request(request)
    if (request is not _ROUTE_REQUEST.get() or inv is None or inv.capability!='plugin.route' or inv.caller_plugin_id!='system'
            or inv.actor_user_id!=actor or not actor or getattr(request,'method','')!='POST'
            or payload is None or payload.token_type!='access' or payload.is_node or payload.user_id!=actor
            or route is None or route[0]!=inv.target_plugin_id or route[1].get('resource_scope')
            or not _user_has_permission(request,route[1]['required_permission'])):
        raise PermissionError('bound download ticket requires the original authenticated plugin route')
    token=issue_guarded_stream_download_ticket(user_id=actor,username=payload.username,path=path)
    return {'download_url':path+'?download_ticket='+quote(token,safe=''),'expires_seconds':DOWNLOAD_TICKET_TTL}



def supervise_download_stream(registry,owner,plugin_context,invocation,handler,request,result):
    lock=threading.RLock();closed=False;sent=0
    source_state_lock=threading.Lock();source_busy=False;close_requested=False;source_closed=False
    def run(callback,*,closing=False):
        with InvocationContextManager(invocation):
            try:
                return registry._invoke_plugin_callable_sync(owner,callback)
            except Exception:
                if not closing: return ('error',None)
                # Disabled/unloaded plugin: still close its iterator under a
                # conservative sandbox, never execute a finalizer unsupervised.
                from src.apps.plugin.core.sandbox import PluginSandbox
                import inspect
                try:
                    sandbox=PluginSandbox()
                    args={'permissions':[], 'plugin_dir':plugin_context.plugin_dir, 'sandbox_disabled':False}
                    if inspect.iscoroutinefunction(callback):return async_to_sync(sandbox.execute_safe_async)(owner,callback,**args)
                    return sandbox.execute_safe(owner,callback,**args)
                except Exception:return None

    def dispose_unapproved():
        try:result.close()
        except BaseException:pass

    # Do not touch any attributes of a custom response subclass outside its
    # sandbox. Even an overridden __getattribute__/close can execute code.
    if type(result) is not StreamingHttpResponse:
        run(dispose_unapproved,closing=True)
        raise PermissionError('plugin file stream must use the SDK response contract')

    def snapshot():
        # Entire inspection executes in the plugin sandbox. The host receives
        # only a raw iterator reference, closers, and allowlisted primitive headers.
        try:
            if type(result._resource_closers) is not list or type(result.is_async) is not bool or type(result.status_code) is not int:
                return None
            headers={}
            for name in ('Content-Type','Content-Length','Content-Disposition','Content-Range','ETag','Accept-Ranges'):
                value=result.get(name)
                if value is not None:
                    if type(value) is not str or len(value)>2048 or any(ord(c)<32 or ord(c)==127 for c in value):return None
                    headers[name]=value
            values=(result._iterator,tuple(result._resource_closers),result.is_async,result.status_code,headers)
            result._resource_closers.clear()
            return values
        except BaseException:return None

    values=run(snapshot)
    if not isinstance(values,tuple) or len(values)!=5:
        run(dispose_unapproved,closing=True)
        raise PermissionError('invalid plugin file stream response')
    source,resource_closers,source_is_async,status,headers=values

    def close_sync_source():
        # Execute inside the authenticated guard. A plugin-defined __eq__,
        # close or finally is itself untrusted; no failure escapes with locals.
        try:
            closer=getattr(source,'close',None)
            if callable(closer) and not any(closer==old for old in resource_closers):
                try:closer()
                except BaseException:pass
        except BaseException:pass
        for closer in resource_closers:
            try:closer()
            except BaseException:pass

    async def close_async_source():
        try:
            closer=getattr(source,'aclose',None)
            if callable(closer):await closer()
        except BaseException:pass
        close_sync_source()

    def close():
        nonlocal closed,close_requested,source_closed
        with lock:
            if closed:return
            closed=True
            # Sandbox timeout can return while its actual executor thread is
            # still inside next(source). Closing a running generator would
            # raise and leave its finally to uncontrolled GC. Hand the close
            # to that same guarded callback; otherwise claim it ourselves.
            with source_state_lock:
                close_requested=True
                if source_busy or source_closed:return
                source_closed=True
            run(close_async_source if source_is_async else close_sync_source,closing=True)

    def refuse(message):
        close()
        raise PermissionError(message)

    route=registered_download_stream_route(getattr(request,'path_info',''))
    if source_is_async or getattr(plugin_context,'sandbox_disabled',False) or route is None or route[0]!=owner or route[1].get('handler') is not handler:
        refuse('plugin file stream requires an explicitly approved synchronous source')
    if (status not in (200,206) or headers.get('Content-Type')!='application/octet-stream'
            or not headers.get('Content-Disposition','').lower().startswith('attachment')
            or not headers.get('Content-Length','').isdigit() or not 0<=int(headers['Content-Length'])<=MAX_TOTAL):
        refuse('declared download stream exceeds host contract')
    expected=int(headers['Content-Length'])
    if status==206:
        bounds=re.fullmatch(r'bytes ([0-9]{1,10})-([0-9]{1,10})/([0-9]{1,10})',headers.get('Content-Range',''))
        if bounds is None or not request.headers.get('Range'):refuse('invalid declared partial download')
        start,end,total=map(int,bounds.groups())
        if not 0<=start<=end<total<=MAX_TOTAL or end-start+1!=expected:refuse('declared partial download exceeds host contract')
    def read_one():
        nonlocal source_busy,source_closed
        # Called inside the sandbox: private bytes never appear in a failed
        # plugin callback's exception or traceback; reject non-bytes here.
        with source_state_lock:
            if close_requested or source_closed:return ('error',None)
            source_busy=True
        try:
            body=next(source)
            if type(body) is not bytes or not 0<len(body)<=MAX_CHUNK or sent+len(body)>expected:
                return ('error',None)
            return ('data',body)
        except StopIteration:
            return ('end',None) if sent==expected else ('error',None)
        except BaseException:
            return ('error',None)
        finally:
            with source_state_lock:
                source_busy=False
                finish_close=close_requested and not source_closed
                if finish_close:source_closed=True
            if finish_close:
                # We are still inside the actual original sandbox executor,
                # even when its waiting HTTP thread has timed out/disconnected.
                close_sync_source()

    def step():
        nonlocal sent
        with lock:
            if closed:return ('error',None)
            value=run(read_one)
            if not isinstance(value,tuple) or len(value)!=2:return ('error',None)
            status,body=value
            if status=='end' and sent==expected:return ('end',None)
            if status!='data' or type(body) is not bytes or not 0<len(body)<=MAX_CHUNK or sent+len(body)>expected:
                return ('error',None)
            sent+=len(body)
            return ('data',body)

    def checked(value):
        status,body=value
        if status=='end':return None
        if status!='data':raise RuntimeError('declared download stream unavailable')
        return body

    actual_request=getattr(request,'_request',request)
    if isinstance(actual_request,ASGIRequest):
        async def async_body():
            try:
                while True:
                    body=checked(await sync_to_async(step,thread_sensitive=True)())
                    if body is None:return
                    yield body
            finally:
                await sync_to_async(close,thread_sensitive=True)()
        body_iterator=async_body()
    else:
        def sync_body():
            try:
                while True:
                    body=checked(step())
                    if body is None:return
                    yield body
            finally:close()
        body_iterator=sync_body()
    # Construct a fresh host-owned response. No plugin response object or
    # arbitrary header/close override reaches Django's WSGI/ASGI machinery.
    output=StreamingHttpResponse(body_iterator,content_type='application/octet-stream',status=status)
    for name,value in headers.items():output[name]=value
    for name,value in {'Content-Encoding':'identity','Cache-Control':'private, no-store, max-age=0','Referrer-Policy':'no-referrer',
                       'X-Content-Type-Options':'nosniff','Cross-Origin-Resource-Policy':'same-origin','X-Accel-Buffering':'no'}.items():
        output[name]=value
    # Django response close (including client disconnect before first chunk)
    # must own a supervised closer, not the original plugin iterator closure.
    output._resource_closers.append(close)
    return output
