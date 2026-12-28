"""宿主所有的有界文件迭代器；插件的每次 next/close 都在经过认证的沙箱中执行。"""
from __future__ import annotations
from src.plugin_sdk.optional_member import read_optional_member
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
    """在上下文变量中绑定当前下载票据对应的请求对象。

    Args:
        request: 当前请求对象。

    Yields:
        绑定生效期间无返回值。
    """
    token=_ROUTE_REQUEST.set(request)
    try:yield
    finally:_ROUTE_REQUEST.reset(token)


def issue_bound_download_ticket(request,path):
    """为已通过认证的插件路由签发受控流式下载票据。

    Args:
        request: 当前请求对象。
        path: 待下载对象的路径。

    Returns:
        含 download_url 与 expires_seconds 的字典。

    Raises:
        PermissionError: 请求未绑定原始认证插件路由或权限不足时抛出。
    """
    from src.apps.plugin.core.invocation import get_current_invocation
    from src.apps.plugin.api.plugin_api import _user_has_permission
    from src.util.requestUtils import get_user_id_from_request
    from src.util.ticketUtils import issue_guarded_stream_download_ticket,DOWNLOAD_TICKET_TTL
    from urllib.parse import quote
    inv=get_current_invocation()
    route=registered_download_stream_route(path)
    payload=read_optional_member(request, lambda member: member.jwt_payload, None)
    actor=get_user_id_from_request(request)
    if (request is not _ROUTE_REQUEST.get() or inv is None or inv.capability!='plugin.route' or inv.caller_plugin_id!='system'
            or inv.actor_user_id!=actor or not actor or read_optional_member(request, lambda member: member.method, '')!='POST'
            or payload is None or payload.token_type!='access' or payload.is_node or payload.user_id!=actor
            or route is None or route[0]!=inv.target_plugin_id or route[1].get('resource_scope')
            or not _user_has_permission(request,route[1]['required_permission'])):
        raise PermissionError('bound download ticket requires the original authenticated plugin route')
    token=issue_guarded_stream_download_ticket(user_id=actor,username=payload.username,path=path)
    return {'download_url':path+'?download_ticket='+quote(token,safe=''),'expires_seconds':DOWNLOAD_TICKET_TTL}



def supervise_download_stream(registry,owner,plugin_context,invocation,handler,request,result):
    """对插件文件流响应实施宿主侧监督：校验响应契约、在沙箱中驱动迭代器并受控关闭资源。

    Args:
        registry: 插件调用注册表。
        owner: 插件标识。
        plugin_context: 插件上下文。
        invocation: 当前调用上下文。
        handler: 插件路由处理函数。
        request: 当前请求对象。
        result: 插件返回的流式响应对象。

    Returns:
        宿主全新构造的 StreamingHttpResponse。

    Raises:
        PermissionError: 响应契约不合法或来源不受批准时抛出。
    """
    lock=threading.RLock();closed=False;sent=0
    source_state_lock=threading.Lock();source_busy=False;close_requested=False;source_closed=False
    def run(callback,*,closing=False):
        """在调用上下文中经注册表同步调用插件回调，失败时按需降级到保守沙箱。"""
        with InvocationContextManager(invocation):
            try:
                return registry._invoke_plugin_callable_sync(owner,callback)
            except Exception:
                if not closing: return ('error',None)
                # 插件已禁用或已卸载：仍须在保守沙箱下关闭其迭代器，绝不脱离监督执行终结逻辑。
                from src.apps.plugin.core.sandbox import PluginSandbox
                import inspect
                try:
                    sandbox=PluginSandbox()
                    args={'permissions':[], 'plugin_dir':plugin_context.plugin_dir, 'sandbox_disabled':False}
                    if inspect.iscoroutinefunction(callback):return async_to_sync(sandbox.execute_safe_async)(owner,callback,**args)
                    return sandbox.execute_safe(owner,callback,**args)
                except Exception:return None

    def dispose_unapproved():
        """尽力关闭未获批准的响应对象，吞掉一切异常。"""
        try:result.close()
        except BaseException:pass

    # 不要在沙箱之外触碰自定义响应子类的任何属性。即便被覆盖的 __getattribute__/close 也可能执行代码。
    if type(result) is not StreamingHttpResponse:
        run(dispose_unapproved,closing=True)
        raise PermissionError('plugin file stream must use the SDK response contract')

    def snapshot():
        """在沙箱内提取迭代器、关闭器、状态码与白名单响应头快照。"""
        # 整个检查过程都在插件沙箱内执行。宿主只拿到原始迭代器引用、关闭器以及白名单内的基础类型响应头。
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
        """同步关闭源迭代器及全部资源关闭器，吞掉一切异常。"""
        # 在经过认证的守卫内执行。插件定义的 __eq__、close 或 finally 本身即不可信；任何失败都不得携带局部变量逃逸。
        try:
            closer=read_optional_member(source, lambda member: member.close, None)
            if callable(closer) and not any(closer==old for old in resource_closers):
                try:closer()
                except BaseException:pass
        except BaseException:pass
        for closer in resource_closers:
            try:closer()
            except BaseException:pass

    async def close_async_source():
        """异步关闭源迭代器的 aclose，再回退到同步关闭器。"""
        try:
            closer=read_optional_member(source, lambda member: member.aclose, None)
            if callable(closer):await closer()
        except BaseException:pass
        close_sync_source()

    def close():
        """幂等地关闭下载流，协调源迭代器的关闭时机。"""
        nonlocal closed,close_requested,source_closed
        with lock:
            if closed:return
            closed=True
            # 沙箱超时可能在真实执行线程仍处于 next(source) 内部时就返回。直接关闭一个正在运行的生成器会抛错，并把它的 finally 交给不可控的 GC。把关闭操作交给同一个受守卫的回调；否则由我们自己认领。
            with source_state_lock:
                close_requested=True
                if source_busy or source_closed:return
                source_closed=True
            run(close_async_source if source_is_async else close_sync_source,closing=True)

    def refuse(message):
        """关闭当前流并抛出权限错误以拒绝该响应。"""
        close()
        raise PermissionError(message)

    route=registered_download_stream_route(read_optional_member(request, lambda member: member.path_info, ''))
    if source_is_async or read_optional_member(plugin_context, lambda member: member.sandbox_disabled, False) or route is None or route[0]!=owner or route[1].get('handler') is not handler:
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
        """从源迭代器读取一个受长度约束的数据块，并维护关闭状态。"""
        nonlocal source_busy,source_closed
        # 在沙箱内被调用：私有字节绝不会出现在失败的插件回调异常或回溯中；在此拒绝非 bytes 数据。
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
                # 我们仍处于真实原始沙箱执行器内部，即便其等待中的 HTTP 线程已超时或断开。
                close_sync_source()

    def step():
        """推进一次读取并在宿主侧累计已发送字节、校验数据块合法性。"""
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
        """将 step 的返回元组转换为字节块，结束或出错时分别返回 None 或抛错。"""
        status,body=value
        if status=='end':return None
        if status!='data':raise RuntimeError('declared download stream unavailable')
        return body

    try:
        actual_request = request._request
    except AttributeError:
        actual_request = request
    if isinstance(actual_request,ASGIRequest):
        async def async_body():
            """异步响应体生成器：逐步推送数据块并在结束时关闭流。"""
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
            """同步响应体生成器：逐步推送数据块并在结束时关闭流。"""
            try:
                while True:
                    body=checked(step())
                    if body is None:return
                    yield body
            finally:close()
        body_iterator=sync_body()
    # 构造一个全新的宿主所有响应。插件响应对象或任意的 header/close 覆盖都不会触及 Django 的 WSGI/ASGI 机制。
    output=StreamingHttpResponse(body_iterator,content_type='application/octet-stream',status=status)
    for name,value in headers.items():output[name]=value
    for name,value in {'Content-Encoding':'identity','Cache-Control':'private, no-store, max-age=0','Referrer-Policy':'no-referrer',
                       'X-Content-Type-Options':'nosniff','Cross-Origin-Resource-Policy':'same-origin','X-Accel-Buffering':'no'}.items():
        output[name]=value
    # Django 响应的关闭（包括首个分块前的客户端断开）必须持有受监督的关闭器，而非原始插件迭代器的闭包。
    output._resource_closers.append(close)
    return output
