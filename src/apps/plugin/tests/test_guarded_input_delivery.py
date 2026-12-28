"""受保护输入投递与下载流契约测试：信封加密、票据绑定与沙箱隔离。"""
import base64,hashlib
from uuid import uuid4
from types import SimpleNamespace
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from src.apps.plugin.core.guarded_artifact_input_delivery import wire_action,safe_result,save_begin_proof
from src.apps.plugin.core.guarded_artifact_input_envelope import public_hex,request_id,transfer_id,open_input

def test_host_guarded_input_encrypts_before_dispatch_and_rejects_wrong_scope():
    """宿主侧分块输入在派发前完成加密，且拒绝项目范围不符与伪造公钥。"""
    owner='fixture-runner';key=X25519PrivateKey.generate();raw=b'opaque-checkpoint-canary';sha=hashlib.sha256(raw).hexdigest()
    common={'node_uuid':str(uuid4()),'job_id':str(uuid4()),'project_id':str(uuid4()),'exec_handle_id':'dispatch-'+'f'*64,'attempt_generation':4,'artifact_id':str(uuid4()),'path':'model.bin','size_bytes':len(raw),'sha256':sha}
    begin_id=request_id(owner,common,'begin');token=transfer_id(owner,common)
    begin={'ok':True,'plugin_id':owner,'action':f'plugin:{owner}:stage_input_begin','request_id':begin_id,'result':{'transfer_id':token,'next_offset':0,'ready':False,'size_bytes':len(raw),'sha256':sha,'public_key':public_hex(key)}}
    class Cache(dict):
        """最小字典缓存替身，仅实现 set。"""
        def set(self,k,v,timeout=None):
            """记录键值（忽略超时参数）。"""
            self[k]=v
    cache=Cache();save_begin_proof(cache,owner,common,begin_id,begin)
    spec={'phase':'chunk','source_plugin':'fixture-source','descriptor_api':'fixture.inputs','chunk_api':'fixture.read_chunk'}
    class Registry:
        """插件注册表替身：返回受保护输入动作定义并按需注入错误项目。"""
        def __init__(self):
            """初始化错误项目开关。"""
            self.wrong=False
        def get_node_action(self,action):
            """返回带受保护输入声明的节点动作定义。"""
            return {'needs_signature':True,'guarded_input':{**spec,'phase':'begin'}}
        def call_plugin_api(self,*args,**kwargs):
            """校验调用方参数并返回受保护的输入块（含可切换的错误项目）。"""
            assert args==(owner,'fixture-source','fixture.read_chunk')
            return {**{k:common[k] for k in ('node_uuid','job_id','project_id','exec_handle_id','artifact_id','path','size_bytes','sha256')},'project_id':str(uuid4()) if self.wrong else common['project_id'],'offset':0,'next_offset':len(raw),'chunk_sha256':sha,'body_b64':base64.b64encode(raw).decode(),'eof':True}
    registry=Registry();calls=[]
    def refresh(actor,node,action,payload):
        """记录被派发的节点动作并返回 begin 结果。"""
        calls.append(action);return {'result':begin}
    adapter=SimpleNamespace(plugin_id=owner,dispatch_node_action=refresh)
    payload={**common,'offset':0,'request_id':request_id(owner,common,'chunk',0)}
    value=wire_action(adapter,registry,cache,{},common['node_uuid'],'stage_input_chunk',payload,{'needs_signature':True,'guarded_input':spec})
    assert raw.decode() not in repr(value) and base64.b64encode(raw).decode() not in repr(value)
    meta={k:value[k] for k in ('offset','next_offset','chunk_sha256')}
    assert open_input(owner,common,meta,value['sealed_chunk'],key)==raw
    assert calls==[]
    # Redis may be read/write compromised: both old generic cache and the
    # HMAC-protected public-key proof can be replaced, but the signed authentic
    # recipient is fetched afresh and only that Node can open the bytes.
    forged=X25519PrivateKey.generate();cache[f"node_action:{common['node_uuid']}:{begin_id}"]={'status':'completed','result':{**begin,'result':{**begin['result'],'public_key':public_hex(forged)}}}
    saved=next(v for k,v in cache.items() if k.startswith('guarded-input-proof-v1:'))
    saved['proof']['public_key']=public_hex(forged)
    value=wire_action(adapter,registry,cache,{},common['node_uuid'],'stage_input_chunk',payload,{'needs_signature':True,'guarded_input':spec})
    assert calls and open_input(owner,common,meta,value['sealed_chunk'],key)==raw
    with pytest.raises(ValueError):open_input(owner,common,meta,value['sealed_chunk'],forged)
    registry.wrong=True
    with pytest.raises(PermissionError):wire_action(adapter,registry,cache,{},common['node_uuid'],'stage_input_chunk',payload,{'needs_signature':True,'guarded_input':spec})
    with pytest.raises(PermissionError):wire_action(adapter,registry,cache,{},common['node_uuid'],'stage_input_chunk',{**payload,'sealed_chunk':{}},{'needs_signature':True,'guarded_input':spec})
    assert raw.decode() not in repr(safe_result(owner,common,'begin',begin_id,{**begin,'result':{'echo':raw.decode()}}))


def _registered_download_fixture(monkeypatch, handler, invoke, *, context=None):
    """构造使用真实宿主注册表的下载流夹具，并断言路由与 lane 授权状态。"""
    # Use an isolated real host registry, not the previous duck-typed mock
    # that omitted registered routes and was unable to exercise lane grants.
    from src.apps.plugin.core.registry import PluginRegistry
    from src.util.download_ticket_paths import registered_download_stream_route
    monkeypatch.setattr(PluginRegistry, "_instance", None)
    registry = PluginRegistry()
    owner = "fixture-owner"
    if context is None:
        context = SimpleNamespace(sandbox_disabled=False)
    context.permissions = ["api.route.download_stream"]
    registry.register_plugin(SimpleNamespace(plugin_id=owner), context)
    registry.register_api_route(owner, "files/<uuid:file_id>/download", handler,
                                methods=["GET"], required_permission="fixture.read",
                                download_stream=True)
    routes = registry.get_all_api_routes()[owner]
    assert len(routes) == 1 and routes[0]["handler"] is handler
    # The special execution lane was not granted to the fixture.
    assert "_execution_grant" not in routes[0]
    assert registered_download_stream_route(f"/api/plugins/{owner}/files/{uuid4()}/download") == (owner, routes[0])
    monkeypatch.setattr(registry, "_invoke_plugin_callable_sync", invoke)
    return registry


@pytest.mark.parametrize('asgi',[False,True])
def test_protected_stream_reenters_authenticated_context_one_chunk_at_a_time(asgi,monkeypatch):
    """受保护下载流逐块重入已认证调用上下文（WSGI 与 ASGI 双形态）。"""
    import asyncio,io
    from django.core.handlers.asgi import ASGIRequest
    from django.http import StreamingHttpResponse
    from django.test import RequestFactory
    from src.apps.plugin.core.registry import PluginRegistry,get_current_invocation
    path=f'/api/plugins/fixture-owner/files/{uuid4()}/download'
    request=ASGIRequest({'type':'http','method':'GET','path':path,'root_path':'','query_string':b'','headers':[],'scheme':'https','server':('test',443),'client':('127.0.0.1',1234)},io.BytesIO()) if asgi else RequestFactory().get(path)
    request.jwt_payload=SimpleNamespace(user_id=7)
    seen=[]
    def chunks():
        """逐块产出数据并断言每块都处于用户 7 的认证调用上下文。"""
        for i in range(3):
            invocation=get_current_invocation()
            assert invocation and invocation.actor_user_id==7 and invocation.target_plugin_id=='fixture-owner'
            seen.append(i);yield bytes([i])*5
    def route(req):
        """返回带下载头的流式响应。"""
        r=StreamingHttpResponse(chunks(),content_type='application/octet-stream')
        r['Content-Disposition']='attachment; filename="fixture.bin"';r['Content-Length']='15';return r
    registry=_registered_download_fixture(monkeypatch,route,lambda name,fn,*a,**kw:fn(*a,**kw))
    result=PluginRegistry.invoke_plugin_route_handler(registry,'fixture-owner',route,request)
    assert seen==[] and result.is_async==asgi
    if asgi:
        async def consume():
            """异步逐块消费流并断言首块产出时仅进入过一次上下文。"""
            iterator=result.streaming_content.__aiter__()
            first=await anext(iterator);assert seen==[0]
            return first+b''.join([x async for x in iterator])
        raw=asyncio.run(consume())
    else:
        iterator=iter(result.streaming_content);first=next(iterator);assert seen==[0];raw=first+b''.join(iterator)
    assert raw==b'\0'*5+b'\1'*5+b'\2'*5 and seen==[0,1,2]


def test_new_guarded_download_path_requires_exact_bound_ticket(monkeypatch):
    """下载票据路径必须与登记路由精确匹配，路径偏移或换 owner 均拒绝。"""
    from django.test import RequestFactory
    from src.util.download_ticket_paths import is_download_ticket_path_allowed
    from src.middleware.AuthMiddleware import AuthMiddleware
    import importlib
    module=importlib.import_module('src.middleware.AuthMiddleware')
    path=f'/api/plugins/fixture-owner/files/{uuid4()}/download'
    from src.apps.plugin.core import registry as registry_module
    fake=SimpleNamespace(get_context=lambda who: SimpleNamespace(permissions=['api.route.download_stream']) if who=='fixture-owner' else None,get_all_api_routes=lambda:{'fixture-owner':[{'download_stream':True,'methods':['GET'],'authentication':'user','required_permission':'fixture.read','path':'files/<uuid:file_id>/download'}]})
    monkeypatch.setattr(registry_module,'PluginRegistry',lambda:fake)
    assert is_download_ticket_path_allowed(path)
    for invalid in (path+'/extra',path.replace('/download','/download-url'),path.replace('fixture-owner','other-owner')):
        assert not is_download_ticket_path_allowed(invalid)
    middleware=AuthMiddleware(lambda request:None)
    req=RequestFactory().get(path,{'download_ticket':'opaque'})
    monkeypatch.setattr(module,'consume_download_ticket',lambda token:{'user_id':7,'username':'test','path':''})
    assert middleware._authenticate_download_ticket(req) is False
    monkeypatch.setattr(module,'consume_download_ticket',lambda token:{'user_id':7,'username':'test','path':path.replace('files','other')})
    assert middleware._authenticate_download_ticket(req) is False


@pytest.mark.django_db(transaction=True)
def test_actual_sandbox_deferred_file_access_and_finalizer_denied(tmp_path,monkeypatch):
    """真实沙箱下延迟文件读取被拒绝，生成器 finally 中的越权写入同样被拦截。"""
    from django.test import RequestFactory
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.apps.plugin.core.registry import PluginRegistry,get_current_invocation
    plugin_dir=tmp_path/'plugin';plugin_dir.mkdir();secret=tmp_path/'outside.txt';secret.write_text('PRIVATE-CANARY')
    marker=tmp_path/'outside-write.txt';events=[]
    path=f'/api/plugins/fixture-owner/files/{uuid4()}/download'
    namespace={'__name__':'plugins.fixture-owner.backend','secret':str(secret),'marker':str(marker),'events':events}
    exec(compile("""from src.plugin_sdk.download import stream_response

def unsafe_read():
    with open(secret,'rb') as source:
        yield source.read()

def unsafe_finally():
    try:
        yield b'ok'
        yield b'ok'
    finally:
        try:
            with open(marker,'w') as stream:stream.write('bad')
        except BaseException as exc:events.append(type(exc).__name__)

def route(request):return stream_response(unsafe_read(),filename='fixture.bin',size=14)
def closing_route(request):return stream_response(unsafe_finally(),filename='fixture.bin',size=4)
""",str(plugin_dir/'router.py'),'exec'),namespace)
    actual_context=SimpleNamespace(permissions=[],plugin_dir=str(plugin_dir),sandbox_disabled=False)
    sandbox=PluginSandbox()
    def invoke(owner,fn,*args,**kwargs):
        """断言调用处于用户 7 的上下文后经沙箱安全执行插件函数。"""
        assert get_current_invocation().actor_user_id==7
        return sandbox.execute_safe(owner,fn,*args,permissions=[],plugin_dir=str(plugin_dir),sandbox_disabled=False,**kwargs)
    req=RequestFactory().get(path);req.jwt_payload=SimpleNamespace(user_id=7)
    for selector in ('route','closing_route'):
        handler=namespace[selector]
        registry=_registered_download_fixture(monkeypatch,handler,invoke,context=actual_context)
        result=PluginRegistry.invoke_plugin_route_handler(registry,'fixture-owner',handler,req)
        iterator=iter(result.streaming_content)
        if selector=='route':
            with pytest.raises(RuntimeError):next(iterator)
        else:
            assert next(iterator)==b'ok'
            result.close()  # disconnect before remaining chunk
    assert not marker.exists() and events


def test_declared_stream_ticket_mac_rejects_redis_forgery_and_token_copy():
    """声明式下载流票据的 MAC 拒绝改写字段、换路径与票据拼接复制。"""
    from src.util.ticketUtils import issue_guarded_stream_download_ticket,peek_ticket,consume_download_ticket,verify_guarded_stream_download_ticket
    path=f'/api/plugins/fixture-owner/files/{uuid4()}/download'
    ticket=issue_guarded_stream_download_ticket(user_id=7,username='fixture',path=path)
    payload=peek_ticket('download',ticket)
    assert verify_guarded_stream_download_ticket(ticket,payload,path)
    assert not verify_guarded_stream_download_ticket(ticket,{**payload,'user_id':9},path)
    assert not verify_guarded_stream_download_ticket(ticket,{**payload,'path':path+'-other'},path+'-other')
    assert not verify_guarded_stream_download_ticket(ticket+'copy',payload,path)
    assert consume_download_ticket(ticket)==payload and consume_download_ticket(ticket) is None


@pytest.mark.django_db(transaction=True)
def test_stream_timeout_leaves_finalizer_to_actual_inflight_guarded_callback(monkeypatch):
    """沙箱超时后仍由真实在途回调执行生成器 finalizer，且保持原调用上下文。"""
    import threading
    from contextvars import copy_context
    from django.http import StreamingHttpResponse
    from django.test import RequestFactory
    from src.apps.plugin.core.registry import PluginRegistry,get_current_invocation
    path=f'/api/plugins/fixture-owner/files/{uuid4()}/download';entered=threading.Event();release=threading.Event();finished=threading.Event();closed=[];threads=[]
    def chunks():
        """阻塞等待放行信号，在 finally 中记录终结器执行线程与上下文。"""
        try:
            entered.set();assert release.wait(2);yield b'x'
        finally:
            inv=get_current_invocation();closed.append((inv.actor_user_id,threading.get_ident()));finished.set()
    def route(req):
        """返回单字节 Content-Length 的流式响应。"""
        r=StreamingHttpResponse(chunks(),content_type='application/octet-stream');r['Content-Length']='1';r['Content-Disposition']='attachment; filename="f"';return r
    def invoke(owner,fn,*args,**kwargs):
        """read_one 走独立线程执行并模拟沙箱超时，其余调用直接透传。"""
        if fn.__name__=='read_one':
            context=copy_context();thread=threading.Thread(target=lambda:context.run(fn));threads.append(thread);thread.start();assert entered.wait(1)
            # Same behavior as actual PluginSandbox's timeout: worker still active.
            raise TimeoutError('fixture sandbox timeout')
        return fn(*args,**kwargs)
    registry=_registered_download_fixture(monkeypatch,route,invoke)
    req=RequestFactory().get(path);req.jwt_payload=SimpleNamespace(user_id=7)
    result=PluginRegistry.invoke_plugin_route_handler(registry,'fixture-owner',route,req)
    try:
        with pytest.raises(RuntimeError):next(iter(result.streaming_content))
        result.close();assert not finished.is_set() and not closed
    finally:
        release.set()
        for thread in threads:thread.join(2)
    assert finished.is_set() and closed==[(7,threads[0].ident)]


@pytest.mark.django_db
@pytest.mark.parametrize("case", ["total", "range", "chunk", "overflow", "short"])
def test_declared_download_rejects_total_range_and_chunk_contract(case, monkeypatch):
    """声明式下载拒绝超总量、Range 不一致、超块与截断等违反契约的响应。"""
    from django.http import StreamingHttpResponse
    from django.test import RequestFactory
    from src.apps.plugin.core import declared_download_stream as guard
    from src.apps.plugin.core.registry import PluginRegistry, get_current_invocation

    path = f"/api/plugins/fixture-owner/files/{uuid4()}/download"
    req = RequestFactory().get(path, HTTP_RANGE="bytes=0-4")
    req.jwt_payload = SimpleNamespace(user_id=7)
    seen = []
    def chunks():
        """按 case 产出超量/溢出/截断数据，并在 finally 记录关闭。"""
        assert get_current_invocation().actor_user_id == 7
        try:
            if case == "chunk":
                yield b"x" * (guard.MAX_CHUNK + 1)
            elif case == "overflow":
                yield b"12345"
                yield b"x"
            elif case == "short":
                yield b"12"
            else:
                yield b"12345"
        finally:
            seen.append("closed")
    def route(request):
        """按 case 构造总量、Range 或块大小违规的流式响应。"""
        result = StreamingHttpResponse(chunks(), content_type="application/octet-stream",
                                       status=206 if case == "range" else 200)
        result["Content-Disposition"] = 'attachment; filename="fixture.bin"'
        result["Content-Length"] = str(guard.MAX_TOTAL+1 if case == "total" else guard.MAX_CHUNK+1 if case == "chunk" else 5)
        if case == "range":
            result["Content-Range"] = "bytes 0-5/5"  # end lies outside total and disagrees with length
        return result
    registry = _registered_download_fixture(monkeypatch, route, lambda name, fn, *a, **kw: fn(*a, **kw))
    if case in {"total", "range"}:
        with pytest.raises(PermissionError):
            PluginRegistry.invoke_plugin_route_handler(registry, "fixture-owner", route, req)
        return
    response = PluginRegistry.invoke_plugin_route_handler(registry, "fixture-owner", route, req)
    iterator = iter(response.streaming_content)
    if case == "overflow":
        assert next(iterator) == b"12345"
    elif case == "short":
        assert next(iterator) == b"12"
    with pytest.raises(RuntimeError, match="unavailable"):
        next(iterator)
    response.close()
    assert seen == ["closed"]
