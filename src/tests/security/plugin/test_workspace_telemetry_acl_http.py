"""全局工作区遥测实时流 ACL 测试：真实 Django SSE 路由、PG 权限校验、Redis 事件投递与跨进程票据消费。"""
import asyncio
import uuid
from urllib.parse import urlsplit

import pytest
from asgiref.sync import async_to_sync, sync_to_async
from django.core.cache import cache
from django.test import Client

from src.apps.auth.service import invalidate
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership, GroupPermissionNode
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.realtime import StreamEvent, StreamSpec, StreamAccessDenied, StreamNotFound
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db(transaction=True)
STREAM = "plugin/training-workspace/admin/workspaces/telemetry"


def _user():
    """创建带随机后缀的测试用户。"""
    suffix = uuid.uuid4().hex[:16]
    return User.objects.create(userName="workspace-"+suffix, password="fixture", passwordSalt=suffix, disable=False)


def _path(ticket):
    """提取票据 URL 的路径与查询串，作为可直接请求的路径。"""
    p = urlsplit(ticket.url)
    return p.path+"?"+p.query


def _install_workspace_policy(monkeypatch, *, persist=True):
    """加载真实插件清单，并使用与启动期相同的编译策略与数据库守卫。

    该 fixture 把本流与其它 training 服务隔离；下方独立的通用探针在
    多个 Django 进程中执行真实启动流程。
    """
    from pathlib import Path
    from types import SimpleNamespace
    import yaml
    from src.apps.plugin import startup
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.core.realtime_stream_policy import compile_effective_stream_policies
    from src.apps.plugin.core.realtime_stream_contract import persist_stream_contract
    from src.apps.plugin.models import Plugin
    plugin_id = "training-workspace"
    manifest = yaml.safe_load((Path(__file__).resolve().parents[3] / "plugins/training/training-workspace/plugin.yaml").read_text())
    permissions = ["plugin.realtime.publish"]
    policy = compile_effective_stream_policies(plugin_id, manifest,
        effective_permissions=frozenset(permissions), registered_api_names=frozenset())
    if persist:
        Plugin.objects.update_or_create(name=plugin_id, defaults={"status": "enabled", "version": "fixture-policy",
            "directory_name": plugin_id, "manifest": manifest, "approved_permissions": permissions})
        persist_stream_contract(policy)
    registry = plugin_manager.registry
    context = SimpleNamespace(manifest=manifest, permissions=permissions)
    monkeypatch.setattr(registry, "get_context", lambda owner: context if owner == plugin_id else None)
    monkeypatch.setattr(registry, "get_stream_authorization", lambda owner: policy if owner == plugin_id else None)
    monkeypatch.setattr(registry, "get_plugin_api_names", lambda owner: frozenset())
    monkeypatch.setattr(startup, "_plugins_loaded", True)
    return context


@pytest.mark.parametrize("revoke", ["role", "disable"])
def test_global_workspace_stream_uses_real_principal_and_live_revocation(revoke, monkeypatch):
    """全局工作区流使用真实主体与实时权限撤销：伪造超管、错路径、撤权与禁用账号均即时切断流。"""
    _install_workspace_policy(monkeypatch)
    # Each sync test creates its own ASGI loop; do not reuse the dependency's
    # process-global Redis async connection from the closed prior test loop.
    import django_eventstream.views as event_views
    monkeypatch.setattr(event_views, "listener_manager", event_views.ListenerManager())
    PermissionSeedService().sync_tables()
    group = PermissionGroup.objects.get(key="super_admin")
    admin, scoped = _user(), _user()
    UserGroupMembership.objects.create(user=admin, group=group)
    project_role = PermissionGroup.objects.create(key="scoped-"+uuid.uuid4().hex[:15], name="Scoped workspace admin", disable=False)
    GroupPermissionNode.objects.create(group=project_role, node="plugin.manage", value=True)
    UserGroupMembership.objects.create(user=scoped, group=project_role)
    invalidate(admin.id); invalidate(scoped.id)
    RealtimeStreamPortAdapter.reset()
    adapter = RealtimeStreamPortAdapter()
    adapter.open_stream("training-workspace", StreamSpec(
        stream_id=STREAM, owner_actor_context=ActorContext(user_id=admin.id),
        transport="sse", shared=True))
    client = Client()
    def ticket(user):
        """为指定用户签发订阅票据。"""
        # Even a host-issued ticket with forged is_superuser cannot bypass the live check.
        return adapter.issue_subscription_ticket(
            "training-workspace", STREAM, ActorContext(user_id=user.id, is_superuser=True))
    try:
        assert client.get(_path(ticket(scoped))).status_code == 403
        wrong = _path(ticket(admin)).replace("admin/workspaces/telemetry", "admin/other/telemetry")
        assert client.get(wrong).status_code == 403
        meta = client.get(_path(ticket(admin))+"&es-meta=1")
        assert meta.status_code == 403
        fresh = _path(ticket(admin))
        response = client.get(fresh)
        assert response.status_code == 200 and response.streaming
        assert client.get(fresh).status_code == 403
        iterator = response.streaming_content
        async def read_event():
            """读取响应流中首个非心跳数据帧。"""
            while True:
                chunk = await anext(iterator)
                if chunk.strip() and not chunk.startswith(b":"):
                    return chunk
        def push():
            """向流推送一条工作区遥测更新事件。"""
            adapter.push_event("training-workspace", STREAM,
                StreamEvent(1, "workspace.telemetry.updated", {}, 1))
        async def consume():
            """消费流：收首帧、等待订阅确认、收推送事件，并验证撤权后立即断流。"""
            first = await asyncio.wait_for(anext(iterator), timeout=10)
            assert b"stream-open" in first
            receiving = asyncio.create_task(read_event())
            from django_eventstream.views import get_listener_manager
            manager = get_listener_manager()
            for _ in range(100):
                if await manager.redis_listener.redis_client.pubsub_numsub("events_channel") == [(b"events_channel", 1)]:
                    break
                await asyncio.sleep(.02)
            await asyncio.sleep(.15)
            await sync_to_async(push, thread_sensitive=True)()
            event = await asyncio.wait_for(receiving, timeout=15)
            assert b"workspace.telemetry.updated" in event and b"workspace_id" not in event
            stale = await sync_to_async(ticket, thread_sensitive=True)(admin)
            def change_role():
                """按撤销方式移除管理员组关系或禁用账号，并失效权限缓存。"""
                if revoke == "role":
                    UserGroupMembership.objects.filter(user=admin).delete()
                else:
                    User.objects.filter(pk=admin.pk).update(disable=True)
                invalidate(admin.id)
                cache.delete(f"user_permissions:{admin.id}")
            await sync_to_async(change_role, thread_sensitive=True)()
            await sync_to_async(push, thread_sensitive=True)()
            with pytest.raises(StopAsyncIteration):
                await asyncio.wait_for(read_event(), timeout=15)
            denied = await sync_to_async(client.get, thread_sensitive=True)(_path(stale))
            assert denied.status_code == 403
        try:
            async_to_sync(consume)()
        finally:
            response.close()
    finally:
        adapter.close_stream("training-workspace", STREAM)
        RealtimeStreamPortAdapter.reset()

@pytest.mark.postgresql
def test_shared_redis_ticket_is_consumable_by_a_separate_django_process(monkeypatch):
    """共享 Redis 签发的票据可被独立 Django 进程消费，用后即焚，流关闭后旧票据 404。"""
    _install_workspace_policy(monkeypatch)
    import os
    import subprocess
    import sys
    from urllib.parse import urlsplit, urlunsplit
    from django.db import connection
    from django.core.cache import caches

    assert connection.vendor == "postgresql"
    assert type(caches["default"]).__module__.startswith("django.core.cache.backends.redis")
    PermissionSeedService().sync_tables()
    admin = _user()
    UserGroupMembership.objects.create(user=admin, group=PermissionGroup.objects.get(key="super_admin"))
    invalidate(admin.id)
    RealtimeStreamPortAdapter.reset()
    adapter = RealtimeStreamPortAdapter()
    adapter.open_stream("training-workspace", StreamSpec(
        stream_id=STREAM, owner_actor_context=ActorContext(user_id=admin.id), transport="sse", shared=True))
    try:
        ticket = adapter.issue_subscription_ticket("training-workspace", STREAM, ActorContext(user_id=admin.id))
        env = dict(os.environ)
        db_url = urlsplit(env["DATABASE_URL"])
        env["DATABASE_URL"] = urlunsplit(db_url._replace(path="/"+connection.settings_dict["NAME"]))
        from src.util.ticketUtils import peek_ticket
        from urllib.parse import parse_qs
        opaque = parse_qs(urlsplit(ticket.url).query)['ws_ticket'][0]
        assert peek_ticket('ws', opaque), "ticket must exist before child launch"
        env["WORKSPACE_TEST_TICKET_PATH"] = _path(ticket)
        # pytest may override cache configuration; propagate the actual test Redis location.
        from django.conf import settings
        env["REDIS_URL"] = str(settings.CACHES["default"]["LOCATION"])
        proc = subprocess.run([sys.executable, "-c",
            "import os, django; django.setup(); from django.test import Client; from pytest import MonkeyPatch; "
            "from src.tests.security.plugin.test_workspace_telemetry_acl_http import _install_workspace_policy; "
            "_install_workspace_policy(MonkeyPatch(), persist=False); "
            "response=Client().get(os.environ['WORKSPACE_TEST_TICKET_PATH']); "
            "print('REAL_SECOND_PROCESS_STATUS', response.status_code, response.streaming, (response.content[:120].decode('utf-8', 'replace') if not response.streaming else '')); response.close()"],
            cwd=os.getcwd(), env=env, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert "REAL_SECOND_PROCESS_STATUS 200 True" in proc.stdout, proc.stdout[-1000:]
        assert Client().get(_path(ticket)).status_code == 403
        formerly_valid = adapter.issue_subscription_ticket("training-workspace", STREAM, ActorContext(user_id=admin.id))
        adapter.close_stream("training-workspace", STREAM)
        assert Client().get(_path(formerly_valid)).status_code == 404
    finally:
        adapter.close_stream("training-workspace", STREAM)
        RealtimeStreamPortAdapter.reset()



def test_workspace_actual_sdk_permission_grant_and_background_publish(monkeypatch):
    """真实插件服务上的宿主数据库授权：授权前签发与推送被拒，授权后事件送达 SSE，撤权后立即拒绝。"""
    from pathlib import Path
    import yaml
    import django_eventstream.views as event_views
    from src.apps.plugin.base import PluginContext
    from src.apps.plugin.core.capabilities import build_runtime_capability_set
    from src.apps.plugin.core.event_bus import EventBus
    from src.apps.plugin.core.registry import PluginRegistry
    from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.models import Plugin
    from src.plugin_sdk.runtime import bind_plugin, bind_context
    from src.tests.plugin_modules import load_plugin_module
    monkeypatch.setattr(event_views, "listener_manager", event_views.ListenerManager())
    module = load_plugin_module("training-workspace", "services/telemetry_stream", exec_package_init=True)
    backend = __import__(module.__package__.rsplit('.', 1)[0], fromlist=['TrainingWorkspace'])
    plugin = backend.TrainingWorkspace()
    directory = Path(module.__file__).parents[2]
    manifest = yaml.safe_load((directory/'plugin.yaml').read_text())
    permission = "plugin.realtime.publish"
    assert permission in {entry["permission"] for entry in manifest["permissions"]}
    row, _ = Plugin.objects.update_or_create(name="training-workspace", defaults={
        "version":"0.1.0", "directory_name":"training-workspace", "manifest":manifest,
        "manifest_version":2, "api_version":2, "status":"enabled", "approved_permissions":[]})
    class ActualWorkspaceAdapter(PluginServiceAdapter):
        """加载真实 training-workspace 插件的服务适配器。"""

        plugin_id = "training-workspace"
        sdk_service = plugin
        sdk_manifest = manifest
        sdk_plugin_dir = str(directory)
    adapter = ActualWorkspaceAdapter()
    stream_context = _install_workspace_policy(monkeypatch)
    def rebind(approved):
        """重绑已批准权限并刷新适配器上下文，断言生效权限与授权列表一致。"""
        row.approved_permissions=approved;row.save(update_fields=['approved_permissions'])
        effective=plugin_manager._get_effective_permissions("training-workspace",manifest)
        stream_context.permissions = effective
        context=PluginContext("training-workspace", EventBus(), PluginRegistry(), effective, str(directory),
            capability_set=build_runtime_capability_set("training-workspace",manifest,effective,
                approved_capability_ids=plugin_manager._get_approved_permissions("training-workspace")))
        context.manifest=manifest
        adapter.set_context(context)
        assert (permission in effective) == (permission in approved)
    PermissionSeedService().sync_tables()
    admin=_user(); UserGroupMembership.objects.create(user=admin,group=PermissionGroup.objects.get(key="super_admin"));invalidate(admin.id)
    actor=module.ActorContext(user_id=admin.id,username=admin.userName,is_superuser=True)
    local="admin/workspaces/telemetry"
    runtime=RealtimeStreamPortAdapter();runtime.reset()
    def publish():
        """在绑定的插件上下文中发布管理工作区遥测。"""
        with bind_plugin(adapter), bind_context(adapter._bound_sdk_context()):
            module.publish_admin_workspace_telemetry("76805f10-386a-46b1-b94e-eddf28a813b4",kind="storage",ts_ms=123)
    try:
        rebind([])
        with bind_plugin(adapter), bind_context(adapter._bound_sdk_context()):
            with pytest.raises(PermissionError,match="plugin.realtime.publish"):
                module.issue_admin_telemetry_stream_ticket(actor)
            with pytest.raises(PermissionError,match="plugin.realtime.publish"):
                plugin.host_push_realtime_event(local,"workspace.telemetry.updated",{})
        publish();assert not runtime._registered(STREAM)
        rebind([permission]);publish();assert not runtime._registered(STREAM)
        with bind_plugin(adapter), bind_context(adapter._bound_sdk_context()):
            ticket=module.issue_admin_telemetry_stream_ticket(actor)
            foreign="plugin/training-core/jobs/11111111-1111-4111-8111-111111111111/telemetry"
            runtime.open_stream("training-core",StreamSpec(stream_id=foreign,
                owner_actor_context=ActorContext(user_id=admin.id),transport="sse",shared=True))
            try:
                with pytest.raises(StreamNotFound,match="plugin/training-workspace/plugin/training-core"):
                    plugin.host_push_realtime_event(foreign,"workspace.telemetry.updated",{})
                assert runtime._registered(foreign)
            finally:
                runtime.close_stream("training-core",foreign)
        response=Client().get(ticket['url']);assert response.status_code==200 and response.streaming
        iterator=response.streaming_content
        async def receive():
            """消费 SSE 流：收首帧、等待后台发布事件，并验证撤权后推送被拒。"""
            first=await asyncio.wait_for(anext(iterator),timeout=10);assert b"stream-open" in first
            async def next_event():
                """读取流中首个非心跳数据帧。"""
                while True:
                    value=await anext(iterator)
                    if value.strip() and not value.startswith(b":"):
                        return value
            task=asyncio.create_task(next_event());manager=event_views.get_listener_manager()
            for _ in range(100):
                if await manager.redis_listener.redis_client.pubsub_numsub("events_channel")==[(b"events_channel",1)]:break
                await asyncio.sleep(.02)
            await asyncio.sleep(.15)
            await sync_to_async(publish,thread_sensitive=True)()
            payload=await asyncio.wait_for(task,timeout=15)
            assert b"workspace.telemetry.updated" in payload and b"workspace_id" not in payload and b"76805f10" not in payload
            await sync_to_async(rebind,thread_sensitive=True)([])
            def rejected():
                """撤权后宿主推送应抛 PermissionError。"""
                with bind_plugin(adapter), bind_context(adapter._bound_sdk_context()):
                    with pytest.raises(PermissionError,match="plugin.realtime.publish"):
                        plugin.host_push_realtime_event(local,"workspace.telemetry.updated",{})
            await sync_to_async(rejected,thread_sensitive=True)()
        try:
            async_to_sync(receive)()
        finally:
            response.close()
    finally:
        if runtime._registered(STREAM):runtime.close_stream("training-workspace",STREAM)
        runtime.reset()


@pytest.mark.postgresql
def test_declared_policy_across_real_plugin_startup_processes(tmp_path):
    """独立加载的通用插件在共享 Redis 票据间强制执行其声明的流策略（含降级场景拒绝）。"""
    import json
    import os
    import subprocess
    import sys
    import yaml
    from urllib.parse import urlsplit, urlunsplit
    from django.conf import settings
    from django.db import connection
    from src.apps.plugin.models import Plugin

    assert connection.vendor == "postgresql"
    PermissionSeedService().sync_tables()
    admin, scoped = _user(), _user()
    UserGroupMembership.objects.create(user=admin, group=PermissionGroup.objects.get(key="super_admin"))
    invalidate(admin.id)
    plugin_id = "stream-startup-probe"
    plugin_root, builtin_root = tmp_path / "external", tmp_path / "builtin"
    directory = plugin_root / plugin_id
    backend = directory / "backend"
    backend.mkdir(parents=True)
    builtin_root.mkdir()
    manifest = {
        "id": plugin_id, "name": "Isolated stream probe", "version": "1.0.0",
        "api_version": 2, "sdk_version": "^4.0",
        "permissions": [{"permission": "plugin.realtime.publish",
                         "purpose": {"en": "Test isolated stream", "zh-CN": "测试隔离流"},
                         "effect": {"en": "Publish probe only", "zh-CN": "仅发布测试流"}}],
        "stream_authorization": [{"path": "protected/events", "host_superuser": True}],
    }
    (directory / "plugin.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (backend / "__init__.py").write_text(
        "from src.plugin_sdk import Plugin\nplugin = Plugin('stream-startup-probe')\n",
        encoding="utf-8",
    )
    Plugin.objects.create(name=plugin_id, version="1.0.0", directory_name=plugin_id,
                          status="enabled", manifest=manifest,
                          approved_permissions=["plugin.realtime.publish"])
    env = dict(os.environ)
    db_url = urlsplit(env["DATABASE_URL"])
    env["DATABASE_URL"] = urlunsplit(db_url._replace(path="/"+connection.settings_dict["NAME"]))
    env["REDIS_URL"] = str(settings.CACHES["default"]["LOCATION"])
    env.update(PROBE_ROOT=str(plugin_root), PROBE_BUILTIN=str(builtin_root),
               PROBE_ADMIN=str(admin.id), PROBE_SCOPED=str(scoped.id))

    common = '''
import json, os, django
django.setup()
from django.conf import settings
settings.PLUGINS_DIR = os.environ["PROBE_ROOT"]
settings.BUILTIN_PLUGINS_DIR = os.environ["PROBE_BUILTIN"]
from src.apps.plugin import startup
startup.load_plugins_once()
assert startup.plugins_loaded()
from src.apps.plugin.core.manager import plugin_manager
pid = "stream-startup-probe"
policy = plugin_manager.registry.get_stream_authorization(pid)
assert policy is not None and policy.resolve("protected/events").host_superuser
assert policy.resolve("ordinary/events") is None
'''
    issue = '''
from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.realtime import StreamSpec
from src.util.ticketUtils import peek_ticket
from urllib.parse import parse_qs, urlsplit
adapter = RealtimeStreamPortAdapter()
actor = ActorContext(user_id=int(os.environ["PROBE_ADMIN"]))
scoped = ActorContext(user_id=int(os.environ["PROBE_SCOPED"]))
protected = f"plugin/{pid}/protected/events"
ordinary = f"plugin/{pid}/ordinary/events"
adapter.open_stream(pid, StreamSpec(protected, actor, transport="sse", shared=True))
adapter.open_stream(pid, StreamSpec(ordinary, actor, transport="sse"))
def issue(stream, requester):
    ticket = adapter.issue_subscription_ticket(pid, stream, requester)
    opaque = parse_qs(urlsplit(ticket.url).query)["ws_ticket"][0]
    claims = peek_ticket("ws", opaque)
    assert claims
    assert ("stream_policy_fingerprint" in claims) == (stream == protected)
    return ticket.url
print("PROBE_TICKETS", json.dumps([issue(protected, actor), issue(protected, actor),
    issue(protected, scoped), issue(ordinary, actor), issue(protected, actor), issue(protected, actor)]), flush=True)
'''
    consume = '''
from django.test import Client
client = Client()
valid, meta, scoped, ordinary, unloaded, _downgrade = json.loads(os.environ["PROBE_TICKETS"])
def status(path):
    response = client.get(path)
    result = response.status_code
    response.close()
    return result
results = [status(valid), status(valid), status(meta + "&es-meta=1"),
           status(scoped), status(ordinary)]
assert results == [200,403,403,403,200], results
plugin_manager.unload_plugin(pid)
assert plugin_manager.registry.get_stream_authorization(pid) is None
results.append(status(unloaded))
assert results[-1] == 403, results
print("PROBE_RESULTS", json.dumps(results), flush=True)
'''
    def child(code, env):
        """在子进程运行给定探针代码并返回其标准输出。"""
        proc = subprocess.run([sys.executable, "-c", common + code], env=env,
                              cwd=os.getcwd(), capture_output=True, text=True, timeout=90)
        assert proc.returncode == 0, (proc.stdout[-4000:], proc.stderr[-4000:])
        return proc.stdout

    issued = child(issue, env)
    tickets = next(line.split(" ", 1)[1] for line in issued.splitlines()
                   if line.startswith("PROBE_TICKETS "))
    env["PROBE_TICKETS"] = tickets
    consumed = child(consume, env)
    assert "PROBE_RESULTS [200, 403, 403, 403, 200, 403]" in consumed
    # A new process must not be able to load a downgraded manifest or consume
    # the previously issued ticket, even with an ordinary shared registration.
    Plugin.objects.filter(name=plugin_id).update(status="enabled")
    manifest.pop("stream_authorization")
    (directory / "plugin.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    downgrade_setup = common.split('policy = plugin_manager.registry.get_stream_authorization(pid)', 1)[0]
    downgrade = '''
from django.test import Client
from src.apps.plugin.models import PluginStreamAuthorizationContract
assert plugin_manager.registry.get_stream_authorization(pid) is None
assert PluginStreamAuthorizationContract.objects.filter(plugin__name=pid).exists()
response = Client().get(json.loads(os.environ["PROBE_TICKETS"])[-1])
assert response.status_code == 403, response.status_code
response.close()
print("PROBE_DOWNGRADE_REFUSED", flush=True)
'''
    proc = subprocess.run([sys.executable, "-c", downgrade_setup + downgrade], env=env,
                          cwd=os.getcwd(), capture_output=True, text=True, timeout=90)
    assert proc.returncode == 0, (proc.stdout[-4000:], proc.stderr[-4000:])
    assert "PROBE_DOWNGRADE_REFUSED" in proc.stdout
