"""插件 SDK 上下文、运行时绑定与能力网关的单元测试。"""
import asyncio
import os
import secrets
import sys
from pathlib import Path
import pytest
from types import SimpleNamespace

import src.plugin_sdk as public_sdk
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway, SdkPluginAdapter, build_sdk_plugin_class
from src.apps.plugin.core.registry import PluginRegistry
from src.plugin_sdk import EventSubscription, Log, PluginEvent, PluginService
from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.runtime import bind_context, bind_plugin, get_context, get_plugin
from src.plugin_sdk.response import api_success


def test_service_data_path_uses_context_storage_and_rejects_escape(tmp_path):
    """data_path 使用上下文存储根目录并拒绝路径逃逸。"""
    gateway = RecordingGateway()
    gateway.storage_root = str(tmp_path / "owned")
    service = PluginService("sample")
    service.set_context(PluginContext("sample", gateway))
    assert service.data_path("tensorboard") == str(tmp_path / "owned" / "tensorboard")
    assert (tmp_path / "owned").is_dir()
    with pytest.raises(PermissionError):
        service.data_path("../outside")


class RecordingGateway:
    """记录全部网关调用的测试替身，可按操作返回预设结果。"""

    def __init__(self):
        """初始化调用记录与存储根目录。"""
        self.calls = []
        self.storage_root = ""
        self.presigned_get_url = "https://example.invalid/object"
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call(self, operation, *args, **kwargs):
        """同步记录调用并按操作名分发预设行为。"""
        self.calls.append((operation, args, kwargs))
        if operation == "storage.ensure_dir":
            root = self.storage_root
            if not root:
                return str(Path.cwd() / ".plugin-tmp")
            path = Path(root) / str(args[0] or "")
            path.mkdir(parents=True, exist_ok=True)
            return str(path)
        if operation == "object_storage.presigned_get":
            return self.presigned_get_url
        if operation == "object_storage.write":
            return SimpleNamespace(
                key=str(args[0]),
                size_bytes=len(args[1]) if len(args) > 1 else 0,
                content_type=kwargs.get("content_type", ""),
            )
        return {"operation": operation, "args": args, "kwargs": kwargs}

    async def call_async(self, operation, *args, **kwargs):
        """异步记录调用并返回通用回显结果。"""
        self.calls.append((operation, args, kwargs))
        return {"operation": operation, "args": args, "kwargs": kwargs}


class PermissionGateway(RecordingGateway):
    """按白名单判权的能力网关替身。"""

    def __init__(self, permissions):
        """初始化权限白名单。"""
        super().__init__()
        self.permissions = set(permissions)

    def has_permission(self, permission):
        """判断权限是否在白名单内。"""
        return permission in self.permissions


def _host_plugin_context(plugin_id: str, *, permissions: tuple[str, ...] = ()):
    """构造宿主侧插件上下文（含事件总线与注册表）。"""
    from src.apps.plugin.base import PluginContext as HostPluginContext
    from src.apps.plugin.core.event_bus import EventBus

    return HostPluginContext(
        plugin_id=plugin_id,
        event_bus=EventBus(),
        registry=PluginRegistry(),
        permissions=list(permissions),
        plugin_dir=f"/tmp/{plugin_id}",
    )


class RecordingLog:
    """记录 exception 调用的日志替身。"""

    def __init__(self):
        """初始化调用记录列表。"""
        self.calls = []

    def exception(self, message, **fields):
        """记录异常日志调用。"""
        self.calls.append(("exception", message, fields))


def test_log_exception_uses_bound_context_logger():
    """Log.exception 走绑定的上下文日志器。"""
    ctx = type("ContextWithLog", (), {"log": RecordingLog()})()

    with bind_context(ctx):
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            Log.exception("插件异常", code="E_TEST")

    assert ctx.log.calls == [("exception", "插件异常", {"code": "E_TEST"})]


def test_runtime_bind_plugin_exposes_current_plugin_only_during_call():
    """bind_plugin 仅在上下文期间暴露当前插件。"""
    plugin = SimpleNamespace(plugin_id="sample")

    with bind_plugin(plugin):
        assert get_plugin("sample") is plugin
        with pytest.raises(RuntimeError):
            get_plugin("other")

    with pytest.raises(RuntimeError):
        get_plugin()


def test_runtime_get_plugin_unwraps_bound_plugin_service_adapter():
    """get_plugin 解包绑定的 PluginService 适配器返回服务本体。"""
    service = PluginService('sample')
    adapter = SimpleNamespace(plugin_id='sample', sdk_service=service)

    with bind_plugin(adapter):
        assert get_plugin('sample') is service


def test_plugins_delegated_call_keeps_reference_and_purpose_out_of_payload():
    """委托调用把引用与用途作为独立参数传递，不混入 payload。"""
    gateway = RecordingGateway()
    ctx = PluginContext("scheduler", gateway)

    result = ctx.plugins.call_api_delegated(
        "runner",
        "dispatch.v3",
        "opaque-reference",
        "dispatch-purpose:abc",
        {"dispatch_id": "abc"},
    )

    assert result["operation"] == "plugins.call_api_delegated"
    assert gateway.calls[-1] == (
        "plugins.call_api_delegated",
        (
            "runner",
            "dispatch.v3",
            "opaque-reference",
            "dispatch-purpose:abc",
            {"dispatch_id": "abc"},
        ),
        {},
    )


def test_public_get_plugin_unwraps_registered_plugin_service_adapter(monkeypatch):
    """公共 get_plugin 同样解包注册表中的服务适配器。"""
    service = PluginService('sample')
    adapter = SimpleNamespace(plugin_id='sample', sdk_service=service)
    monkeypatch.setattr(PluginRegistry, 'get_plugin', lambda self, plugin_id: adapter)

    assert public_sdk.get_plugin('sample') is service


def test_legacy_transaction_module_is_absent():
    """旧事务模块已从 SDK 移除，导入应失败。"""
    import importlib

    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("src.plugin_sdk.database.transaction")


def test_plugin_service_uses_declared_cache_facade():
    """插件通过声明的缓存命名空间门面读写缓存。"""
    from src.plugin_sdk.cache_namespace import CacheKey
    from src.plugin_sdk.testing import FakeHost

    plugin = PluginService("sample")
    host = FakeHost(plugin_id="sample").declare_cache_namespace(
        "state",
        operations=("get", "set", "add"),
        key_fields=(("name", "str"),),
        default_ttl_seconds=60,
        max_ttl_seconds=300,
        max_value_bytes=1024,
        recovery="rebuild_from_source",
    )
    plugin.set_context(host.context())
    namespace = plugin.context.cache.namespace("state")
    key = CacheKey({"name": "k"})

    assert namespace.get(key=key) is None
    assert namespace.add(key=key, value="v", ttl_seconds=30) is True
    assert namespace.add(key=key, value="v2", ttl_seconds=30) is False
    namespace.set(key=key, value="v3", ttl_seconds=60)
    assert namespace.get(key=key) == "v3"


def test_plugin_service_package_port_delegates_to_declared_host_gateway(tmp_path):
    """包构建 port 委托给声明了权限的宿主网关。"""
    plugin = PluginService("sample")
    gateway = PermissionGateway(["package.install"])
    plugin.set_context(PluginContext("sample", gateway))

    result = plugin.host_build_pip_wheelhouse(
        requirements_path=str(tmp_path / "requirements.txt"),
        wheel_dir=str(tmp_path / "wheels"),
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}",
        timeout_seconds=60,
    )

    assert result["operation"] == "packages.build_wheelhouse"
    assert gateway.calls[-1][0] == "packages.build_wheelhouse"


def test_plugin_service_package_port_requires_declared_permission():
    """未声明包安装权限时包构建被拒绝。"""
    plugin = PluginService("sample")
    plugin.set_context(PluginContext("sample", PermissionGateway([])))

    with pytest.raises(PermissionError):
        plugin.host_build_pip_wheelhouse(
            requirements_path="requirements.txt",
            wheel_dir="wheels",
            python_version="3.13",
            timeout_seconds=60,
        )


def test_plugin_service_secret_store_uses_declared_host_gateway():
    """密钥存储走声明的宿主网关操作。"""
    plugin = PluginService("sample")
    gateway = PermissionGateway(["plugin.secret.write"])
    plugin.set_context(PluginContext("sample", gateway))

    result = plugin.host_store_secret("project-1", "TOKEN", "secret")

    assert result["operation"] == "secrets.store"
    assert gateway.calls[-1][0] == "secrets.store"


def test_plugin_service_secret_claim_and_compare_delete_use_declared_host_gateway():
    """密钥认领与比对删除走声明的宿主网关操作。"""
    plugin = PluginService("sample")
    gateway = PermissionGateway(["plugin.secret.write"])
    plugin.set_context(PluginContext("sample", gateway))

    claimed = plugin.host_claim_secret(
        "project-1",
        "TOKEN",
        "secret",
        "claim-1",
        metadata={"purpose": "test"},
    )
    deleted = plugin.host_delete_claimed_secret(
        "project-1",
        "TOKEN",
        "claim-1",
        "00000000-0000-0000-0000-000000000001",
        1,
    )

    assert claimed["operation"] == "secrets.claim"
    assert deleted["operation"] == "secrets.delete_claim"
    assert [call[0] for call in gateway.calls] == ["secrets.claim", "secrets.delete_claim"]


def test_plugin_service_uses_reserved_system_actor_for_background_audit():
    """后台审计使用保留的系统 actor，不产生网关调用。"""
    plugin = PluginService("sample")
    gateway = PermissionGateway(["audit.write"])
    plugin.set_context(PluginContext("sample", gateway))

    assert plugin.host_get_system_audit_user_id() == 1
    assert gateway.calls == []


def test_log_exception_without_context_falls_back_to_host_logger():
    """无绑定上下文时 Log.exception 回退到宿主日志器。"""
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        Log.exception("插件异常")


def test_context_plugins_facade_uses_target_plugin_id_argument():
    """plugins 门面以目标插件 ID 作为首参调用。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    result = ctx.plugins.call_api("target-plugin", "register", plugin_id="runner-1")

    assert result["operation"] == "plugins.call_api"
    assert gateway.calls == [
        ("plugins.call_api", ("target-plugin", "register"), {"plugin_id": "runner-1"})
    ]


def test_context_help_facade_uses_final_user_context():
    """help 门面以最终用户 ID 与查询词调用检索。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    result = ctx.help.search(7, "如何使用训练任务", language="zh-CN", limit=3)

    assert result["operation"] == "help.search"
    assert gateway.calls == [
        ("help.search", (7, "如何使用训练任务"), {
            "language": "zh-CN",
            "limit": 3,
        }),
    ]


def test_context_events_facade_exposes_subscribe_and_unsubscribe():
    """events 门面暴露订阅与退订并返回订阅对象。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    subscription = ctx.events.subscribe("sample.task.finished")
    ctx.events.unsubscribe("sample.task.finished")

    assert isinstance(subscription, EventSubscription)
    assert subscription.event_name == "sample.task.finished"
    assert gateway.calls == [
        ("events.subscribe", ("sample.task.finished", None), {}),
        ("events.unsubscribe", ("sample.task.finished",), {}),
    ]


def test_context_temp_storage_creates_and_cleans_directory(tmp_path):
    """temp_storage 在插件数据目录下创建并事后清理临时目录。"""
    gateway = RecordingGateway()
    gateway.storage_root = str(tmp_path / "plugin-data")
    ctx = PluginContext("sample", gateway)

    with ctx.temp_storage.tempdir(prefix="demo-") as tmpdir:
        path = Path(tmpdir)
        assert path.is_dir()
        assert path.name.startswith("demo-")
        assert str(path).startswith(str(tmp_path / "plugin-data" / ".plugin-tmp"))

    assert not Path(tmpdir).exists()
    assert gateway.calls[0] == ("storage.ensure_dir", (".plugin-tmp",), {})


def test_context_object_storage_upload_file_uses_host_write(tmp_path):
    """upload_file 经宿主 object_storage.write 上传文件内容。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)
    source = tmp_path / "payload.txt"
    source.write_text("hello", encoding="utf-8")

    result = ctx.object_storage.upload_file(str(source), "datasets/demo.txt", content_type="text/plain")

    assert result.key == "datasets/demo.txt"
    assert result.content_type == "text/plain"
    assert gateway.calls == [
        ("object_storage.write", ("datasets/demo.txt", b"hello"), {"content_type": "text/plain"}),
    ]


def test_context_object_storage_read_forwards_max_bytes():
    """read 把 max_bytes 上限转发给宿主网关。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    ctx.object_storage.read("datasets/demo.txt", max_bytes=4096)

    assert gateway.calls == [
        ("object_storage.read", ("datasets/demo.txt", "rb"), {"max_bytes": 4096}),
    ]


def test_context_object_storage_download_to_tempfile_uses_workspace(tmp_path, monkeypatch):
    """download_to_tempfile 先确保临时目录再以绝对预签名地址下载。"""
    gateway = RecordingGateway()
    gateway.storage_root = str(tmp_path / "plugin-data")
    gateway.presigned_get_url = "https://example.invalid/download/demo.txt"
    ctx = PluginContext("sample", gateway)

    class _FakeResponse:
        """模拟 urllib 响应对象：支持上下文管理且载荷只能读取一次。"""

        def __init__(self, payload: bytes):
            """保存待读取的字节载荷并标记为未消费。"""
            self._payload = payload
            self._consumed = False

        def __enter__(self):
            """返回自身以支持 with 语法。"""
            return self

        def __exit__(self, exc_type, exc, tb):
            """退出上下文时不吞掉异常。"""
            return False

        def read(self, size=-1):
            """返回完整载荷；重复读取返回空字节。"""
            if self._consumed:
                return b""
            self._consumed = True
            return self._payload

    def fake_urlopen(req, timeout=0):
        """返回固定下载内容的假 urlopen。"""
        return _FakeResponse(b"downloaded-bytes")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    temp_path = ctx.object_storage.download_to_tempfile("datasets/demo.txt", suffix=".txt")
    try:
        assert Path(temp_path).read_bytes() == b"downloaded-bytes"
        assert temp_path.startswith(str(tmp_path / "plugin-data" / ".plugin-tmp"))
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)

    assert gateway.calls[0] == ("storage.ensure_dir", (".plugin-tmp",), {})
    # 下载必须取绝对地址：对象存储降级为本地后端时签发的是 Panel 相对票据
    # 路径，直接交给 urlopen 会以「unknown url type」失败。
    assert gateway.calls[1] == (
        "object_storage.presigned_get",
        ("datasets/demo.txt",),
        {"expires_seconds": 900, "absolute": True},
    )


def test_fake_host_async_publish_waits_for_subscribers():
    """FakeHost 的异步发布等待订阅者处理完成。"""
    from src.plugin_sdk.testing import FakeHost

    ctx = FakeHost(plugin_id="sample").context()
    seen = []

    async def record(event):
        """让出事件循环后记录事件载荷。"""
        await asyncio.sleep(0)
        seen.append(event.data)

    ctx.events.subscribe("sample.updated", record)
    asyncio.run(ctx.events.publish_async("sample.updated", {"id": 2}, strict=True))
    assert seen == [{"id": 2}]


def test_context_events_facade_normalizes_event_objects():
    """events 门面把宿主原始载荷归一化为 PluginEvent。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)
    received = []

    def handler(event):
        """记录收到的事件类型、名称、载荷、来源插件与原始载荷。"""
        received.append((type(event), event.name, event.data, event.source_plugin, event.raw))

    ctx.events.subscribe("sample.task.finished", handler)
    wrapped_handler = gateway.calls[0][1][1]

    asyncio.run(wrapped_handler({
        "name": "sample.task.finished",
        "payload": {"job_id": "job-1"},
        "source_plugin": "sample-plugin",
        "timestamp": 123.45,
    }))
    asyncio.run(wrapped_handler({
        "payload": {"job_id": "job-2"},
    }))

    assert received[0][0] is PluginEvent
    assert received[0][1:] == (
        "sample.task.finished",
        {"job_id": "job-1"},
        "sample-plugin",
        {
            "name": "sample.task.finished",
            "payload": {"job_id": "job-1"},
            "source_plugin": "sample-plugin",
            "timestamp": 123.45,
        },
    )
    assert received[1][1:] == (
        "sample.task.finished",
        {"job_id": "job-2"},
        "",
        {"payload": {"job_id": "job-2"}},
    )


def test_plugin_capability_gateway_exposes_nodes_list_and_usage(monkeypatch):
    """能力网关暴露节点列表、详情与用量查询。"""
    dummy_context = SimpleNamespace(
        permissions=["node.info"],
        capability_set=None,
        has_permission=lambda permission: permission == "node.info",
    )
    dummy_plugin = SimpleNamespace(plugin_id="sample", context=dummy_context)
    gateway = PluginCapabilityGateway(dummy_plugin, {})

    node_summary = SimpleNamespace(uuid="n-1", name="node-1", ip="10.0.0.1", online=True, group_name="g")
    node_usage = SimpleNamespace(cpu_usage=11, memory_used=22, memory_total=33)

    class _NodeAdapter:
        """节点 port 适配器替身：返回预置的节点摘要与用量。"""

        def list(self, online_only=False):
            """返回节点摘要列表。"""
            return [node_summary] if online_only else [node_summary]

        def get(self, uuid):
            """按 uuid 返回节点详情字典。"""
            return {"uuid": uuid}

        def get_usage(self, uuid):
            """返回预置的节点用量对象。"""
            return node_usage

    monkeypatch.setattr("src.apps.plugin.core.port_adapters.NodePortAdapter", _NodeAdapter)

    class _VisibleNodes:
        """可见节点查询替身：只返回 n-1，避免单元测试触库。"""

        def values_list(self, field, flat=False):
            """返回可见节点 uuid 集合。"""
            return ["n-1"]

    monkeypatch.setattr(
        "src.apps.plugin.core.resource_guard.PluginResourceGuard.filter_visible_nodes",
        classmethod(lambda cls, *args, **kwargs: _VisibleNodes()),
    )
    monkeypatch.setattr(
        "src.apps.plugin.core.resource_guard.PluginResourceGuard.authorize_node",
        classmethod(lambda cls, *args, **kwargs: True),
    )

    assert gateway.call("nodes.list", True) == [node_summary]
    assert gateway.call("nodes.get", "n-1") == {"uuid": "n-1"}
    assert gateway.call("nodes.usage", "n-1") == node_usage


def test_plugin_capability_gateway_exposes_complete_node_operation_lifecycle(monkeypatch):
    """能力网关暴露节点操作的派发、结果查询与完成闭环。"""
    dummy_context = SimpleNamespace(
        permissions=["node.command"],
        has_permission=lambda permission: permission == "node.command",
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-runner", context=dummy_context),
        {},
    )
    calls = []

    class _HostOpsAdapter:
        """宿主操作 port 适配器替身：记录调用并返回固定结果。"""

        def __init__(self, plugin_id):
            """断言构造时注入的插件 ID。"""
            assert plugin_id == "sample-runner"

        def dispatch_node_file_action(self, *args):
            """记录文件操作派发并返回请求 ID。"""
            calls.append(("file", args))
            return {"request_id": "file-1"}

        def get_node_operation_result(self, *args):
            """记录结果查询并返回已完成状态。"""
            calls.append(("get", args))
            return {"status": "completed", "result": {"ok": True}}

        def complete_node_operation(self, *args):
            """记录操作完成并返回更新标记。"""
            calls.append(("complete", args))
            return {"updated": True}

    monkeypatch.setattr(
        "src.apps.plugin.core.port_adapters.HostOpsPortAdapter",
        _HostOpsAdapter,
    )
    actor = {"user_id": 7}

    assert gateway.call(
        "ops.dispatch_node_file_action", actor, "node-1", "mkdir", {"path": "/tmp/a"}
    ) == {"request_id": "file-1"}
    assert gateway.call("ops.get_node_operation_result", actor, "req-1") == {
        "status": "completed",
        "result": {"ok": True},
    }
    assert gateway.call(
        "ops.complete_node_operation", actor, "req-1", "completed", {"ok": True}, ""
    ) == {"updated": True}
    assert calls == [
        ("file", (actor, "node-1", "mkdir", {"path": "/tmp/a"})),
        ("get", (actor, "req-1")),
        ("complete", (actor, "req-1", "completed", {"ok": True}, "")),
    ]


def test_plugin_capability_gateway_node_operation_result_requires_node_command():
    """查询节点操作结果需要 node.command 权限。"""
    dummy_context = SimpleNamespace(
        permissions=[],
        has_permission=lambda _permission: False,
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-runner", context=dummy_context),
        {},
    )

    with pytest.raises(PermissionError, match="node.command"):
        gateway.call("ops.get_node_operation_result", {"user_id": 7}, "req-1")


def test_plugin_capability_gateway_allows_symmetric_event_cleanup():
    """事件订阅与退订操作对称可用。"""
    dummy_context = SimpleNamespace(
        permissions=["event.subscribe"],
        has_permission=lambda permission: permission == "event.subscribe",
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample", context=dummy_context),
        {},
    )

    assert gateway.call("events.subscribe_once", "sample.finished") == {
        "event": "sample.finished",
        "timeout_seconds": 30.0,
    }
    assert gateway.call("events.unsubscribe", "sample.finished") == {
        "event": "sample.finished",
        "unsubscribed": True,
    }


def test_plugin_capability_gateway_resolves_only_loaded_runner_kind(monkeypatch):
    """runner 解析只命中已加载且 KIND 匹配的插件。"""
    dummy_context = SimpleNamespace(
        permissions=["plugin.api"],
        has_permission=lambda permission: permission == "plugin.api",
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-scheduler", context=dummy_context),
        {},
    )
    docker = SimpleNamespace(KIND="docker")
    venv_service = SimpleNamespace(KIND="venv")
    venv = SimpleNamespace(KIND=None, sdk_service=venv_service)
    monkeypatch.setattr(
        PluginRegistry,
        "get_all_plugins",
        lambda self: {
            "sample-runner-venv": venv,
            "sample-runner-docker": docker,
        },
    )

    assert gateway.call("runners.resolve", "docker") == "sample-runner-docker"
    assert gateway.call("runners.resolve", "venv") == "sample-runner-venv"
    assert gateway.call("runners.resolve", "unknown") is None


@pytest.mark.django_db(transaction=True)
def test_plugin_capability_gateway_serializes_secret_reference(monkeypatch):
    """密钥操作序列化为引用返回并记录审计 actor。"""
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.ports.secrets import (
        SecretClaimReference,
        SecretCompareDeleteResult,
        SecretReference,
    )

    dummy_context = SimpleNamespace(
        permissions=["plugin.secret.write"],
        has_permission=lambda permission: permission == "plugin.secret.write",
    )
    dummy_plugin = SimpleNamespace(plugin_id="sample", context=dummy_context)
    gateway = PluginCapabilityGateway(dummy_plugin, {})
    requests = []
    audits = []
    prepared_marker = object()

    class _SecretAdapter:
        """密钥 port 适配器替身：校验预准备标记、记录请求并返回引用对象。"""

        def prepare_write(self, request):
            """返回预准备标记对象。"""
            return prepared_marker

        def store(self, request, *, prepared_value: object):
            """校验预准备标记后记录请求并返回密钥引用。"""
            assert prepared_value is prepared_marker
            requests.append(request)
            return SecretReference(
                plugin_id=request.plugin_id,
                namespace=request.namespace,
                key=request.key,
                secret_ref=f"plugin-secret://{request.plugin_id}/{request.namespace}/{request.key}",
                key_version=2,
                masked_value="***ENCRYPTED***",
                metadata={"purpose": "test"},
            )

        def claim(self, request, *, prepared_value: object):
            """校验预准备标记后记录请求并返回认领引用。"""
            assert prepared_value is prepared_marker
            requests.append(request)
            return SecretClaimReference(
                reference=SecretReference(
                    plugin_id=request.plugin_id,
                    namespace=request.namespace,
                    key=request.key,
                    secret_ref=f"plugin-secret://{request.plugin_id}/{request.namespace}/{request.key}",
                    key_version=2,
                    masked_value="***ENCRYPTED***",
                    metadata={"purpose": "test"},
                ),
                claim_token=request.claim_token,
                claim_id="00000000-0000-0000-0000-000000000001",
                claim_generation=1,
                created=True,
            )

        def delete_claim(self, request):
            """记录请求并返回比对删除成功结果。"""
            requests.append(request)
            return SecretCompareDeleteResult(deleted=True, replayed=False, stale=False)

    monkeypatch.setattr("src.apps.plugin.core.port_adapters.SecretPortAdapter", _SecretAdapter)
    monkeypatch.setattr(
        "src.apps.plugin.core.sdk_adapter._audit_secret_access",
        lambda *args, **kwargs: audits.append((args, kwargs)),
    )

    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="sample",
        capability="plugin.route",
        callable_name="secret-test",
        actor_user_id=42,
        request_id="secret-request-1",
    )
    with InvocationContextManager(invocation):
        result = gateway.call("secrets.store", "project-1", "TOKEN", "secret")
        claimed = gateway.call("secrets.claim", "project-1", "TOKEN", "secret", "claim-1")
        deleted = gateway.call(
            "secrets.delete_claim",
            "project-1",
            "TOKEN",
            "claim-1",
            "00000000-0000-0000-0000-000000000001",
            1,
        )

    assert result == {
        "plugin_id": "sample",
        "namespace": "project-1",
        "key": "TOKEN",
        "secret_ref": "plugin-secret://sample/project-1/TOKEN",
        "key_version": 2,
        "masked_value": "***ENCRYPTED***",
        "metadata": {"purpose": "test"},
        "expires_at": None,
        "revoked": False,
    }
    assert claimed == {
        **result,
        "claim_token": "claim-1",
        "claim_id": "00000000-0000-0000-0000-000000000001",
        "claim_generation": 1,
        "created": True,
    }
    assert deleted == {"deleted": True, "replayed": False, "stale": False}
    assert [request.actor_id for request in requests] == [42, 42, 42]
    assert [event[1]["actor_id"] for event in audits] == [42, 42, 42]
    assert [event[1]["result"] for event in audits] == ["stored", "created", "deleted"]


@pytest.mark.django_db
def test_node_port_adapter_reads_node_baseinfo_relation():
    """节点 port 适配器读取节点与基础信息关联字段。"""
    from src.apps.node_manager.models import Node, Node_BaseInfo
    from src.apps.plugin.core.port_adapters import NodePortAdapter

    node = Node.objects.create(
        name=f"node-{secrets.token_hex(4)}",
        token_hash=secrets.token_hex(16),
        token_salt=secrets.token_hex(16),
        description="demo",
        protocol_version=10,
        capabilities=["node:heartbeat", "node:exec_shell_single"],
        safe_flags={"execute_command": True, "load_plugins": True},
    )
    Node_BaseInfo.objects.create(
        node=node,
        system="Linux",
        hostname="GPU-Server",
        memory_total=64 * 1024**3,
        core_count=16,
        processor_count=32,
        online=True,
    )

    adapter = NodePortAdapter()
    summaries = adapter.list(online_only=True)
    detail = adapter.get(str(node.uuid))

    assert summaries and summaries[0].uuid == str(node.uuid)
    assert summaries[0].online is True
    assert summaries[0].protocol_version == 10
    assert summaries[0].capabilities == ("node:heartbeat", "node:exec_shell_single")
    assert summaries[0].safe_flags == {"execute_command": True, "load_plugins": True}
    assert detail is not None
    assert detail.uuid == str(node.uuid)
    assert detail.os == "Linux"
    assert detail.cpu_count == 16
    assert detail.memory_total == 64 * 1024**3
    assert detail.protocol_version == 10
    assert detail.capabilities == ("node:heartbeat", "node:exec_shell_single")
    assert detail.safe_flags == {"execute_command": True, "load_plugins": True}


@pytest.mark.django_db
def test_node_port_adapter_prefers_live_gateway_route_over_stale_database_flag(monkeypatch) -> None:
    """跨进程插件查询节点时应以网关路由覆盖滞后的数据库状态。"""

    from src.apps.node_manager.models import Node, Node_BaseInfo
    from src.apps.plugin.core.port_adapters import NodePortAdapter

    node = Node.objects.create(
        name=f"redis-online-{secrets.token_hex(4)}",
        token_hash=secrets.token_hex(16),
        token_salt=secrets.token_hex(16),
        description="redis session wins",
    )
    Node_BaseInfo.objects.create(
        node=node,
        system="Linux",
        hostname="GPU-Server",
        memory_total=64 * 1024**3,
        core_count=16,
        processor_count=32,
        online=False,
    )
    monkeypatch.setattr(
        "src.apps.node_manager.utils.node_cache.get_node_gateway_route",
        lambda _uuid: {"internal_grpc_addr": "gateway:9443"},
    )

    summaries = NodePortAdapter().list(online_only=True)
    detail = NodePortAdapter().get(str(node.uuid))

    assert any(summary.uuid == str(node.uuid) and summary.online for summary in summaries)
    assert detail is not None
    assert detail.online is True


def test_sdk_adapter_binds_plain_handlers_without_event_normalization():
    """普通 handler 绑定不做事件归一化，原样透传参数。"""
    received = []

    class DummyAdapter:
        """最小适配器替身：直接同步/异步调用 handler。"""

        def _invoke(self, handler, *args, **kwargs):
            """同步调用 handler。"""
            return handler(*args, **kwargs)

        async def _invoke_async(self, handler, *args, **kwargs):
            """异步调用 handler。"""
            return await handler(*args, **kwargs)

    dummy = DummyAdapter()

    def handler(payload):
        """记录收到的 payload。"""
        received.append(payload)

    bound = SdkPluginAdapter.bind_external_handler(dummy, handler)

    sentinel = {"route": "projects/create"}
    bound(sentinel)

    assert received == [sentinel]


def test_sdk_adapter_normalizes_event_handlers():
    """事件 handler 绑定后收到归一化的 PluginEvent。"""
    received = []

    class DummyAdapter:
        """最小适配器替身：直接同步/异步调用 handler。"""

        def _invoke(self, handler, *args, **kwargs):
            """同步调用 handler。"""
            return handler(*args, **kwargs)

        async def _invoke_async(self, handler, *args, **kwargs):
            """异步调用 handler。"""
            return await handler(*args, **kwargs)

    dummy = DummyAdapter()

    async def handler(event):
        """记录归一化事件的类型、名称、载荷与原始载荷。"""
        received.append((type(event), event.name, event.data, event.raw))

    bound = SdkPluginAdapter.bind_event_handler(dummy, handler, default_name="sample.task.finished")

    asyncio.run(bound({
        "payload": {"job_id": "job-1"},
    }))

    assert received == [
        (
            PluginEvent,
            "sample.task.finished",
            {"job_id": "job-1"},
            {"payload": {"job_id": "job-1"}},
        )
    ]


def test_sdk_adapter_passes_context_and_normalizes_host_events():
    """事件 handler 收到 SDK 上下文与归一化宿主事件。"""
    from src.apps.plugin.core.event_bus import Event
    received = []
    class Adapter:
        """继承真实适配器调用逻辑的最小替身，仅补充 SDK 上下文。"""

        _sdk_context = object()

        def _invoke(self, handler, *args, **kwargs):
            """委托真实 SdkPluginAdapter._invoke 实现。"""
            return SdkPluginAdapter._invoke(self, handler, *args, **kwargs)

    adapter = Adapter()

    def handler(ctx, event):
        """记录上下文、事件名、载荷与来源插件。"""
        received.append((ctx, event.name, event.data, event.source_plugin))
    bound = SdkPluginAdapter.bind_event_handler(adapter, handler)
    assert not asyncio.iscoroutinefunction(bound)
    bound(Event("sample.changed", {"id": 7}, "provider-demo"))
    assert received == [(adapter._sdk_context, "sample.changed", {"id": 7}, "provider-demo")]


def test_plugin_service_adapter_normalizes_host_event_handlers():
    """PluginServiceAdapter 归一化宿主事件并在调用线程同步执行。"""
    import inspect
    import threading

    from src.apps.plugin.core.event_bus import Event
    from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter

    received = []
    caller_thread_id = threading.get_ident()

    class DummyAdapter:
        """最小适配器替身：直接同步/异步调用已绑定 handler。"""

        def _invoke_bound(self, handler, *args, **kwargs):
            """同步调用 handler。"""
            return handler(*args, **kwargs)

        async def _invoke_async_bound(self, handler, *args, **kwargs):
            """异步调用 handler。"""
            return await handler(*args, **kwargs)

    def handler(event):
        """记录事件对象与收到它的线程 ID。"""
        received.append((event, threading.get_ident()))

    bound = PluginServiceAdapter.bind_event_handler(
        DummyAdapter(),
        handler,
        default_name="node.accelerator_inventory.updated",
    )
    host_event = Event(
        "node.accelerator_inventory.updated",
        {"node_uuid": "node-1", "accelerators": []},
        "system",
    )

    assert inspect.iscoroutinefunction(bound) is False
    bound(host_event)

    assert len(received) == 1
    assert received[0][0] == PluginEvent(
        name="node.accelerator_inventory.updated",
        data={"node_uuid": "node-1", "accelerators": []},
        source_plugin="system",
        timestamp=host_event.timestamp,
        raw=host_event,
    )
    assert received[0][1] == caller_thread_id


def test_plugin_service_event_handler_rebinds_target_plugin_over_publisher_context():
    """事件处理期间绑定目标插件而非发布者上下文。"""
    from types import SimpleNamespace

    from src.apps.plugin.core.event_bus import Event
    from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
    from src.plugin_sdk.runtime import bind_plugin, get_plugin

    class DummyAdapter:
        """目标插件适配器替身：直接同步调用已绑定 handler。"""

        plugin_id = "target-plugin"

        def _invoke_bound(self, handler, *args, **kwargs):
            """同步调用 handler。"""
            return handler(*args, **kwargs)

    target = DummyAdapter()
    source = SimpleNamespace(plugin_id="source-plugin")
    seen = []

    def handler(_event):
        """记录处理期间绑定的目标插件 ID。"""
        seen.append(get_plugin("target-plugin").plugin_id)

    bound = PluginServiceAdapter.bind_event_handler(target, handler, default_name="sample.event")
    with bind_plugin(source):
        bound(Event("sample.event", {}))

    assert seen == ["target-plugin"]


def test_context_events_subscribe_once_without_handler_closes_after_first_event():
    """无 handler 的 subscribe_once 在首个事件后自动关闭并退订。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    subscription = ctx.events.subscribe_once("sample.task.finished")
    wrapped_handler = gateway.calls[0][1][1]

    asyncio.run(wrapped_handler({"name": "sample.task.finished", "data": {"job_id": "job-1"}}))

    assert subscription.closed
    assert gateway.calls[-1] == ("events.unsubscribe", ("sample.task.finished",), {})


def test_plugin_service_event_decorator_registers_declared_events():
    """event_handlers 声明进入 SDK 定义并可取回绑定 handler。"""
    class SamplePlugin(PluginService):
        """声明事件处理器的示例插件替身。"""

        plugin_id = "sample"

        def on_job_settled(self, ctx, event):
            """返回上下文插件 ID 与事件对象的字典。"""
            return {"ctx": ctx.plugin_id, "event": event}

        event_handlers = {"sample.task.finished": on_job_settled}

    plugin = SamplePlugin()

    definition = plugin.sdk_definition()

    assert "sample.task.finished" in definition.events
    assert definition.get_event_handler("sample.task.finished") is not SamplePlugin.on_job_settled


def test_plugin_service_cleanup_stack_runs_once():
    """清理栈重复调用 cleanup 只执行一次。"""
    class SamplePlugin(PluginService):
        """最小示例插件：仅用于验证清理栈行为。"""

        plugin_id = "sample"

    plugin = SamplePlugin()
    called = []

    plugin.register_cleanup(lambda: called.append("cleanup"))
    plugin.cleanup()
    plugin.cleanup()

    assert called == ["cleanup"]


def test_plugin_service_subscribe_event_tracks_runtime_event_names():
    """subscribe_event 跟踪运行时事件名并在关闭后退订。"""
    gateway = PermissionGateway(["event.subscribe"])
    ctx = PluginContext("sample", gateway)
    received = []

    class SamplePlugin(PluginService):
        """订阅事件测试用的示例插件替身。"""

        plugin_id = "sample"

    plugin = SamplePlugin()
    plugin.set_context(ctx)

    def handler(ctx, event):
        """记录上下文插件 ID、事件类型、名称与载荷。"""
        received.append((ctx.plugin_id, type(event), event.name, event.data))

    subscription = plugin.subscribe_event("sample.task.finished", handler)
    wrapped_handler = gateway.calls[0][1][1]

    asyncio.run(wrapped_handler({"name": "sample.task.finished", "data": {"job_id": "job-1"}}))

    assert "sample.task.finished" in plugin.event_subscriptions()
    assert received == [("sample", PluginEvent, "sample.task.finished", {"job_id": "job-1"})]
    assert isinstance(subscription, EventSubscription)

    subscription.close()

    assert subscription.closed
    assert "sample.task.finished" not in plugin.event_subscriptions()
    assert gateway.calls[-1] == ("events.unsubscribe", ("sample.task.finished",), {})


def test_plugin_service_subscribe_once_closes_after_first_event():
    """subscribe_once 收到首个事件后关闭并退订。"""
    gateway = PermissionGateway(["event.subscribe"])
    ctx = PluginContext("sample", gateway)
    received = []

    class SamplePlugin(PluginService):
        """一次性订阅测试用的示例插件替身。"""

        plugin_id = "sample"

    plugin = SamplePlugin()
    plugin.set_context(ctx)

    def handler(ctx, event):
        """记录上下文插件 ID 与事件载荷。"""
        received.append((ctx.plugin_id, event.data))

    subscription = plugin.subscribe_once("sample.task.finished", handler)
    wrapped_handler = gateway.calls[0][1][1]

    asyncio.run(wrapped_handler({"name": "sample.task.finished", "data": {"job_id": "job-1"}}))

    assert received == [("sample", {"job_id": "job-1"})]
    assert subscription.closed
    assert "sample.task.finished" not in plugin.event_subscriptions()
    assert gateway.calls[-1] == ("events.unsubscribe", ("sample.task.finished",), {})


def test_plugin_service_subscribe_once_uses_declared_event_port():
    """subscribe_once 经声明的事件 port 完成订阅与退订。"""
    class SamplePlugin(PluginService):
        """声明事件 port 订阅测试用的示例插件替身。"""

        plugin_id = "sample"

    gateway = PermissionGateway(["event.subscribe"])
    plugin = SamplePlugin()
    plugin.set_context(PluginContext("sample", gateway))
    received = []

    def handler(ctx, event):
        """记录上下文插件 ID、事件名与载荷。"""
        received.append((ctx.plugin_id, event.name, event.data))

    subscription = plugin.subscribe_once("sample.task.finished", handler)
    wrapped_handler = gateway.calls[0][1][1]

    asyncio.run(wrapped_handler({"name": "sample.task.finished", "data": {"job_id": "job-1"}}))

    assert received == [("sample", "sample.task.finished", {"job_id": "job-1"})]
    assert subscription.closed
    assert "sample.task.finished" not in plugin.event_subscriptions()
    assert gateway.calls[-1] == ("events.unsubscribe", ("sample.task.finished",), {})


def test_context_exposes_core_facades():
    """上下文暴露 settings/messages/object_storage/scheduler/auth 核心门面。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)
    gateway.presigned_get_url = "https://example.invalid/artifact.bin"

    assert ctx.settings.get("enabled", True)["operation"] == "settings.get"
    assert ctx.messages.send({"title": "hello"})["operation"] == "messages.send"
    assert ctx.object_storage.presigned_get("artifact.bin", expires_seconds=60) == "https://example.invalid/artifact.bin"
    assert ctx.scheduler.list_jobs()["operation"] == "scheduler.list_jobs"
    assert ctx.auth.two_factor_state(1)["operation"] == "auth.two_factor_state"

    assert ("settings.get", ("enabled", True), {}) in gateway.calls


@pytest.mark.asyncio
async def test_context_exposes_async_realtime_facade():
    """realtime 门面支持异步组播发送。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    result = await ctx.realtime.send_group("plugin.sample", {"type": "ping"})

    assert result["operation"] == "realtime.send_group"
    assert gateway.calls == [("realtime.send_group", ("plugin.sample", {"type": "ping"}), {})]


def test_bind_context_scopes_current_context():
    """未绑定上下文时 get_context 抛出 RuntimeError。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    with pytest.raises(RuntimeError):
        get_context()


def test_response_helpers_delegate_to_current_context():
    """响应辅助函数委托当前上下文并在绑定结束后失效。"""
    gateway = RecordingGateway()
    ctx = PluginContext("sample", gateway)

    with bind_context(ctx):
        result = api_success(data={"ok": True}, message="created")

    assert result["operation"] == "http.success"
    assert gateway.calls == [
        ("http.success", ({"ok": True}, "created"), {"http_status": 200})
    ]

    with bind_context(ctx):
        assert get_context() is ctx

    with pytest.raises(RuntimeError):
        get_context()


def test_plugin_service_host_methods_require_sdk_gateway_permissions():
    """宿主方法按 SDK 网关权限放行或拒绝。"""
    class SamplePlugin(PluginService):
        """权限门控测试用的示例插件替身。"""

        plugin_id = "sample"

    plugin = SamplePlugin()

    with bind_context(PluginContext("sample", PermissionGateway([]))):
        with pytest.raises(PermissionError):
            plugin.host_register_worker_handler("sample.task", lambda payload: payload)

    with bind_context(PluginContext("sample", PermissionGateway(["worker.handler"]))):
        result = plugin.host_register_worker_handler("sample.task", lambda payload: payload)

    assert result["operation"] == "workers.register_handler"


def test_plugin_service_worker_handler_is_unregistered_on_cleanup():
    """PluginService 清理时必须注销通过宿主注册的 Worker handler。"""
    class SamplePlugin(PluginService):
        """Worker 注销测试用的示例插件替身。"""

        plugin_id = "sample"

    gateway = PermissionGateway(["worker.handler"])
    plugin = SamplePlugin()
    plugin.set_context(PluginContext("sample", gateway))

    plugin.host_register_worker_handler("sample.task", lambda payload: payload)
    plugin.cleanup()

    assert [call[0] for call in gateway.calls] == [
        "workers.register_handler",
        "workers.unregister_handler",
    ]
    assert gateway.calls[-1][1] == ("sample.task",)


def test_plugin_service_adapter_unload_runs_registered_cleanup():
    """宿主卸载 SDK 插件时必须执行 PluginService 的资源清理栈。"""
    cleanup_calls = []

    class SamplePlugin(PluginService):
        """卸载清理测试用的示例插件替身。"""

        plugin_id = "sample"

        def on_unload(self):
            """记录卸载钩子被调用。"""
            cleanup_calls.append("on_unload")

    service = SamplePlugin()
    service.register_cleanup(lambda: cleanup_calls.append("cleanup"))
    adapter_class = build_sdk_plugin_class(
        "sample",
        SimpleNamespace(plugin=service),
        {},
    )
    adapter = adapter_class()
    adapter.set_context(_host_plugin_context("sample"))

    adapter.on_unload()

    assert cleanup_calls == ["on_unload", "cleanup"]


def test_plugin_service_adapter_injects_scm_facade_into_wrapped_host_context():
    """SDK 服务通过标准宿主上下文获得中性的 SCM port。"""
    class SamplePlugin(PluginService):
        """SCM 门面注入测试用的示例插件替身。"""

        plugin_id = "sample"

    service = SamplePlugin()
    adapter_class = build_sdk_plugin_class(
        "sample",
        SimpleNamespace(plugin=service),
        {"permissions": ["scm.provider.register"]},
    )
    adapter = adapter_class()

    adapter.set_context(_host_plugin_context("sample", permissions=("scm.provider.register",)))

    assert service.context.scm is adapter._sdk_context.scm


def test_plugin_service_adapter_api_v2_binds_the_complete_sdk_context():
    """api_version 2 适配器绑定完整 SDK 上下文（含 data/network）。"""
    class SamplePlugin(PluginService):
        """api_version 2 上下文绑定测试用的示例插件替身。"""

        plugin_id = "sample"

    service = SamplePlugin()
    adapter_class = build_sdk_plugin_class(
        "sample",
        SimpleNamespace(plugin=service),
        {"api_version": 2},
    )
    adapter = adapter_class()

    adapter.set_context(_host_plugin_context("sample"))

    assert service.context is adapter._sdk_context
    assert service.context.data is not None
    assert service.context.network is not None


def test_plugin_service_adapter_api_v2_workers_facade_uses_host_worker_port():
    """api_version 2 的 worker 门面使用宿主 worker port 注册处理器。"""
    from src.apps.workers.task_queue import get_handler, unregister_handler

    class SamplePlugin(PluginService):
        """api_version 2 Worker 门面测试用的示例插件替身。"""

        plugin_id = "sample"

    service = SamplePlugin()
    adapter_class = build_sdk_plugin_class(
        "sample",
        SimpleNamespace(plugin=service),
        {"api_version": 2, "permissions": ["worker.handler"]},
    )
    adapter = adapter_class()
    adapter.set_context(_host_plugin_context("sample", permissions=("worker.handler",)))
    unregister_handler("sample.task")

    try:
        handler = lambda payload: payload
        assert service.host_register_worker_handler("sample.task", handler) is handler
        assert get_handler("sample.task") is not None
    finally:
        service.cleanup()
        unregister_handler("sample.task")


def test_plugin_service_raw_redis_client_requires_cache_permission(monkeypatch):
    """裸 Redis 客户端按 cache.read/cache.write 权限区分放行。"""
    class SamplePlugin(PluginService):
        """Redis 权限测试用的示例插件替身。"""

        plugin_id = "sample"

    def fake_get_redis_client(key=None, *, write=False):
        """返回带 key 与 write 标记的假客户端字典。"""
        return {"key": key, "write": write}

    monkeypatch.setattr("src.util.redis_client.get_redis_client", fake_get_redis_client)
    plugin = SamplePlugin()

    with bind_context(PluginContext("sample", PermissionGateway(["cache.read"]))):
        assert plugin.host_get_redis_client(key="sample:") == {"key": "sample:", "write": False}
        with pytest.raises(PermissionError):
            plugin.host_get_redis_client(key="sample:", write=True)

    with bind_context(PluginContext("sample", PermissionGateway(["cache.write"]))):
        assert plugin.host_get_redis_client(key="sample:", write=True) == {"key": "sample:", "write": True}


def test_plugin_service_high_risk_host_ops_require_permissions():
    """节点命令与制品上传等高危宿主操作按权限放行。"""
    class SamplePlugin(PluginService):
        """高危宿主操作测试用的示例插件替身。"""

        plugin_id = "sample"

    plugin = SamplePlugin()

    with bind_context(PluginContext("sample", PermissionGateway([]))):
        with pytest.raises(PermissionError):
            plugin.host_execute_command_on_node("node-1", "uptime")
        with pytest.raises(PermissionError):
            plugin.host_request_node_artifact_upload({}, "node-1", "/tmp/a.log", "logs/a.log")

    with bind_context(PluginContext("sample", PermissionGateway(["command.execute_node", "plugin.artifact.upload"]))):
        command_result = plugin.host_execute_command_on_node("node-1", "uptime")
        upload_result = plugin.host_request_node_artifact_upload({}, "node-1", "/tmp/a.log", "logs/a.log")

    assert command_result["operation"] == "command.execute_on_node"
    assert upload_result["operation"] == "artifacts.request_upload"


def test_sdk_adapter_api_v2_keeps_declared_data_client_separate_from_v1_models():
    """api_version 2 保留声明的数据客户端，与 v1 模型隔离。"""
    class SamplePlugin(PluginService):
        """数据客户端隔离测试用的示例插件替身。"""

        plugin_id = "sample"

    module = SimpleNamespace(plugin=SamplePlugin())
    adapter_class = build_sdk_plugin_class("sample", module, {"api_version": 2})
    adapter = adapter_class()
    adapter.set_context(_host_plugin_context("sample"))

    assert adapter.sdk_service.context is adapter._sdk_context
    assert adapter.sdk_service.context.data is not None


@pytest.mark.parametrize(
    "plugin_object",
    [
        pytest.param(lambda: SimpleNamespace(plugin=_declarative_plugin("sample")), id="declarative"),
        pytest.param(lambda: SimpleNamespace(plugin=_service_plugin("sample")), id="service"),
    ],
)
def test_sdk_adapter_exposes_injected_plugin_dir(monkeypatch, plugin_object):
    """两条适配路径都必须把宿主注入的插件根目录暴露给插件代码。

    ``SdkPluginAdapter`` / ``PluginServiceAdapter`` 都不走 ``BasePlugin.__init__``，
    因此 ``plugin_dir`` 只能由 ``build_sdk_plugin_class`` 注入；缺了它，插件侧
    读写 ``ctx.plugin_dir`` 或让 ``StoragePortAdapter`` 拼数据目录都会失败。
    """
    module = plugin_object()
    adapter_class = build_sdk_plugin_class("sample", module, {"api_version": 2}, plugin_dir="/srv/plugins/sample")
    adapter = adapter_class()

    assert adapter.plugin_dir == "/srv/plugins/sample"
    # 网关与 SDK 上下文都必须转发同一个目录，不能靠调用方兜底成空串。
    assert adapter._gateway.plugin_dir == "/srv/plugins/sample"
    assert adapter._sdk_context.plugin_dir == "/srv/plugins/sample"


def _declarative_plugin(plugin_id: str):
    """构造声明式 SDK 插件定义对象。"""
    from src.plugin_sdk.definition import Plugin as SdkPluginDefinition

    return SdkPluginDefinition(plugin_id)


def _service_plugin(plugin_id: str):
    """构造带指定 ID 的 PluginService 实例。"""
    class ServicePlugin(PluginService):
        """无附加行为的 PluginService 最小子类。"""

        pass

    service = ServicePlugin()
    service.plugin_id = plugin_id
    return service
