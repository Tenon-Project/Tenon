"""ArtifactUploadPort 的安全边界测试。

覆盖跨节点越权、跨用户与跨插件状态查询、命名空间隔离与路径穿越、
大小与摘要复核、审计脱敏以及畸形节点回包的拒绝行为。
"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.node_manager.workers.gateway_async_handlers import _on_artifact_upload_result
from src.apps.plugin.core.port_adapters import (
    ArtifactUploadPortAdapter,
    verify_artifact_upload_worker,
)
from src.apps.plugin.ports.artifact import ArtifactUploadRequest
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.storage import PresignedPutResult
from src.gen.tenon_proto.method_policy import METHOD_POLICIES


PLUGIN_ID = "sample-plugin"
NODE_UUID = "node-allowed-uuid"


class _FakeFileRpc:
    """记录调用参数的假文件 RPC，用于断言是否发生节点派发。"""

    sent: list[tuple[str, dict]] = []

    def artifact_upload(self, node_uuid, **kwargs):
        """记录一次上传派发并返回成功。"""
        type(self).sent.append((node_uuid, kwargs))
        return {"ok": True}

    @classmethod
    def reset(cls):
        """清空派发记录。"""
        cls.sent = []


class _FakeStorage:
    """受限的假对象存储，模拟插件命名空间隔离与非法 key 拒绝。"""

    def __init__(self, plugin_id):
        """记录所属插件 id 用于跨插件隔离判定。"""
        self._plugin_id = plugin_id

    def presigned_put_url(self, plugin_id, key, *, expires_seconds, content_type, max_size_bytes):
        """签发预签名上传 URL；跨插件或非法命名空间 key 抛 PermissionError。"""
        if plugin_id != self._plugin_id:
            raise PermissionError("cross-plugin")
        if not key or key.startswith("plugin/") or ".." in key.split("/"):
            raise PermissionError(f"invalid namespace key: {key!r}")
        return PresignedPutResult(
            url="https://s3.local/bucket/x?sig=fake",
            headers=(("Content-Type", content_type),),
            fields=(),
            expires_at=1_700_000_000 + expires_seconds,
            object_key=f"plugin/{plugin_id}/{key}",
            max_size_bytes=max_size_bytes,
            content_type=content_type,
        )


def _node_access(actor, node_uuid):
    """校验执行者是否有权访问目标节点，超级用户放行。"""
    if actor.is_superuser:
        return
    allowed = set(actor.allowed_nodes or ())
    if node_uuid not in allowed:
        raise PermissionError(f"actor 无权访问节点: {node_uuid}")


@pytest.fixture(autouse=True)
def _clear_cache(settings):
    """用本地内存缓存替换默认缓存并在用例前后清空。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    from django.core.cache import cache
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def fake_rpc():
    """提供重置后的假文件 RPC。"""
    _FakeFileRpc.reset()
    yield _FakeFileRpc()


@pytest.fixture
def adapter(fake_rpc):
    """构造被测上传端口适配器，注入假存储与固定时钟。"""
    storage = _FakeStorage(PLUGIN_ID)
    return ArtifactUploadPortAdapter(
        storage_adapter_factory=lambda pid: storage,
        node_access_check=_node_access,
        file_rpc=fake_rpc,
        clock=lambda: 1_700_000_000,
    )


def _request(**overrides):
    """构造上传请求，允许按字段覆盖默认值。"""
    base = dict(
        plugin_id=PLUGIN_ID,
        node_uuid=NODE_UUID,
        local_path="/var/output/file.bin",
        namespace_key="ckpt/a.bin",
        checksum_algo="sha256",
        max_size_bytes=1024 * 1024,
        content_type="application/octet-stream",
        expires_seconds=600,
    )
    base.update(overrides)
    return ArtifactUploadRequest(**base)


def test_cross_node_access_denied(adapter):
    """请求他人节点时拒绝，且不得向该节点派发任何命令。"""
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=("mine-only",))
    with pytest.raises(PermissionError):
        adapter.request_upload(actor, _request(node_uuid="someone-elses-uuid"))
    assert _FakeFileRpc.sent == [], "must not dispatch to unauthorized node"


def test_cross_user_status_query_denied(adapter):
    """其他用户不得查询他人的上传状态。"""
    actor_a = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor_a, _request())
    with pytest.raises(PermissionError, match="无权"):
        adapter.get_status(PLUGIN_ID, requesting_user_id=99, request_id=handle.request_id)


def test_cross_plugin_status_query_denied(adapter):
    """其他插件不得查询本插件的上传状态。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request())
    with pytest.raises(PermissionError, match="不属于插件"):
        adapter.get_status("other-plugin", requesting_user_id=10, request_id=handle.request_id)


def test_node_namespace_isolation(adapter):
    """不得借用他人插件命名空间的 key。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    with pytest.raises(PermissionError, match="invalid namespace key"):
        adapter.request_upload(actor, _request(namespace_key="plugin/other-plugin/foo"))


def test_namespace_path_traversal_denied(adapter):
    """命名空间 key 中的路径穿越必须被拒绝。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    with pytest.raises(PermissionError, match="invalid namespace key"):
        adapter.request_upload(actor, _request(namespace_key="../escape/foo"))


def test_oversize_node_response_rejected(adapter):
    """节点回报超过上传上限的大小时判为失败。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request(max_size_bytes=1024))
    with (
        patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False),
        patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
    ):
        _on_artifact_upload_result(NODE_UUID, {
            "request_id": handle.request_id,
            "status": "completed",
            "checksum_hex": "ab" * 32,
            "size_bytes": 99_999_999,
        })
    with patch("src.util.s3Utils.get_s3_object_info") as object_info:
        object_info.return_value = type("Info", (), {"size": 99_999_999, "etag": "etag-1"})()
        verify_artifact_upload_worker({"request_id": handle.request_id})
    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "failed"
    assert "大小超过上传上限" in (result.error or "")


def test_checksum_mismatch_marked_failed(adapter):
    """节点声称的摘要必须与 Panel 从对象存储计算的摘要相同。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request(max_size_bytes=2_000_000))

    with (
        patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False),
        patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
    ):
        _on_artifact_upload_result(NODE_UUID, {
            "request_id": handle.request_id,
            "status": "completed",
            "checksum_hex": "ab" * 32,
            "size_bytes": 500,
        })
    with (
        patch("src.util.s3Utils.get_s3_object_info", return_value=type("Info", (), {"size": 500, "etag": "etag-1"})()),
        patch("src.util.s3Utils.calculate_s3_object_digest", return_value="cd" * 32),
    ):
        verify_artifact_upload_worker({"request_id": handle.request_id})

    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "failed"
    assert "摘要不一致" in (result.error or "")


def test_artifact_grpc_rpcs_signed_critical():
    """制品上传与事件上报的 gRPC 方法必须标记为签名关键方法。"""
    assert METHOD_POLICIES["/tenon.node.v1.FileService/ArtifactUpload"].critical is True
    assert METHOD_POLICIES["/tenon.gateway.v1.NodeAsyncEventService/ReportEvent"].critical is True


def test_unknown_payload_field_rejected(adapter):
    """节点回包中的未知字段不得影响状态判定。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request())
    with patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False):
        _on_artifact_upload_result(NODE_UUID, {
            "request_id": handle.request_id,
            "status": "completed",
            "size_bytes": 100,
            "evil_field": "ignore-me",
        })
    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "pending"


def test_audit_emitted_on_request_and_completion(adapter):
    """请求与完成均写审计，且审计内容不得泄漏预签名 URL。"""
    actor = ActorContext(user_id=77, is_superuser=True)
    audit_calls: list[dict] = []

    def _capture(**kwargs):
        """收集审计写入参数供后续断言。"""
        audit_calls.append({
            "user": kwargs["actor"],
            "action": kwargs["action_id"],
            "content": kwargs["content"],
        })

    with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
        handle = adapter.request_upload(actor, _request(max_size_bytes=2_000_000))

        with (
            patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False),
            patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
        ):
            _on_artifact_upload_result(NODE_UUID, {
                "request_id": handle.request_id,
                "status": "completed",
                "checksum_hex": "ab" * 32,
                "size_bytes": 500,
            })
        with (
            patch("src.util.s3Utils.get_s3_object_info", return_value=type("Info", (), {"size": 500, "etag": "etag-x"})()),
            patch("src.util.s3Utils.calculate_s3_object_digest", return_value="ab" * 32),
        ):
            verify_artifact_upload_worker({"request_id": handle.request_id})

    actions = [c["action"] for c in audit_calls]
    assert "plugin.artifact.upload_requested" in actions
    assert "plugin.artifact.upload_completed" in actions
    requested = [c for c in audit_calls if c["action"] == "plugin.artifact.upload_requested"][0]
    completed = [c for c in audit_calls if c["action"] == "plugin.artifact.upload_completed"][0]
    assert requested["user"] == 77
    assert completed["user"] == 77
    for entry in audit_calls:
        assert "X-Amz-Signature" not in entry["content"], "must not leak presigned URL"
        assert "sig=fake" not in entry["content"], "must not leak presigned URL signature"


def test_audit_emitted_on_failure(adapter):
    """上传失败时同样写入审计记录。"""
    actor = ActorContext(user_id=88, is_superuser=True)
    audit_calls: list[dict] = []

    def _capture(**kwargs):
        """收集审计写入参数供后续断言。"""
        audit_calls.append({
            "user": kwargs["actor"],
            "action": kwargs["action_id"],
            "content": kwargs["content"],
        })

    with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
        handle = adapter.request_upload(actor, _request(max_size_bytes=1024))
        with patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False):
            _on_artifact_upload_result(NODE_UUID, {
                "request_id": handle.request_id,
                "status": "failed",
                "error": "node disk full",
            })

    actions = [c["action"] for c in audit_calls]
    assert "plugin.artifact.upload_failed" in actions


def test_status_query_with_invalid_user_id_rejected(adapter):
    """状态查询传入非法用户 id（0 或负数）必须被拒绝。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request())
    with pytest.raises(ValueError):
        adapter.get_status(PLUGIN_ID, requesting_user_id=0, request_id=handle.request_id)
    with pytest.raises(ValueError):
        adapter.get_status(PLUGIN_ID, requesting_user_id=-1, request_id=handle.request_id)


def test_status_query_for_unknown_request_returns_none(adapter):
    """查询不存在的请求 id 返回 None 而不是抛错。"""
    assert adapter.get_status(PLUGIN_ID, requesting_user_id=10, request_id="non-existent") is None
