"""ArtifactUploadPort 单元测试（经 FileRpcClient.artifact_upload + GatewayAsyncHandlers）。"""
from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from django.test import override_settings

from src.apps.node_manager.workers.gateway_async_handlers import ASYNC_PAYLOAD_HANDLERS
from src.apps.plugin.core.port_adapters import (
    ArtifactUploadPortAdapter,
    update_artifact_upload_status,
)
from src.apps.plugin.ports.artifact import (
    ArtifactUploadHandle,
    ArtifactUploadRequest,
    ArtifactUploadResult,
)
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.storage import PresignedPutResult
from src.gen.tenon_proto.method_policy import METHOD_POLICIES


PLUGIN_ID = "sample-plugin"
NODE_UUID = "node-uuid-a"


class _FakeFileRpc:
    calls: list[dict[str, Any]] = []

    def artifact_upload(self, node_uuid: str, **kwargs):
        type(self).calls.append({"node_uuid": node_uuid, **kwargs})
        return {"ok": True}

    @classmethod
    def reset(cls):
        cls.calls = []


class _FakeStorage:
    def __init__(self, plugin_id: str):
        self._plugin_id = plugin_id
        self.put_calls: list[dict] = []

    def presigned_put_url(self, plugin_id, key, *, expires_seconds, content_type, max_size_bytes):
        self.put_calls.append({
            "plugin_id": plugin_id,
            "key": key,
            "expires_seconds": expires_seconds,
            "content_type": content_type,
            "max_size_bytes": max_size_bytes,
        })
        object_key = f"plugin/{plugin_id}/{key}"
        return PresignedPutResult(
            url=f"https://s3.local/bucket/{object_key}?X-Amz-Signature=fake",
            headers=(("Content-Type", content_type),),
            fields=(),
            expires_at=1_700_000_000 + expires_seconds,
            object_key=object_key,
            max_size_bytes=max_size_bytes,
            content_type=content_type,
        )


def _node_access_ok(actor, node_uuid):
    if actor.is_superuser:
        return
    allowed = set(actor.allowed_nodes or ())
    if allowed and node_uuid not in allowed:
        raise PermissionError(f"actor 无权访问节点: {node_uuid}")


@pytest.fixture(autouse=True)
def _locmem_cache():
    with override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}):
        from django.core.cache import cache
        cache.clear()
        yield
        cache.clear()


@pytest.fixture(autouse=True)
def _mute_audit():
    with patch("src.apps.plugin.core.port_adapters.write_registered_audit"):
        yield


@pytest.fixture
def fake_rpc():
    _FakeFileRpc.reset()
    yield _FakeFileRpc()


@pytest.fixture
def adapter(fake_rpc):
    storage = _FakeStorage(PLUGIN_ID)
    return ArtifactUploadPortAdapter(
        storage_adapter_factory=lambda pid: storage,
        node_access_check=_node_access_ok,
        file_rpc=fake_rpc,
        clock=lambda: 1_700_000_000,
    )


@pytest.fixture
def actor():
    return ActorContext(user_id=42, is_superuser=True)


def _request(**overrides):
    base = dict(
        plugin_id=PLUGIN_ID,
        node_uuid=NODE_UUID,
        local_path="/var/workloads/output/checkpoint.pt",
        namespace_key="ckpt/exp1/model.pt",
        checksum_algo="sha256",
        max_size_bytes=10 * 1024 * 1024,
        content_type="application/octet-stream",
        expires_seconds=600,
    )
    base.update(overrides)
    return ArtifactUploadRequest(**base)


def test_request_upload_returns_handle_with_request_id(adapter, actor):
    handle = adapter.request_upload(actor, _request())
    assert isinstance(handle, ArtifactUploadHandle)
    assert handle.plugin_id == PLUGIN_ID
    assert handle.node_uuid == NODE_UUID
    assert handle.namespace_key == f"plugin/{PLUGIN_ID}/ckpt/exp1/model.pt"
    assert len(handle.request_id) > 0


def test_request_upload_dispatches_signed_node_rpc(adapter, actor, fake_rpc):
    handle = adapter.request_upload(actor, _request())
    assert len(_FakeFileRpc.calls) == 1
    call = _FakeFileRpc.calls[0]
    assert call["node_uuid"] == NODE_UUID
    assert call["request_id"] == handle.request_id
    assert call["local_path"] == "/var/workloads/output/checkpoint.pt"
    assert call["max_size_bytes"] == 10 * 1024 * 1024
    assert call["checksum_algo"] == "sha256"
    assert call["presigned_url"].startswith("https://")
    assert METHOD_POLICIES["/tenon.node.v1.FileService/ArtifactUpload"].critical is True


def test_request_upload_emits_audit_event(adapter, actor):
    captured: dict = {}

    def _capture(**kwargs):
        captured["user"] = kwargs["actor"]
        captured["action"] = kwargs["action_id"]
        captured["content"] = kwargs["content"]

    with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
        handle = adapter.request_upload(actor, _request())

    assert captured.get("action") == "plugin.artifact.upload_requested"
    assert captured.get("user") == 42
    assert handle.request_id in captured.get("content", "")
    assert "namespace_key=" in captured.get("content", "")
    assert "X-Amz-Signature" not in captured.get("content", "")


def test_get_status_returns_pending_initially(adapter, actor):
    handle = adapter.request_upload(actor, _request())
    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert isinstance(result, ArtifactUploadResult)
    assert result.status == "pending"
    assert result.checksum_hex is None
    assert result.size_bytes is None
    assert result.completed_at is None


def test_get_status_returns_completed_after_node_result(adapter, actor):
    handle = adapter.request_upload(actor, _request())
    update_artifact_upload_status(
        handle.request_id,
        status="completed",
        checksum_hex="abcd" * 16,
        expected_checksum_hex="etag-from-s3",
        size_bytes=1024,
        completed_at=1_700_000_100,
    )
    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "completed"
    assert result.checksum_hex == "abcd" * 16
    assert result.expected_checksum_hex == "etag-from-s3"
    assert result.size_bytes == 1024
    assert result.completed_at == 1_700_000_100


def test_node_result_too_large_marked_failed(adapter, actor):
    from src.apps.plugin.core.port_adapters import verify_artifact_upload_worker

    handle = adapter.request_upload(actor, _request(max_size_bytes=1024))
    payload = {
        "request_id": handle.request_id,
        "status": "completed",
        "checksum_hex": "ab" * 32,
        "size_bytes": 1_000_000,
        "completed_at": 1_700_000_200,
    }
    handler = ASYNC_PAYLOAD_HANDLERS["artifact_upload_result"]
    with (
        patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False),
        patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
    ):
        handler(NODE_UUID, payload)

    verifying = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert verifying is not None
    assert verifying.status == "verifying"

    with patch("src.util.s3Utils.get_s3_object_info") as object_info:
        object_info.return_value = type("Info", (), {"size": 1_000_000, "etag": "etag-1"})()
        verify_artifact_upload_worker({"request_id": handle.request_id})

    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "failed"
    assert "大小超过上传上限" in (result.error or "")
