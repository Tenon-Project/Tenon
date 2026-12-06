"""ArtifactUploadPort security boundary tests.

Covers AGENTS.md mandatory items:
- Cross-node access denied (IDOR)
- Cross-user status query denied (Agent-initiated async ops request_user_id isolation)
- Node namespace isolation (plugin/<id>/ prefix enforced)
- Node-reported oversize downgraded to failed
- Verification failure / head_object size mismatch downgraded to failed
- ActionSpec must be SIGNED
- Unknown payload fields rejected
- Audit events emitted on request + termination
- get_status without permission denied
"""
from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch

import pytest

from src.apps.plugin.core.port_adapters import (
    ArtifactUploadPortAdapter,
    artifact_upload_status_cache_key,
    update_artifact_upload_status,
)
from src.apps.plugin.ports.artifact import ArtifactUploadRequest
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.storage import PresignedPutResult


PLUGIN_ID = "sample-plugin"
NODE_UUID = "node-allowed-uuid"


class _Bus:
    sent: list[Any] = []

    def send_channel_message_sync(self, message):
        type(self).sent.append(message)

    @classmethod
    def reset(cls):
        cls.sent = []


class _FakeStorage:
    def __init__(self, plugin_id):
        self._plugin_id = plugin_id

    def presigned_put_url(self, plugin_id, key, *, expires_seconds, content_type, max_size_bytes):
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
    if actor.is_superuser:
        return
    allowed = set(actor.allowed_nodes or ())
    if node_uuid not in allowed:
        raise PermissionError(f"actor 无权访问节点: {node_uuid}")


@pytest.fixture(autouse=True)
def _clear_cache():
    from django.core.cache import cache
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def fake_bus():
    _Bus.reset()
    yield _Bus()


@pytest.fixture
def adapter(fake_bus):
    storage = _FakeStorage(PLUGIN_ID)
    return ArtifactUploadPortAdapter(
        storage_adapter_factory=lambda pid: storage,
        node_access_check=_node_access,
        command_bus=fake_bus,
        clock=lambda: 1_700_000_000,
    )


def _request(**overrides):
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
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=("mine-only",))
    with pytest.raises(PermissionError):
        adapter.request_upload(actor, _request(node_uuid="someone-elses-uuid"))
    assert _Bus.sent == [], "must not dispatch to unauthorized node"


def test_cross_user_status_query_denied(adapter):
    actor_a = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor_a, _request())
    with pytest.raises(PermissionError, match="无权"):
        adapter.get_status(PLUGIN_ID, requesting_user_id=99, request_id=handle.request_id)


def test_cross_plugin_status_query_denied(adapter):
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request())
    with pytest.raises(PermissionError, match="不属于插件"):
        adapter.get_status("other-plugin", requesting_user_id=10, request_id=handle.request_id)


def test_node_namespace_isolation(adapter):
    actor = ActorContext(user_id=10, is_superuser=True)
    with pytest.raises(PermissionError, match="invalid namespace key"):
        adapter.request_upload(actor, _request(namespace_key="plugin/other-plugin/foo"))


def test_namespace_path_traversal_denied(adapter):
    actor = ActorContext(user_id=10, is_superuser=True)
    with pytest.raises(PermissionError, match="invalid namespace key"):
        adapter.request_upload(actor, _request(namespace_key="../escape/foo"))


def test_oversize_node_response_rejected(adapter):
    from src.apps.node_manager.node_client.commands import artifact_upload_result
    from src.apps.plugin.core.port_adapters import verify_artifact_upload_worker

    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request(max_size_bytes=1024))
    class _Consumer:
        _node_client__node_uuid = NODE_UUID

    with (
        patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False),
        patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
    ):
        asyncio.run(artifact_upload_result(_Consumer(), {
            "request_id": handle.request_id,
            "status": "completed",
            "checksum_hex": "ab" * 32,
            "size_bytes": 99_999_999,
        }))
    with patch("src.util.s3Utils.get_s3_object_info") as object_info:
        object_info.return_value = type("Info", (), {"size": 99_999_999, "etag": "etag-1"})()
        verify_artifact_upload_worker({"request_id": handle.request_id})
    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "failed"
    assert "大小超过上传上限" in (result.error or "")


def test_checksum_mismatch_marked_failed(adapter):
    """节点声称的摘要必须与 Panel 从对象存储计算的摘要相同。"""
    from src.apps.node_manager.node_client.commands import artifact_upload_result
    from src.apps.plugin.core.port_adapters import verify_artifact_upload_worker

    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request(max_size_bytes=2_000_000))

    class _Consumer:
        _node_client__node_uuid = NODE_UUID

    with (
        patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False),
        patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
    ):
        asyncio.run(artifact_upload_result(_Consumer(), {
                "request_id": handle.request_id,
                "status": "completed",
                "checksum_hex": "ab" * 32,
                "size_bytes": 500,
        }))
    with (
        patch("src.util.s3Utils.get_s3_object_info", return_value=type("Info", (), {"size": 500, "etag": "etag-1"})()),
        patch("src.util.s3Utils.calculate_s3_object_digest", return_value="cd" * 32),
    ):
        verify_artifact_upload_worker({"request_id": handle.request_id})

    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "failed"
    assert "摘要不一致" in (result.error or "")


def test_action_signed():
    from src.apps.node_manager.protocol import (
        NODE_ARTIFACT_UPLOAD,
        PANEL_ARTIFACT_UPLOAD_RESULT,
        Direction,
        SecurityLevel,
        get_action,
    )
    spec_request = get_action(NODE_ARTIFACT_UPLOAD)
    assert spec_request is not None
    assert spec_request.security == SecurityLevel.SIGNED
    assert spec_request.direction == Direction.SERVER_TO_NODE

    spec_result = get_action(PANEL_ARTIFACT_UPLOAD_RESULT)
    assert spec_result is not None
    assert spec_result.security == SecurityLevel.SIGNED
    assert spec_result.direction == Direction.NODE_TO_SERVER


def test_signUtil_recognizes_artifact_actions_as_critical():
    from src.util.signUtil import needs_signature
    assert needs_signature("node:artifact_upload") is True
    assert needs_signature("panel:artifact_upload_result") is True


def test_unknown_payload_field_rejected(adapter):
    from src.apps.node_manager.node_client.commands import artifact_upload_result

    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request())
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(artifact_upload_result(None, {
            "request_id": handle.request_id,
            "status": "completed",
            "size_bytes": 100,
            "evil_field": "ignore-me",
        }))
    finally:
        loop.close()
    result = adapter.get_status(PLUGIN_ID, actor.user_id, handle.request_id)
    assert result is not None
    assert result.status == "pending"


def test_audit_emitted_on_request_and_completion(adapter):
    from src.apps.node_manager.node_client.commands import artifact_upload_result
    from src.apps.plugin.core.port_adapters import verify_artifact_upload_worker

    actor = ActorContext(user_id=77, is_superuser=True)
    audit_calls: list[dict] = []

    def _capture(**kwargs):
        audit_calls.append({
            "user": kwargs["actor"],
            "action": kwargs["action_id"],
            "content": kwargs["content"],
        })

    with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
        handle = adapter.request_upload(actor, _request(max_size_bytes=2_000_000))

        class _Consumer:
            _node_client__node_uuid = NODE_UUID

        with (
            patch("src.apps.node_manager.services.diagnostics.NodeDiagnosticService.handle_upload_result", return_value=False),
            patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
        ):
            asyncio.run(artifact_upload_result(_Consumer(), {
                    "request_id": handle.request_id,
                    "status": "completed",
                    "checksum_hex": "ab" * 32,
                    "size_bytes": 500,
            }))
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
    from src.apps.node_manager.node_client.commands import artifact_upload_result

    actor = ActorContext(user_id=88, is_superuser=True)
    audit_calls: list[dict] = []

    def _capture(**kwargs):
        audit_calls.append({
            "user": kwargs["actor"],
            "action": kwargs["action_id"],
            "content": kwargs["content"],
        })

    with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
        handle = adapter.request_upload(actor, _request(max_size_bytes=1024))
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(artifact_upload_result(None, {
                "request_id": handle.request_id,
                "status": "failed",
                "error": "node disk full",
            }))
        finally:
            loop.close()

    actions = [c["action"] for c in audit_calls]
    assert "plugin.artifact.upload_failed" in actions


def test_status_query_with_invalid_user_id_rejected(adapter):
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.request_upload(actor, _request())
    with pytest.raises(ValueError):
        adapter.get_status(PLUGIN_ID, requesting_user_id=0, request_id=handle.request_id)
    with pytest.raises(ValueError):
        adapter.get_status(PLUGIN_ID, requesting_user_id=-1, request_id=handle.request_id)


def test_status_query_for_unknown_request_returns_none(adapter):
    assert adapter.get_status(PLUGIN_ID, requesting_user_id=10, request_id="non-existent") is None
