"""FileService.ArtifactUpload Protobuf 与 AsyncNodeEvent 契约测试。"""
from __future__ import annotations

import pytest

from src.apps.node_manager.workers.gateway_async_handlers import ASYNC_PAYLOAD_HANDLERS
from src.gen.tenon_proto.method_policy import METHOD_POLICIES
from src.gen.tenon_proto.tenon.node.v1 import files_pb2
from src.gen.tenon_proto.tenon.gateway.v1 import async_events_pb2


@pytest.mark.parametrize("method", ["/tenon.node.v1.FileService/ArtifactUpload"])
def test_artifact_upload_grpc_method_requires_critical_signing(method: str) -> None:
    """验证制品上传 gRPC 方法被标记为需要关键级签名。"""
    assert METHOD_POLICIES[method].critical is True


def test_artifact_upload_request_and_event_fields() -> None:
    """验证制品上传请求与异步事件具备契约约定的字段与处理器。"""
    req_fields = set(files_pb2.ArtifactUploadRequest.DESCRIPTOR.fields_by_name)
    assert {"request_id", "local_path", "presigned_url", "max_size_bytes", "checksum_algo"}.issubset(req_fields)
    async_fields = set(async_events_pb2.AsyncNodeEvent.DESCRIPTOR.fields_by_name)
    assert "artifact_upload_result" in async_fields
    assert "artifact_upload_result" in ASYNC_PAYLOAD_HANDLERS
