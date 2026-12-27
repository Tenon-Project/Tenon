"""Panel Docker RPC 日志端口的双流契约回归。"""
from __future__ import annotations

import base64

from src.apps.node_manager.rpc.docker import _container_logs
from src.gen.tenon_proto.tenon.node.v1 import docker_pb2


class _Frame:
    """模拟 gRPC 响应帧，仅携带一条 protobuf 消息。"""

    def __init__(self, message):
        """保存帧消息。"""
        self.message = message


class _Client:
    """模拟 gRPC 客户端，按预制帧序列返回服务端流。"""

    def __init__(self, frames):
        """保存预制帧列表。"""
        self._frames = frames

    def invoke_server_stream_sync(self, *_args, **_kwargs):
        """返回包装后的帧列表。"""
        return [_Frame(message) for message in self._frames]


class _Rpc:
    """模拟 RPC 包装对象，向 _container_logs 提供假客户端。"""

    def __init__(self, frames):
        """构造内嵌假客户端。"""
        self._client = _Client(frames)


def test_container_logs_preserves_dual_stream_base64():
    """base64 双流请求必须返回四字段，而不是合并成 logs 文本。"""
    rpc = _Rpc([
        docker_pb2.DockerContainerLogChunk(
            request_id="r1",
            stream="stdout",
            data=b"stdout-bytes",
            stdout_has_more=True,
        ),
        docker_pb2.DockerContainerLogChunk(
            request_id="r1",
            stream="stderr",
            data=b"stderr-bytes",
            stderr_has_more=False,
        ),
    ])

    result = _container_logs(
        rpc,
        "node-1",
        "r1",
        {"container": "c1", "stdout_offset": 0, "stderr_offset": 0, "encoding": "base64"},
        actor_user_id=1,
        timeout_ms=1000,
    )

    assert result["ok"] is True
    assert set(result["data"]) == {
        "stdout_base64",
        "stderr_base64",
        "stdout_has_more",
        "stderr_has_more",
    }
    assert base64.b64decode(result["data"]["stdout_base64"]) == b"stdout-bytes"
    assert base64.b64decode(result["data"]["stderr_base64"]) == b"stderr-bytes"
    assert result["data"]["stdout_has_more"] is True
    assert result["data"]["stderr_has_more"] is False


def test_container_logs_dual_stream_text_without_base64():
    """双流偏移但未要求 base64 时，返回 stdout/stderr 文本而不是合并 logs。"""
    rpc = _Rpc([
        docker_pb2.DockerContainerLogChunk(request_id="r3", stream="stdout", text="out\n", data=b"out\n"),
        docker_pb2.DockerContainerLogChunk(request_id="r3", stream="stderr", text="err\n", data=b"err\n"),
    ])

    result = _container_logs(
        rpc,
        "node-1",
        "r3",
        {"container": "c1", "stdout_offset": 0, "stderr_offset": 0},
        actor_user_id=1,
        timeout_ms=1000,
    )

    assert result["ok"] is True
    assert result["data"] == {"stdout": "out\n", "stderr": "err\n"}


def test_container_logs_base64_empty_streams():
    """空流仍返回合法 base64 与 has_more 字段。"""
    rpc = _Rpc([])

    result = _container_logs(
        rpc,
        "node-1",
        "r4",
        {"container": "c1", "stdout_offset": 0, "stderr_offset": 0, "encoding": "base64"},
        actor_user_id=1,
        timeout_ms=1000,
    )

    assert result["data"] == {
        "stdout_base64": "",
        "stderr_base64": "",
        "stdout_has_more": False,
        "stderr_has_more": False,
    }


def test_container_logs_keeps_legacy_logs_shape_without_offsets():
    """无偏移的通用日志查询保持原 logs 文本形态，供管理页面使用。"""
    rpc = _Rpc([
        docker_pb2.DockerContainerLogChunk(
            request_id="r2", stream="stdout", text="hello\n", data=b"hello\n",
        ),
        docker_pb2.DockerContainerLogChunk(
            request_id="r2", stream="stderr", text="oops\n", data=b"oops\n",
        ),
    ])

    result = _container_logs(
        rpc,
        "node-1",
        "r2",
        {"container": "c1", "tail": 10},
        actor_user_id=1,
        timeout_ms=1000,
    )

    assert result["data"]["logs"] == "hello\noops\n"
    assert result["data"]["stdout_has_more"] is False
    assert result["data"]["stderr_has_more"] is False
