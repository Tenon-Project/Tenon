"""文件管理与集群文件分发 RPC 客户端（基于冻结操作注册表）。"""
from __future__ import annotations

import base64
import uuid as _uuid
from collections.abc import Mapping, Sequence
from typing import Any

from src.apps.core.realtime.gateway_client import GatewayGrpcClient, GatewayRpcError
from src.apps.node_manager.rpc.registry import (
    DomainRpcBase,
    OperationRegistry,
    int_or_zero,
    key_values_from_dict,
    msg_to_dict,
)
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.node.v1 import files_pb2

SVC = "/tenon.node.v1.FileService"
_FILE_REGISTRY = OperationRegistry("node_files")


def _file_op_dict(
    resp: files_pb2.FileOperationResponse,
    *,
    action: str,
    fallback_request_id: str,
) -> dict[str, Any]:
    return {
        "request_id": resp.request_id or fallback_request_id,
        "action": resp.action or action,
        "ok": bool(resp.ok),
        "error": resp.error,
        "path": resp.path,
        "target_path": resp.target_path,
        "target_dir": resp.target_dir,
        "size": int(resp.size),
        "mode": resp.mode,
    }


@_FILE_REGISTRY.register("list", permission="node.file.read", write=False)
def _op_list(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    req = files_pb2.FileListRequest(
        request_id=request_id,
        path=str(data.get("path") or "/"),
        show_hidden=bool(data.get("show_hidden", False)),
    )
    resp: files_pb2.FileListResponse = rpc._unary_sync(
        node_uuid, f"{SVC}/List", req, files_pb2.FileListResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return {
        "request_id": resp.request_id or request_id,
        "action": "list",
        "ok": bool(resp.ok),
        "error": resp.error,
        "path": resp.path,
        "parent": resp.parent,
        "entries": [msg_to_dict(e) for e in resp.entries],
    }


@_FILE_REGISTRY.register("read", permission="node.file.read", write=False)
def _op_read(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    req = files_pb2.FileReadRequest(request_id=request_id, path=str(data.get("path") or ""))
    resp: files_pb2.FileReadResponse = rpc._unary_sync(
        node_uuid, f"{SVC}/Read", req, files_pb2.FileReadResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return {
        "request_id": resp.request_id or request_id,
        "action": "read",
        "ok": bool(resp.ok),
        "error": resp.error,
        "path": resp.path,
        "name": resp.name,
        "size": int(resp.size),
        "encoding": resp.encoding,
        "binary": bool(resp.binary),
        "content": resp.content,
    }


@_FILE_REGISTRY.register("write", permission="node.file.write", write=True)
def _op_write(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    raw_b = data.get("raw_bytes")
    req = files_pb2.FileWriteRequest(
        request_id=request_id,
        path=str(data.get("path") or ""),
        content=str(data.get("content") or ""),
        encoding=str(data.get("encoding") or "utf-8"),
        raw_bytes=raw_b if isinstance(raw_b, (bytes, bytearray)) else b"",
    )
    resp = rpc._unary_sync(
        node_uuid, f"{SVC}/Write", req, files_pb2.FileOperationResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return _file_op_dict(resp, action="write", fallback_request_id=request_id)


@_FILE_REGISTRY.register("mkdir", permission="node.file.write", write=True)
def _op_mkdir(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    req = files_pb2.FileMkdirRequest(
        request_id=request_id,
        path=str(data.get("path") or ""),
        parents=bool(data.get("parents", True)),
    )
    resp = rpc._unary_sync(
        node_uuid, f"{SVC}/Mkdir", req, files_pb2.FileOperationResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return _file_op_dict(resp, action="mkdir", fallback_request_id=request_id)


@_FILE_REGISTRY.register("delete", permission="node.file.delete", write=True)
def _op_delete(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    req = files_pb2.FileDeleteRequest(
        request_id=request_id,
        path=str(data.get("path") or ""),
        recursive=bool(data.get("recursive", False)),
    )
    resp = rpc._unary_sync(
        node_uuid, f"{SVC}/Delete", req, files_pb2.FileOperationResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return _file_op_dict(resp, action="delete", fallback_request_id=request_id)


@_FILE_REGISTRY.register("rename", permission="node.file.write", write=True)
def _op_rename(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    req = files_pb2.FileRenameRequest(
        request_id=request_id,
        path=str(data.get("path") or data.get("source_path") or ""),
        target_path=str(data.get("target_path") or data.get("new_path") or ""),
    )
    resp = rpc._unary_sync(
        node_uuid, f"{SVC}/Rename", req, files_pb2.FileOperationResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return _file_op_dict(resp, action="rename", fallback_request_id=request_id)


@_FILE_REGISTRY.register("chmod", permission="node.file.chmod", write=True)
def _op_chmod(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    req = files_pb2.FileChmodRequest(
        request_id=request_id,
        path=str(data.get("path") or ""),
        mode=str(data.get("mode") or ""),
    )
    resp = rpc._unary_sync(
        node_uuid, f"{SVC}/Chmod", req, files_pb2.FileOperationResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return _file_op_dict(resp, action="chmod", fallback_request_id=request_id)


@_FILE_REGISTRY.register("upload", permission="node.file.upload", write=True)
def _op_upload(rpc: DomainRpcBase, node_uuid: str, request_id: str, data: dict[str, Any], *, actor_user_id: Any, timeout_ms: int | None) -> dict[str, Any]:
    chunk_raw = data.get("chunk_data")
    if isinstance(chunk_raw, str):
        try:
            chunk_raw = base64.b64decode(chunk_raw)
        except Exception:
            chunk_raw = chunk_raw.encode("utf-8")
    req = files_pb2.FileUploadRequest(
        request_id=request_id,
        target_dir=str(data.get("target_dir") or ""),
        path=str(data.get("path") or ""),
        file_name=str(data.get("file_name") or ""),
        download_url=str(data.get("download_url") or ""),
        hash=str(data.get("hash") or data.get("file_hash") or ""),
        chunk_index=int_or_zero(data.get("chunk_index")),
        total_chunks=int_or_zero(data.get("total_chunks")),
        offset=int_or_zero(data.get("offset")),
        chunk_data=chunk_raw if isinstance(chunk_raw, (bytes, bytearray)) else b"",
        is_last=bool(data.get("is_last", False)),
    )
    resp = rpc._unary_sync(
        node_uuid, f"{SVC}/UploadChunk", req, files_pb2.FileOperationResponse,
        actor_user_id=actor_user_id, timeout_ms=timeout_ms,
    )
    return _file_op_dict(resp, action="upload", fallback_request_id=request_id)


FILE_OPERATIONS = _FILE_REGISTRY.freeze()


class FileRpcClient(DomainRpcBase):
    """强类型文件管理与分发 RPC 客户端。"""

    SVC = SVC

    def dispatch_file_action(
        self,
        node_uuid: str,
        action: str,
        payload: Mapping[str, Any] | None = None,
        *,
        actor_user_id: int | str | None = None,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        op = str(action or "").strip().lower()
        if op.startswith("file_manager:"):
            op = op.split(":", 1)[1]
        spec = FILE_OPERATIONS.get(op)
        if spec is None:
            raise GatewayRpcError("FILE_ACTION_UNSUPPORTED", f"不支持的文件操作: {op}")
        data = dict(payload or {})
        request_id = str(data.get("request_id") or _uuid.uuid4())
        return spec.handler(
            self,
            node_uuid,
            request_id,
            data,
            actor_user_id=actor_user_id,
            timeout_ms=timeout_ms,
        )

    def download_tasks(
        self,
        node_uuid: str,
        *,
        task: str,
        save_path: str,
        files: Sequence[Mapping[str, Any]],
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        req = files_pb2.DownloadTasksRequest(
            task=str(task),
            save_path=str(save_path),
            files=[
                files_pb2.DownloadFileItem(
                    hash=str(f.get("hash") or f.get("file_hash") or ""),
                    file_name=str(f.get("file_name") or ""),
                )
                for f in files
            ],
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/DownloadTasks", req, common_pb2.Ack,
            actor_user_id=actor_user_id,
        )

    def deploy_bundle(
        self,
        node_uuid: str,
        *,
        task_uuid: str,
        bundle_type: str,
        manifest_url: str,
        manifest_hash: str,
        target_dir: str,
        backup: bool = True,
        rollback_on_fail: bool = True,
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        req = files_pb2.DeployBundleRequest(
            task_uuid=str(task_uuid),
            bundle_type=str(bundle_type),
            manifest_url=str(manifest_url),
            manifest_hash=str(manifest_hash),
            target_dir=str(target_dir),
            backup=bool(backup),
            rollback_on_fail=bool(rollback_on_fail),
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/DeployBundle", req, common_pb2.Ack,
            actor_user_id=actor_user_id,
        )

    def artifact_upload(
        self,
        node_uuid: str,
        *,
        request_id: str,
        local_path: str,
        presigned_url: str,
        headers: Mapping[str, Any] | None = None,
        max_size_bytes: int = 0,
        checksum_algo: str = "sha256",
        actor_user_id: int | str | None = None,
    ) -> files_pb2.ArtifactUploadResponse:
        req = files_pb2.ArtifactUploadRequest(
            request_id=str(request_id),
            local_path=str(local_path),
            presigned_url=str(presigned_url),
            presigned_headers=key_values_from_dict(headers),
            max_size_bytes=int(max_size_bytes or 0),
            checksum_algo=str(checksum_algo or "sha256"),
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/ArtifactUpload", req, files_pb2.ArtifactUploadResponse,
            actor_user_id=actor_user_id,
        )


def make_client(gateway_client: GatewayGrpcClient | None = None) -> FileRpcClient:
    return FileRpcClient(gateway_client)


default_file_rpc = FileRpcClient()
