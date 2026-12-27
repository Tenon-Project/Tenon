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
    """把文件操作响应 proto 转换为统一的结果字典。

    Args:
        resp: 节点返回的文件操作响应。
        action: 缺省动作名（响应未携带时使用）。
        fallback_request_id: 缺省请求标识（响应未携带时使用）。

    Returns:
        含请求标识、动作、成功标记、错误信息与路径字段的结果字典。
    """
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
    """向节点发起远程目录列表查询。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（path、show_hidden）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        含目录路径、父目录与条目列表的结果字典。
    """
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
    """向节点发起远程文件读取。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（path）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        含文件名、大小、编码、二进制标记与内容的结果字典。
    """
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
    """向节点写入远程文件内容（文本或原始字节）。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（path、content、encoding、raw_bytes）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        文件操作结果字典（见 ``_file_op_dict``）。
    """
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
    """在节点上创建远程目录，可级联创建父目录。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（path、parents）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        文件操作结果字典（见 ``_file_op_dict``）。
    """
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
    """删除节点上的远程文件或目录，可选递归删除。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（path、recursive）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        文件操作结果字典（见 ``_file_op_dict``）。
    """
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
    """重命名或移动节点上的远程文件/目录。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（path/source_path 与 target_path/new_path）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        文件操作结果字典（见 ``_file_op_dict``）。
    """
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
    """修改节点上远程文件的权限位。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（path、mode）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        文件操作结果字典（见 ``_file_op_dict``）。
    """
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
    """向节点上传单个文件分块（支持 Base64 字符串或原始字节）。

    Args:
        rpc: 节点网关 RPC 基类实例。
        node_uuid: 目标节点 UUID。
        request_id: 本次请求标识。
        data: 操作参数（target_dir、path、file_name、download_url、hash、
            chunk_index、total_chunks、offset、chunk_data、is_last）。
        actor_user_id: 发起操作的用户标识。
        timeout_ms: 超时毫秒数，None 表示使用默认值。

    Returns:
        文件操作结果字典（见 ``_file_op_dict``）。
    """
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
        """按动作名分派文件操作到已注册的处理函数。

        Args:
            node_uuid: 目标节点 UUID。
            action: 文件操作名，可带 ``file_manager:`` 前缀。
            payload: 操作参数载荷，None 视为空字典。
            actor_user_id: 发起操作的用户标识。
            timeout_ms: 超时毫秒数，None 表示使用默认值。

        Returns:
            对应操作的结果字典。

        Raises:
            GatewayRpcError: 动作未注册时抛出（错误码 FILE_ACTION_UNSUPPORTED）。
        """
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
        """向节点下发集群文件下载任务。

        Args:
            node_uuid: 目标节点 UUID。
            task: 任务标识。
            save_path: 节点侧保存目录。
            files: 待下载文件列表（hash、file_name）。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点确认响应。
        """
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
        """向节点下发部署包（bundle）任务。

        Args:
            node_uuid: 目标节点 UUID。
            task_uuid: 任务 UUID。
            bundle_type: 部署包类型。
            manifest_url: 清单文件下载地址。
            manifest_hash: 清单内容哈希。
            target_dir: 节点侧部署目录。
            backup: 是否先备份现有内容。
            rollback_on_fail: 失败时是否回滚。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点确认响应。
        """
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
        """请求节点把本地制品经预签名地址上传到对象存储。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            local_path: 节点侧本地文件路径。
            presigned_url: 预签名上传地址。
            headers: 附加上传请求头。
            max_size_bytes: 允许上传的最大字节数，0 表示不限制。
            checksum_algo: 校验和算法名。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点返回的制品上传响应。
        """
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
    """创建文件 RPC 客户端实例。

    Args:
        gateway_client: 可选的网关 gRPC 客户端，None 时按默认配置创建。

    Returns:
        ``FileRpcClient`` 实例。
    """
    return FileRpcClient(gateway_client)


default_file_rpc = FileRpcClient()
