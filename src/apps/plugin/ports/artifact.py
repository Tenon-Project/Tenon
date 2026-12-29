"""节点→S3存储 流式 artifact 上传端口 ArtifactUploadPort

通用上传链路：
1. 插件调用 ``request_upload``，传入节点 ``local_path`` 和插件命名空间 ``namespace_key``。
2. 适配器：
   - 校验调用者对 ``node_uuid`` 的访问权（IDOR）；
   - 通过 ``PluginStoragePort.presigned_put_url`` 在插件命名空间 ``plugin/<id>/``
     下铸造短期预签名 PUT URL；
   - 通过节点 gRPC ``FileService`` 派发签名的 artifact 上传指令；
   - 在 Redis 缓存 ``{status: pending, request_user_id: actor.user_id, ...}``。
3. 节点直接 PUT 文件到 S3存储，computes checksum，回发签名的
   ``panel:artifact_upload_result``。
4. 面板 ``head_object`` 验证大小+存在性，将最终状态写回 Redis。

跨用户 IDOR 安全（AGENTS.md "Agent-initiated async ops"）：
``get_status`` 必须比对 ``request_user_id`` 与查询者 ``requesting_user_id``。

设计原则：
- 通用 — 备份/日志/checkpoint 等场景均可复用，不绑定训练领域。
- 不代理流量 — 节点直接 PUT S3存储；面板只签 URL + 验证元数据。
- 强类型 DTO（frozen dataclass，禁止 ``setattr`` 篡改）。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Optional, Protocol, Tuple

from src.apps.plugin.ports.command import ActorContext


#: 单文件上传硬上限（10 GB）。任何更大值由 manifest 配额收紧。
ARTIFACT_MAX_SIZE_BYTES_HARD_CAP = 10 * 1024 * 1024 * 1024

#: 预签名 URL 最长有效期（30 分钟）— 超过后节点须重新请求。
ARTIFACT_EXPIRES_SECONDS_HARD_CAP = 1800

#: 允许的 checksum 算法白名单（节点端必须匹配）。
ARTIFACT_ALLOWED_CHECKSUMS: tuple[str, ...] = ("sha256", "sha512")


@dataclass(frozen=True)
class ArtifactUploadRequest:
    """插件发起的 artifact 上传请求。

    - ``plugin_id`` 必须等于调用插件自身（避免跨插件命名空间）。
    - ``node_uuid`` 即目标节点的 UUID；actor 必须有访问权。
    - ``local_path`` 是节点本地的**绝对路径**；相对路径直接拒绝。
    - ``namespace_key`` 是插件命名空间下的相对键（适配器会拼 ``plugin/<id>/``）。
    - ``checksum_algo`` 限于 ``ARTIFACT_ALLOWED_CHECKSUMS``。
    - ``max_size_bytes`` 不得超过 ``ARTIFACT_MAX_SIZE_BYTES_HARD_CAP``。
    - ``expires_seconds`` 不得超过 ``ARTIFACT_EXPIRES_SECONDS_HARD_CAP``。
    """

    plugin_id: str
    node_uuid: str
    local_path: str
    namespace_key: str
    checksum_algo: Literal["sha256", "sha512"] = "sha256"
    max_size_bytes: int = ARTIFACT_MAX_SIZE_BYTES_HARD_CAP
    content_type: str = "application/octet-stream"
    expires_seconds: int = ARTIFACT_EXPIRES_SECONDS_HARD_CAP

    def __post_init__(self):
        """校验上传请求各字段的类型与硬上限约束。"""
        if not isinstance(self.plugin_id, str) or not self.plugin_id.strip():
            raise ValueError("plugin_id 不能为空")
        if not isinstance(self.node_uuid, str) or not self.node_uuid.strip():
            raise ValueError("node_uuid 不能为空")
        if not isinstance(self.local_path, str) or not self.local_path.strip():
            raise ValueError("local_path 不能为空")
        if not self.local_path.startswith("/"):
            raise ValueError(f"local_path 必须是绝对路径: {self.local_path!r}")
        if not isinstance(self.namespace_key, str) or not self.namespace_key.strip():
            raise ValueError("namespace_key 不能为空")
        if self.checksum_algo not in ARTIFACT_ALLOWED_CHECKSUMS:
            raise ValueError(
                f"checksum_algo 必须是 {ARTIFACT_ALLOWED_CHECKSUMS} 之一: {self.checksum_algo!r}"
            )
        if not isinstance(self.max_size_bytes, int) or isinstance(self.max_size_bytes, bool):
            raise ValueError("max_size_bytes 必须是 int")
        if self.max_size_bytes <= 0:
            raise ValueError("max_size_bytes 必须 > 0")
        if self.max_size_bytes > ARTIFACT_MAX_SIZE_BYTES_HARD_CAP:
            raise ValueError(
                f"max_size_bytes 超过硬上限 {ARTIFACT_MAX_SIZE_BYTES_HARD_CAP}: {self.max_size_bytes}"
            )
        if not isinstance(self.content_type, str) or not self.content_type.strip():
            raise ValueError("content_type 必填")
        if not isinstance(self.expires_seconds, int) or isinstance(self.expires_seconds, bool):
            raise ValueError("expires_seconds 必须是 int")
        if self.expires_seconds < 1:
            raise ValueError("expires_seconds 必须 >= 1")
        if self.expires_seconds > ARTIFACT_EXPIRES_SECONDS_HARD_CAP:
            raise ValueError(
                f"expires_seconds 超过硬上限 {ARTIFACT_EXPIRES_SECONDS_HARD_CAP}"
            )


@dataclass(frozen=True)
class ArtifactUploadHandle:
    """由 ``request_upload`` 返回的句柄；可作为后续 ``get_status`` 的查询键。"""

    request_id: str
    plugin_id: str
    node_uuid: str
    namespace_key: str  # 完整对象键 ``plugin/<plugin_id>/<key>``
    issued_at: int

    def __post_init__(self):
        """校验句柄字段的类型与取值约束。"""
        if not isinstance(self.request_id, str) or not self.request_id.strip():
            raise ValueError("request_id 不能为空")
        if not isinstance(self.plugin_id, str) or not self.plugin_id.strip():
            raise ValueError("plugin_id 不能为空")
        if not isinstance(self.node_uuid, str) or not self.node_uuid.strip():
            raise ValueError("node_uuid 不能为空")
        if not isinstance(self.namespace_key, str) or not self.namespace_key.strip():
            raise ValueError("namespace_key 不能为空")
        if not isinstance(self.issued_at, int) or self.issued_at < 0:
            raise ValueError("issued_at 必须是非负 int")


@dataclass(frozen=True)
class ArtifactUploadResult:
    """由 ``get_status`` 返回的最终态快照。

    状态机：
    - ``pending`` — 已派发到节点，等待节点开始上传
    - ``uploading`` — 节点上报中间状态（可选）
    - ``verifying`` — 节点上报完成，面板正在 head_object 校验
    - ``completed`` — 校验通过；``checksum_hex``/``size_bytes`` 可用
    - ``failed`` — 任意环节失败；``error`` 必填
    """

    request_id: str
    status: Literal["pending", "uploading", "verifying", "completed", "failed"]
    checksum_hex: Optional[str]
    expected_checksum_hex: Optional[str]
    size_bytes: Optional[int]
    error: Optional[str]
    completed_at: Optional[int]

    _ALLOWED_STATUSES = ("pending", "uploading", "verifying", "completed", "failed")

    def __post_init__(self):
        """校验结果快照的状态机取值与可选字段类型。"""
        if not isinstance(self.request_id, str) or not self.request_id.strip():
            raise ValueError("request_id 不能为空")
        if self.status not in self._ALLOWED_STATUSES:
            raise ValueError(
                f"status 非法: {self.status!r}; 允许 {self._ALLOWED_STATUSES}"
            )
        if self.checksum_hex is not None and not isinstance(self.checksum_hex, str):
            raise ValueError("checksum_hex 必须是 str 或 None")
        if self.expected_checksum_hex is not None and not isinstance(self.expected_checksum_hex, str):
            raise ValueError("expected_checksum_hex 必须是 str 或 None")
        if self.size_bytes is not None:
            if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int):
                raise ValueError("size_bytes 必须是 int 或 None")
            if self.size_bytes < 0:
                raise ValueError("size_bytes 不能为负数")
        if self.error is not None and not isinstance(self.error, str):
            raise ValueError("error 必须是 str 或 None")
        if self.completed_at is not None:
            if isinstance(self.completed_at, bool) or not isinstance(self.completed_at, int):
                raise ValueError("completed_at 必须是 int 或 None")
            if self.completed_at < 0:
                raise ValueError("completed_at 不能为负数")


class ArtifactUploadPort(Protocol):
    """节点→MinIO 流式上传端口。

    实现方必须：
    - 在 ``request_upload`` 内做：actor 节点访问 IDOR、铸造预签名 URL、签名派发节点动作、缓存 ``request_user_id``、写审计。
    - 在 ``get_status`` 内做：跨用户 IDOR 校验（``request_user_id`` 与 ``requesting_user_id``）。
    """

    def request_upload(
        self,
        actor_context: ActorContext,
        request: ArtifactUploadRequest,
    ) -> ArtifactUploadHandle:
        """受理节点制品上传请求：IDOR 校验、铸造预签名 URL 并派发节点动作。"""
        ...

    def get_status(
        self,
        plugin_id: str,
        requesting_user_id: int,
        request_id: str,
    ) -> Optional[ArtifactUploadResult]:
        """查询上传请求状态，并做跨用户 IDOR 校验。"""
        ...


__all__ = [
    "ARTIFACT_MAX_SIZE_BYTES_HARD_CAP",
    "ARTIFACT_EXPIRES_SECONDS_HARD_CAP",
    "ARTIFACT_ALLOWED_CHECKSUMS",
    "ArtifactUploadRequest",
    "ArtifactUploadHandle",
    "ArtifactUploadResult",
    "ArtifactUploadPort",
]
