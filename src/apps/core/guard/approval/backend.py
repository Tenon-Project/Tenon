"""团队审批后端接口与内置实现。

外部后端只负责「谁审、怎么审」；回执、哈希、状态机、执行与审计仍由
Guard 掌控。首版只内置一个后端，插件后端通过同一协议接入。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class BackendOpen:
    """打开后端所需的请求快照。"""

    request_id: str
    kind_id: str
    risk: int
    summary: str
    scope_kind: str
    scope_id: str
    policy_snapshot: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class BackendHandle:
    """后端句柄。"""

    backend_id: str
    request_id: str
    external_ref: str = ""


@dataclass(frozen=True)
class BackendStatus:
    """后端对账状态。"""

    status: str
    external_ref: str = ""
    detail: dict[str, object] = field(default_factory=dict)
    actor_user_id: int | None = None
    note: str = ""


class ApprovalBackend(Protocol):
    """团队审批后端协议。"""

    backend_id: str

    def open(self, req: BackendOpen) -> BackendHandle:
        """创建外部审批单。"""

    def cancel(self, handle: BackendHandle, reason: str) -> None:
        """取消外部审批单。"""

    def status(self, handle: BackendHandle) -> BackendStatus:
        """查询外部审批状态。"""


class BuiltinApprovalBackend:
    """内置后端：审批状态完全由 Guard 表维护。"""

    backend_id = "builtin"

    def open(self, req: BackendOpen) -> BackendHandle:
        """内置后端直接返回内部引用。"""
        return BackendHandle(backend_id=self.backend_id, request_id=req.request_id)

    def cancel(self, handle: BackendHandle, reason: str) -> None:
        """内置后端无需外部取消。"""

    def status(self, handle: BackendHandle) -> BackendStatus:
        """内置后端状态由调用方从 GuardRequest 读取。"""
        return BackendStatus(status="internal", external_ref=handle.external_ref)
