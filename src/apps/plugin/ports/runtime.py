"""宿主提供的中性 Runtime 控制端口。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol
import re
from uuid import UUID


@dataclass(frozen=True)
class RuntimeCancelStartRequest:
    """宿主注入调用方身份的原启动请求取消载荷。"""

    plugin_id: str
    resource_id: str
    request_id: str
    idempotency_key: str
    actor_user_id: int | None = None

    def __post_init__(self) -> None:
        """拒绝非规范身份、幂等键和伪造用户类型。"""
        if type(self.plugin_id) is not str or re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,99}', self.plugin_id) is None:
            raise ValueError('plugin_id is invalid')
        for value in (self.resource_id, self.request_id):
            if type(value) is not str or str(UUID(value)) != value:
                raise ValueError('runtime start identity is invalid')
        if type(self.idempotency_key) is not str or re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9:._-]{0,127}', self.idempotency_key) is None:
            raise ValueError('runtime start idempotency key is invalid')
        if self.actor_user_id is not None and (type(self.actor_user_id) is not int or self.actor_user_id < 1):
            raise ValueError('runtime cancellation actor is invalid')


@dataclass(frozen=True)
class RuntimePrepareRequest:
    plugin_id: str
    pool_id: str
    request_id: str
    idempotency_key: str
    spec: Mapping[str, object]

    def __post_init__(self) -> None:
        if not isinstance(self.plugin_id, str) or not self.plugin_id:
            raise ValueError("plugin_id is invalid")
        if not isinstance(self.spec, Mapping):
            raise ValueError("spec must be an object")


@dataclass(frozen=True)
class RuntimeStartRequest(RuntimePrepareRequest):
    """提交已经 prepare 的同一份冻结 Runtime Spec。"""


@dataclass(frozen=True)
class RuntimeRenewRequest:
    plugin_id: str
    resource_id: str
    lease_id: str
    fencing_epoch: int
    placement_version: int

    def __post_init__(self) -> None:
        if not isinstance(self.plugin_id, str) or not self.plugin_id:
            raise ValueError("plugin_id is invalid")


@dataclass(frozen=True)
class RuntimeStopRequest:
    plugin_id: str
    request_id: str
    idempotency_key: str
    resource_id: str
    lease_id: str
    fencing_epoch: int
    placement_version: int
    grace_seconds: int
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.plugin_id, str) or not self.plugin_id:
            raise ValueError("plugin_id is invalid")


@dataclass(frozen=True)
class RuntimeStopNoticeRequest:
    """扩展端 120 秒倒计时预警请求。"""

    plugin_id: str
    request_id: str
    idempotency_key: str
    resource_id: str
    lease_id: str
    fencing_epoch: int
    placement_version: int
    reason: str
    countdown_seconds: int = 120

    def __post_init__(self) -> None:
        if not isinstance(self.plugin_id, str) or not self.plugin_id:
            raise ValueError("plugin_id is invalid")


@dataclass(frozen=True)
class RuntimeVolumeOperationRequest:
    plugin_id: str
    value: Mapping[str, object]

    def __post_init__(self) -> None:
        if not isinstance(self.plugin_id, str) or not self.plugin_id:
            raise ValueError("plugin_id is invalid")
        if not isinstance(self.value, Mapping):
            raise ValueError("runtime volume operation must be an object")


class RuntimeControlPort(Protocol):
    def cancel_start(self, request: RuntimeCancelStartRequest) -> Mapping[str, object]:
        """取消指定原请求，不以资源的最新租约代替。"""
        ...

    def prepare(self, request: RuntimePrepareRequest) -> Mapping[str, object]:
        ...

    def start(self, request: RuntimeStartRequest) -> Mapping[str, object]:
        ...

    def renew(self, request: RuntimeRenewRequest) -> Mapping[str, object]:
        ...

    def stop(self, request: RuntimeStopRequest) -> Mapping[str, object]:
        ...

    def notify_stop_imminent(
        self, request: RuntimeStopNoticeRequest
    ) -> Mapping[str, object]:
        ...


__all__ = [
    "RuntimeCancelStartRequest",
    "RuntimeControlPort",
    "RuntimePrepareRequest",
    "RuntimeRenewRequest",
    "RuntimeStartRequest",
    "RuntimeStopNoticeRequest",
    "RuntimeStopRequest",
    "RuntimeVolumeOperationRequest",
]
