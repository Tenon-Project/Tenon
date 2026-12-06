"""插件间一次性 Secret 委托的宿主契约。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from src.plugin_sdk.secret_delegation import SecretDelegationLease


_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")


def _name(value: object, field: str, *, max_length: int = 160) -> str:
    normalized = str(value or "").strip()
    if (
        not normalized
        or len(normalized) > max_length
        or not _NAME_RE.fullmatch(normalized)
    ):
        raise ValueError(f"{field} 格式非法")
    return normalized


@dataclass(slots=True)
class SecretDelegationIssueRequest:
    issuer_plugin_id: str
    target_plugin_id: str
    source_namespace: str
    source_key: str
    target_namespace: str
    target_key: str
    purpose: str
    expires_at: int
    retain_source: bool = False

    def __post_init__(self) -> None:
        self.issuer_plugin_id = _name(self.issuer_plugin_id, "issuer_plugin_id")
        self.target_plugin_id = _name(self.target_plugin_id, "target_plugin_id")
        self.source_namespace = _name(self.source_namespace, "source_namespace")
        self.source_key = _name(self.source_key, "source_key")
        self.target_namespace = _name(self.target_namespace, "target_namespace")
        self.target_key = _name(self.target_key, "target_key")
        self.purpose = _name(self.purpose, "purpose")
        if self.issuer_plugin_id == self.target_plugin_id:
            raise ValueError("Secret 委托目标必须是其他插件")
        if isinstance(self.expires_at, bool) or not isinstance(self.expires_at, int):
            raise ValueError("expires_at 必须是 epoch seconds")
        if type(self.retain_source) is not bool:
            raise ValueError('retain_source 必须是 bool')


@dataclass(slots=True)
class SecretDelegationAcceptRequest:
    target_plugin_id: str
    token: str
    expected_target_namespace: str
    expected_target_key: str
    expected_purpose: str

    def __post_init__(self) -> None:
        self.target_plugin_id = _name(self.target_plugin_id, "target_plugin_id")
        token = str(self.token or "").strip()
        if not token or len(token) > 8192:
            raise ValueError("Secret 委托 token 格式非法")
        self.token = token
        self.expected_target_namespace = _name(self.expected_target_namespace, "expected_target_namespace")
        self.expected_target_key = _name(self.expected_target_key, "expected_target_key")
        self.expected_purpose = _name(self.expected_purpose, "expected_purpose")


class SecretDelegationPort(Protocol):
    def issue(self, request: SecretDelegationIssueRequest) -> SecretDelegationLease:
        ...

    def accept(self, request: SecretDelegationAcceptRequest):
        ...


__all__ = [
    "SecretDelegationAcceptRequest",
    "SecretDelegationIssueRequest",
    "SecretDelegationLease",
    "SecretDelegationPort",
]
