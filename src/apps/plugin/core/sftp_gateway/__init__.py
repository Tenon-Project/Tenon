"""宿主托管的 SFTPGo 网关：临时凭据、外部鉴权 Hook 与进程监管。"""
from __future__ import annotations

from .credentials import (
    IssuedSftpCredential,
    SftpCredentialRecord,
    issue_credential,
    revoke_by_prefix,
    revoke_credential,
    validate_credential,
)
from .provisioning import SftpGoUnavailable, resolve_binary
from .supervisor import (
    SftpGoSupervisor,
    start_sftpgo_supervisor_if_needed,
    status_snapshot,
    stop_sftpgo_supervisor,
)

__all__ = [
    "IssuedSftpCredential",
    "SftpCredentialRecord",
    "SftpGoSupervisor",
    "SftpGoUnavailable",
    "issue_credential",
    "resolve_binary",
    "revoke_by_prefix",
    "revoke_credential",
    "start_sftpgo_supervisor_if_needed",
    "status_snapshot",
    "stop_sftpgo_supervisor",
    "validate_credential",
]
