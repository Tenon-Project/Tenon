"""
Plugin Ports — 插件能力接口定义

定义插件可访问的系统能力边界。
插件通过 PluginContext 获取 Port 实例，不直接访问系统内部实现。

每个 Port 是一个 Protocol（结构化子类型），具体实现由 port_adapters.py 提供。
"""
from src.apps.plugin.ports.node import NodePort
from src.apps.plugin.ports.command import ActorContext, CommandHandle, CommandOutputChunk, CommandPort, CommandResult
from src.apps.plugin.ports.storage import StoragePort
from src.apps.plugin.ports.settings import SettingsPort
from src.apps.plugin.ports.audit import AuditPort
from src.apps.plugin.ports.auth import AuthPort
from src.apps.plugin.ports.network import NetworkPort
from src.apps.plugin.ports.local_service import (
    LocalServiceHandle,
    LocalServiceHttpResponse,
    LocalServicePort,
    LocalServiceStartSpec,
)

__all__ = [
    'NodePort',
    'ActorContext',
    'CommandPort',
    'CommandHandle',
    'CommandOutputChunk',
    'CommandResult',
    'StoragePort',
    'SettingsPort',
    'AuditPort',
    'AuthPort',
    'NetworkPort',
    'LocalServiceHandle',
    'LocalServiceHttpResponse',
    'LocalServicePort',
    'LocalServiceStartSpec',
]
from src.apps.plugin.ports.authenticated_http import (
    AuthenticatedHttpPort,
    AuthenticatedHttpRequest,
)
from src.apps.plugin.ports.external_archive_import import (
    ExternalArchiveImportPort,
    ExternalArchiveImportRequest,
    ExternalArchiveImportResult,
    ExternalArchiveLease,
    ExternalArchiveLeaseRequest,
    ImportedTreeEntry,
)
from src.apps.plugin.ports.secret_delegation import (
    SecretDelegationAcceptRequest,
    SecretDelegationIssueRequest,
    SecretDelegationLease,
    SecretDelegationPort,
)
from src.apps.plugin.ports.s3_inventory import (
    S3InventoryPort,
    S3InventoryReadRequest,
    S3InventorySnapshot,
)

__all__ += [
    "AuthenticatedHttpPort",
    "AuthenticatedHttpRequest",
    "ExternalArchiveImportPort",
    "ExternalArchiveImportRequest",
    "ExternalArchiveImportResult",
    "ExternalArchiveLease",
    "ExternalArchiveLeaseRequest",
    "ImportedTreeEntry",
    "SecretDelegationAcceptRequest",
    "SecretDelegationIssueRequest",
    "SecretDelegationLease",
    "SecretDelegationPort",
    "S3InventoryPort",
    "S3InventoryReadRequest",
    "S3InventorySnapshot",
]
from src.apps.plugin.ports.runtime import (
    RuntimeCancelStartRequest,
    RuntimeControlPort,
    RuntimePrepareRequest,
    RuntimeRenewRequest,
    RuntimeStartRequest,
    RuntimeStopRequest,
)

__all__ += [
    "RuntimeCancelStartRequest",
    "RuntimeControlPort",
    "RuntimePrepareRequest",
    "RuntimeRenewRequest",
    "RuntimeStartRequest",
    "RuntimeStopRequest",
]
from src.apps.plugin.ports.probe import (
    ProbeAccessDenied,
    ProbeCertificate,
    ProbeOptions,
    ProbePort,
    ProbeRequest,
    ProbeResult,
    ProbeTarget,
)

__all__ += [
    "ProbeAccessDenied",
    "ProbeCertificate",
    "ProbeOptions",
    "ProbePort",
    "ProbeRequest",
    "ProbeResult",
    "ProbeTarget",
]
