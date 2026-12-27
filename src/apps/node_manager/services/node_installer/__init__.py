"""节点安装域服务包：对外汇总安装命令、产物、计划与凭据等契约类型。"""
from src.apps.node_manager.services.node_installer.contracts import (
    BatchInstallCommand,
    BatchInstallItem,
    BatchInstallResult,
    InstallArtifact,
    InstallArtifactBundle,
    InstallPlan,
    InstallStepResult,
    NodeInstallWorkerPayload,
    PlainSshCredential,
    SshCredentialInput,
    StartInstallCommand,
    StartInstallResult,
    TargetPlatform,
)

__all__ = [
    "BatchInstallCommand",
    "BatchInstallItem",
    "BatchInstallResult",
    "InstallArtifact",
    "InstallArtifactBundle",
    "InstallPlan",
    "InstallStepResult",
    "NodeInstallWorkerPayload",
    "PlainSshCredential",
    "SshCredentialInput",
    "StartInstallCommand",
    "StartInstallResult",
    "TargetPlatform",
]
