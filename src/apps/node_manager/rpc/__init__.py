"""``node_manager`` 强类型节点 RPC 子域包导出入口。"""
from __future__ import annotations

from src.apps.core.realtime.gateway_client import GatewayGrpcClient, default_gateway_client
from src.apps.node_manager.rpc.command import CommandRpcClient, default_command_rpc
from src.apps.node_manager.rpc.diagnostics import DiagnosticsRpcClient, default_diagnostics_rpc
from src.apps.node_manager.rpc.docker import DOCKER_OPERATIONS, DockerRpcClient, default_docker_rpc
from src.apps.node_manager.rpc.files import FILE_OPERATIONS, FileRpcClient, default_file_rpc
from src.apps.node_manager.rpc.lifecycle_control import (
    LifecycleControlRpcClient,
    default_lifecycle_control_rpc,
)
from src.apps.node_manager.rpc.plugin import PluginRpcClient, default_plugin_rpc
from src.apps.node_manager.rpc.process import ProcessRpcClient, default_process_rpc
from src.apps.node_manager.rpc.registry import (
    OperationRegistry,
    OperationSpec,
    json_fallback_from_obj,
    json_fallback_to_obj,
)
from src.apps.node_manager.rpc.storage import StorageRpcClient, default_storage_rpc
from src.apps.node_manager.rpc.system_management import (
    USER_MUTATION_OPERATIONS,
    SystemManagementRpcClient,
    default_system_management_rpc,
)
from src.apps.node_manager.rpc.system_operation import (
    SystemOperationRpcClient,
    default_system_operation_rpc,
)


class NodeRpcClient:
    """``node_manager`` 面向各子域的统一强类型 gRPC 门面。"""

    def __init__(self, gateway_client: GatewayGrpcClient | None = None):
        """绑定网关客户端并构造各子域 RPC 客户端。

        Args:
            gateway_client: 网关 gRPC 客户端，为 None 时使用默认实例。
        """
        self.gateway = gateway_client or default_gateway_client
        self.docker = DockerRpcClient(self.gateway)
        self.files = FileRpcClient(self.gateway)
        self.command = CommandRpcClient(self.gateway)
        self.process = ProcessRpcClient(self.gateway)
        self.system_operation = SystemOperationRpcClient(self.gateway)
        self.system_management = SystemManagementRpcClient(self.gateway)
        self.storage = StorageRpcClient(self.gateway)
        self.diagnostics = DiagnosticsRpcClient(self.gateway)
        self.lifecycle_control = LifecycleControlRpcClient(self.gateway)
        self.plugin = PluginRpcClient(self.gateway)


default_node_rpc = NodeRpcClient()

__all__ = [
    "CommandRpcClient",
    "DOCKER_OPERATIONS",
    "DiagnosticsRpcClient",
    "DockerRpcClient",
    "FILE_OPERATIONS",
    "FileRpcClient",
    "LifecycleControlRpcClient",
    "NodeRpcClient",
    "OperationRegistry",
    "OperationSpec",
    "PluginRpcClient",
    "ProcessRpcClient",
    "StorageRpcClient",
    "SystemManagementRpcClient",
    "SystemOperationRpcClient",
    "USER_MUTATION_OPERATIONS",
    "default_command_rpc",
    "default_diagnostics_rpc",
    "default_docker_rpc",
    "default_file_rpc",
    "default_lifecycle_control_rpc",
    "default_node_rpc",
    "default_plugin_rpc",
    "default_process_rpc",
    "default_storage_rpc",
    "default_system_management_rpc",
    "default_system_operation_rpc",
    "json_fallback_from_obj",
    "json_fallback_to_obj",
]
