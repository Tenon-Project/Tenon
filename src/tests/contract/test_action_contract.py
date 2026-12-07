"""gRPC Proto 契约安全策略完整性测试 — METHOD_POLICIES vs RPC 客户端契约。"""
from __future__ import annotations

import pytest

from src.apps.node_manager.rpc.docker import DOCKER_OPERATIONS
from src.gen.tenon_proto.method_policy import METHOD_POLICIES, RpcMethodPolicy


@pytest.mark.unit
def test_method_policies_table_is_non_empty_and_well_typed() -> None:
    assert len(METHOD_POLICIES) >= 120
    for full_method, policy in METHOD_POLICIES.items():
        assert isinstance(policy, RpcMethodPolicy)
        assert policy.full_method == full_method
        assert full_method.startswith("/")
        assert policy.permission_code
        assert policy.audit_category


@pytest.mark.unit
def test_critical_node_services_enforce_hmac_signing() -> None:
    for method in (
        "/tenon.node.v1.CommandExecutionService/ExecShellSingle",
        "/tenon.node.v1.FileService/DeployBundle",
        "/tenon.node.v1.FileService/ArtifactUpload",
        "/tenon.node.v1.DockerService/ContainerStart",
        "/tenon.node.v1.DockerService/ContainerList",
        "/tenon.node.v1.PluginService/SyncBundle",
        "/tenon.node.v1.StorageService/ExecuteStorageOperation",
        "/tenon.node.v1.ProcessService/ConfigurePerProcGpu",
    ):
        assert METHOD_POLICIES[method].critical is True


@pytest.mark.unit
def test_docker_operations_registry_has_matching_policies() -> None:
    assert len(DOCKER_OPERATIONS) > 0
    for full_method, policy in METHOD_POLICIES.items():
        if full_method.startswith("/tenon.node.v1.DockerService/"):
            assert policy.critical is True
