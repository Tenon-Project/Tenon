"""Docker 管理 API 允许矩阵与 DOCKER_OPERATIONS / gRPC 安全策略一致性测试。"""
from __future__ import annotations

import pytest

from src.apps.node_manager.api.docker_manager import ALLOWED_OPERATIONS, READ_OPERATIONS
from src.apps.node_manager.rpc.docker import DOCKER_OPERATIONS
from src.gen.tenon_proto.method_policy import METHOD_POLICIES


def _allowed_docker_actions() -> list[tuple[str, str]]:
    """收集 API 允许矩阵中的全部 Docker 操作，用于参数化用例。"""
    return [
        (resource, operation)
        for resource, operations in sorted(ALLOWED_OPERATIONS.items())
        for operation in sorted(operations)
    ]


@pytest.mark.parametrize(("resource", "operation"), _allowed_docker_actions())
def test_every_allowed_docker_action_is_registered_in_docker_ops(resource: str, operation: str) -> None:
    """验证每个允许的 Docker 操作都已注册且读写标记与只读集合一致。"""
    assert (resource, operation) in DOCKER_OPERATIONS, f"DOCKER_OPERATIONS 缺少 ({resource}, {operation})"
    spec = DOCKER_OPERATIONS[(resource, operation)]
    assert spec.write is (operation not in READ_OPERATIONS)


def test_all_docker_grpc_methods_are_critical_signed() -> None:
    """验证全部 Docker gRPC 方法都要求关键级 HMAC 签名。"""
    docker_methods = [
        (m, p) for m, p in METHOD_POLICIES.items() if m.startswith("/tenon.node.v1.DockerService/")
    ]
    assert docker_methods
    for method, policy in docker_methods:
        assert policy.critical is True, f"{method} 必须要求 HMAC 签名"


def test_container_stats_and_logs_are_read_operations() -> None:
    """验证容器 stats 与 logs 被归类为只读操作。"""
    assert "stats" in READ_OPERATIONS
    assert "logs" in READ_OPERATIONS
