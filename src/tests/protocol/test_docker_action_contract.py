"""Docker 读动作在 Panel 注册表与协议契约中的完整性。

Panel 的 ``ALLOWED_OPERATIONS`` 是 Docker 管理 API 的白名单，注册表是签名与
派发策略的唯一来源。两者不一致就会产生"能派发但跳过验签"的动作——之前
``container:stats``/``logs``、``image:list`` 等读操作全部落在这个缺口里。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.apps.node_manager.api.docker_manager import ALLOWED_OPERATIONS, READ_OPERATIONS
from src.apps.node_manager.protocol import (
    Direction,
    SecurityLevel,
    export_action_specs,
    get_action,
)
from src.apps.node_manager.protocol import needs_signature as panel_needs_signature


REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACT_PATH = REPO_ROOT / "src" / "protocol-contract" / "actions.json"


def _docker_action(resource: str, operation: str) -> str:
    """拼出 Docker 动作名。"""
    return f"docker:{resource}:{operation}"


def _allowed_docker_actions() -> list[tuple[str, str]]:
    """展开 Docker 管理 API 允许的 (resource, operation) 组合。"""
    return [
        (resource, operation)
        for resource, operations in sorted(ALLOWED_OPERATIONS.items())
        for operation in sorted(operations)
    ]


@pytest.mark.parametrize(("resource", "operation"), _allowed_docker_actions())
def test_every_allowed_docker_action_is_registered(resource: str, operation: str) -> None:
    """API 放行的每个 Docker 动作都必须在 Panel 注册表里。"""
    action = _docker_action(resource, operation)
    assert get_action(action) is not None, f"{action} 未在 Panel 注册表中声明"


@pytest.mark.parametrize(("resource", "operation"), _allowed_docker_actions())
def test_every_allowed_docker_action_is_signed(resource: str, operation: str) -> None:
    """Docker 动作全部需要 HMAC 签名，读操作也不例外。"""
    action = _docker_action(resource, operation)
    assert panel_needs_signature(action), f"{action} 未要求签名"


@pytest.mark.parametrize(("resource", "operation"), _allowed_docker_actions())
def test_every_allowed_docker_action_is_panel_to_node(resource: str, operation: str) -> None:
    """Docker 动作由面板下发到节点。"""
    action = _docker_action(resource, operation)
    spec = get_action(action)
    assert spec is not None
    assert spec.direction is Direction.SERVER_TO_NODE
    assert spec.security is SecurityLevel.SIGNED


@pytest.mark.parametrize(("resource", "operation"), _allowed_docker_actions())
def test_every_allowed_docker_action_is_in_canonical_contract(resource: str, operation: str) -> None:
    """Docker 动作必须出现在协议契约中，供 Node 对照。"""
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    rows = {row["action"]: row for row in contract["actions"]}
    action = _docker_action(resource, operation)
    assert action in rows, f"{action} 缺少契约条目"
    assert rows[action]["direction"] == "panel_to_node"
    assert rows[action]["critical"] is True


def test_container_stats_and_logs_are_read_operations() -> None:
    """stats/logs 不改变容器状态，不能归到写权限下。"""
    assert "stats" in READ_OPERATIONS
    assert "logs" in READ_OPERATIONS


def test_docker_specs_export_covers_read_resource_listing() -> None:
    """导出给前端/运维的 specs 必须包含列表类读动作。"""
    exported = {spec["action"] for spec in export_action_specs()}
    for action in (
        "docker:container:list",
        "docker:image:list",
        "docker:network:list",
        "docker:volume:list",
        "docker:system:info",
    ):
        assert action in exported


def test_contract_has_no_duplicate_docker_actions() -> None:
    """契约里重复条目会让 parity 检查静默取到最后一条。"""
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    seen: set[str] = set()
    duplicates: list[str] = []
    for row in contract["actions"]:
        action = row["action"]
        if action.startswith("docker:") and action in seen:
            duplicates.append(action)
        seen.add(action)
    assert duplicates == []
