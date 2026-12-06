"""SingleNodeCommandPort 安全边界测试。

验证 AGENTS.md 强制的边界：
- 跨组/跨权限节点 UUID 拒绝（IDOR）
- NodeCommand.requires_signature 必须为 True（关键动作走签名）
- 输出截断和 max_output_lines 限制
- 审计事件按 shell digest 写入（不写明文 shell）
- 缺失 / 非法 ActorContext 拒绝
"""
from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from src.apps.plugin.core.port_adapters import CommandPortAdapter
from src.apps.plugin.ports.command import ActorContext


class _Bus:
    sent: list[Any] = []

    def send_channel_message_sync(self, message):
        type(self).sent.append(message)

    async def send(self, command):
        type(self).sent.append(command)

    @classmethod
    def reset(cls):
        cls.sent = []


@pytest.fixture
def fake_bus():
    _Bus.reset()
    instance = _Bus()
    with patch("src.apps.core.realtime.node_command_bus.default_node_command_bus", instance):
        yield _Bus


@pytest.fixture
def adapter():
    return CommandPortAdapter()


@pytest.fixture(autouse=True)
def _patch_node_access():
    """Realistic IDOR enforcement without DB Node lookups."""
    def _check(
        self,
        actor_context,
        node_uuid,
        *,
        plugin_id="",
        plugin_capabilities=None,
    ):
        if plugin_id:
            raise PermissionError("本用例必须走宿主 actor 校验而非插件作用域校验")
        if actor_context.is_superuser:
            return
        allowed = set(actor_context.allowed_nodes or ())
        if node_uuid not in allowed:
            raise PermissionError(f"actor 无权访问节点: {node_uuid}")

    with patch.object(CommandPortAdapter, "_check_node_access", _check), \
            patch.object(CommandPortAdapter, "_check_node_command_support", lambda self, node_uuid: None):
        yield


def test_node_without_command_capability_is_rejected_before_dispatch(adapter, fake_bus):
    actor = ActorContext(user_id=10, is_superuser=True)
    with patch.object(
        CommandPortAdapter,
        "_check_node_command_support",
        side_effect=PermissionError("节点未启用通用单节点命令能力"),
    ):
        with pytest.raises(PermissionError, match="通用单节点命令能力"):
            adapter.execute_on_node(actor, "n-uuid", "uname -a", timeout_seconds=5)
    assert fake_bus.sent == []


def test_cross_group_node_uuid_denied(adapter, fake_bus):
    actor = ActorContext(user_id=10, is_superuser=False, allowed_nodes=("only-mine-uuid",))
    with pytest.raises(PermissionError):
        adapter.execute_on_node(actor, "someone-elses-node-uuid", "ls", timeout_seconds=5)
    assert fake_bus.sent == [], "禁止派发到无权节点"


def test_command_signed_via_NodeCommandBus(adapter, fake_bus):
    """关键动作必须通过 NodeCommandBus + 注册为 SIGNED 走 HMAC 签名。

    具体签名由 node_client 的 AsyncBaseConsumer 在转发到节点时按 action registry
    自动施加；此处验证：(a) 派发走 NodeCommandBus 而非 channel_layer.group_send，
    (b) action 在协议注册表上已标记 SIGNED，确保转发链路一定签名。
    """
    from src.apps.node_manager.protocol import get_action, SecurityLevel

    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.execute_on_node(actor, "n-uuid", "uname -a", timeout_seconds=5)
    assert len(fake_bus.sent) == 1
    msg = fake_bus.sent[0]
    assert msg.action == "node:exec_shell_single"
    assert msg.request_id == handle.handle_id
    assert msg.node_uuid == "n-uuid"

    spec = get_action("node:exec_shell_single")
    assert spec is not None
    assert spec.security == SecurityLevel.SIGNED, "派发链路必须是 SIGNED"


def test_output_truncated_to_max_lines(adapter, fake_bus):
    """payload 里必须带 max_output_lines（节点据此截断），且不超过 10000 默认值。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    adapter.execute_on_node(actor, "n-uuid", "yes", timeout_seconds=5)
    payload = fake_bus.sent[0].payload
    assert payload["max_output_lines"] == CommandPortAdapter.MAX_OUTPUT_LINES
    assert CommandPortAdapter.MAX_OUTPUT_LINES <= 100_000


def test_audit_event_emitted_with_shell_digest(adapter, fake_bus):
    actor = ActorContext(user_id=99, is_superuser=True)
    captured: dict = {}

    def _capture(**kwargs):
        captured["user"] = kwargs["actor"]
        captured["action"] = kwargs["action_id"]
        captured["content"] = kwargs["content"]

    with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
        adapter.execute_on_node(actor, "n-uuid", "rm -rf /tmp/x", timeout_seconds=5)

    assert captured.get("action") == "plugin.command.execute_node"
    assert captured.get("user") == 99
    content = captured.get("content", "")
    assert "shell_digest=" in content, "审计内容必须包含 shell 摘要"
    assert "rm -rf" not in content, "审计内容禁止泄漏明文 shell"
    assert "handle_id=" in content


def test_unknown_actor_context_rejected(adapter, fake_bus):
    with pytest.raises(ValueError, match="ActorContext"):
        adapter.execute_on_node({"user_id": 1}, "n-uuid", "ls", timeout_seconds=5)  # type: ignore[arg-type]
    assert fake_bus.sent == []


def test_actor_with_no_allowed_nodes_rejected(adapter, fake_bus):
    actor = ActorContext(user_id=10, is_superuser=False, allowed_nodes=())
    with pytest.raises(PermissionError):
        adapter.execute_on_node(actor, "any-node", "ls", timeout_seconds=5)
    assert fake_bus.sent == []


def test_protocol_registry_marks_single_node_action_as_signed():
    """编译期断言：node:exec_shell_single 必须 SIGNED 且 SERVER_TO_NODE。"""
    from src.apps.node_manager.protocol import (
        NODE_EXEC_SHELL_SINGLE,
        PANEL_EXEC_SHELL_SINGLE_COMPLETED,
        PANEL_EXEC_SHELL_SINGLE_OUTPUT,
        SecurityLevel,
        Direction,
        get_action,
    )

    spec = get_action(NODE_EXEC_SHELL_SINGLE)
    assert spec is not None
    assert spec.security == SecurityLevel.SIGNED
    assert spec.direction == Direction.SERVER_TO_NODE

    for action in (PANEL_EXEC_SHELL_SINGLE_OUTPUT, PANEL_EXEC_SHELL_SINGLE_COMPLETED):
        s = get_action(action)
        assert s is not None
        assert s.security == SecurityLevel.SIGNED
        assert s.direction == Direction.NODE_TO_SERVER


def test_signUtil_recognizes_single_node_action_as_critical():
    """util/signUtil.needs_signature 必须把新 action 识别为关键动作。"""
    from src.util.signUtil import needs_signature

    assert needs_signature("node:exec_shell_single") is True
    assert needs_signature("panel:exec_shell_single_output") is True
    assert needs_signature("panel:exec_shell_single_completed") is True
