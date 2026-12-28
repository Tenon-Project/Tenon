"""审批执行请求与已批准执行作用域的契约测试。"""
from __future__ import annotations

import pytest

from src.plugin_sdk.system.approval_execution import (
    ApprovalExecutionDecisionRequest,
    ApprovalExecutionRequest,
    ApprovedExecutionScope,
    canonical_hook_payload,
)


def _request(**overrides):
    """构造默认合法的审批执行请求，可按关键字段覆盖。"""
    values = {
        "run_id": "run-1",
        "tool_call_id": "call-1",
        "tool_name": "system_operation_module",
        "target_plugin_id": "install-repair-agent",
        "hook_name": "invoke_operation",
        "operation_id": "execute_ssh_command",
        "hook_payload_json": canonical_hook_payload({
            "operation_id": "execute_ssh_command",
            "args": {"task_id": "task-1", "command": "systemctl restart sm-agent"},
        }),
        "system_service": "node_install",
        "system_operation": "repair_command.execute",
        "requires_step_up": True,
    }
    values.update(overrides)
    return ApprovalExecutionRequest(**values)


def test_approval_execution_request_requires_canonical_payload_and_exact_bool():
    """Hook 载荷必须为规范 JSON，布尔字段必须是精确 bool。"""
    assert _request().requires_step_up is True
    with pytest.raises(ValueError, match="规范"):
        _request(hook_payload_json='{"operation_id": "execute_ssh_command", "args": {}}')
    with pytest.raises(TypeError, match="bool"):
        _request(requires_step_up=1)
    with pytest.raises(ValueError, match="非有限"):
        canonical_hook_payload({"value": float("nan")})


def test_approval_decision_rejects_truthy_non_bool():
    """审批决定拒绝非 bool 的真值输入。"""
    with pytest.raises(TypeError, match="bool"):
        ApprovalExecutionDecisionRequest("approval-1", 1)


def test_approved_execution_scope_resets_on_exception_and_rejects_reentry():
    """作用域异常时也执行退出回调，且禁止重入。"""
    events = []
    scope = ApprovedExecutionScope(
        lambda: events.append("enter") or "token-1",
        lambda token: events.append(("exit", token)),
    )

    with pytest.raises(RuntimeError, match="boom"):
        with scope:
            with pytest.raises(RuntimeError, match="重复"):
                scope.__enter__()
            raise RuntimeError("boom")

    assert events == ["enter", ("exit", "token-1")]

