"""宿主侧插件业务审批：插件自有 kind、执行器与最终结果。"""
from __future__ import annotations

import json
import secrets

import pytest

from src.apps.core.guard.models import GuardAssignment, GuardRequest, GuardVote
from src.apps.core.guard.registry import default_guard_registry
from src.apps.core.guard.services import dispatch
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context
from src.apps.plugin.core.invocation import (
    InvocationContextManager,
    create_invocation_context,
)
from src.apps.plugin.guard_delegation import (
    decide_plugin_operation_approval,
    get_plugin_operation_decision,
    request_plugin_operation_approval,
)
from src.apps.plugin.guard_registration import (
    register_plugin_guard,
    unregister_plugin_guard,
)
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User
from src.plugin_sdk import guard as guard_sdk
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError, PluginValidationError
from src.plugin_sdk.services import business_approval as approval_sdk
from src.plugin_sdk.services.business_approval import BusinessApprovalRequest
pytestmark = pytest.mark.django_db(transaction=True)


def _manifest() -> dict[str, object]:
    """构造带插件自有 Guard 类型的清单。"""
    return {
        "api_version": 2,
        "guard": {
            "kinds": [
                {
                    "id": "sample_operation",
                    "label": {"zh-CN": "示例操作", "en": "Sample operation"},
                    "payload_schema": "contracts/approval.json",
                    "base_risk": "high",
                    "scope_kind": "system",
                    "grant_match_fields": ["operation", "resource_id"],
                }
            ]
        },
    }


def _register_sample_plugin(tmp_path, monkeypatch) -> list[dict[str, object]]:
    """注册示例插件 kind 与执行器，返回执行记录。"""
    plugin_dir = tmp_path / "demo-plugin"
    (plugin_dir / "contracts").mkdir(parents=True)
    (plugin_dir / "contracts" / "approval.json").write_text(
        json.dumps(
            {
                "type": "object",
                "required": [
                    "operation", "resource_id", "owner_plugin_id",
                    "requester_user_id", "idempotency_token", "payload_digest", "context",
                ],
                "properties": {
                    "operation": {"type": "string"},
                    "resource_id": {"type": "string"},
                    "owner_plugin_id": {"type": "string"},
                    "requester_user_id": {"type": "integer"},
                    "idempotency_token": {"type": "string"},
                    "payload_digest": {"type": "string"},
                    "context": {"type": "object"},
                },
                "additionalProperties": False,
            }
        ),
        encoding="utf-8",
    )
    calls: list[dict[str, object]] = []
    token = enter_plugin_context("demo-plugin", [], str(plugin_dir), True)
    try:
        @guard_sdk.summary("sample_operation")
        def summarize(payload):
            """生成审批摘要文案。"""
            return f"示例操作 {payload['resource_id']}"

        @guard_sdk.executor("sample_operation")
        def execute(context):
            """记录执行载荷并返回成功结果。"""
            calls.append(dict(context.payload))
            return guard_sdk.ExecuteResult(
                ok=True,
                status="succeeded",
                detail={"operation": context.payload["operation"], "applied": True},
            )
    finally:
        exit_plugin_context(token)
    monkeypatch.setattr(
        "src.apps.plugin.guard_registration.PluginSandbox.execute_safe",
        lambda self, plugin_id, func, *args, **kwargs: func(*args),
    )
    register_plugin_guard(
        "demo-plugin",
        _manifest(),
        plugin_dir=str(plugin_dir),
        permissions=(),
        sandbox_disabled=True,
        registry=default_guard_registry(),
    )
    return calls


def _user(username: str) -> User:
    """创建测试用户。"""
    return User.objects.create(
        userName=username,
        password="x",
        passwordSalt=secrets.token_hex(16),
    )


def _grant(user: User, *permissions: str) -> None:
    """授予权限码。"""
    group = PermissionGroup.objects.create(
        key=f"guard-test-{user.id}",
        name=f"guard-test-{user.id}",
        builtin=False,
        disable=False,
    )
    for code in permissions:
        permission, _ = PermissionCode.objects.get_or_create(
            code=code,
            defaults={"module_id": "plugin", "risk_level": "normal"},
        )
        GroupPermissionNode.objects.get_or_create(
            group=group,
            node=permission.code,
            defaults={"value": True},
        )
    UserGroupMembership.objects.get_or_create(user=user, group=group)


def _request(token: str = "operation-1", *, context: dict | None = None, requester_id: int = 1) -> dict:
    """发起一条插件业务审批。"""
    return request_plugin_operation_approval(
        owner_plugin_id="demo-plugin",
        requester_user_id=requester_id,
        operation="sample.submit_task",
        resource_id="project-1",
        reason="agent write",
        context=context or {"args": {"project_id": "project-1"}},
        idempotency_token=token,
        kind="sample_operation",
        risk="high",
    )


def test_business_approval_uses_plugin_kind_and_executor_final_result(
    tmp_path, monkeypatch,
) -> None:
    """审批通过后由插件自有执行器执行，Guard 记录最终成功结果。"""
    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "standard")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "standard")
    calls = _register_sample_plugin(tmp_path, monkeypatch)
    requester = _user("approval-requester")
    reviewer = _user("approval-reviewer")
    _grant(requester, "approval.review")
    _grant(reviewer, "approval.review")

    try:
        result = _request(requester_id=requester.id)
        host = GuardRequest.objects.get(id=result["approval_id"])
        assert host.kind_id == "plugin:demo-plugin/sample_operation"
        assert host.status == "pending"
        assert host.policy_snapshot["outcome"] == "approval"
        read_args = dict(
            approval_id=str(host.id),
            owner_plugin_id="demo-plugin",
            requester_user_id=requester.id,
        )
        pending = get_plugin_operation_decision(**read_args)
        assert (pending["status"], pending["source_status"]) == ("pending", "pending")
        stage = host.stages.get(revision=host.revision)
        GuardAssignment.objects.create(stage=stage, user_id=reviewer.id, kind="dynamic")

        with pytest.raises(PluginPermissionError):
            decide_plugin_operation_approval(
                approval_id=str(host.id),
                owner_plugin_id="other-plugin",
                user_id=reviewer.id,
                approved=True,
            )
        decided = decide_plugin_operation_approval(
            approval_id=str(host.id),
            owner_plugin_id="demo-plugin",
            user_id=reviewer.id,
            approved=True,
        )
        assert decided["status"] == "approved"
        approved = get_plugin_operation_decision(**read_args)
        assert (approved["status"], approved["source_status"]) == ("approved", "approved")
        assert GuardVote.objects.filter(stage=stage, decision="approve").count() == 1

        dispatch.dispatch_due(limit=5)

        host.refresh_from_db()
        assert calls and calls[0]["operation"] == "sample.submit_task"
        assert host.status == "succeeded"
        assert host.result == {"operation": "sample.submit_task", "applied": True}
        decision = get_plugin_operation_decision(
            approval_id=str(host.id),
            owner_plugin_id="demo-plugin",
            requester_user_id=requester.id,
        )
        assert (decision["status"], decision["source_status"]) == ("approved", "succeeded")
        assert "result" not in decision
    finally:
        unregister_plugin_guard("demo-plugin", registry=default_guard_registry())


def test_business_approval_rejects_idempotency_payload_change(tmp_path, monkeypatch) -> None:
    """同一幂等令牌不能绑定到不同 payload。"""
    _register_sample_plugin(tmp_path, monkeypatch)
    try:
        first = _request("operation-2")
        assert first["status"] in {"pending", "approved"}
        with pytest.raises(PluginConflictError, match="幂等键"):
            _request("operation-2", context={"args": {"project_id": "project-2"}})
    finally:
        unregister_plugin_guard("demo-plugin", registry=default_guard_registry())


def test_business_approval_requires_declared_plugin_kind(tmp_path, monkeypatch) -> None:
    """未声明的插件类型不能发起业务审批。"""
    _register_sample_plugin(tmp_path, monkeypatch)
    try:
        with pytest.raises(PluginValidationError, match="未声明的受控操作类型"):
            request_plugin_operation_approval(
                owner_plugin_id="demo-plugin",
                requester_user_id=1,
                operation="sample.submit_task",
                resource_id="project-1",
                reason="x",
                context={},
                idempotency_token="missing-kind",
                kind="missing_kind",
                risk="high",
            )
    finally:
        unregister_plugin_guard("demo-plugin", registry=default_guard_registry())


def test_confirmation_status_stays_pending_during_cooldown(tmp_path, monkeypatch) -> None:
    """确认单在冷静期结束前对外仍是 pending，防止插件轮询提前执行。"""
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.core.guard.models import GuardConfirmation

    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "personal")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "personal")
    _register_sample_plugin(tmp_path, monkeypatch)
    try:
        created = _request("cooldown-1", requester_id=99)
        confirmation = GuardConfirmation.objects.get(id=created["approval_id"])
        GuardConfirmation.objects.filter(id=confirmation.id).update(
            status="confirmed",
            cooldown_until=timezone.now() + timedelta(seconds=60),
        )
        decision = get_plugin_operation_decision(
            approval_id=str(confirmation.id),
            owner_plugin_id="demo-plugin",
            requester_user_id=99,
        )
        assert (decision["status"], decision["source_status"]) == ("pending", "confirmed")
        replay = _request("cooldown-1", requester_id=99)
        assert replay["approval_id"] == str(confirmation.id)
        assert replay["status"] == "pending"

        GuardConfirmation.objects.filter(id=confirmation.id).update(
            cooldown_until=timezone.now() - timedelta(seconds=1),
        )
        after = get_plugin_operation_decision(
            approval_id=str(confirmation.id),
            owner_plugin_id="demo-plugin",
            requester_user_id=99,
        )
        assert (after["status"], after["source_status"]) == ("approved", "confirmed")
        replay_after = _request("cooldown-1", requester_id=99)
        assert replay_after["status"] == "approved"
    finally:
        unregister_plugin_guard("demo-plugin", registry=default_guard_registry())


def test_confirmation_cancel_receipt_is_bound_to_the_owner(tmp_path, monkeypatch) -> None:
    """取消回执绑定发起人：非发起人拒绝，发起人取消返回 denied 回执。"""
    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "personal")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "personal")
    _register_sample_plugin(tmp_path, monkeypatch)
    try:
        created = _request("cancel-receipt", requester_id=99)
        operation = dict(approval_id=created["approval_id"], owner_plugin_id="demo-plugin", approved=False)
        with pytest.raises(PluginPermissionError):
            decide_plugin_operation_approval(user_id=100, **operation)
        receipt = decide_plugin_operation_approval(user_id=99, **operation)
        assert receipt["approval_id"] == created["approval_id"]
        assert receipt["requester_user_id"] == 99
        assert receipt["status"] == "denied"
    finally:
        unregister_plugin_guard("demo-plugin", registry=default_guard_registry())


def test_background_plugin_cannot_impersonate_user_in_request() -> None:
    """无可信最终用户时，后台插件不得用参数里的用户 ID 发起审批。"""
    victim = _user("approval-victim")
    invocation = create_invocation_context(
        caller_plugin_id="host",
        target_plugin_id="demo-plugin",
        capability="plugin.api",
        callable_name="business_approval.request",
        actor_user_id=None,
    )
    with InvocationContextManager(invocation):
        result = approval_sdk.request(
            BusinessApprovalRequest(
                kind="sample_operation",
                operation="sample.submit_task",
                resource_id="project-1",
                requester_user_id=victim.id,
                idempotency_token="impersonate-1",
            )
        )
    assert result.unavailable is True
    assert result.approval_id == ""
    assert not GuardRequest.objects.filter(
        kind_id="plugin:demo-plugin/sample_operation",
        requester_user_id=victim.id,
    ).exists()


def test_any_requester_read_requires_reviewer_eligibility(tmp_path, monkeypatch) -> None:
    """插件不能借 any_requester 读取无权审批的其他用户参数。"""
    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "standard")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "standard")
    _register_sample_plugin(tmp_path, monkeypatch)
    requester = _user("approval-read-requester")
    reviewer = _user("approval-read-reviewer")
    intruder = _user("approval-read-intruder")
    _grant(requester, "approval.review")
    _grant(reviewer, "approval.review")
    try:
        created = _request("read-scope-1", requester_id=requester.id)
        host = GuardRequest.objects.get(id=created["approval_id"])
        stage = host.stages.get(revision=host.revision)
        GuardAssignment.objects.create(stage=stage, user_id=reviewer.id, kind="dynamic")

        with pytest.raises(PluginPermissionError, match="无权读取该审批"):
            get_plugin_operation_decision(
                approval_id=str(host.id),
                owner_plugin_id="demo-plugin",
                actor_user_id=intruder.id,
                any_requester=True,
            )
        allowed = get_plugin_operation_decision(
            approval_id=str(host.id),
            owner_plugin_id="demo-plugin",
            actor_user_id=reviewer.id,
            any_requester=True,
        )
        assert (allowed["status"], allowed["source_status"]) == ("pending", "pending")
        with pytest.raises(PluginPermissionError, match="审批请求者不匹配"):
            get_plugin_operation_decision(
                approval_id=str(host.id), owner_plugin_id="demo-plugin",
                requester_user_id=intruder.id,
            )
        with pytest.raises(PluginPermissionError, match="审批不属于当前插件"):
            get_plugin_operation_decision(
                approval_id=str(host.id), owner_plugin_id="other-plugin",
                requester_user_id=requester.id,
            )
        GuardRequest.objects.filter(id=host.id).update(
            status="failed", result={"message": "private executor detail"},
        )
        failed = get_plugin_operation_decision(
            approval_id=str(host.id), owner_plugin_id="demo-plugin",
            requester_user_id=requester.id,
        )
        assert (failed["status"], failed["source_status"]) == ("denied", "failed")
        assert "private executor detail" not in json.dumps(failed)
    finally:
        unregister_plugin_guard("demo-plugin", registry=default_guard_registry())


def test_background_worker_reads_only_own_automation_rows(tmp_path, monkeypatch) -> None:
    """后台插件只能读自己创建的自动化审批，不能读用户审批。"""
    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "standard")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "standard")
    _register_sample_plugin(tmp_path, monkeypatch)
    reviewer = _user("approval-worker-reviewer")
    requester = _user("approval-worker-requester")
    _grant(reviewer, "approval.review")
    _grant(requester, "approval.review")
    try:
        worker_created = request_plugin_operation_approval(
            owner_plugin_id="demo-plugin",
            requester_user_id=0,
            operation="sample.background_task",
            resource_id="project-1",
            reason="worker",
            context={"args": {}},
            idempotency_token="worker-1",
            kind="sample_operation",
            risk="high",
        )
        own = get_plugin_operation_decision(
            approval_id=worker_created["approval_id"],
            owner_plugin_id="demo-plugin",
            worker_plugin_id="demo-plugin",
        )
        assert own["status"] == "pending"

        user_created = _request("worker-read-user-1", requester_id=requester.id)
        with pytest.raises(PluginPermissionError, match="后台插件无权读取"):
            get_plugin_operation_decision(
                approval_id=user_created["approval_id"],
                owner_plugin_id="demo-plugin",
                worker_plugin_id="demo-plugin",
            )
        with pytest.raises(PluginPermissionError):
            get_plugin_operation_decision(
                approval_id=worker_created["approval_id"],
                owner_plugin_id="demo-plugin",
                worker_plugin_id="other-plugin",
            )
    finally:
        unregister_plugin_guard("demo-plugin", registry=default_guard_registry())
