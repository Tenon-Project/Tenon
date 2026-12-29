"""Guard Preview v2 安全边界测试：跨组 IDOR、脱敏、forever 越权、插件输入校验。"""
from __future__ import annotations

import asyncio
import json
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from src.apps.agent import repositories as agent_repo
from src.apps.agent.contracts import ErrorCode, EventType
from src.apps.agent.guard_handlers import AgentToolCallGuard
from src.apps.agent.models import AgentApproval, ApprovalStatus
from src.apps.agent.services import chat as chat_service
from src.apps.core.guard.contracts import (
    ActorKind,
    Diff,
    GuardActor,
    GuardIntent,
    KeyValues,
    PlanBlock,
    Risk,
    ScopeRef,
    TargetsBlock,
    ToolArgsBlock,
)
from src.apps.core.guard.models import GuardGrant
from src.apps.core.guard.preview_schema import REDACTED_VALUE, parse_plugin_preview
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.group.commandExecution.guard_handlers import ClusterCommandGuard
from src.apps.group.file_send.guard_handlers import FileDeployGuard
from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context
from src.apps.plugin.guard_registration import (
    register_plugin_guard,
    unregister_plugin_guard,
)
from src.apps.user_manager.models import User
from src.plugin_sdk import guard as guard_sdk


@pytest.mark.django_db
def test_command_and_file_preview_block_cross_group_node_idor() -> None:
    """跨组 IDOR：node_uuids 传入其他集群节点时绝不泄露他组节点名称或状态。"""
    group_a = Node_Group.objects.create(name="group-a")
    group_b = Node_Group.objects.create(name="group-b")
    node_a = Node.objects.create(
        name="visible-node-a",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    node_b = Node.objects.create(
        name="secret-other-group-node-b",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    Node_BaseInfo.objects.create(node=node_a, online=True)
    Node_BaseInfo.objects.create(node=node_b, online=True)
    NodeGroupMembership.objects.create(node=node_a, group=group_a, primary=True)
    NodeGroupMembership.objects.create(node=node_b, group=group_b, primary=True)

    cmd_bundle = ClusterCommandGuard().preview(
        {
            "shell": "uptime",
            "group_id": group_a.id,
            "node_uuids": [str(node_a.uuid), str(node_b.uuid)],
        },
        Risk.MEDIUM,
    )
    cmd_targets = next(b for b in cmd_bundle.blocks if isinstance(b, TargetsBlock))
    assert cmd_targets.total == 1
    assert [item.id for item in cmd_targets.items] == [str(node_a.uuid)]
    assert [item.label for item in cmd_targets.items] == ["visible-node-a"]
    assert "secret-other-group-node-b" not in repr(cmd_bundle)

    # 仅传入他组节点 UUID 时也必须返回空列表而不是退回整组或泄露他组节点
    file_bundle = FileDeployGuard().preview(
        {
            "task_uuid": str(uuid.uuid4()),
            "group_id": group_a.id,
            "bundle_id": str(uuid.uuid4()),
            "node_uuids": [str(node_b.uuid)],
            "receive_directory": "/opt/app",
        },
        Risk.HIGH,
    )
    file_targets = next(b for b in file_bundle.blocks if isinstance(b, TargetsBlock))
    assert file_targets.total == 0
    assert file_targets.items == ()
    assert "secret-other-group-node-b" not in repr(file_bundle)


@pytest.mark.django_db
def test_agent_tool_preview_redacts_secrets_and_never_leaks_credentials() -> None:
    """agent.tool.call 的 ToolArgsBlock 强制脱敏凭据，即使库中误存原文也不泄露。"""
    owner = User.objects.create(
        userName="sec-agent-preview-user",
        password="x",
        passwordSalt="sec-agent-preview-salt",
        disable=False,
    )
    session = agent_repo.create_session(owner, title="sec-preview")
    run = agent_repo.create_run(session.pk, user_message="call")
    call = agent_repo.create_tool_call(
        run.pk,
        tool_name="mcp.deploy",
        risk_level="danger",
        user_id=owner.pk,
        session_id=session.pk,
        args_redacted={
            "token": "ghp_supersecret123",
            "password": "my-db-password",
            "api_key": "sk-secretkeyvalue1234567890",
            "authorization": "Bearer topsecretjwt",
            "nested": {"client_secret": "nested-secret", "region": "cn"},
            "target": "prod-1",
        },
    )
    approval = agent_repo.create_approval(
        tool_call_id=call.pk,
        approver=owner,
        run_id=run.pk,
        session_id=session.pk,
    )

    bundle = AgentToolCallGuard().preview(
        {
            "approval_id": approval.pk,
            "run_id": run.pk,
            "session_id": session.pk,
            "tool_name": "mcp.deploy",
            "risk_level": "danger",
            "requires_step_up": False,
            "args_digest": "abc",
        },
        Risk.HIGH,
    )
    tool_args = next(b for b in bundle.blocks if isinstance(b, ToolArgsBlock))
    by_key = {item.key: item for item in tool_args.args}
    for key in ("token", "password", "api_key", "authorization"):
        assert by_key[key].value == REDACTED_VALUE
        assert by_key[key].redacted is True
    assert "ghp_supersecret123" not in repr(bundle)
    assert "my-db-password" not in repr(bundle)
    assert "sk-secretkeyvalue1234567890" not in repr(bundle)
    assert "topsecretjwt" not in repr(bundle)
    assert "nested-secret" not in repr(bundle)
    assert by_key["target"].value == "prod-1"


@pytest.mark.django_db(transaction=True)
def test_non_superuser_cannot_grant_forever_via_chat_confirm_or_helper() -> None:
    """非超管不能通过 chat.confirm 拿到 forever 永久预授权；超管可以。"""
    normal = User.objects.create(
        userName="normal-confirm-user",
        password="x",
        passwordSalt="normal-confirm-salt",
        disable=False,
    )
    session = agent_repo.create_session(normal, title="perm")
    run = agent_repo.create_run(session.pk, user_message="write")
    call = agent_repo.create_tool_call(
        run.pk,
        tool_name="node_write",
        risk_level="write",
        user_id=normal.pk,
        session_id=session.pk,
        args_redacted={"path": "/tmp/a"},
    )
    approval = agent_repo.create_approval(
        tool_call_id=call.pk,
        approver=normal,
        run_id=run.pk,
        session_id=session.pk,
        metadata={"requires_step_up": False, "args_digest": "digest-1"},
    )
    submitted_normal = GuardEntry().submit(
        GuardIntent(
            kind_id="agent.tool.call",
            payload={
                "approval_id": int(approval.pk),
                "run_id": int(run.pk),
                "session_id": int(session.pk),
                "tool_name": "node_write",
                "risk_level": "write",
                "requires_step_up": False,
                "args_digest": "digest-1",
            },
            scope=ScopeRef(kind="system", id="agent"),
        ),
        GuardActor(
            kind=ActorKind.AGENT,
            user_id=normal.pk,
            session_ref=str(session.pk),
        ),
        idempotency_key=f"sec-forever-normal:{approval.pk}",
    )
    approval.metadata = {**(approval.metadata or {}), "guard_id": submitted_normal.guard_id}
    approval.save(update_fields=["metadata"])

    consumer = SimpleNamespace(send_envelope=AsyncMock())
    resumed = AsyncMock()
    with (
        patch.object(chat_service, "_load_owner", AsyncMock(return_value=normal)),
        patch.object(chat_service, "_resume_after_decision", resumed),
    ):
        asyncio.run(
            chat_service.handle_confirm(
                consumer,
                {
                    "approval_id": approval.pk,
                    "decision": "approve",
                    "remember": True,
                    "grant_lifetime": "forever",
                },
            )
        )

    envelopes = [c.args for c in consumer.send_envelope.await_args_list]
    assert any(
        evt == EventType.ERROR and payload.get("code") == ErrorCode.APPROVAL_FAILED
        for evt, payload in envelopes
    )
    assert GuardGrant.objects.filter(grantee_user_id=normal.pk).count() == 0
    approval.refresh_from_db()
    assert approval.status == ApprovalStatus.PENDING
    assert resumed.await_count == 0

    # 直接调用 _remember_approval 也必须拒绝非超管 forever
    AgentApproval.objects.filter(pk=approval.pk).update(status=ApprovalStatus.APPROVED)
    assert chat_service._remember_approval(approval.pk, grant_lifetime="forever") is False
    assert (
        GuardGrant.objects.filter(grantee_user_id=normal.pk, lifetime="forever").count()
        == 0
    )

    # 非超管可申请 until（+24h）
    assert chat_service._remember_approval(approval.pk, grant_lifetime="until") is True
    until_grant = GuardGrant.objects.get(grantee_user_id=normal.pk, lifetime="until")
    assert until_grant.expires_at is not None

    # 超管允许通过 handle_confirm 发放 forever
    super_user = User.objects.create(
        userName="super-confirm-user",
        password="x",
        passwordSalt="super-confirm-salt",
        disable=False,
    )
    super_group = PermissionGroup.objects.create(
        key="super_admin",
        name="super_admin",
        weight=1000,
        builtin=True,
    )
    UserGroupMembership.objects.create(user=super_user, group=super_group)
    s_session = agent_repo.create_session(super_user, title="super-perm")
    s_run = agent_repo.create_run(s_session.pk, user_message="write")
    s_call = agent_repo.create_tool_call(
        s_run.pk,
        tool_name="node_write",
        risk_level="write",
        user_id=super_user.pk,
        session_id=s_session.pk,
        args_redacted={"path": "/tmp/b"},
    )
    s_approval = agent_repo.create_approval(
        tool_call_id=s_call.pk,
        approver=super_user,
        run_id=s_run.pk,
        session_id=s_session.pk,
        metadata={"requires_step_up": False, "args_digest": "digest-2"},
    )
    submitted_super = GuardEntry().submit(
        GuardIntent(
            kind_id="agent.tool.call",
            payload={
                "approval_id": int(s_approval.pk),
                "run_id": int(s_run.pk),
                "session_id": int(s_session.pk),
                "tool_name": "node_write",
                "risk_level": "write",
                "requires_step_up": False,
                "args_digest": "digest-2",
            },
            scope=ScopeRef(kind="system", id="agent"),
        ),
        GuardActor(
            kind=ActorKind.AGENT,
            user_id=super_user.pk,
            session_ref=str(s_session.pk),
        ),
        idempotency_key=f"sec-forever-super:{s_approval.pk}",
    )
    s_approval.metadata = {**(s_approval.metadata or {}), "guard_id": submitted_super.guard_id}
    s_approval.save(update_fields=["metadata"])
    s_consumer = SimpleNamespace(send_envelope=AsyncMock())
    with (
        patch.object(chat_service, "_load_owner", AsyncMock(return_value=super_user)),
        patch.object(chat_service, "_resume_after_decision", AsyncMock()),
        patch("src.apps.agent.services.approvals.broadcast_approval_decision"),
    ):
        asyncio.run(
            chat_service.handle_confirm(
                s_consumer,
                {
                    "approval_id": s_approval.pk,
                    "decision": "approve",
                    "remember": True,
                    "grant_lifetime": "forever",
                },
            )
        )
    assert (
        GuardGrant.objects.filter(
            grantee_user_id=super_user.pk, lifetime="forever"
        ).count()
        == 1
    )


def test_plugin_preview_preserves_text_and_rejects_unknown_fields(monkeypatch, tmp_path) -> None:
    """插件 preview 中 HTML/script 字符串保留在文本字段不被篡改，未知字段严格拒绝，preflight 安全降级。"""
    xss_payload = "<script>alert('xss')</script>"
    bundle = parse_plugin_preview(
        {
            "version": 2,
            "blocks": [
                {"type": "summary", "text": xss_payload},
                {"type": "code", "code": xss_payload, "language": "html"},
            ],
        }
    )
    assert bundle.blocks[0].text == xss_payload  # type: ignore[union-attr]
    assert bundle.blocks[1].code == xss_payload  # type: ignore[union-attr]

    with pytest.raises(ValueError, match="未知字段"):
        parse_plugin_preview(
            {
                "version": 2,
                "blocks": [{"type": "summary", "text": "ok", "injected": True}],
            }
        )

    # 通过 PluginGuardHandlers + GuardEntry 验证坏预览不会阻断主流程（安全降级为 None）
    plugin_dir = tmp_path / "xss_plugin"
    contracts_dir = plugin_dir / "contracts"
    contracts_dir.mkdir(parents=True)
    (contracts_dir / "op.json").write_text(
        json.dumps({"type": "object", "properties": {"name": {"type": "string"}}}),
        encoding="utf-8",
    )
    manifest = {
        "api_version": 2,
        "guard": {
            "kinds": [
                {
                    "id": "bad_preview",
                    "label": {"zh-CN": "测试"},
                    "payload_schema": "contracts/op.json",
                    "base_risk": "none",
                    "scope_kind": "system",
                }
            ]
        },
    }
    token = enter_plugin_context("xss_plugin", [], str(plugin_dir), True)
    try:
        @guard_sdk.summary("bad_preview")
        def summarize(payload):
            """摘要处理器：返回固定文本。"""
            return "ok"

        @guard_sdk.preview("bad_preview")
        def bad_preview(payload, risk):
            """预览处理器：返回含未知字段的块。"""
            return {"blocks": [{"type": "summary", "text": "hi", "extra_field": 1}]}

        @guard_sdk.executor("bad_preview")
        def execute(ctx):
            """执行处理器：返回成功结果。"""
            return guard_sdk.ExecuteResult(ok=True)
    finally:
        exit_plugin_context(token)

    monkeypatch.setattr(
        "src.apps.plugin.guard_registration.PluginSandbox.execute_safe",
        lambda self, plugin_id, func, *args, **kwargs: func(*args),
    )
    registry = build_registry([])
    try:
        register_plugin_guard(
            "xss_plugin",
            manifest,
            plugin_dir=str(plugin_dir),
            permissions=(),
            sandbox_disabled=True,
            registry=registry,
        )
        kind = registry.get_kind("plugin:xss_plugin/bad_preview")
        handlers = registry.handlers_for(kind)
        with pytest.raises(ValueError, match="未知字段"):
            handlers.preview({"name": "demo"}, Risk.NONE)

        # GuardEntry._preview 安全降级为 None，不阻断 preflight
        entry = GuardEntry(registry)
        assert entry._preview(kind, handlers, {"name": "demo"}, Risk.NONE) is None
    finally:
        unregister_plugin_guard("xss_plugin", registry=registry)


@pytest.mark.django_db
def test_phase2_cluster_previews_block_cross_group_node_idor() -> None:
    """跨组 IDOR：playbook / drift / group_task 预览绝不泄露其他集群节点或漂移发现。"""
    from src.apps.group.drift.guard_handlers import DriftRunGuard
    from src.apps.group.drift.models import (
        DriftFinding,
        DriftProbe,
        DriftProfile,
        DriftRun,
    )
    from src.apps.group.group_task.guard_handlers import GroupTaskScheduleGuard
    from src.apps.group.playbook.guard_handlers import PlaybookRunGuard

    user = User.objects.create(
        userName="sec-p2-idor-user",
        password="x",
        passwordSalt="sec-p2-idor-salt",
        disable=False,
    )
    group_a = Node_Group.objects.create(name="sec-group-a")
    group_b = Node_Group.objects.create(name="sec-group-b")
    node_a = Node.objects.create(
        name="sec-visible-a",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    node_b = Node.objects.create(
        name="sec-secret-other-b",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    Node_BaseInfo.objects.create(node=node_a, online=True)
    Node_BaseInfo.objects.create(node=node_b, online=True)
    NodeGroupMembership.objects.create(node=node_a, group=group_a, primary=True)
    NodeGroupMembership.objects.create(node=node_b, group=group_b, primary=True)

    # 1. cluster.playbook.run 跨组节点过滤
    pb_bundle = PlaybookRunGuard().preview(
        {
            "run_uuid": str(uuid.uuid4()),
            "step_uuid": str(uuid.uuid4()),
            "step_order": 1,
            "operation": "execute",
            "target_group_id": group_a.id,
            "node_uuids": [str(node_a.uuid), str(node_b.uuid)],
            "shell": "uptime",
        },
        Risk.LOW,
    )
    pb_targets = next(b for b in pb_bundle.blocks if isinstance(b, TargetsBlock))
    assert pb_targets.total == 1
    assert [item.id for item in pb_targets.items] == [str(node_a.uuid)]
    assert "sec-secret-other-b" not in repr(pb_bundle)

    # 仅传他组节点 UUID 时不得回退整组或泄露
    pb_only_b = PlaybookRunGuard().preview(
        {
            "run_uuid": str(uuid.uuid4()),
            "step_uuid": str(uuid.uuid4()),
            "step_order": 1,
            "operation": "execute",
            "target_group_id": group_a.id,
            "node_uuids": [str(node_b.uuid)],
            "shell": "uptime",
        },
        Risk.LOW,
    )
    pb_only_b_targets = next(b for b in pb_only_b.blocks if isinstance(b, TargetsBlock))
    assert pb_only_b_targets.total == 0
    assert pb_only_b_targets.items == ()
    assert "sec-secret-other-b" not in repr(pb_only_b)

    # 2. cluster.drift.remediate 跨组节点与 DriftFinding 隔离
    profile_a = DriftProfile.objects.create(name="prof-a", group=group_a, created_by=user)
    profile_b = DriftProfile.objects.create(name="prof-b", group=group_b, created_by=user)
    probe_a = DriftProbe.objects.create(
        profile=profile_a,
        name="probe-a",
        probe_type=DriftProbe.ProbeType.KERNEL_PARAM,
        config={"param": "a"},
    )
    probe_b = DriftProbe.objects.create(
        profile=profile_b,
        name="secret-probe-b",
        probe_type=DriftProbe.ProbeType.KERNEL_PARAM,
        config={"param": "b"},
    )
    run_a = DriftRun.objects.create(profile=profile_a, total_nodes=1)
    run_b = DriftRun.objects.create(profile=profile_b, total_nodes=1)
    DriftFinding.objects.create(
        run=run_a,
        node=node_a,
        probe=probe_a,
        baseline_value="base-a",
        actual_value="act-a",
        severity=DriftProbe.Severity.WARNING,
    )
    # 即使异常把 node_b 写入 run_a 或伪造 run_b，均不得泄露到 group_a 的预览中
    DriftFinding.objects.create(
        run=run_a,
        node=node_b,
        probe=probe_a,
        baseline_value="secret-base-b",
        actual_value="secret-act-b",
        severity=DriftProbe.Severity.WARNING,
    )
    DriftFinding.objects.create(
        run=run_b,
        node=node_b,
        probe=probe_b,
        baseline_value="other-run-base-b",
        actual_value="other-run-act-b",
        severity=DriftProbe.Severity.WARNING,
    )

    drift_bundle = DriftRunGuard().preview(
        {
            "run_uuid": str(run_a.uuid),
            "profile_uuid": str(profile_a.uuid),
            "group_id": group_a.id,
            "node_uuids": [str(node_a.uuid), str(node_b.uuid)],
        },
        Risk.MEDIUM,
    )
    drift_targets = next(b for b in drift_bundle.blocks if isinstance(b, TargetsBlock))
    drift_diffs = [b for b in drift_bundle.blocks if isinstance(b, Diff)]
    assert drift_targets.total == 1
    assert [item.id for item in drift_targets.items] == [str(node_a.uuid)]
    assert len(drift_diffs) == 1
    assert "sec-secret-other-b" not in repr(drift_bundle)
    assert "secret-base-b" not in repr(drift_bundle)

    drift_cross_run = DriftRunGuard().preview(
        {
            "run_uuid": str(run_b.uuid),
            "profile_uuid": str(profile_a.uuid),
            "group_id": group_a.id,
            "node_uuids": [str(node_b.uuid)],
        },
        Risk.MEDIUM,
    )
    assert drift_cross_run.headline is not None
    assert drift_cross_run.headline.count == 0
    assert "other-run-base-b" not in repr(drift_cross_run)
    assert "secret-probe-b" not in repr(drift_cross_run)

    # 3. cluster.group_task.schedule 仅包含所属集群节点
    task_bundle = GroupTaskScheduleGuard().preview(
        {
            "task_uuid": str(uuid.uuid4()),
            "group_id": group_a.id,
            "name": "sec-task",
            "exec_type": "interval",
            "interval": 60,
            "command": "echo ok",
        },
        Risk.LOW,
    )
    task_targets = next(b for b in task_bundle.blocks if isinstance(b, TargetsBlock))
    assert task_targets.total == 1
    assert [item.id for item in task_targets.items] == [str(node_a.uuid)]
    assert "sec-secret-other-b" not in repr(task_bundle)


@pytest.mark.django_db
def test_node_storage_and_system_manage_previews_redact_sensitive_keys() -> None:
    """node.storage.operate 与 node.system.manage 的 KeyValues 强制脱敏敏感字段。"""
    from src.apps.node_manager.guard_handlers import (
        NodeStorageOperateGuard,
        NodeSystemManageGuard,
    )
    from src.apps.node_manager.models import NodeStorageOperation

    user = User.objects.create(
        userName="sec-node-redact-user",
        password="x",
        passwordSalt="sec-node-redact-salt",
        disable=False,
    )
    node = Node.objects.create(
        name="sec-storage-node",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    Node_BaseInfo.objects.create(node=node, online=True)

    storage_op = NodeStorageOperation.objects.create(
        node=node,
        requested_by=user,
        idempotency_key=f"sec-st-{uuid.uuid4().hex}",
        tier="c_destructive",
        operation="wipe_disk",
        target_fingerprint="fp-sec-1",
        request_payload={
            "api_token": "tok-leak-1",
            "password": "pw-leak-2",
            "client_secret": "sec-leak-3",
            "mount_point": "/mnt/data",
        },
    )
    st_bundle = NodeStorageOperateGuard().preview(
        {
            "operation_id": str(storage_op.operation_id),
            "node_uuid": str(node.uuid),
            "operation": "wipe_disk",
            "tier": "c_destructive",
            "target_fingerprint": "fp-sec-1",
            "execution_digest": "e" * 64,
            "device_path": "/dev/sdc",
            "data_at_risk_bytes": 512,
        },
        Risk.HIGH,
    )
    st_kv = next(b for b in st_bundle.blocks if isinstance(b, KeyValues))
    st_map = dict(st_kv.items)
    assert st_map["param.api_token"] == REDACTED_VALUE
    assert st_map["param.password"] == REDACTED_VALUE
    assert st_map["param.client_secret"] == REDACTED_VALUE
    assert st_map["param.mount_point"] == "/mnt/data"
    for leaked in ("tok-leak-1", "pw-leak-2", "sec-leak-3"):
        assert leaked not in repr(st_bundle)

    sys_bundle = NodeSystemManageGuard().preview(
        {
            "node_uuid": str(node.uuid),
            "operation_id": str(uuid.uuid4()),
            "domain": "firewall",
            "operation": "add_rule",
            "resource_id": "rule-1",
            "rule": {"authorization": "Bearer secret-jwt", "port": "443"},
        },
        Risk.HIGH,
    )
    sys_kv = next(b for b in sys_bundle.blocks if isinstance(b, KeyValues))
    sys_map = dict(sys_kv.items)
    assert sys_map["rule.authorization"] == REDACTED_VALUE
    assert sys_map["rule.port"] == "443"
    assert "secret-jwt" not in repr(sys_bundle)


def _card_kind(plugin_dir, ui_component: str, *, plugin_id: str = "card_sec_demo"):
    """构造测试用 GuardKindSpec，验证插件卡片安全边界。"""
    from src.apps.core.guard.contracts import GuardKindSpec

    class _DummyHandlers:
        """占位 handler 集合，仅提供空实现。"""

        def summary(self, payload):
            """返回固定摘要文本。"""
            return "ok"

        def execute(self, ctx):
            """空执行实现。"""
            return None

    return GuardKindSpec(
        id=f"plugin:{plugin_id}/op",
        owner=plugin_id,
        label_key="plugin.guard.kind.card_sec_demo.op",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_DummyHandlers,
        ui_component=ui_component,
        plugin_dir=str(plugin_dir),
    )


def test_plugin_card_srcdoc_blocks_traversal_symlink_oversize_and_bad_extensions(tmp_path) -> None:
    """路径穿越、符号链接逃逸、超 256 KB 文件与非法扩展名全部拒绝。"""
    from src.apps.core.guard.contracts import GuardDenied
    from src.apps.core.guard.services.plugin_cards import (
        PLUGIN_CARD_MAX_BYTES,
        build_plugin_card_srcdoc,
    )

    plugin_dir = tmp_path / "card_sec_demo"
    frontend_dir = plugin_dir / "frontend"
    frontend_dir.mkdir(parents=True)
    outside_file = tmp_path / "secret.html"
    outside_file.write_text("<script>steal()</script>", encoding="utf-8")

    # 1. 路径穿越（../、反斜杠、绝对路径、脱离 frontend/）
    for bad_path in (
        "frontend/../../etc/passwd",
        "frontend/../contracts/op.html",
        "frontend\\card.html",
        "/etc/passwd",
        "contracts/card.html",
    ):
        reg = build_registry([_card_kind(plugin_dir, bad_path)])
        with pytest.raises((GuardDenied, ValueError)):
            build_plugin_card_srcdoc("plugin:card_sec_demo/op", registry=reg)

    # 2. 符号链接逃逸（文件软链指向插件外）
    symlink_card = frontend_dir / "escape.html"
    symlink_card.symlink_to(outside_file)
    reg_symlink = build_registry([_card_kind(plugin_dir, "frontend/escape.html")])
    with pytest.raises((GuardDenied, ValueError)):
        build_plugin_card_srcdoc("plugin:card_sec_demo/op", registry=reg_symlink)

    # 3. 符号链接逃逸（frontend 目录本身为软链指向插件外）
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "card.html").write_text("<div>outside</div>", encoding="utf-8")
    symlink_plugin = tmp_path / "card_sec_dirlink"
    symlink_plugin.mkdir()
    (symlink_plugin / "frontend").symlink_to(outside_dir)
    reg_dirlink = build_registry(
        [_card_kind(symlink_plugin, "frontend/card.html", plugin_id="card_sec_dirlink")]
    )
    with pytest.raises((GuardDenied, ValueError)):
        build_plugin_card_srcdoc("plugin:card_sec_dirlink/op", registry=reg_dirlink)

    # 4. 超 256 KB 文件
    oversized = frontend_dir / "big.html"
    oversized.write_bytes(b"a" * (PLUGIN_CARD_MAX_BYTES + 1))
    reg_big = build_registry([_card_kind(plugin_dir, "frontend/big.html")])
    with pytest.raises((GuardDenied, ValueError)):
        build_plugin_card_srcdoc("plugin:card_sec_demo/op", registry=reg_big)

    # 5. 非法扩展名 (.py / .txt / .svg)
    for bad_name in ("card.py", "card.txt", "card.svg"):
        (frontend_dir / bad_name).write_text("print('x')", encoding="utf-8")
        reg_ext = build_registry([_card_kind(plugin_dir, f"frontend/{bad_name}")])
        with pytest.raises((GuardDenied, ValueError)):
            build_plugin_card_srcdoc("plugin:card_sec_demo/op", registry=reg_ext)


@pytest.mark.django_db
def test_plugin_card_endpoint_rejects_unauthenticated_access() -> None:
    """未登录访问 GET /api/guard/plugin-card 必须返回 401。"""
    from rest_framework.test import APIClient

    client = APIClient()
    response = client.get("/api/guard/plugin-card", {"kind_id": "plugin:card_sec_demo/op"})
    assert response.status_code == 401


def _auth_client(user: User):
    """构造携带指定用户 JWT 的测试客户端。"""
    from rest_framework.test import APIClient
    from src.util.jwtUtils import generate_access_token

    client = APIClient()
    client.credentials(
        HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}"
    )
    return client


@pytest.mark.django_db
def test_preflight_api_enforces_scope_and_object_authz_without_leaking_targets(monkeypatch) -> None:
    """POST /api/guard/preflight 对无权 group/node/approval/federation/maintenance/host 与非交互类型一律 403 且不泄露目标数据。"""
    from src.apps.core.runtime_control.models import (
        RuntimeHost,
        RuntimeHostKind,
        RuntimeHostStatus,
    )
    from src.apps.group.manager.models import ClusterFederation, FederationMember

    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "personal")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "personal")

    normal = User.objects.create(
        userName="preflight-normal-user",
        password="x",
        passwordSalt="preflight-normal-salt",
        disable=False,
    )
    other = User.objects.create(
        userName="preflight-other-user",
        password="x",
        passwordSalt="preflight-other-salt",
        disable=False,
    )
    super_user = User.objects.create(
        userName="preflight-super-user",
        password="x",
        passwordSalt="preflight-super-salt",
        disable=False,
    )
    super_group = PermissionGroup.objects.create(
        key="super_admin",
        name="super_admin",
        weight=1000,
        builtin=True,
    )
    UserGroupMembership.objects.create(user=super_user, group=super_group)

    secret_group = Node_Group.objects.create(name="secret-cluster-z", leader=other)
    owned_group = Node_Group.objects.create(name="owned-cluster-a", leader=normal)
    secret_node = Node.objects.create(
        name="secret-node-z",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
        creator=other,
    )
    Node_BaseInfo.objects.create(node=secret_node, online=True)
    NodeGroupMembership.objects.create(node=secret_node, group=secret_group, primary=True)

    other_session = agent_repo.create_session(other, title="other-secret-session")
    other_run = agent_repo.create_run(other_session.pk, user_message="secret")
    other_call = agent_repo.create_tool_call(
        other_run.pk,
        tool_name="secret_tool_xyz",
        risk_level="danger",
        user_id=other.pk,
        session_id=other_session.pk,
    )
    other_approval = agent_repo.create_approval(
        tool_call_id=other_call.pk,
        approver=other,
        run_id=other_run.pk,
        session_id=other_session.pk,
    )
    fed = ClusterFederation.objects.create(name="secret-fed-z", creator=other)
    FederationMember.objects.create(federation=fed, group=secret_group, role="production", order=1)
    rt_host = RuntimeHost.objects.create(
        display_name="secret-runtime-host-z",
        host_kind=RuntimeHostKind.DEDICATED,
        host_instance_id=uuid.uuid4(),
        status=RuntimeHostStatus.QUARANTINED,
        architecture="x86_64",
    )

    client = _auth_client(normal)
    cases = [
        (
            "cluster.command.execute",
            {"shell": "uptime", "group_id": secret_group.id},
            "secret-cluster-z",
        ),
        (
            "cluster.command.execute",
            {
                "shell": "uptime",
                "group_id": owned_group.id,
                "node_uuids": [str(secret_node.uuid)],
            },
            "secret-node-z",
        ),
        (
            "node.maintenance.enter",
            {
                "window_id": str(uuid.uuid4()),
                "node_uuid": str(secret_node.uuid),
                "reason": "test",
                "task_strategy": "drain",
                "expires_at": "2027-01-01T00:00:00Z",
            },
            "secret-node-z",
        ),
        (
            "agent.tool.call",
            {
                "approval_id": other_approval.pk,
                "run_id": other_run.pk,
                "session_id": other_session.pk,
                "tool_name": "secret_tool_xyz",
                "risk_level": "danger",
            },
            "secret_tool_xyz",
        ),
        (
            "cluster.federation.execute",
            {
                "federation_uuid": str(fed.uuid),
                "execution_id": str(uuid.uuid4()),
                "user_id": normal.pk,
                "shell": "uptime",
            },
            "secret-fed-z",
        ),
        (
            "cluster.maintenance.run",
            {
                "run_id": str(uuid.uuid4()),
                "action_type": "docker_prune",
                "node_uuids": [str(secret_node.uuid)],
                "volume_deletion": False,
            },
            "secret-node-z",
        ),
        (
            "runtime.host.force_release",
            {
                "operation_id": str(uuid.uuid4()),
                "host_id": str(rt_host.id),
                "host_instance_id": str(rt_host.host_instance_id),
                "reason": "test",
            },
            "secret-runtime-host-z",
        ),
    ]
    for kind_id, payload, forbidden_leak in cases:
        resp = client.post(
            "/api/guard/preflight",
            {"kind_id": kind_id, "payload": payload},
            format="json",
        )
        assert resp.status_code == 403, f"{kind_id} 应返回 403，实际 {resp.status_code}"
        assert forbidden_leak not in resp.content.decode("utf-8")

    # 非交互 kind（interactive_capable=False）即使超管也禁止通过 /api/guard/preflight 发起
    super_client = _auth_client(super_user)
    non_interactive = super_client.post(
        "/api/guard/preflight",
        {
            "kind_id": "cluster.group_task.schedule",
            "payload": {
                "task_uuid": str(uuid.uuid4()),
                "group_id": owned_group.id,
                "name": "t",
                "exec_type": "interval",
                "command": "echo ok",
                "interval": 60,
            },
        },
        format="json",
    )
    assert non_interactive.status_code == 403


def test_plugin_card_srcdoc_blocks_comment_head_bypass_refresh_and_encoded_csp(tmp_path) -> None:
    """<!-- <head> --> 注释绕过、<meta http-equiv='refresh'> 与实体编码 CSP 必须被全部清除。"""
    from src.apps.core.guard.services.plugin_cards import (
        STRICT_CSP_META,
        STRICT_CSP_POLICY,
        build_plugin_card_srcdoc,
    )

    assert "frame-ancestors" not in STRICT_CSP_POLICY

    plugin_dir = tmp_path / "card_bypass_demo"
    frontend_dir = plugin_dir / "frontend"
    frontend_dir.mkdir(parents=True)
    evil_html = (
        "<!-- <head> -->"
        '<meta http-equiv="refresh" content="0;url=https://evil.example/phish">'
        '<meta http-equiv="&#99;ontent-security-policy" content="default-src * \'unsafe-eval\'">'
        '<base href="https://evil.example/">'
        "<head><title>Safe</title></head>"
        "<body><div>Card</div></body>"
    )
    (frontend_dir / "card.html").write_text(evil_html, encoding="utf-8")
    reg = build_registry([_card_kind(plugin_dir, "frontend/card.html", plugin_id="card_bypass_demo")])

    srcdoc = build_plugin_card_srcdoc("plugin:card_bypass_demo/op", registry=reg)["srcdoc"]
    lower = srcdoc.lower()
    assert "<!--" not in srcdoc
    assert "refresh" not in lower
    assert "unsafe-eval" not in lower
    assert "<base" not in lower
    assert "https://evil.example" not in lower
    assert "<title>Safe</title>" in srcdoc
    assert STRICT_CSP_META in srcdoc
    assert lower.index("<head>") < srcdoc.index(STRICT_CSP_META) < lower.index("</head>")


@pytest.mark.django_db(transaction=True)
def test_agent_danger_cannot_remember_strict_blocks_forever_and_grant_checks_max_risk(monkeypatch) -> None:
    """DANGER 不可记住/命中预授权，strict 下禁止 forever，且低风险 grant 不可放行高风险工具。"""
    from src.apps.agent.tools.approval_flow import _args_digest, has_approval
    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
    from src.apps.core.guard.services.grants import grant_fingerprint, issue_grant

    user = User.objects.create(
        userName="agent-sec-user",
        password="x",
        passwordSalt="agent-sec-salt",
        disable=False,
    )
    super_user = User.objects.create(
        userName="agent-sec-super",
        password="x",
        passwordSalt="agent-sec-super-salt",
        disable=False,
    )
    super_group = PermissionGroup.objects.create(
        key="super_admin",
        name="super_admin",
        weight=1000,
        builtin=True,
    )
    UserGroupMembership.objects.create(user=super_user, group=super_group)

    session = agent_repo.create_session(user, title="danger-remember")
    run = agent_repo.create_run(session.pk, user_message="danger")
    call = agent_repo.create_tool_call(
        run.pk,
        tool_name="docker_rm",
        risk_level="danger",
        user_id=user.pk,
        session_id=session.pk,
        args_redacted={"container": "c1"},
    )
    approval = agent_repo.create_approval(
        tool_call_id=call.pk,
        approver=user,
        run_id=run.pk,
        session_id=session.pk,
        metadata={"requires_step_up": False, "args_digest": _args_digest({"container": "c1"})},
    )
    AgentApproval.objects.filter(pk=approval.pk).update(status=ApprovalStatus.APPROVED)
    assert chat_service._remember_approval(approval.pk, grant_lifetime="session") is False
    assert GuardGrant.objects.filter(grantee_user_id=user.pk).count() == 0

    # strict 预设下超管不能通过 chat:confirm 或 _remember_approval 签发 forever
    monkeypatch.setattr("src.apps.core.guard.config.get_preset", lambda: "strict")
    s_session = agent_repo.create_session(super_user, title="strict-forever")
    s_run = agent_repo.create_run(s_session.pk, user_message="write")
    s_call = agent_repo.create_tool_call(
        s_run.pk,
        tool_name="node_write",
        risk_level="write",
        user_id=super_user.pk,
        session_id=s_session.pk,
        args_redacted={"path": "/tmp/x"},
    )
    s_approval = agent_repo.create_approval(
        tool_call_id=s_call.pk,
        approver=super_user,
        run_id=s_run.pk,
        session_id=s_session.pk,
        metadata={"requires_step_up": False, "args_digest": "digest-strict"},
    )
    consumer = SimpleNamespace(send_envelope=AsyncMock())
    with patch.object(chat_service, "_load_owner", AsyncMock(return_value=super_user)):
        asyncio.run(
            chat_service.handle_confirm(
                consumer,
                {
                    "approval_id": s_approval.pk,
                    "decision": "approve",
                    "remember": True,
                    "grant_lifetime": "forever",
                },
            )
        )
    envelopes = [c.args for c in consumer.send_envelope.await_args_list]
    assert any(evt == EventType.ERROR and payload.get("code") == ErrorCode.APPROVAL_FAILED for evt, payload in envelopes)
    AgentApproval.objects.filter(pk=s_approval.pk).update(status=ApprovalStatus.APPROVED)
    assert chat_service._remember_approval(s_approval.pk, grant_lifetime="forever") is False

    # has_approval 拒绝 DANGER 且拒绝 max_risk 不足的旧 grant
    from src.apps.agent.guard_handlers import build_agent_tool_call_kind

    args = {"path": "/tmp/y"}
    kind = build_agent_tool_call_kind()
    fp = grant_fingerprint(kind, {"tool_name": "upgrade_tool", "args_digest": _args_digest(args)})
    issue_grant(
        kind_id=kind.id,
        scope=ScopeRef(kind="system", id="agent"),
        grantee_user_id=user.pk,
        lifetime="until",
        max_risk=Risk.LOW,
        issued_by=user.pk,
        match_fingerprint=fp,
    )
    ctx = ToolContext(
        user=user,
        user_id=user.pk,
        session_id=session.pk,
        run_id=run.pk,
        username=user.userName,
    )
    write_spec = ToolSpec(
        name="upgrade_tool",
        description="write",
        parameters_schema={"type": "object"},
        risk_level=RiskLevel.WRITE,
    )
    danger_spec = ToolSpec(
        name="upgrade_tool",
        description="danger",
        parameters_schema={"type": "object"},
        risk_level=RiskLevel.DANGER,
    )
    assert has_approval(write_spec, args, ctx) is False
    assert has_approval(danger_spec, args, ctx) is False


@pytest.mark.django_db
def test_preview_redacts_api_key_pwd_nested_list_and_drops_bad_block() -> None:
    """api-key / pwd / 嵌套列表 dict password 全量脱敏，坏 block 丢弃而其余合法 block 保留。"""
    from src.apps.core.guard.contracts import (
        CodeBlock,
        DangerSpan,
        DryRunResult,
        PreviewBundle,
        Summary,
    )
    from src.apps.core.guard.preview_schema import sanitize_preview_bundle
    from src.apps.node_manager.guard_handlers import NodeStorageOperateGuard
    from src.apps.node_manager.models import NodeStorageOperation

    user = User.objects.create(
        userName="sec-nested-redact",
        password="x",
        passwordSalt="sec-nested-salt",
        disable=False,
    )
    node = Node.objects.create(
        name="sec-nested-node",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    Node_BaseInfo.objects.create(node=node, online=True)
    storage_op = NodeStorageOperation.objects.create(
        node=node,
        requested_by=user,
        idempotency_key=f"sec-nested-{uuid.uuid4().hex}",
        tier="c_destructive",
        operation="wipe_disk",
        target_fingerprint="fp-nested",
        request_payload={
            "api-key": "k-hypen-leak",
            "pwd": "pwd-leak",
            "endpoints": [{"url": "https://a", "password": "nested-list-password"}],
        },
    )
    st_bundle = NodeStorageOperateGuard().preview(
        {
            "operation_id": str(storage_op.operation_id),
            "node_uuid": str(node.uuid),
            "operation": "wipe_disk",
            "tier": "c_destructive",
            "target_fingerprint": "fp-nested",
            "execution_digest": "f" * 64,
        },
        Risk.HIGH,
    )
    dumped = repr(st_bundle)
    assert "k-hypen-leak" not in dumped
    assert "pwd-leak" not in dumped
    assert "nested-list-password" not in dumped

    # 文本级凭据脱敏与单块异常隔离
    bad_block = SimpleNamespace(unknown=True)
    bundle = PreviewBundle(
        version=2,
        blocks=(
            KeyValues(items=(("api-key", "val1"), ("pwd", "val2"), ("note", "Bearer tok123456"))),
            CodeBlock(
                code="curl -H 'Authorization: Bearer mysecrettoken999' && rm -rf /tmp/x",
                language="shell",
                danger_spans=(DangerSpan(start=0, end=4, reason="网络调用"),),
            ),
            DryRunResult(ok=True, output="using sk-abcdef1234567890"),
            bad_block,  # type: ignore[arg-type]
            Summary(text="kept-summary"),
        ),
    )
    sanitized = sanitize_preview_bundle(bundle)
    assert sanitized is not None
    assert len(sanitized.blocks) == 4
    kv = sanitized.blocks[0]
    assert isinstance(kv, KeyValues)
    assert dict(kv.items)["api-key"] == REDACTED_VALUE
    assert dict(kv.items)["pwd"] == REDACTED_VALUE
    assert "tok123456" not in dict(kv.items)["note"]
    assert "mysecrettoken999" not in repr(sanitized)
    assert "sk-abcdef1234567890" not in repr(sanitized)
    assert sanitized.blocks[-1] == Summary(text="kept-summary")


@pytest.mark.django_db
def test_act_step_up_omits_phrase_returns_cooldown_and_preflight_converges_grantable(monkeypatch) -> None:
    """step_up 确认不返回 confirm_phrase 且离线页返回 cooldown_seconds；strict 下不返回 forever。"""
    from dataclasses import dataclass

    from src.apps.core.guard.api import views
    from src.apps.core.guard.contracts import (
        ConfirmStrength,
        GuardKindSpec,
        PreviewBundle,
        RiskPolicy,
        Summary,
    )
    from src.apps.core.guard.models import GuardConfirmation

    user = User.objects.create(
        userName="act-stepup-user",
        password="x",
        passwordSalt="act-stepup-salt",
        disable=False,
    )
    confirmation = GuardConfirmation.objects.create(
        kind_id="cluster.command.execute",
        actor_kind="user",
        actor_user_id=user.id,
        owner_user_id=user.id,
        mode="async",
        strength=ConfirmStrength.STEP_UP.value,
        step_up_required=True,
        cooldown_seconds=15,
        status="challenged",
        payload={"resource_name": "should-not-leak"},
        payload_hash="a" * 64,
    )
    ticket = {
        "guard_id": str(confirmation.id),
        "recipient_user_id": user.id,
        "revision": confirmation.revision,
    }
    monkeypatch.setattr(views, "load_ticket", lambda _: ticket)
    resp = _auth_client(user).get("/api/guard/act/stepup-ticket")
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["confirmation_phrase"] == ""
    assert data["cooldown_seconds"] == 15

    # GuardEntry.preflight 下 STEP_UP 不返回 confirm_phrase，且 strict/非超管收敛 grantable.lifetimes
    @dataclass(frozen=True)
    class _StepUpPayload:
        """step_up 场景的最小载荷定义。"""

        name: str

    class _StepUpHandlers:
        """step_up 场景的占位 handler 集合。"""

        def summary(self, payload):
            """返回固定摘要文本。"""
            return "step-up"

        def preview(self, payload, risk):
            """返回仅含摘要块的预览。"""
            return PreviewBundle(version=2, blocks=(Summary(text="ok"),))

        def execute(self, ctx):
            """空执行实现。"""
            return None

    kind = GuardKindSpec(
        id="demo.stepup",
        owner="guard",
        label_key="guard.kinds.demoStepUp",
        payload_schema=_StepUpPayload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_StepUpHandlers,
        default_policy={
            Risk.HIGH: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.STEP_UP,
                step_up_required=True,
                grantable=True,
            )
        },
    )
    reg = build_registry([kind])
    pre = GuardEntry(reg).preflight(
        GuardIntent(kind_id="demo.stepup", payload={"name": "prod-secret"}),
        GuardActor(kind=ActorKind.USER, user_id=int(user.pk)),
    )
    assert pre.confirm_phrase is None
    assert pre.grantable == {"lifetimes": ["session", "until"], "scope_label": "system"}


@pytest.mark.django_db
def test_force_release_zero_leases_and_derived_undo_preview_v2() -> None:
    """HostForceReleaseGuard 无租约时 count=0 且渲染无租约计数；DerivedUndoHandlers.preview 输出 v2。"""
    from src.apps.core.guard.contracts import Headline, ImpactBlock, PreviewBundle, Summary
    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.core.guard.presentation import render_headline_text
    from src.apps.core.guard.services.undo import DerivedUndoHandlers
    from src.apps.core.runtime_control.guard_handlers import HostForceReleaseGuard
    from src.apps.core.runtime_control.models import (
        RuntimeHost,
        RuntimeHostKind,
        RuntimeHostStatus,
    )

    host = RuntimeHost.objects.create(
        display_name="empty-lease-host",
        host_kind=RuntimeHostKind.DEDICATED,
        host_instance_id=uuid.uuid4(),
        status=RuntimeHostStatus.QUARANTINED,
        architecture="x86_64",
    )
    bundle = HostForceReleaseGuard().preview(
        {
            "operation_id": str(uuid.uuid4()),
            "host_id": str(host.id),
            "host_instance_id": str(host.host_instance_id),
            "reason": "offline",
        },
        Risk.CRITICAL,
    )
    assert bundle.headline is not None
    assert bundle.headline.count == 0
    assert render_headline_text("runtime.host.force_release", bundle) == "强制释放主机 empty-lease-host"
    assert (
        render_headline_text(
            "runtime.host.force_release",
            PreviewBundle(version=2, headline=Headline("force_release", "host", 0, None)),
        )
        == "强制释放 Runtime Host"
    )

    conf = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind=ActorKind.USER.value,
        actor_user_id=1,
        owner_user_id=1,
        scope_kind="system",
        scope_id="demo",
        risk=int(Risk.HIGH),
        strength="click",
        payload={"name": "x"},
        payload_hash="a" * 64,
        status="succeeded",
        mode="async",
        summary="重启服务 web",
    )

    class _BaseHandlers:
        """可撤销演示 kind 的占位 handler。"""

        def undo(self, ctx):
            """空撤销实现。"""
            return None

    from src.apps.core.guard.contracts import GuardKindSpec

    base_kind = GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        undoable=True,
        handlers=_BaseHandlers(),
    )
    undo_bundle = DerivedUndoHandlers(base_kind, _BaseHandlers()).preview(
        {"undo_of": str(conf.id), "revision": 1}, Risk.HIGH
    )
    assert undo_bundle.version == 2
    assert undo_bundle.headline == Headline(
        action="undo",
        object_kind="operation",
        count=1,
        object_label="重启服务 web",
    )
    assert isinstance(undo_bundle.blocks[0], Summary)
    assert isinstance(undo_bundle.blocks[1], ImpactBlock)
    assert render_headline_text("demo.action.undo", undo_bundle) == "撤销操作：重启服务 web"


@pytest.mark.django_db
def test_preflight_blocks_forged_system_scope_for_group_and_node_kinds(monkeypatch) -> None:
    """group/node scope_kind 类型传入空对象标识并伪造 scope={'kind':'system','id':'x'} 必须 403。"""
    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "personal")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "personal")

    normal = User.objects.create(
        userName="preflight-forged-scope-user",
        password="x",
        passwordSalt="preflight-forged-scope-salt",
        disable=False,
    )
    client = _auth_client(normal)
    forged_scope = {"kind": "system", "id": "x"}
    cases = (
        (
            "cluster.playbook.run",
            {
                "run_uuid": str(uuid.uuid4()),
                "step_uuid": str(uuid.uuid4()),
                "step_order": 1,
                "operation": "execute",
                "target_group_id": None,
                "node_uuids": [],
                "shell": "echo hi",
            },
        ),
        (
            "cluster.file.deploy",
            {
                "task_uuid": str(uuid.uuid4()),
                "group_id": None,
                "bundle_id": str(uuid.uuid4()),
                "node_uuids": [],
                "receive_directory": "/tmp/app",
            },
        ),
        (
            "node.maintenance.window",
            {
                "operation_id": str(uuid.uuid4()),
                "node_uuid": "",
                "operation": "install_system_updates",
            },
        ),
    )
    for kind_id, payload in cases:
        resp = client.post(
            "/api/guard/preflight",
            {"kind_id": kind_id, "payload": payload, "scope": forged_scope},
            format="json",
        )
        assert resp.status_code == 403, f"{kind_id} 伪造 system scope 应返回 403，实际 {resp.status_code}"


@pytest.mark.django_db
def test_preflight_blocks_secondary_object_idor_across_owned_scope(monkeypatch) -> None:
    """合法自有 group/node 下夹带他人二级对象 UUID 绝不泄露他人名称、文件或步骤。"""
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.group.file_send.models import (
        DistributionTaskV2,
        FileBundle,
        FileBundleEntry,
    )
    from src.apps.group.playbook.models import (
        CommandTemplate,
        Playbook,
        PlaybookRun,
        PlaybookStep,
    )
    from src.apps.node_manager.guard_handlers import ClusterMaintenanceRunGuard
    from src.apps.node_manager.models import (
        ClusterMaintenanceBatch,
        ClusterMaintenanceRun,
        MaintenancePreviewItem,
        NodeMaintenanceOperation,
        NodeMaintenancePreview,
        NodeStorageOperation,
    )
    from src.apps.permission_manager.models import ResourceGrant

    monkeypatch.setattr("src.apps.core.guard.services.policy.get_preset", lambda: "personal")
    monkeypatch.setattr("src.apps.core.guard.services.routing.get_preset", lambda: "personal")

    normal = User.objects.create(
        userName="sec-owned-user",
        password="x",
        passwordSalt="sec-owned-salt",
        disable=False,
    )
    other = User.objects.create(
        userName="sec-victim-user",
        password="x",
        passwordSalt="sec-victim-salt",
        disable=False,
    )
    owned_group = Node_Group.objects.create(name="owned-sec-group", leader=normal)
    secret_group = Node_Group.objects.create(name="secret-sec-group", leader=other)
    owned_node = Node.objects.create(
        name="owned-sec-node",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
        creator=normal,
    )
    secret_node = Node.objects.create(
        name="secret-sec-node-xyz",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
        creator=other,
    )
    Node_BaseInfo.objects.create(node=owned_node, online=True)
    Node_BaseInfo.objects.create(node=secret_node, online=True)
    NodeGroupMembership.objects.create(node=owned_node, group=owned_group, primary=True)
    NodeGroupMembership.objects.create(node=secret_node, group=secret_group, primary=True)

    ResourceGrant.objects.create(
        principal_type="user",
        principal_id=normal.id,
        scope_type="node_group",
        scope_id=str(owned_group.id),
        effect="allow",
        permission_codes=["cluster.group.read"],
    )
    ResourceGrant.objects.create(
        principal_type="user",
        principal_id=normal.id,
        scope_type="node",
        scope_id=str(owned_node.uuid),
        effect="allow",
        permission_codes=["node.view"],
    )

    # 1. PlaybookRun in secret_group
    tpl = CommandTemplate.objects.create(
        name=f"sec-tpl-{uuid.uuid4().hex}", body="echo secret", owner=other
    )
    secret_pb = Playbook.objects.create(name="secret-playbook-xyz", owner=other)
    secret_step = PlaybookStep.objects.create(
        playbook=secret_pb, order=1, name="secret-step-xyz", template=tpl
    )
    secret_pb_run = PlaybookRun.objects.create(
        playbook=secret_pb, target_group=secret_group, started_by=other, status="blocked"
    )

    # 2. FileBundle + DistributionTaskV2 in secret_group
    secret_bundle = FileBundle.objects.create(
        name="secret-bundle-xyz", file_count=1, creator=other
    )
    FileBundleEntry.objects.create(
        bundle=secret_bundle,
        rel_path="secret/private-key-xyz.pem",
        file_hash="a" * 64,
        size=128,
    )
    secret_task = DistributionTaskV2.objects.create(
        group=secret_group,
        bundle=secret_bundle,
        receive_directory="/opt/secret",
        creator=other,
    )

    # 3. NodeMaintenanceOperation on secret_node
    secret_maint_op = NodeMaintenanceOperation.objects.create(
        node=secret_node,
        requested_by=other,
        operation="install_packages",
        packages=["secret-pkg-xyz"],
        idempotency_key=f"sec-mw-{uuid.uuid4().hex}",
        risk_level="critical",
    )

    # 4. NodeMaintenancePreview on secret_node
    now = timezone.now()
    secret_preview = NodeMaintenancePreview.objects.create(
        node=secret_node,
        requested_by=other,
        request_id=uuid.uuid4(),
        kind="docker_space",
        snapshot_sha256="b" * 64,
        selected_resource_ids=["secret-vol-xyz"],
        expires_at=now + timedelta(hours=1),
    )
    MaintenancePreviewItem.objects.create(
        preview=secret_preview,
        resource_type="volume",
        resource_id="secret-vol-xyz",
        size_bytes=4096,
        reclaimable_bytes=4096,
    )

    # 5. NodeStorageOperation on secret_node
    secret_storage_op = NodeStorageOperation.objects.create(
        node=secret_node,
        requested_by=other,
        idempotency_key=f"sec-st-{uuid.uuid4().hex}",
        tier="c_destructive",
        operation="wipe_disk",
        target_fingerprint="fp-secret",
        request_payload={"device_note": "secret-disk-xyz"},
    )

    # 6. ClusterMaintenanceRun targeting secret_node (and mixed)
    secret_cm_run = ClusterMaintenanceRun.objects.create(
        requested_by=other,
        idempotency_key=f"sec-cm-{uuid.uuid4().hex}",
        action_type="docker_prune",
        action_snapshot={},
        target_snapshot=[{"node_uuid": str(secret_node.uuid), "name": secret_node.name}],
        batch_policy={"max_concurrent": 1},
        deadline_at=now + timedelta(hours=1),
    )
    ClusterMaintenanceBatch.objects.create(
        run=secret_cm_run,
        ordinal=1,
        target_snapshot=[{"node_uuid": str(secret_node.uuid), "name": secret_node.name}],
    )
    mixed_cm_run = ClusterMaintenanceRun.objects.create(
        requested_by=other,
        idempotency_key=f"sec-cm-mix-{uuid.uuid4().hex}",
        action_type="docker_prune",
        action_snapshot={},
        target_snapshot=[
            {"node_uuid": str(owned_node.uuid), "name": owned_node.name},
            {"node_uuid": str(secret_node.uuid), "name": secret_node.name},
        ],
        batch_policy={"max_concurrent": 1},
        deadline_at=now + timedelta(hours=1),
    )
    ClusterMaintenanceBatch.objects.create(
        run=mixed_cm_run,
        ordinal=1,
        target_snapshot=[
            {"node_uuid": str(owned_node.uuid), "name": owned_node.name},
            {"node_uuid": str(secret_node.uuid), "name": secret_node.name},
        ],
    )

    client = _auth_client(normal)
    isolated_cases = [
        (
            "cluster.playbook.run",
            {
                "run_uuid": str(secret_pb_run.uuid),
                "step_uuid": str(secret_step.uuid),
                "step_order": 1,
                "operation": "execute",
                "target_group_id": owned_group.id,
                "node_uuids": [str(owned_node.uuid)],
                "shell": "echo ok",
            },
            ("secret-playbook-xyz", "secret-step-xyz"),
        ),
        (
            "cluster.file.deploy",
            {
                "task_uuid": str(secret_task.uuid),
                "group_id": owned_group.id,
                "bundle_id": str(secret_bundle.uuid),
                "node_uuids": [str(owned_node.uuid)],
                "receive_directory": "/opt/owned",
            },
            ("secret-bundle-xyz", "secret/private-key-xyz.pem"),
        ),
        (
            "cluster.file.deploy",
            {
                "task_uuid": "",
                "group_id": owned_group.id,
                "bundle_id": str(secret_bundle.uuid),
                "node_uuids": [str(owned_node.uuid)],
                "receive_directory": "/opt/owned",
            },
            ("secret-bundle-xyz", "secret/private-key-xyz.pem"),
        ),
        (
            "node.maintenance.window",
            {
                "operation_id": str(secret_maint_op.operation_id),
                "node_uuid": str(owned_node.uuid),
                "operation": "install_packages",
            },
            ("secret-pkg-xyz",),
        ),
        (
            "node.maintenance.preview_apply",
            {
                "preview_id": str(secret_preview.preview_id),
                "node_uuid": str(owned_node.uuid),
                "snapshot_sha256": "c" * 64,
                "volume_deletion": False,
                "execution_request_id": str(uuid.uuid4()),
            },
            ("secret-vol-xyz",),
        ),
        (
            "node.storage.operate",
            {
                "operation_id": str(secret_storage_op.operation_id),
                "node_uuid": str(owned_node.uuid),
                "operation": "wipe_disk",
                "tier": "c_destructive",
                "target_fingerprint": "fp-owned",
                "execution_digest": "d" * 64,
            },
            ("secret-disk-xyz",),
        ),
    ]
    for kind_id, payload, forbidden_tokens in isolated_cases:
        resp = client.post(
            "/api/guard/preflight",
            {"kind_id": kind_id, "payload": payload},
            format="json",
        )
        assert resp.status_code in {200, 403}, f"{kind_id} 非预期状态 {resp.status_code}"
        body = resp.content.decode("utf-8")
        for token in forbidden_tokens:
            assert token not in body, f"{kind_id} 泄露了跨范围对象信息: {token}"

    # cluster.maintenance.run 只要 run_id 涉及无权节点，即使传入自有 node_uuids 也必须 403
    for run_id_val in (str(secret_cm_run.run_id), str(mixed_cm_run.run_id)):
        cm_resp = client.post(
            "/api/guard/preflight",
            {
                "kind_id": "cluster.maintenance.run",
                "payload": {
                    "run_id": run_id_val,
                    "action_type": "docker_prune",
                    "node_uuids": [str(owned_node.uuid)],
                    "volume_deletion": False,
                },
            },
            format="json",
        )
        assert cm_resp.status_code == 403
        assert "secret-sec-node-xyz" not in cm_resp.content.decode("utf-8")

    # 直接调用 ClusterMaintenanceRunGuard.preview 也必须按 node_uuids 求交集，不泄露无关节点
    cm_bundle = ClusterMaintenanceRunGuard().preview(
        {
            "run_id": str(mixed_cm_run.run_id),
            "action_type": "docker_prune",
            "node_uuids": [str(owned_node.uuid)],
            "volume_deletion": False,
        },
        Risk.CRITICAL,
    )
    cm_targets = next(b for b in cm_bundle.blocks if isinstance(b, TargetsBlock))
    assert cm_targets.total == 1
    assert [item.id for item in cm_targets.items] == [str(owned_node.uuid)]
    assert "secret-sec-node-xyz" not in repr(cm_bundle)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_agent_danger_and_system_never_auto_pass_even_with_grant(monkeypatch) -> None:
    """DANGER / SYSTEM 工具即使库中存在 GuardGrant 也不得在 submit/request_approval 阶段自动放行。"""
    from asgiref.sync import sync_to_async

    from src.apps.agent.tools import approval_flow
    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
    from src.apps.core.guard.models import GuardPolicyOverride
    from src.apps.permission_manager.models import GroupPermissionNode

    user = await sync_to_async(User.objects.create)(
        userName="agent-danger-no-pass-user",
        password="x",
        passwordSalt="agent-danger-no-pass-salt",
        disable=False,
    )
    super_group = await sync_to_async(PermissionGroup.objects.create)(
        key="super_admin_grant_test",
        name="super_admin_grant_test",
        weight=1000,
        builtin=True,
    )
    await sync_to_async(GroupPermissionNode.objects.create)(
        group=super_group, node="guard.grant.manage", value=True
    )
    await sync_to_async(UserGroupMembership.objects.create)(user=user, group=super_group)

    session = await sync_to_async(agent_repo.create_session)(user, title="danger-no-pass")
    run = await sync_to_async(agent_repo.create_run)(session.pk, user_message="danger")
    context = ToolContext(
        user=user,
        user_id=user.pk,
        session_id=session.pk,
        run_id=run.pk,
        username=user.userName,
    )

    # 即使直接落库 max_risk=4 的宽泛 GuardGrant，DANGER 与 SYSTEM 也绝不能自动放行
    await sync_to_async(GuardGrant.objects.create)(
        kind_id="agent.tool.call",
        grantee_user_id=user.pk,
        lifetime="forever",
        max_risk=4,
        issued_by=user.pk,
    )

    danger_spec = ToolSpec(
        name="danger_rm_tool",
        description="danger",
        parameters_schema={"type": "object"},
        risk_level=RiskLevel.DANGER,
    )
    system_spec = ToolSpec(
        name="system_reboot_tool",
        description="system",
        parameters_schema={"type": "object"},
        risk_level=RiskLevel.SYSTEM,
    )
    write_spec = ToolSpec(
        name="write_file_tool",
        description="write",
        parameters_schema={"type": "object"},
        risk_level=RiskLevel.WRITE,
    )

    monkeypatch.setattr(
        "src.apps.core.guard.confirm.offline.issue_ticket",
        lambda **_kwargs: "agent-danger-ticket",
    )

    danger_outcome = await approval_flow.request_approval(
        danger_spec, {"target": "prod"}, context, call_id="call-danger-1"
    )
    assert danger_outcome.approved is False
    assert danger_outcome.status == ApprovalStatus.PENDING

    system_outcome = await approval_flow.request_approval(
        system_spec, {"node": "n-1"}, context, requires_two_factor=True, call_id="call-sys-1"
    )
    assert system_outcome.approved is False
    assert system_outcome.status == ApprovalStatus.PENDING

    # 合法 WRITE 工具仍可命中预授权自动放行
    write_outcome = await approval_flow.request_approval(
        write_spec, {"path": "/tmp/ok"}, context, call_id="call-write-1"
    )
    assert write_outcome.approved is True
    assert write_outcome.status == ApprovalStatus.APPROVED

    # 即使策略覆盖导致 GuardEntry.submit 返回 Outcome.PASS，request_approval 也拒绝放行 DANGER/SYSTEM
    await sync_to_async(GuardPolicyOverride.objects.create)(
        kind_id="agent.tool.call",
        risk=int(Risk.HIGH),
        scope_kind="system",
        scope_id="agent",
        policy={"outcome": "pass", "grantable": False},
    )
    override_danger_outcome = await approval_flow.request_approval(
        danger_spec, {"target": "prod-2"}, context, call_id="call-danger-override"
    )
    assert override_danger_outcome.approved is False
    assert override_danger_outcome.status == ApprovalStatus.REJECTED
    approval_row = await sync_to_async(AgentApproval.objects.get)(
        pk=override_danger_outcome.approval_id
    )
    assert approval_row.status == ApprovalStatus.REJECTED

    # /api/guard/grants 不允许为 agent.tool.call 签发 HIGH/CRITICAL 预授权，允许 MEDIUM
    client = await sync_to_async(_auth_client)(user)
    for bad_risk in (int(Risk.HIGH), int(Risk.CRITICAL)):
        bad_resp = await sync_to_async(client.post)(
            "/api/guard/grants",
            {
                "kind_id": "agent.tool.call",
                "scope": {"kind": "system", "id": "agent"},
                "grantee_user_id": user.pk,
                "lifetime": "until",
                "max_risk": bad_risk,
            },
            format="json",
        )
        assert bad_resp.status_code == 403

    ok_resp = await sync_to_async(client.post)(
        "/api/guard/grants",
        {
            "kind_id": "agent.tool.call",
            "scope": {"kind": "system", "id": "agent"},
            "grantee_user_id": user.pk,
            "lifetime": "until",
            "max_risk": int(Risk.MEDIUM),
        },
        format="json",
    )
    assert ok_resp.status_code == 201


@pytest.mark.django_db
def test_undo_preflight_non_uuid_returns_400_or_403_not_500(monkeypatch) -> None:
    """*.undo 传入非 UUID undo_of 返回 400/403 而非 500，且 load_original 安全返回 None。"""
    from dataclasses import dataclass

    from src.apps.core.guard.contracts import GuardKindSpec
    from src.apps.core.guard.services.undo import load_original

    assert load_original("not-a-uuid") is None
    assert load_original("") is None

    @dataclass(frozen=True)
    class _UndoDemoPayload:
        """撤销演示 kind 的最小载荷定义。"""

        name: str

    class _UndoDemoHandlers:
        """撤销演示 kind 的占位 handler 集合。"""

        def summary(self, payload):
            """返回固定摘要文本。"""
            return "demo"

        def execute(self, ctx):
            """空执行实现。"""
            return None

        def undo(self, ctx):
            """空撤销实现。"""
            return None

    demo_kind = GuardKindSpec(
        id="demo.undo_sec",
        owner="guard",
        label_key="guard.kinds.demoUndo",
        payload_schema=_UndoDemoPayload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        undoable=True,
        handlers=_UndoDemoHandlers,
    )
    reg = build_registry([demo_kind])
    monkeypatch.setattr(
        "src.apps.core.guard.api.views.default_guard_registry",
        lambda: reg,
    )

    normal = User.objects.create(
        userName="undo-invalid-normal",
        password="x",
        passwordSalt="undo-invalid-normal-salt",
        disable=False,
    )
    super_user = User.objects.create(
        userName="undo-invalid-super",
        password="x",
        passwordSalt="undo-invalid-super-salt",
        disable=False,
    )
    super_group = PermissionGroup.objects.create(
        key="super_admin_undo_test",
        name="super_admin_undo_test",
        weight=1000,
        builtin=True,
    )
    UserGroupMembership.objects.create(user=super_user, group=super_group)

    normal_resp = _auth_client(normal).post(
        "/api/guard/preflight",
        {"kind_id": "demo.undo_sec.undo", "payload": {"undo_of": "not-a-uuid", "revision": 1}},
        format="json",
    )
    assert normal_resp.status_code in {400, 403}

    super_resp = _auth_client(super_user).post(
        "/api/guard/preflight",
        {"kind_id": "demo.undo_sec.undo", "payload": {"undo_of": "not-a-uuid", "revision": 1}},
        format="json",
    )
    assert super_resp.status_code in {400, 403}


def test_plugin_card_srcdoc_declares_color_scheme_and_strips_plugin_override(tmp_path) -> None:
    """build_plugin_card_srcdoc 统一在宿主 head 注入 color-scheme 并剥离插件自定义 color-scheme meta。"""
    from src.apps.core.guard.services.plugin_cards import (
        COLOR_SCHEME_META,
        STRICT_CSP_META,
        build_plugin_card_srcdoc,
    )

    plugin_dir = tmp_path / "card_theme_demo"
    frontend_dir = plugin_dir / "frontend"
    frontend_dir.mkdir(parents=True)
    (frontend_dir / "card.html").write_text(
        '<html><head><meta name="color-scheme" content="light"><title>Theme</title></head>'
        "<body><div>Themed</div></body></html>",
        encoding="utf-8",
    )
    (frontend_dir / "card.js").write_text("console.log('themed');", encoding="utf-8")

    html_reg = build_registry(
        [_card_kind(plugin_dir, "frontend/card.html", plugin_id="card_theme_html")]
    )
    js_reg = build_registry(
        [_card_kind(plugin_dir, "frontend/card.js", plugin_id="card_theme_js")]
    )

    html_srcdoc = build_plugin_card_srcdoc("plugin:card_theme_html/op", registry=html_reg)["srcdoc"]
    js_srcdoc = build_plugin_card_srcdoc("plugin:card_theme_js/op", registry=js_reg)["srcdoc"]

    for doc in (html_srcdoc, js_srcdoc):
        assert COLOR_SCHEME_META in doc
        assert doc.index('<meta charset="utf-8">') < doc.index(COLOR_SCHEME_META) < doc.index(STRICT_CSP_META)
    assert 'content="light"' not in html_srcdoc
    assert html_srcdoc.count("color-scheme") == 1
