"""Guard Preview v2 契约、清洗、序列化与高频类型 preview 测试。"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass

import pytest

from src.apps.agent import repositories as agent_repo
from src.apps.agent.guard_handlers import AgentToolCallGuard
from src.apps.core.guard.contracts import (
    ActorKind,
    CodeBlock,
    ConfirmStrength,
    DangerSpan,
    Diff,
    DryRunResult,
    FileRef,
    FilesBlock,
    GuardActor,
    GuardIntent,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    KeyValues,
    Link,
    Outcome,
    PlanBlock,
    PlanStep,
    PreviewBundle,
    ResourceList,
    Risk,
    RiskNote,
    RiskPolicy,
    ScopeRef,
    Summary,
    TargetRef,
    TargetsBlock,
    ToolArgItem,
    ToolArgsBlock,
)
from src.apps.core.guard.presentation import preflight_to_dict, preview_to_dict
from src.apps.core.guard.preview_schema import (
    MAX_PREVIEW_TEXT_LENGTH,
    MAX_TARGETS_ITEMS,
    REDACTED_VALUE,
    parse_plugin_preview,
    sanitize_preview_bundle,
)
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.group.commandExecution.guard_handlers import ClusterCommandGuard
from src.apps.group.file_send.guard_handlers import FileDeployGuard
from src.apps.group.file_send.models import (
    DistributionTaskV2,
    FileBundle,
    FileBundleEntry,
)
from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.user_manager.models import User


def test_preview_to_dict_covers_all_v1_and_v2_blocks_and_is_json_serializable() -> None:
    """所有 v1 与 v2 区块序列化结构正确且可直接转 JSON。"""
    bundle = PreviewBundle(
        version=2,
        headline=Headline(
            action="execute",
            object_kind="node",
            count=2,
            object_label="prod-cluster",
        ),
        blocks=(
            Summary(text="摘要文本"),
            KeyValues(items=(("env", "prod"),), redacted_keys=("api_key",)),
            CodeBlock(
                code="rm -rf /tmp/a",
                language="shell",
                danger_spans=(DangerSpan(start=0, end=6, reason="高危删除"),),
            ),
            ResourceList(kind="node", items=("n1", "n2")),
            Diff(before="a=1", after="a=2"),
            DryRunResult(ok=True, output="ok"),
            RiskNote(risk=Risk.HIGH, message="注意影响"),
            Link(label="详情", url="/guard/1"),
            TargetsBlock(
                kind="node",
                total=5,
                items=(
                    TargetRef(id="u1", label="node-1", status="online", note="主节点"),
                ),
            ),
            FilesBlock(
                items=(
                    FileRef(
                        name="app.tar.gz",
                        size=1024,
                        dest_path="/opt/app.tar.gz",
                        overwrite=True,
                        sha256_short="abcdef123456",
                    ),
                )
            ),
            PlanBlock(
                strategy="rolling",
                steps=(PlanStep(label="第1批", detail="更新2台", at="10:00", batch=1),),
            ),
            ImpactBlock(
                reversible=False,
                undo_window_s=60,
                factors=(
                    ImpactFactor(
                        label_key="guard.impact.test",
                        risk=Risk.HIGH,
                        detail="影响生产节点",
                    ),
                ),
            ),
            ToolArgsBlock(
                tool_name="node_exec",
                tool_title="执行命令",
                rationale="巡检磁盘",
                args=(ToolArgItem(key="host", value="n1", redacted=False),),
            ),
        ),
    )

    data = preview_to_dict(bundle)
    dumped = json.dumps(data, ensure_ascii=False)
    loaded = json.loads(dumped)

    assert loaded["version"] == 2
    assert loaded["headline"] == {
        "action": "execute",
        "object_kind": "node",
        "count": 2,
        "object_label": "prod-cluster",
    }
    block_types = [b["type"] for b in loaded["blocks"]]
    assert block_types == [
        "summary",
        "key_values",
        "code",
        "resources",
        "diff",
        "dry_run",
        "risk",
        "link",
        "targets",
        "files",
        "plan",
        "impact",
        "tool_args",
    ]
    assert loaded["blocks"][1]["redacted_keys"] == ["api_key"]
    assert loaded["blocks"][2]["danger_spans"] == [
        {"start": 0, "end": 6, "reason": "高危删除"}
    ]
    assert loaded["blocks"][8]["total"] == 5
    assert loaded["blocks"][11]["factors"][0]["risk"] == int(Risk.HIGH)

    # None 返回标准空结构
    assert preview_to_dict(None) == {"version": 2, "headline": None, "blocks": []}


def test_sanitize_truncates_strings_and_targets_keeping_total() -> None:
    """字符串超过 8192 截断，TargetsBlock 超过 50 截断但保留真实 total。"""
    long_text = "x" * (MAX_PREVIEW_TEXT_LENGTH + 500)
    targets = tuple(
        TargetRef(id=f"id-{i}", label=f"node-{i}-{long_text}", status="online", note=long_text)
        for i in range(80)
    )
    bundle = PreviewBundle(
        headline=Headline(action="deploy", object_kind="node", count=80, object_label=long_text),
        blocks=(
            Summary(text=long_text),
            CodeBlock(
                code=long_text,
                language="shell",
                danger_spans=(DangerSpan(start=0, end=9000, reason=long_text),),
            ),
            TargetsBlock(kind="node", items=targets, total=12),
            FilesBlock(
                items=(FileRef(name=long_text, size=10, dest_path=long_text, sha256_short=long_text),)
            ),
            PlanBlock(
                strategy=long_text,
                steps=(PlanStep(label=long_text, detail=long_text, at=long_text, batch=1),),
            ),
            ImpactBlock(
                factors=(ImpactFactor(label_key=long_text, risk=Risk.MEDIUM, detail=long_text),)
            ),
            ToolArgsBlock(
                tool_name=long_text,
                tool_title=long_text,
                rationale=long_text,
                args=(ToolArgItem(key="cmd", value=long_text, redacted=False),),
            ),
        ),
    )

    sanitized = sanitize_preview_bundle(bundle)
    assert sanitized is not None
    assert sanitized.headline is not None
    assert len(sanitized.headline.object_label or "") == MAX_PREVIEW_TEXT_LENGTH

    assert len(sanitized.blocks[0].text) == MAX_PREVIEW_TEXT_LENGTH  # type: ignore[union-attr]
    code_block = sanitized.blocks[1]
    assert isinstance(code_block, CodeBlock)
    assert len(code_block.code) == MAX_PREVIEW_TEXT_LENGTH
    assert code_block.danger_spans[0].end == MAX_PREVIEW_TEXT_LENGTH
    assert len(code_block.danger_spans[0].reason) == MAX_PREVIEW_TEXT_LENGTH

    targets_block = sanitized.blocks[2]
    assert isinstance(targets_block, TargetsBlock)
    assert len(targets_block.items) == MAX_TARGETS_ITEMS
    assert targets_block.total == 80
    assert len(targets_block.items[0].label) == MAX_PREVIEW_TEXT_LENGTH


def test_sanitize_redacts_sensitive_keys_in_key_values_and_tool_args() -> None:
    """KeyValues 与 ToolArgsBlock 敏感键强制替换为 •••• 并标记脱敏。"""
    bundle = PreviewBundle(
        blocks=(
            KeyValues(
                items=(
                    ("access_token", "tok-123"),
                    ("db_password", "pass-456"),
                    ("API_KEY", "key-789"),
                    ("Authorization", "Bearer abc"),
                    ("client_secret", "sec-000"),
                    ("private_key", "pem-data"),
                    ("credential_id", "cred-1"),
                    ("passwd", "p"),
                    ("region", "cn-east"),
                )
            ),
            ToolArgsBlock(
                tool_name="http_call",
                args=(
                    ToolArgItem(key="api_token", value="raw-token", redacted=False),
                    ToolArgItem(key="password", value="raw-pass", redacted=False),
                    ToolArgItem(key="secretKey", value="raw-sec", redacted=False),
                    ToolArgItem(key="api_key", value="raw-key", redacted=False),
                    ToolArgItem(key="authorization", value="Bearer xyz", redacted=False),
                    ToolArgItem(key="endpoint", value="https://example.com", redacted=False),
                ),
            ),
        )
    )

    sanitized = sanitize_preview_bundle(bundle)
    assert sanitized is not None
    kv = sanitized.blocks[0]
    assert isinstance(kv, KeyValues)
    kv_map = dict(kv.items)
    for sensitive_key in (
        "access_token",
        "db_password",
        "API_KEY",
        "Authorization",
        "client_secret",
        "private_key",
        "credential_id",
        "passwd",
    ):
        assert kv_map[sensitive_key] == REDACTED_VALUE
        assert sensitive_key in kv.redacted_keys
    assert kv_map["region"] == "cn-east"
    assert "region" not in kv.redacted_keys

    tool_args = sanitized.blocks[1]
    assert isinstance(tool_args, ToolArgsBlock)
    by_key = {item.key: item for item in tool_args.args}
    for k in ("api_token", "password", "secretKey", "api_key", "authorization"):
        assert by_key[k].value == REDACTED_VALUE
        assert by_key[k].redacted is True
    assert by_key["endpoint"].value == "https://example.com"
    assert by_key["endpoint"].redacted is False


def test_parse_plugin_preview_valid_and_rejects_unknown_type_or_fields() -> None:
    """parse_plugin_preview 严格校验类型和字段并执行清洗脱敏。"""
    parsed = parse_plugin_preview(
        {
            "version": 2,
            "headline": {"action": "sync", "object_kind": "device", "count": 2},
            "blocks": [
                {"type": "summary", "text": "hello"},
                {"type": "key_values", "items": [["token", "raw"], ["host", "n1"]]},
                {
                    "type": "tool_args",
                    "tool_name": "run",
                    "args": [{"key": "secret", "value": "s1"}],
                },
            ],
        }
    )
    assert parsed.version == 2
    assert parsed.headline is not None
    assert parsed.headline.count == 2
    assert isinstance(parsed.blocks[1], KeyValues)
    assert dict(parsed.blocks[1].items)["token"] == REDACTED_VALUE
    assert isinstance(parsed.blocks[2], ToolArgsBlock)
    assert parsed.blocks[2].args[0].value == REDACTED_VALUE

    # 未知 block type
    with pytest.raises(ValueError, match="未知类型"):
        parse_plugin_preview({"blocks": [{"type": "html_raw", "html": "<b>x</b>"}]})

    # 未知顶层字段
    with pytest.raises(ValueError, match="未知字段"):
        parse_plugin_preview({"blocks": [], "extra": 1})

    # 未知 block 字段
    with pytest.raises(ValueError, match="未知字段"):
        parse_plugin_preview({"blocks": [{"type": "summary", "text": "ok", "evil": 1}]})

    # 未知 headline 字段
    with pytest.raises(ValueError, match="未知字段"):
        parse_plugin_preview(
            {
                "headline": {"action": "a", "object_kind": "b", "unknown": 1},
                "blocks": [],
            }
        )

    # bool 不能当 int
    with pytest.raises(ValueError, match="整数"):
        parse_plugin_preview({"version": True, "blocks": []})


@dataclass(frozen=True)
class _PhrasePayload:
    """测试用 payload：仅含名称字段。"""

    name: str


class _PhraseHandlers:
    """占位处理器：按 payload 名称生成摘要与预览。"""

    def summary(self, payload):
        """返回带名称的摘要占位文本。"""
        return f"op:{payload.get('name')}"

    def preview(self, payload, risk):
        """返回以名称为文本的预览块。"""
        return PreviewBundle(blocks=(Summary(text=str(payload.get("name") or "")),))

    def execute(self, ctx):
        """占位执行器，不做任何事。"""
        return None


@pytest.mark.django_db
def test_preflight_to_dict_includes_kind_id_confirm_phrase_and_grantable(monkeypatch) -> None:
    """preflight_to_dict 包含 kind_id、仅在 type_phrase/step_up 返回 confirm_phrase。"""
    kind_phrase = GuardKindSpec(
        id="demo.phrase",
        owner="guard",
        label_key="guard.kinds.demoPhrase",
        payload_schema=_PhrasePayload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_PhraseHandlers,
        default_policy={
            Risk.HIGH: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.TYPE_PHRASE,
                grantable=True,
            )
        },
    )
    kind_click = GuardKindSpec(
        id="demo.click",
        owner="guard",
        label_key="guard.kinds.demoClick",
        payload_schema=_PhrasePayload,
        base_risk=Risk.MEDIUM,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_PhraseHandlers,
        default_policy={
            Risk.MEDIUM: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.CLICK,
                grantable=False,
            )
        },
    )
    kind_pass = GuardKindSpec(
        id="demo.pass",
        owner="guard",
        label_key="guard.kinds.demoPass",
        payload_schema=_PhrasePayload,
        base_risk=Risk.NONE,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_PhraseHandlers,
    )
    registry = build_registry([kind_phrase, kind_click, kind_pass])
    user = User.objects.create(
        userName="preview-v2-user",
        password="x",
        passwordSalt="preview-v2-salt",
        disable=False,
    )
    actor = GuardActor(kind=ActorKind.USER, user_id=int(user.pk))
    entry = GuardEntry(registry)

    res_phrase = preflight_to_dict(
        entry.preflight(GuardIntent(kind_id="demo.phrase", payload={"name": "prod-db"}), actor)
    )
    assert res_phrase["kind_id"] == "demo.phrase"
    assert res_phrase["confirm_phrase"] == "prod-db"
    assert res_phrase["grantable"] == {
        "lifetimes": ["session", "until"],
        "scope_label": "system",
    }
    assert res_phrase["preview"]["version"] == 2

    res_click = preflight_to_dict(
        entry.preflight(GuardIntent(kind_id="demo.click", payload={"name": "prod-db"}), actor)
    )
    assert res_click["kind_id"] == "demo.click"
    assert res_click["confirm_phrase"] is None
    assert res_click["grantable"] is None

    res_pass = preflight_to_dict(
        entry.preflight(GuardIntent(kind_id="demo.pass", payload={"name": "prod-db"}), actor)
    )
    assert res_pass["kind_id"] == "demo.pass"
    assert res_pass["outcome"] == Outcome.PASS.value
    assert res_pass["confirm_phrase"] is None


@pytest.mark.django_db
def test_three_high_frequency_kinds_return_v2_preview_without_risk_equals() -> None:
    """3 个高频 kind 的 preview() 返回有效 v2 PreviewBundle 且不含 risk= 拼接文本。"""
    owner = User.objects.create(
        userName="preview-kinds-user",
        password="x",
        passwordSalt="preview-kinds-salt",
        disable=False,
    )
    group = Node_Group.objects.create(name="cluster-alpha")
    n1 = Node.objects.create(
        name="alpha-node-1",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    Node_BaseInfo.objects.create(node=n1, online=True)
    n2 = Node.objects.create(
        name="alpha-node-2",
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    Node_BaseInfo.objects.create(node=n2, online=False)
    NodeGroupMembership.objects.create(node=n1, group=group, primary=True)
    NodeGroupMembership.objects.create(node=n2, group=group)

    # 1. cluster.command.execute
    cmd_bundle = ClusterCommandGuard().preview(
        {
            "shell": "rm -rf /tmp/cache && systemctl stop nginx",
            "group_id": group.id,
            "node_uuids": [str(n1.uuid), str(n2.uuid)],
        },
        Risk.HIGH,
    )
    cmd_dict = preview_to_dict(cmd_bundle)
    assert cmd_dict["version"] == 2
    assert cmd_dict["headline"]["action"] == "execute"
    assert cmd_dict["headline"]["count"] == 2
    cmd_types = [b["type"] for b in cmd_dict["blocks"]]
    assert cmd_types == ["targets", "code", "impact"]
    assert len(cmd_dict["blocks"][0]["items"]) == 2
    assert len(cmd_dict["blocks"][1]["danger_spans"]) >= 1
    assert "risk=" not in json.dumps(cmd_dict, ensure_ascii=False)

    # 2. cluster.file.deploy
    file_bundle = FileBundle.objects.create(
        name="release-v2",
        bundle_type="archive",
        total_size=4096,
        file_count=1,
        creator=owner,
    )
    FileBundleEntry.objects.create(
        bundle=file_bundle,
        rel_path="bin/server",
        file_hash="a1b2c3d4e5f6" + "0" * 52,
        size=4096,
        mode="0755",
    )
    task = DistributionTaskV2.objects.create(
        group=group,
        bundle=file_bundle,
        receive_directory="/opt/app",
        strategy={"backup": False, "rollback_on_fail": False},
        creator=owner,
    )
    file_preview = FileDeployGuard().preview(
        {
            "task_uuid": str(task.uuid),
            "group_id": group.id,
            "bundle_id": str(file_bundle.uuid),
            "node_uuids": [str(n1.uuid), str(n2.uuid)],
            "receive_directory": "/opt/app",
        },
        Risk.HIGH,
    )
    file_dict = preview_to_dict(file_preview)
    assert file_dict["version"] == 2
    assert file_dict["headline"]["action"] == "deploy"
    assert file_dict["headline"]["object_kind"] == "file"
    assert file_dict["headline"]["count"] == 1
    assert [b["type"] for b in file_dict["blocks"]] == ["files", "targets", "impact"]
    assert file_dict["blocks"][0]["items"][0]["dest_path"] == "/opt/app/bin/server"
    assert file_dict["blocks"][0]["items"][0]["overwrite"] is True
    assert file_dict["blocks"][0]["items"][0]["sha256_short"] == "a1b2c3d4e5f6"
    assert "risk=" not in json.dumps(file_dict, ensure_ascii=False)

    # 3. agent.tool.call
    session = agent_repo.create_session(owner, title="preview-test")
    run = agent_repo.create_run(session.pk, user_message="run")
    call = agent_repo.create_tool_call(
        run.pk,
        tool_name="node_exec",
        risk_level="danger",
        user_id=owner.pk,
        session_id=session.pk,
        args_redacted={"node": "alpha-node-1", "api_token": "tok-leak"},
    )
    approval = agent_repo.create_approval(
        tool_call_id=call.pk,
        approver=owner,
        run_id=run.pk,
        session_id=session.pk,
    )
    approval.reason = "诊断服务状态"
    approval.save(update_fields=["reason"])
    agent_preview = AgentToolCallGuard().preview(
        {
            "approval_id": approval.pk,
            "run_id": run.pk,
            "session_id": session.pk,
            "tool_name": "node_exec",
            "risk_level": "danger",
            "requires_step_up": True,
            "args_digest": "deadbeef",
        },
        Risk.HIGH,
    )
    agent_dict = preview_to_dict(agent_preview)
    assert agent_dict["version"] == 2
    assert agent_dict["headline"] == {
        "action": "call_tool",
        "object_kind": "tool",
        "count": None,
        "object_label": "node_exec",
    }
    assert [b["type"] for b in agent_dict["blocks"]] == ["tool_args", "impact"]
    args_by_key = {item["key"]: item for item in agent_dict["blocks"][0]["args"]}
    assert args_by_key["node"]["value"] == "alpha-node-1"
    assert args_by_key["api_token"]["value"] == REDACTED_VALUE
    assert args_by_key["api_token"]["redacted"] is True
    assert "risk=" not in json.dumps(agent_dict, ensure_ascii=False)
