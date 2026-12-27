"""Guard Preview v2 Phase 2 测试：12 个内置 kind、审批详情 preview、标题渲染与通知变量。"""
from __future__ import annotations

import json
import uuid
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.utils import timezone

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.contracts.notifications import NotificationRequest
from src.apps.core.guard.approval.service import serialize_request
from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardEventPayload,
    GuardIntent,
    GuardKindSpec,
    Headline,
    PreviewBundle,
    Risk,
    ScopeRef,
)
from src.apps.core.guard.models import GuardRequest
from src.apps.core.guard.presentation import preview_to_dict, render_headline_text
from src.apps.core.guard.preview_schema import REDACTED_VALUE
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services.events import publish_guard_event
from src.apps.core.guard.subscribers import _handle_guard_event
from src.apps.core.runtime_control.guard_handlers import HostForceReleaseGuard
from src.apps.core.runtime_control.models import (
    RuntimeHost,
    RuntimeHostKind,
    RuntimeHostStatus,
    RuntimeLease,
    RuntimeLeaseState,
    RuntimePlacement,
    RuntimePool,
    RuntimePoolTargetKind,
    RuntimeSecurityMode,
    RuntimeStorageMode,
)
from src.apps.group.commandExecution.guard_handlers import FederationExecuteGuard
from src.apps.group.drift.guard_handlers import DriftRunGuard
from src.apps.group.drift.models import (
    DriftFinding,
    DriftProbe,
    DriftProfile,
    DriftRun,
)
from src.apps.group.group_task.guard_handlers import GroupTaskScheduleGuard
from src.apps.group.manager.models import (
    ClusterFederation,
    FederationMember,
    NodeGroupMembership,
    Node_Group,
)
from src.apps.group.playbook.guard_handlers import PlaybookRunGuard
from src.apps.group.playbook.models import (
    CommandTemplate,
    Playbook,
    PlaybookRun,
    PlaybookStep,
)
from src.apps.node_manager.guard_handlers import (
    ClusterMaintenanceRunGuard,
    NodeMaintenanceEnterGuard,
    NodeMaintenancePreviewGuard,
    NodeMaintenanceWindowGuard,
    NodeStorageOperateGuard,
    NodeSystemManageGuard,
)
from src.apps.node_manager.models import (
    ClusterMaintenanceBatch,
    ClusterMaintenanceRun,
    MaintenancePreviewItem,
    Node,
    NodeMaintenanceOperation,
    NodeMaintenancePreview,
    NodeStorageOperation,
    Node_BaseInfo,
)
from src.apps.plugin.guard_delegation import PluginDelegatedExecuteGuard
from src.apps.user_manager.models import User


def _make_node(name: str, *, online: bool = True) -> Node:
    """创建测试节点并附带基础信息（可控制在线状态）。"""
    node = Node.objects.create(
        name=name,
        token_hash=f"th-{uuid.uuid4().hex}",
        token_salt=f"ts-{uuid.uuid4().hex}",
    )
    Node_BaseInfo.objects.create(node=node, online=online)
    return node


def _assert_v2_json_clean(bundle: PreviewBundle) -> dict[str, object]:
    """断言 bundle 为 v2 且 JSON 序列化后不泄漏内部字段，返回解析后的字典。"""
    assert isinstance(bundle, PreviewBundle)
    assert bundle.version == 2
    assert bundle.headline is not None
    data = preview_to_dict(bundle)
    dumped = json.dumps(data, ensure_ascii=False)
    assert "risk=" not in dumped
    return json.loads(dumped)


@pytest.mark.django_db
def test_phase2_cluster_kinds_preview_v2() -> None:
    """cluster.playbook.run / drift / group_task / federation 均返回规范 v2 PreviewBundle。"""
    owner = User.objects.create(
        userName="phase2-cluster-user",
        password="x",
        passwordSalt="phase2-cluster-salt",
        disable=False,
    )
    group_a = Node_Group.objects.create(name="prod-cluster-a")
    group_b = Node_Group.objects.create(name="prod-cluster-b")
    n1 = _make_node("p2-node-1", online=True)
    n2 = _make_node("p2-node-2", online=False)
    n3 = _make_node("p2-node-3", online=True)
    NodeGroupMembership.objects.create(node=n1, group=group_a, primary=True)
    NodeGroupMembership.objects.create(node=n2, group=group_a)
    NodeGroupMembership.objects.create(node=n3, group=group_b, primary=True)

    # 1. cluster.playbook.run
    tpl = CommandTemplate.objects.create(
        name="tpl-restart",
        body="systemctl stop nginx",
        owner=owner,
    )
    pb = Playbook.objects.create(name="deploy-nginx", owner=owner)
    step1 = PlaybookStep.objects.create(
        playbook=pb, order=1, name="停服", template=tpl, on_failure="stop"
    )
    PlaybookStep.objects.create(
        playbook=pb, order=2, name="校验", template=tpl, on_failure="continue"
    )
    pb_run = PlaybookRun.objects.create(
        playbook=pb, target_group=group_a, started_by=owner, status="blocked"
    )
    pb_bundle = PlaybookRunGuard().preview(
        {
            "run_uuid": str(pb_run.uuid),
            "step_uuid": str(step1.uuid),
            "step_order": 1,
            "operation": "execute",
            "target_group_id": group_a.id,
            "node_uuids": (str(n1.uuid), str(n2.uuid)),
            "shell": "systemctl stop nginx && rm -rf /tmp/cache",
        },
        Risk.HIGH,
    )
    pb_dict = _assert_v2_json_clean(pb_bundle)
    assert pb_dict["headline"] == {
        "action": "run_playbook",
        "object_kind": "playbook",
        "count": 2,
        "object_label": "deploy-nginx",
    }
    assert [b["type"] for b in pb_dict["blocks"]] == [
        "targets",
        "plan",
        "code",
        "impact",
    ]
    assert len(pb_dict["blocks"][1]["steps"]) == 2
    assert len(pb_dict["blocks"][2]["danger_spans"]) >= 1

    # 2. cluster.drift.remediate (验证 Diff 上限 10 条且 count 为真实总偏差数)
    profile = DriftProfile.objects.create(
        name="sysctl-check", group=group_a, created_by=owner
    )
    drift_run = DriftRun.objects.create(profile=profile, total_nodes=2)
    for idx in range(12):
        probe = DriftProbe.objects.create(
            profile=profile,
            name=f"param-{idx}",
            probe_type=DriftProbe.ProbeType.KERNEL_PARAM,
            config={"param": f"k.{idx}"},
        )
        DriftFinding.objects.create(
            run=drift_run,
            node=n1,
            probe=probe,
            baseline_value=f"expected-{idx}",
            actual_value=f"actual-{idx}",
            severity=DriftProbe.Severity.WARNING,
        )
    drift_bundle = DriftRunGuard().preview(
        {
            "run_uuid": str(drift_run.uuid),
            "profile_uuid": str(profile.uuid),
            "group_id": group_a.id,
            "node_uuids": (str(n1.uuid), str(n2.uuid)),
        },
        Risk.MEDIUM,
    )
    drift_dict = _assert_v2_json_clean(drift_bundle)
    assert drift_dict["headline"] == {
        "action": "remediate_drift",
        "object_kind": "drift",
        "count": 12,
        "object_label": "prod-cluster-a",
    }
    diff_blocks = [b for b in drift_dict["blocks"] if b["type"] == "diff"]
    assert len(diff_blocks) == 10
    assert drift_dict["blocks"][0]["type"] == "targets"
    assert drift_dict["blocks"][-1]["type"] == "impact"

    # 3. cluster.group_task.schedule
    task_bundle = GroupTaskScheduleGuard().preview(
        {
            "task_uuid": str(uuid.uuid4()),
            "group_id": group_a.id,
            "name": "nightly-cleanup",
            "exec_type": "cycle",
            "command": "rm -rf /var/log/old && echo done",
            "time": 3600 * 3 + 60 * 15,
            "week": (1, 3, 5),
        },
        Risk.HIGH,
    )
    task_dict = _assert_v2_json_clean(task_bundle)
    assert task_dict["headline"] == {
        "action": "schedule_task",
        "object_kind": "task",
        "count": 2,
        "object_label": "nightly-cleanup",
    }
    assert [b["type"] for b in task_dict["blocks"]] == [
        "plan",
        "code",
        "targets",
        "impact",
    ]
    assert "cron: 15 3 * * 1,3,5" == task_dict["blocks"][0]["strategy"]
    assert 1 <= len(task_dict["blocks"][0]["steps"]) <= 3
    assert len(task_dict["blocks"][1]["danger_spans"]) >= 1

    # 4. cluster.federation.execute
    fed = ClusterFederation.objects.create(name="global-fed", creator=owner)
    FederationMember.objects.create(
        federation=fed, group=group_a, role="canary", order=1
    )
    FederationMember.objects.create(
        federation=fed, group=group_b, role="production", order=2
    )
    fed_bundle = FederationExecuteGuard().preview(
        {
            "federation_uuid": str(fed.uuid),
            "execution_id": str(uuid.uuid4()),
            "user_id": owner.pk,
            "shell": "systemctl stop nginx",
            "group_ids": (group_a.id, group_b.id),
        },
        Risk.HIGH,
    )
    fed_dict = _assert_v2_json_clean(fed_bundle)
    assert fed_dict["headline"] == {
        "action": "federation_execute",
        "object_kind": "group",
        "count": 2,
        "object_label": "global-fed",
    }
    assert [b["type"] for b in fed_dict["blocks"]] == [
        "targets",
        "code",
        "impact",
    ]
    assert fed_dict["blocks"][0]["kind"] == "group"
    assert [item["label"] for item in fed_dict["blocks"][0]["items"]] == [
        "prod-cluster-a",
        "prod-cluster-b",
    ]
    assert len(fed_dict["blocks"][1]["danger_spans"]) >= 1


@pytest.mark.django_db
def test_phase2_node_runtime_and_plugin_kinds_preview_v2() -> None:
    """node_manager 6 个 kind、runtime.host.force_release 与 plugin.delegated.execute 均返回 v2。"""
    owner = User.objects.create(
        userName="phase2-node-user",
        password="x",
        passwordSalt="phase2-node-salt",
        disable=False,
    )
    node = _make_node("edge-node-01", online=True)
    now = timezone.now()

    # 5. cluster.maintenance.run
    cm_run = ClusterMaintenanceRun.objects.create(
        requested_by=owner,
        idempotency_key=f"cm-{uuid.uuid4().hex}",
        action_type="docker_prune",
        action_snapshot={"volume_deletion": True},
        target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name}],
        batch_policy={"max_concurrent": 1, "canary": True},
        deadline_at=now + timedelta(hours=2),
    )
    ClusterMaintenanceBatch.objects.create(
        run=cm_run,
        ordinal=1,
        target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name}],
    )
    cm_bundle = ClusterMaintenanceRunGuard().preview(
        {
            "run_id": str(cm_run.run_id),
            "action_type": "docker_prune",
            "node_uuids": (str(node.uuid),),
            "volume_deletion": True,
        },
        Risk.CRITICAL,
    )
    cm_dict = _assert_v2_json_clean(cm_bundle)
    assert cm_dict["headline"] == {
        "action": "cluster_maintenance",
        "object_kind": "node",
        "count": 1,
        "object_label": "docker_prune",
    }
    assert [b["type"] for b in cm_dict["blocks"]] == ["plan", "targets", "impact"]
    assert any(
        f["label_key"] == "guard.impact.volume_deletion"
        for f in cm_dict["blocks"][2]["factors"]
    )

    # 6. node.maintenance.enter
    enter_bundle = NodeMaintenanceEnterGuard().preview(
        {
            "window_id": str(uuid.uuid4()),
            "node_uuid": str(node.uuid),
            "reason": "内核升级维护",
            "task_strategy": "drain",
            "expires_at": (now + timedelta(hours=1)).isoformat(),
        },
        Risk.HIGH,
    )
    enter_dict = _assert_v2_json_clean(enter_bundle)
    assert enter_dict["headline"] == {
        "action": "enter_maintenance",
        "object_kind": "node",
        "count": 1,
        "object_label": "edge-node-01",
    }
    assert [b["type"] for b in enter_dict["blocks"]] == [
        "targets",
        "key_values",
        "impact",
    ]

    # 7. node.maintenance.window
    maint_op = NodeMaintenanceOperation.objects.create(
        node=node,
        requested_by=owner,
        operation="install_system_updates",
        packages=["openssl", "curl"],
        idempotency_key=f"mw-{uuid.uuid4().hex}",
        risk_level="critical",
    )
    win_bundle = NodeMaintenanceWindowGuard().preview(
        {
            "operation_id": str(maint_op.operation_id),
            "node_uuid": str(node.uuid),
            "operation": "install_system_updates",
        },
        Risk.CRITICAL,
    )
    win_dict = _assert_v2_json_clean(win_bundle)
    assert win_dict["headline"] == {
        "action": "maintenance_window",
        "object_kind": "node",
        "count": 1,
        "object_label": "edge-node-01",
    }
    assert [b["type"] for b in win_dict["blocks"]] == ["targets", "plan", "impact"]

    # 8. node.maintenance.preview_apply
    prev_obj = NodeMaintenancePreview.objects.create(
        node=node,
        requested_by=owner,
        request_id=uuid.uuid4(),
        kind="docker_space",
        snapshot_sha256="a" * 64,
        selected_resource_ids=["vol-data-1"],
        expires_at=now + timedelta(hours=1),
    )
    MaintenancePreviewItem.objects.create(
        preview=prev_obj,
        resource_type="volume",
        resource_id="vol-data-1",
        size_bytes=2048,
        reclaimable_bytes=2048,
    )
    apply_bundle = NodeMaintenancePreviewGuard().preview(
        {
            "preview_id": str(prev_obj.preview_id),
            "node_uuid": str(node.uuid),
            "snapshot_sha256": prev_obj.snapshot_sha256,
            "volume_deletion": True,
            "execution_request_id": str(uuid.uuid4()),
        },
        Risk.CRITICAL,
    )
    apply_dict = _assert_v2_json_clean(apply_bundle)
    assert apply_dict["headline"] == {
        "action": "maintenance_apply",
        "object_kind": "node",
        "count": 1,
        "object_label": "edge-node-01",
    }
    assert [b["type"] for b in apply_dict["blocks"]] == [
        "targets",
        "plan",
        "dry_run",
        "impact",
    ]
    assert apply_dict["blocks"][2]["ok"] is True

    # 9. node.storage.operate (含敏感键脱敏 + Diff)
    storage_op = NodeStorageOperation.objects.create(
        node=node,
        requested_by=owner,
        idempotency_key=f"st-{uuid.uuid4().hex}",
        tier="c_destructive",
        operation="format_partition",
        target_fingerprint="fp-nvme0n1",
        request_payload={"mount_point": "/data", "password": "raw-secret-password"},
        preview={"before": "ext4 /data", "after": "xfs /data (formatted)"},
    )
    st_bundle = NodeStorageOperateGuard().preview(
        {
            "operation_id": str(storage_op.operation_id),
            "node_uuid": str(node.uuid),
            "operation": "format_partition",
            "tier": "c_destructive",
            "target_fingerprint": "fp-nvme0n1",
            "execution_digest": "d" * 64,
            "device_model": "NVMe SSD",
            "device_path": "/dev/nvme0n1",
            "data_at_risk_bytes": 102400,
        },
        Risk.HIGH,
    )
    st_dict = _assert_v2_json_clean(st_bundle)
    assert st_dict["headline"] == {
        "action": "storage_operate",
        "object_kind": "storage",
        "count": 1,
        "object_label": "/dev/nvme0n1",
    }
    assert [b["type"] for b in st_dict["blocks"]] == [
        "targets",
        "key_values",
        "diff",
        "impact",
    ]
    kv_map = dict(st_dict["blocks"][1]["items"])
    assert kv_map["param.password"] == REDACTED_VALUE
    assert "param.password" in st_dict["blocks"][1]["redacted_keys"]
    assert "raw-secret-password" not in json.dumps(st_dict, ensure_ascii=False)

    # 10. node.system.manage
    sys_bundle = NodeSystemManageGuard().preview(
        {
            "node_uuid": str(node.uuid),
            "operation_id": str(uuid.uuid4()),
            "domain": "firewall",
            "operation": "add_rule",
            "resource_id": "ufw-ssh",
            "rule": {"direction": "in", "action": "deny", "destination_ports": ["22"]},
        },
        Risk.HIGH,
    )
    sys_dict = _assert_v2_json_clean(sys_bundle)
    assert sys_dict["headline"] == {
        "action": "system_manage",
        "object_kind": "node",
        "count": 1,
        "object_label": "edge-node-01",
    }
    assert [b["type"] for b in sys_dict["blocks"]] == [
        "targets",
        "key_values",
        "impact",
    ]

    # 11. runtime.host.force_release
    host_inst_id = uuid.uuid4()
    host = RuntimeHost.objects.create(
        display_name="gpu-host-01",
        host_kind=RuntimeHostKind.DEDICATED,
        host_instance_id=host_inst_id,
        status=RuntimeHostStatus.QUARANTINED,
        architecture="x86_64",
    )
    pool = RuntimePool.objects.create(
        name="dedicated-pool-1",
        target_kind=RuntimePoolTargetKind.DEDICATED_HOSTS,
        security_mode=RuntimeSecurityMode.TRUSTED_SINGLE_TENANT,
        storage_mode=RuntimeStorageMode.NODE_LOCAL,
    )
    res_id = uuid.uuid4()
    placement = RuntimePlacement.objects.create(
        resource_id=res_id,
        owner_plugin_id="ide-plugin",
        pool=pool,
        host=host,
        target_kind=RuntimePoolTargetKind.DEDICATED_HOSTS,
        host_instance_id=host_inst_id,
        architecture="x86_64",
        storage_mode=RuntimeStorageMode.NODE_LOCAL,
        storage_location_ref="resource-volume://vol-1",
        image_digest="sha256:" + "a" * 64,
        proxy_endpoint_ref="runtime-endpoint://ep-1",
        version=1,
    )
    RuntimeLease.objects.create(
        resource_id=res_id,
        placement=placement,
        placement_version=1,
        host=host,
        holder_gateway_id="gw-1",
        fencing_epoch=1,
        state=RuntimeLeaseState.ACTIVE,
        idempotency_key=f"lease-{uuid.uuid4().hex}",
        spec_sha256="b" * 64,
        issued_at=now,
        renewed_at=now,
        expires_at=now + timedelta(hours=1),
    )
    rt_bundle = HostForceReleaseGuard().preview(
        {
            "operation_id": str(uuid.uuid4()),
            "host_id": str(host.id),
            "host_instance_id": str(host_inst_id),
            "reason": "宿主机硬件故障失联超 15 分钟",
        },
        Risk.CRITICAL,
    )
    rt_dict = _assert_v2_json_clean(rt_bundle)
    assert rt_dict["headline"] == {
        "action": "force_release",
        "object_kind": "host",
        "count": 1,
        "object_label": "gpu-host-01",
    }
    assert [b["type"] for b in rt_dict["blocks"]] == [
        "targets",
        "key_values",
        "impact",
    ]
    assert rt_dict["blocks"][0]["kind"] == "host"

    # 12. plugin.delegated.execute
    del_bundle = PluginDelegatedExecuteGuard().preview(
        {
            "execution_task_uuid": str(uuid.uuid4()),
            "plugin_id": "site_watch",
            "kind": "plugin_delegated_operation",
            "schema": 1,
            "hook": "node.inspect",
            "system_service": "node_manager",
            "system_operation": "restart_service",
            "payload_digest": "c" * 64,
            "requester_user_id": owner.pk,
            "schema_payload": {},
        },
        Risk.HIGH,
    )
    del_dict = _assert_v2_json_clean(del_bundle)
    assert del_dict["headline"] == {
        "action": "delegate_plugin",
        "object_kind": "plugin",
        "count": 1,
        "object_label": "site_watch",
    }
    assert [b["type"] for b in del_dict["blocks"]] == ["key_values", "impact"]


@pytest.mark.django_db
def test_serialize_request_detail_returns_preview_and_degrades_safely() -> None:
    """serialize_request(detail=True) 返回 preview；handler 缺失或报错时降级为 None。"""
    owner = User.objects.create(
        userName="serialize-preview-user",
        password="x",
        passwordSalt="serialize-preview-salt",
        disable=False,
    )
    node = _make_node("detail-node-1", online=True)
    req = GuardRequest.objects.create(
        kind_id="node.maintenance.enter",
        requester_kind=ActorKind.USER.value,
        requester_user_id=owner.pk,
        scope_kind="node",
        scope_id=str(node.uuid),
        risk=int(Risk.HIGH),
        payload={
            "window_id": str(uuid.uuid4()),
            "node_uuid": str(node.uuid),
            "reason": "更换内存条",
            "task_strategy": "drain",
            "expires_at": "2027-01-01T00:00:00Z",
        },
        payload_hash="a" * 64,
        policy_snapshot={},
        status="pending",
        summary="节点维护",
        idempotency_key=f"ser-ok-{uuid.uuid4().hex}",
    )

    list_item = serialize_request(req, detail=False)
    assert "preview" not in list_item

    detail_data = serialize_request(req, detail=True)
    assert detail_data["preview"] is not None
    assert detail_data["preview"]["version"] == 2
    assert detail_data["preview"]["headline"]["action"] == "enter_maintenance"
    assert detail_data["preview"]["headline"]["object_label"] == "detail-node-1"

    # 未知 kind 安全降级为 None
    missing_req = GuardRequest.objects.create(
        kind_id="nonexistent.kind",
        requester_kind=ActorKind.USER.value,
        requester_user_id=owner.pk,
        scope_kind="system",
        scope_id="sys",
        risk=int(Risk.LOW),
        payload={},
        payload_hash="b" * 64,
        policy_snapshot={},
        status="pending",
        summary="未知类型",
        idempotency_key=f"ser-missing-{uuid.uuid4().hex}",
    )
    missing_detail = serialize_request(missing_req, detail=True)
    assert missing_detail["preview"] is None

    # handler.preview() 抛异常时同样安全降级为 None
    class _BrokenHandlers:
        """preview 必然抛异常的最小 handler 组合，用于触发降级路径。"""

        def summary(self, payload):
            """返回固定摘要文本。"""
            return "broken"

        def preview(self, payload, risk):
            """总是抛 RuntimeError，模拟 handler 故障。"""
            raise RuntimeError("boom")

        def execute(self, ctx):
            """空执行占位。"""
            return None

    broken_kind = GuardKindSpec(
        id="broken.preview.kind",
        owner="guard",
        label_key="guard.kinds.broken",
        payload_schema=None,
        base_risk=Risk.LOW,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_BrokenHandlers,
    )
    broken_registry = build_registry([broken_kind])
    broken_req = GuardRequest.objects.create(
        kind_id="broken.preview.kind",
        requester_kind=ActorKind.USER.value,
        requester_user_id=owner.pk,
        scope_kind="system",
        scope_id="sys",
        risk=int(Risk.LOW),
        payload={},
        payload_hash="c" * 64,
        policy_snapshot={},
        status="pending",
        summary="异常预览",
        idempotency_key=f"ser-broken-{uuid.uuid4().hex}",
    )
    broken_detail = serialize_request(
        broken_req, detail=True, registry=broken_registry
    )
    assert broken_detail["preview"] is None


def test_render_headline_text_covers_all_builtin_actions_and_fallback() -> None:
    """render_headline_text 覆盖全部一二期内置 action，缺省回退 fallback_summary。"""
    cases = [
        ("cluster.command.execute", Headline("execute", "node", 3, "prod"), "在集群 prod 执行命令（3 台节点）"),
        ("cluster.file.deploy", Headline("deploy", "file", 5, "release-v2"), "向 release-v2 分发 5 个文件"),
        ("agent.tool.call", Headline("call_tool", "tool", None, "node_exec"), "Agent 调用工具 node_exec"),
        ("cluster.playbook.run", Headline("run_playbook", "playbook", 4, "deploy"), "运行 Playbook「deploy」（4 台节点）"),
        ("cluster.drift.remediate", Headline("remediate_drift", "drift", 2, "web"), "修复集群 web 的 2 处配置漂移"),
        ("cluster.group_task.schedule", Headline("schedule_task", "task", 6, "backup"), "下发定时任务「backup」（6 台节点）"),
        ("cluster.federation.execute", Headline("federation_execute", "group", 3, "global"), "联邦「global」跨 3 个集群执行命令"),
        ("cluster.maintenance.run", Headline("cluster_maintenance", "node", 8, "upgrade"), "集群滚动维护（upgrade，8 台节点）"),
        ("node.maintenance.enter", Headline("enter_maintenance", "node", 1, "n1"), "节点 n1 进入维护模式"),
        ("node.maintenance.window", Headline("maintenance_window", "node", 1, "n1"), "节点 n1 执行系统维护"),
        ("node.maintenance.preview_apply", Headline("maintenance_apply", "node", 1, "n1"), "节点 n1 执行维护清理"),
        ("node.storage.operate", Headline("storage_operate", "storage", 1, "/dev/sdb"), "节点存储操作：/dev/sdb"),
        ("node.system.manage", Headline("system_manage", "node", 1, "n1"), "节点 n1 系统管理"),
        ("runtime.host.force_release", Headline("force_release", "host", 2, "h1"), "强制释放主机 h1（2 个租约）"),
        ("plugin.delegated.execute", Headline("delegate_plugin", "plugin", 1, "patrol"), "插件委托执行：patrol"),
    ]
    for kind_id, headline, expected in cases:
        bundle = PreviewBundle(version=2, headline=headline, blocks=())
        assert render_headline_text(kind_id, bundle, fallback_summary="fallback") == expected

    assert render_headline_text("unknown", None, fallback_summary="原文摘要") == "原文摘要"
    assert (
        render_headline_text(
            "unknown",
            PreviewBundle(version=2, headline=None, blocks=()),
            fallback_summary="无标题摘要",
        )
        == "无标题摘要"
    )


def test_subscriber_injects_headline_into_notification_variables(monkeypatch) -> None:
    """通知订阅器注入 variables['headline'] 并保留 variables['summary'] 原文。"""
    from src.apps.message.services.notification_service import NotificationService

    captured: list[NotificationRequest] = []
    monkeypatch.setattr(
        NotificationService,
        "send_notification_request",
        staticmethod(lambda request: captured.append(request)),
    )

    payload = GuardEventPayload(
        guard_id="guard-h1",
        subsystem="approval",
        kind_id="cluster.playbook.run",
        kind_owner="playbook",
        scope=ScopeRef(kind="group", id="1"),
        risk=Risk.HIGH,
        status="pending",
        revision=1,
        stage_index=0,
        actor_user_id=1,
        requester_user_id=2,
        recipients_hint=(3,),
        summary="Playbook 步骤 1：execute",
        link="/guard?request=guard-h1",
        headline="运行 Playbook「deploy」（3 台节点）",
    )
    _handle_guard_event(
        DomainEvent(
            event_id="evt-h1",
            event_type="guard.requested",
            occurred_at=timezone.now(),
            actor=None,
            payload=payload,
        )
    )
    assert len(captured) == 1
    req = captured[0]
    assert req.variables["headline"] == "运行 Playbook「deploy」（3 台节点）"
    assert req.variables["summary"] == "Playbook 步骤 1：execute"
    assert req.title == "运行 Playbook「deploy」（3 台节点）"
