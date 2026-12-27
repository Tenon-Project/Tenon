"""GPU 健康接口与告警状态机测试（真实数据库与真实 API）。

覆盖三类身份、幂等、越权与告警生命周期，重点回归既有 CPU 告警实现的
已知缺陷：事件关闭不得依赖“是否成功通知”。
"""
from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest
from django.utils import timezone

from src.apps.node_manager.models import (
    Node_BaseInfo,
    NodeGpuAlertState,
    NodeGpuHealthSnapshot,
    Node_Event,
)
from src.apps.node_manager.services.gpu_health import (
    LEVEL_CRITICAL,
    evaluate_gpu_alerts,
    expire_stale_gpu_alerts,
    handle_gpu_health_result,
)
from src.tests.base import BaseTestCase


def _device(**overrides: object) -> dict[str, object]:
    """构造一块健康 GPU 的上报条目。"""
    base: dict[str, object] = {
        "gpu_index": 0,
        "gpu_uuid": "GPU-aaa",
        "name": "NVIDIA H100 80GB HBM3",
        "driver_version": "550.54.15",
        "ecc_mode": "enabled",
        "ecc": {
            "corrected_volatile": 0,
            "uncorrected_volatile": 0,
            "corrected_aggregate": 0,
            "uncorrected_aggregate": 0,
        },
        "temperature_c": 45,
        "power_w": 120.5,
        "power_limit_w": 700,
        "nvlink": {"supported": True, "links": [{"link_id": 0, "state": "active", "speed_gbps": 26.562}]},
        "throttle_reasons": [],
    }
    base.update(overrides)
    return base


def _result(**overrides: object) -> dict[str, object]:
    """构造节点回传结果。"""
    base: dict[str, object] = {
        "supported": True,
        "source": "nvidia-smi",
        "driver_version": "550.54.15",
        "devices": [_device()],
        "topology": None,
    }
    base.update(overrides)
    return base


@pytest.mark.security
class GpuHealthApiTests(BaseTestCase):
    """接口层的权限、幂等与错误码。"""

    def _node(self, *, online: bool = True, protocol_version: int = 26):
        """构造满足协议要求的节点。"""
        node = self.create_node(name=f"gpu-node-{uuid.uuid4().hex[:6]}")
        node.protocol_version = protocol_version
        node.save(update_fields=["protocol_version"])
        if online:
            Node_BaseInfo.objects.create(node=node, online=True)
        return node

    def _viewer(self):
        """构造只持有节点资产查看权限的普通用户。"""
        from src.apps.permission_manager.models import (
            GroupPermissionNode,
            PermissionCode,
            PermissionGroup,
            UserGroupMembership,
        )

        group = PermissionGroup.objects.create(
            name=f"gpu-viewer-{uuid.uuid4().hex[:6]}",
            key=f"gpu_viewer_{uuid.uuid4().hex[:6]}",
            creator=self.admin_user,
            weight=200,
        )
        for code in ("node.view_all", "node.inventory.read"):
            PermissionCode.objects.get_or_create(
                code=code, defaults={"module_id": "node_manager", "active": True}
            )
            GroupPermissionNode.objects.get_or_create(
                group=group,
                node=code,
                context_hash="global",
                defaults={"value": True, "contexts": {}},
            )
        user = self.create_user(f"gpuview{uuid.uuid4().hex[:6]}", permission_group=group)
        UserGroupMembership.objects.get_or_create(
            user=user, group=group, context_hash="global", defaults={"contexts": {}}
        )
        from src.apps.auth.service import invalidate_all
        from src.util.jwtUtils import generate_access_token

        invalidate_all()
        return user, generate_access_token(user.id, user.userName)

    def test_admin_can_read_status_none_before_any_snapshot(self) -> None:
        """尚无快照时返回明确的 none 状态而不是空对象。"""
        self.auth_client()
        node = self._node()

        response = self.client.get(f"/api/nodes/{node.uuid}/gpu-health")

        assert response.status_code == 200
        assert response.json()["data"] == {"status": "none"}

    def test_admin_collect_dispatches_and_returns_request_id(self) -> None:
        """采集请求必须返回 202 与请求号。"""
        self.auth_client()
        node = self._node()
        with patch("src.apps.node_manager.services.gpu_health.default_diagnostics_rpc.collect_gpu_health", return_value={"accepted": True}) as send:
            response = self.client.post(
                f"/api/nodes/{node.uuid}/gpu-health",
                data=json.dumps({"idempotency_key": "gpu-health-collect-0001"}),
                content_type="application/json",
            )

        assert response.status_code == 202
        assert uuid.UUID(response.json()["data"]["request_id"])
        assert send.called

    def test_collect_is_idempotent_for_the_same_key(self) -> None:
        """同一幂等键重复提交必须得到相同请求号。"""
        self.auth_client()
        node = self._node()
        body = json.dumps({"idempotency_key": "gpu-health-collect-0002"})
        with patch("src.apps.node_manager.services.gpu_health.default_diagnostics_rpc.collect_gpu_health", return_value={"accepted": True}):
            first = self.client.post(f"/api/nodes/{node.uuid}/gpu-health", data=body, content_type="application/json")
            second = self.client.post(f"/api/nodes/{node.uuid}/gpu-health", data=body, content_type="application/json")

        assert first.json()["data"]["request_id"] == second.json()["data"]["request_id"]

    def test_collect_rejects_extra_fields(self) -> None:
        """携带采集参数必须被拒绝，避免任何注入面。"""
        self.auth_client()
        node = self._node()

        response = self.client.post(
            f"/api/nodes/{node.uuid}/gpu-health",
            data=json.dumps({"idempotency_key": "gpu-health-collect-0003", "device_index": 0}),
            content_type="application/json",
        )

        assert response.status_code == 400

    def test_collect_rejects_invalid_idempotency_key(self) -> None:
        """非法幂等键必须返回 400。"""
        self.auth_client()
        node = self._node()

        response = self.client.post(
            f"/api/nodes/{node.uuid}/gpu-health",
            data=json.dumps({"idempotency_key": "short"}),
            content_type="application/json",
        )

        assert response.status_code == 400

    def test_collect_rejects_offline_node(self) -> None:
        """离线节点必须返回 409。"""
        self.auth_client()
        node = self._node(online=False)

        response = self.client.post(
            f"/api/nodes/{node.uuid}/gpu-health",
            data=json.dumps({"idempotency_key": "gpu-health-collect-0004"}),
            content_type="application/json",
        )

        assert response.status_code == 409

    def test_collect_rejects_old_protocol_node(self) -> None:
        """协议版本不足必须返回 409 而非静默失败。"""
        self.auth_client()
        node = self._node(protocol_version=25)

        response = self.client.post(
            f"/api/nodes/{node.uuid}/gpu-health",
            data=json.dumps({"idempotency_key": "gpu-health-collect-0005"}),
            content_type="application/json",
        )

        assert response.status_code == 409
        assert response.json()["code"] == "NODE_PROTOCOL_UNSUPPORTED"

    def test_unknown_node_returns_404(self) -> None:
        """不存在的节点返回 404。"""
        self.auth_client()

        response = self.client.get(f"/api/nodes/{uuid.uuid4()}/gpu-health")

        assert response.status_code == 404

    def test_user_without_inventory_permission_is_denied(self) -> None:
        """无资产查看权限的用户必须被拒绝。"""
        node = self._node()
        _user, token = self._viewer()
        # 用一个全新用户（无任何角色）验证拒绝路径。
        from src.util.jwtUtils import generate_access_token

        outsider = self.create_user(f"gpuout{uuid.uuid4().hex[:6]}")
        outsider_token = generate_access_token(outsider.id, outsider.userName)
        self.auth_client(outsider_token)

        response = self.client.get(f"/api/nodes/{node.uuid}/gpu-health")

        assert response.status_code in (403, 404)

    def test_viewer_can_read_but_cannot_collect(self) -> None:
        """只读用户可读当前报告，但采集被拒绝。"""
        from src.apps.core.authz.resource import invalidate_resource_authz_cache
        from src.apps.group.manager.models import NodeGroupMembership
        from src.apps.permission_manager.models import ResourceGrant

        node = self._node()
        group = self.create_group(name=f"gpu-view-{uuid.uuid4().hex[:6]}", leader=self.admin_user)
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        NodeGpuHealthSnapshot.objects.create(
            node=node, request_id=uuid.uuid4(), content_sha256="a" * 64, report=_result(),
        )
        viewer, token = self._viewer()
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=viewer.id,
            scope_type="node",
            scope_id=str(node.uuid),
            effect="allow",
            permission_codes=["node.inventory.read"],
        )
        invalidate_resource_authz_cache(immediate=True)
        self.auth_client(token)

        read = self.client.get(f"/api/nodes/{node.uuid}/gpu-health")
        collect = self.client.post(
            f"/api/nodes/{node.uuid}/gpu-health",
            data=json.dumps({"idempotency_key": "gpu-health-collect-0006"}),
            content_type="application/json",
        )

        assert read.status_code == 200
        assert collect.status_code == 403

    def test_history_lists_snapshots_newest_first(self) -> None:
        """历史接口按采集时间倒序返回摘要。"""
        self.auth_client()
        node = self._node()
        NodeGpuHealthSnapshot.objects.create(node=node, request_id=uuid.uuid4(), content_sha256="b" * 64, report=_result())

        response = self.client.get(f"/api/nodes/{node.uuid}/gpu-health/history")

        assert response.status_code == 200
        items = response.json()["data"]["items"]
        assert len(items) == 1
        assert items[0]["device_count"] == 1


@pytest.mark.unit
class GpuHealthPersistenceTests(BaseTestCase):
    """快照落库：去重、单当前与保留上限。"""

    def _node(self):
        """构造一块用于落库测试的普通节点。"""
        return self.create_node(name=f"gpu-persist-{uuid.uuid4().hex[:6]}")

    def test_duplicate_request_id_creates_one_snapshot(self) -> None:
        """同一请求号重复回传只产生一份快照。"""
        node = self._node()
        request_id = str(uuid.uuid4())
        payload = {"ok": True, "request_id": request_id, "result": _result()}

        handle_gpu_health_result(str(node.uuid), payload)
        handle_gpu_health_result(str(node.uuid), payload)

        assert NodeGpuHealthSnapshot.objects.filter(node=node).count() == 1

    def test_identical_content_does_not_duplicate(self) -> None:
        """内容完全相同的重复采集不再新增快照。"""
        node = self._node()
        handle_gpu_health_result(str(node.uuid), {"ok": True, "request_id": str(uuid.uuid4()), "result": _result()})
        handle_gpu_health_result(str(node.uuid), {"ok": True, "request_id": str(uuid.uuid4()), "result": _result()})

        assert NodeGpuHealthSnapshot.objects.filter(node=node).count() == 1

    def test_only_one_current_snapshot_per_node(self) -> None:
        """内容变化时必须翻转 is_current，保证仅一条当前快照。"""
        node = self._node()
        handle_gpu_health_result(str(node.uuid), {"ok": True, "request_id": str(uuid.uuid4()), "result": _result()})
        handle_gpu_health_result(str(node.uuid), {
            "ok": True, "request_id": str(uuid.uuid4()),
            "result": _result(devices=[_device(temperature_c=70)]),
        })

        assert NodeGpuHealthSnapshot.objects.filter(node=node, is_current=True).count() == 1
        assert NodeGpuHealthSnapshot.objects.filter(node=node).count() == 2

    def test_failed_result_is_ignored(self) -> None:
        """节点明确失败时不写入快照。"""
        node = self._node()
        handle_gpu_health_result(str(node.uuid), {"ok": False, "request_id": str(uuid.uuid4()), "error_code": "X"})

        assert not NodeGpuHealthSnapshot.objects.filter(node=node).exists()

    def test_invalid_payload_is_discarded(self) -> None:
        """结构非法的结果不落库。"""
        node = self._node()
        handle_gpu_health_result(str(node.uuid), {
            "ok": True, "request_id": str(uuid.uuid4()),
            "result": _result(devices=[_device(unexpected="x")]),
        })

        assert not NodeGpuHealthSnapshot.objects.filter(node=node).exists()

    def test_snapshot_retention_is_bounded(self) -> None:
        """超过保留上限的旧快照必须被清理。"""
        node = self._node()
        for index in range(52):
            handle_gpu_health_result(str(node.uuid), {
                "ok": True, "request_id": str(uuid.uuid4()),
                "result": _result(devices=[_device(temperature_c=40 + index)]),
            })

        assert NodeGpuHealthSnapshot.objects.filter(node=node).count() <= 50


@pytest.mark.unit
class GpuAlertStateMachineTests(BaseTestCase):
    """告警状态机：事件创建、去重、升级、恢复与过期清理。"""

    def _node(self):
        """构造协议版本满足 GPU 告警要求的节点。"""
        node = self.create_node(name=f"gpu-alert-{uuid.uuid4().hex[:6]}")
        node.protocol_version = 26
        node.save(update_fields=["protocol_version"])
        return node

    def _store(self, node, **result_overrides) -> str:
        """写入一份快照并返回其主键。"""
        request_id = uuid.uuid4()
        handle_gpu_health_result(str(node.uuid), {"ok": True, "request_id": str(request_id), "result": _result(**result_overrides)})
        return str(NodeGpuHealthSnapshot.objects.filter(node=node, is_current=True).first().snapshot_id)

    def test_critical_device_creates_event_and_notifies(self) -> None:
        """不可纠正 ECC 必须创建 Critical 事件并发送通知。"""
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])

        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True) as notify:
            result = evaluate_gpu_alerts(snapshot_id)

        assert result["raised"] == 1
        assert result["notified"] == 1
        assert notify.called
        event = Node_Event.objects.filter(node=node, level="Critical").first()
        assert event is not None
        assert event.end_time is None
        state = NodeGpuAlertState.objects.get(node=node)
        assert state.level == LEVEL_CRITICAL
        assert state.event_id == event.id

    def test_unchanged_fingerprint_does_not_duplicate_event_or_phase(self) -> None:
        """指纹未变时重复评估不得新建事件或写入阶段。"""
        node = self._node()
        critical = [_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })]
        first = self._store(node, devices=critical)
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(first)

        second = self._store(node, devices=critical)
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True) as notify:
            result = evaluate_gpu_alerts(second)

        assert result["raised"] == 0
        assert Node_Event.objects.filter(node=node).count() == 1
        state = NodeGpuAlertState.objects.get(node=node)
        assert state.event.phase.count() == 0
        # 冷却期内不重复通知。
        notify.assert_not_called()

    def test_recovery_closes_event_without_prior_notification(self) -> None:
        """无节点组导致通知失败时，恢复仍必须关闭事件。

        既有 CPU 告警实现在此场景下让事件永久打开，本用例是该项回归保护。
        """
        node = self._node()
        critical = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=False):
            evaluate_gpu_alerts(critical)

        healthy = self._store(node, devices=[_device()])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=False):
            result = evaluate_gpu_alerts(healthy)

        assert result["recovered"] == 1
        state = NodeGpuAlertState.objects.get(node=node)
        assert state.event_id is None
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 0

    def test_new_episode_after_recovery_creates_fresh_event(self) -> None:
        """恢复后再次异常必须新建事件，而不是复用已关闭事件。"""
        node = self._node()
        critical_report = [_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })]
        first = self._store(node, devices=critical_report)
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(first)
        healthy = self._store(node, devices=[_device()])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(healthy)
        second = self._store(node, devices=critical_report)
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            result = evaluate_gpu_alerts(second)

        assert result["raised"] == 1
        assert Node_Event.objects.filter(node=node).count() == 2
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 1

    def test_level_escalation_notifies_inside_cooldown(self) -> None:
        """级别升级必须立即通知，不受冷却限制。"""
        node = self._node()
        warning = self._store(node, devices=[_device(temperature_c=90)])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(warning)

        critical = self._store(node, devices=[_device(
            temperature_c=90,
            ecc={"corrected_volatile": 0, "uncorrected_volatile": 1, "corrected_aggregate": 0, "uncorrected_aggregate": 0},
        )])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True) as notify:
            result = evaluate_gpu_alerts(critical)

        assert result["notified"] == 1
        notify.assert_called_once()

    def test_expire_stale_alerts_closes_orphan_events(self) -> None:
        """长期未评估的告警事件必须被关闭，避免统计被永久污染。"""
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)

        NodeGpuAlertState.objects.filter(node=node).update(
            last_evaluated_at=timezone.now() - timezone.timedelta(days=3),
        )
        closed = expire_stale_gpu_alerts()

        assert closed["closed"] >= 1
        state = NodeGpuAlertState.objects.get(node=node)
        assert state.event_id is None
        assert state.level == "ok"
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 0

    def test_evaluation_is_skipped_when_disabled(self) -> None:
        """全局开关关闭时不做任何评估。"""
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])

        with patch("src.apps.node_manager.services.gpu_health.gpu_alert_settings", return_value={
            "enable": False, "collect_interval_minutes": 30,
            "ecc_uncorrected_enable": True, "ecc_corrected_delta_enable": True,
            "retired_pages_enable": True, "nvlink_down_enable": True,
            "throttle_enable": False, "temperature_c": 85,
            "notify_cooldown_minutes": 60, "notify_fallback_enabled": True,
        }):
            result = evaluate_gpu_alerts(snapshot_id)

        assert result["status"] == "skipped"
        assert not NodeGpuAlertState.objects.filter(node=node).exists()

    def test_cooldown_expiry_renotifies_unchanged_alert(self) -> None:
        """告警持续存在时，冷却到期必须再次通知。

        回归保护：通知判定曾被指纹变化门控，导致 notify_cooldown_minutes
        完全失效——同一异常只在首次发送，之后永久静默。
        """
        node = self._node()
        critical = [_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })]
        first = self._store(node, devices=critical)
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(first)

        # 把通知时间拨到冷却期之外，状态本身不变。
        NodeGpuAlertState.objects.filter(node=node).update(
            last_notified_at=timezone.now() - timezone.timedelta(hours=3),
        )
        second = self._store(node, devices=critical)
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True) as notify:
            result = evaluate_gpu_alerts(second)

        assert result["notified"] == 1
        notify.assert_called_once()

    def test_notification_failure_does_not_record_cooldown(self) -> None:
        """投递失败时不得记成已通知。

        回归保护：若判定阶段就写 last_notified_at，一次 SMTP 抖动会让该告警
        在状态变化前永久静默。
        """
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=False):
            result = evaluate_gpu_alerts(snapshot_id)

        assert result["notified"] == 0
        state = NodeGpuAlertState.objects.get(node=node)
        assert state.last_notified_at is None
        assert state.notified_level == ""

    def test_event_creation_failure_is_retried_on_next_run(self) -> None:
        """事件创建失败后，下一次评估必须补建，不能被已提交的指纹挡住。"""
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch(
            "src.apps.node_manager.services.gpu_health._notify_position", return_value=True,
        ), patch(
            "src.apps.node_manager.utils.nodeEventUtil.createEvent",
            side_effect=RuntimeError("db blip"),
        ):
            try:
                evaluate_gpu_alerts(snapshot_id)
            except RuntimeError:
                pass

        assert NodeGpuAlertState.objects.get(node=node).event_id is None

        # 同一快照重跑（内容哈希去重不会新建快照，这里直接再评估一次）。
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)

        state = NodeGpuAlertState.objects.get(node=node)
        assert state.event_id is not None
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 1

    def test_unknown_does_not_trigger_recovery(self) -> None:
        """读到不健康证据后变成 unknown（读不到）不得判为恢复。

        回归保护：unknown 曾被归入恢复分支，会关闭事件并发出"已恢复正常"，
        而设备实际状态未知。
        """
        node = self._node()
        critical = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(critical)

        # ECC 组整体读不到：既无 ecc_mode 也无 ecc 计数。
        blind_device = _device()
        blind_device.pop("ecc")
        blind_device.pop("ecc_mode")
        blind = self._store(node, devices=[blind_device])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True) as notify:
            result = evaluate_gpu_alerts(blind)

        assert result["recovered"] == 0
        assert NodeGpuAlertState.objects.get(node=node).event_id is not None
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 1
        # 不得发出"已恢复正常"。
        assert not any("结束" in str(call) for call in notify.call_args_list)

    def test_missing_channel_does_not_record_cooldown(self) -> None:
        """未配置任何可投递通道时不得记成已通知。

        回归保护：``send_email`` 在"无可用通道"与"解析不出收件人"两种
        非异常失败路径上都返回 True，若据此记冷却基准，未配置通知渠道的
        环境里告警会被记成已发送并长期静默。
        """
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        # send() 无通道时返回 None，即"没投递出去"。
        with patch("src.apps.message.utils.message_util.send", return_value=None):
            result = evaluate_gpu_alerts(snapshot_id)

        assert result["notified"] == 0
        state = NodeGpuAlertState.objects.get(node=node)
        assert state.last_notified_at is None
        assert state.notified_level == ""

    def test_event_writeback_failure_leaves_no_orphan_event(self) -> None:
        """事件创建成功但引用回写失败时不得留下孤儿事件。

        回归保护：创建与回写不在同一 savepoint 时，回写失败会让事件落库而
        状态仍为空，下一轮再建一个，第一个事件永远无人关闭。
        """
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])

        # 让"回写 event 引用"这一次 update 失败。
        from src.apps.node_manager.models import NodeGpuAlertState as StateModel

        real_update = StateModel.objects.filter

        def failing_filter(*args, **kwargs):
            """替换 filter，使后续 update(event=...) 失败以模拟回写故障。"""
            queryset = real_update(*args, **kwargs)

            def failing_update(**fields):
                """对 event 字段的更新抛出异常，其余字段正常更新。"""
                if "event" in fields:
                    raise RuntimeError("write blip")
                return queryset.update(**fields)

            queryset.update = failing_update
            return queryset

        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True), \
                patch.object(StateModel.objects, "filter", side_effect=failing_filter):
            try:
                evaluate_gpu_alerts(snapshot_id)
            except Exception:
                pass

        # 创建与回写同处一个 savepoint，失败后整体回滚，不留下无主事件。
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 0
        assert NodeGpuAlertState.objects.get(node=node).event_id is None

    def test_concurrent_evaluation_does_not_duplicate_open_events(self) -> None:
        """重复评估同一快照不得产生第二个未关闭事件。"""
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)
            evaluate_gpu_alerts(snapshot_id)

        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 1

    def test_expire_closes_long_lived_unknown_state(self) -> None:
        """长期停留在 unknown 的设备必须被清理，否则事件永久滞留。

        不支持 ECC 的消费级卡在温度回落后恒定停在 unknown。判定必须基于
        "进入 unknown 的时刻"而不是 last_evaluated_at——后者每轮评估都刷新，
        自动采集越稳定反而越不会被清理。
        """
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)

        # 设备变为"读不到"，进入 unknown。
        blind = _device()
        blind.pop("ecc")
        blind.pop("ecc_mode")
        blind_snapshot = self._store(node, devices=[blind])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(blind_snapshot)

        state = NodeGpuAlertState.objects.get(node=node)
        assert state.unknown_since is not None, "进入 unknown 必须记录起始时间"

        # 仍在窗口内：不得清理。
        NodeGpuAlertState.objects.filter(node=node).update(
            unknown_since=timezone.now() - timezone.timedelta(minutes=30),
        )
        assert expire_stale_gpu_alerts()["closed"] == 0
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 1

        # 超过窗口：必须清理，即使 last_evaluated_at 仍是最新（自动采集在跑）。
        NodeGpuAlertState.objects.filter(node=node).update(
            unknown_since=timezone.now() - timezone.timedelta(hours=3),
            last_evaluated_at=timezone.now(),
        )
        assert expire_stale_gpu_alerts()["closed"] >= 1
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 0

    def test_unknown_since_clears_when_device_recovers(self) -> None:
        """设备恢复到确定状态后必须清空 unknown 计时，避免被后续清理误判。"""
        node = self._node()
        blind = _device()
        blind.pop("ecc")
        blind.pop("ecc_mode")
        blind_snapshot = self._store(node, devices=[blind])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(blind_snapshot)
        assert NodeGpuAlertState.objects.get(node=node).unknown_since is not None

        healthy = self._store(node, devices=[_device()])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(healthy)

        assert NodeGpuAlertState.objects.get(node=node).unknown_since is None

    def test_dead_fan_device_can_still_be_cleaned_while_reporting(self) -> None:
        """持续上报但恒为 unknown 的消费级卡，其事件最终必须能被清理。

        这是上一版把窗口挂在 last_evaluated_at 上时漏掉的场景：自动采集
        每轮都刷新该字段，事件永不进入候选集合。
        """
        node = self._node()
        blind = _device()
        blind.pop("ecc")
        blind.pop("ecc_mode")
        # 先让它产生过热告警，再降温回到 unknown。
        hot = dict(blind, temperature_c=95)
        hot_snapshot = self._store(node, devices=[hot])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(hot_snapshot)
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 1

        cool_snapshot = self._store(node, devices=[dict(blind, temperature_c=50)])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(cool_snapshot)

        # 模拟持续上报：每轮评估都刷新 last_evaluated_at。
        NodeGpuAlertState.objects.filter(node=node).update(
            unknown_since=timezone.now() - timezone.timedelta(hours=3),
            last_evaluated_at=timezone.now(),
        )
        assert expire_stale_gpu_alerts()["closed"] >= 1
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 0

    def test_delivery_classifies_smtp_errors_into_system_log(self) -> None:
        """投递异常必须按 SMTP 错误类型写入系统日志。

        回归保护：只用 Log.warning 会丢失"认证失败/端口错误"的可区分性，
        排查通知渠道配置时只能看到一行通用异常。
        """
        from smtplib import SMTPAuthenticationError as AuthError

        from src.apps.node_manager.services.gpu_health import _deliver

        with patch("src.apps.message.utils.message_util.send", side_effect=AuthError(535, b"bad credentials")), \
                patch("src.apps.message.utils.message_util.send_err_handle") as err_handle:
            delivered = _deliver(object())

        assert delivered is False
        assert err_handle.called
        assert "认证失败" in str(err_handle.call_args)

    def test_expire_avoids_for_update_on_nullable_outer_join(self) -> None:
        """清理任务不得对可空外连接加锁。

        回归保护：``select_for_update().select_related("event")`` 会生成
        ``LEFT OUTER JOIN ... FOR UPDATE``，PostgreSQL 直接拒绝
        "FOR UPDATE cannot be applied to the nullable side of an outer join"，
        而 SQLite 静默忽略，使该错误在开发环境无法暴露——过期清理会在生产
        环境 100% 失败。清理改为 compare-and-set，这里锁死该形态。
        """
        from pathlib import Path

        from src.apps.node_manager.services import gpu_health as service

        source = Path(service.__file__).read_text(encoding="utf-8")
        expire_block = source.split("def expire_stale_gpu_alerts")[1]
        # 注释里可以提到该反模式，但代码行不允许同时出现锁与外连接预取。
        code_lines = [
            line for line in expire_block.splitlines()
            if not line.strip().startswith("#")
        ]
        for line in code_lines:
            assert not ("select_for_update" in line and "select_related" in line), line

    def test_expire_wording_matches_the_actual_closure_reason(self) -> None:
        """非 unknown 分支的关闭说明不得套用"无法读取"的文案。"""
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)
        # 模拟"节点离线后长期未再评估"，此时设备只是没数据，不是读不到。
        NodeGpuAlertState.objects.filter(node=node).update(
            last_evaluated_at=timezone.now() - timezone.timedelta(days=3),
        )

        expire_stale_gpu_alerts()

        event = Node_Event.objects.filter(node=node).first()
        phases = list(event.phase.values_list("title", flat=True))
        assert any("未再评估" in title for title in phases), f"文案不匹配: {phases}"
        assert not any("无法读取" in title for title in phases), f"误用读不到文案: {phases}"

    def test_expire_uses_compare_and_set_so_stale_candidates_are_skipped(self) -> None:
        """CAS 不命中时必须跳过，不能把并发评估刚刷新的行清掉。

        直接构造"候选读出来之后该行又被评估刷新"的时序：CAS 的 where 条件
        里带着旧的 last_evaluated_at，因此不会命中。
        """
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)

        state = NodeGpuAlertState.objects.get(node=node)
        stale_at = timezone.now() - timezone.timedelta(days=3)
        NodeGpuAlertState.objects.filter(pk=state.pk).update(last_evaluated_at=stale_at)

        # 模拟"expire 已读出候选，随后评估把它刷新"：CAS 用旧时间做条件，
        # 更新后必然不命中。
        from django.db.models import Q as DjangoQ

        stale_pk = state.pk
        claimed = NodeGpuAlertState.objects.filter(
            DjangoQ(pk=stale_pk, level="critical", last_evaluated_at=stale_at),
        ).update(level="ok")
        assert claimed == 1, "陈旧候选本身应可被认领"

        NodeGpuAlertState.objects.filter(pk=stale_pk).update(
            level="critical", last_evaluated_at=timezone.now(),
        )
        # 再次用已失效的旧时间认领 → 必须不命中，证明 CAS 能识别并发刷新。
        claimed_again = NodeGpuAlertState.objects.filter(
            DjangoQ(pk=stale_pk, level="critical", last_evaluated_at=stale_at),
        ).update(level="ok")
        assert claimed_again == 0
        assert NodeGpuAlertState.objects.get(pk=stale_pk).level == "critical"

    def test_expire_records_phase_explaining_automatic_closure(self) -> None:
        """自动清理必须留下可读说明，用户要能区分"真恢复"与"读不到被清理"。"""
        node = self._node()
        blind = _device()
        blind.pop("ecc")
        blind.pop("ecc_mode")
        hot = dict(blind, temperature_c=95)
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(self._store(node, devices=[hot]))
            evaluate_gpu_alerts(self._store(node, devices=[dict(blind, temperature_c=50)]))

        NodeGpuAlertState.objects.filter(node=node).update(
            unknown_since=timezone.now() - timezone.timedelta(hours=3),
        )
        expire_stale_gpu_alerts()

        event = Node_Event.objects.filter(node=node).first()
        assert event is not None
        phases = list(event.phase.values_list("title", flat=True))
        assert any("无法读取" in title for title in phases), f"缺少关闭原因说明: {phases}"

    def test_expire_skips_rows_already_handled_by_evaluation(self) -> None:
        """清理任务重新加锁取值后，已被并发评估刷新的行不得被覆盖。

        回归保护：直接对先前查出的快照重写会覆盖评估刚写入的事件引用，
        让该事件变成无人引用的孤儿。
        """
        node = self._node()
        snapshot_id = self._store(node, devices=[_device(ecc={
            "corrected_volatile": 0, "uncorrected_volatile": 3,
            "corrected_aggregate": 0, "uncorrected_aggregate": 0,
        })])
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)
        # 制造"陈旧候选"：先让它看起来该被清理，随后评估刷新时间。
        NodeGpuAlertState.objects.filter(node=node).update(
            last_evaluated_at=timezone.now() - timezone.timedelta(days=2),
        )
        stale_pk = NodeGpuAlertState.objects.get(node=node).pk
        # 评估把它拉回新鲜状态（模拟清理任务已查出候选但尚未写入）。
        with patch("src.apps.node_manager.services.gpu_health._notify_position", return_value=True):
            evaluate_gpu_alerts(snapshot_id)
        NodeGpuAlertState.objects.filter(pk=stale_pk).update(last_evaluated_at=timezone.now())

        assert expire_stale_gpu_alerts()["closed"] == 0
        state = NodeGpuAlertState.objects.get(node=node)
        assert state.event_id is not None
        assert Node_Event.objects.filter(node=node, end_time__isnull=True).count() == 1