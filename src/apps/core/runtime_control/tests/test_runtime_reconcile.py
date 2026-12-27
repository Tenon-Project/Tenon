"""Runtime 租约对账测试：调度入队、worker 处理与过期租经 Gateway 确认缺席后的容量释放。"""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from unittest.mock import MagicMock, patch

from .test_runtime_control_plane import (
    FakeGateway,
    _runtime_inventory,
)
from src.apps.core.runtime_control.tests.support import runtime_spec_payload


class AbsenceGateway:
    """返回缺席确认的假 Gateway，可配置为模拟不可用。"""

    def __init__(self, *, fail: bool = False) -> None:
        """初始化假 Gateway，记录调用载荷并按 fail 标志决定成败。"""
        self.fail = fail
        self.calls = []

    def ensure_runtime_absent(self, payload):
        """记录请求载荷并返回缺席确认；fail 为真时抛异常。"""
        self.calls.append(payload)
        if self.fail:
            raise RuntimeError("Gateway unavailable")
        command = payload["command"]
        return {
            "status": "absent",
            "resource_id": command["resource_id"],
            "maximum_fencing_epoch": command["maximum_fencing_epoch"],
            "absent": True,
        }


def test_scheduler_only_enqueues_bounded_runtime_reconcile_work():
    """验证调度器仅入队一条带幂等键的有界对账任务。"""
    from src.apps.core.runtime_control.reconcile import (
        enqueue_runtime_reconcile,
    )

    with patch("time.time", return_value=1_752_355_215), patch(
        "src.apps.workers.task_queue.TaskQueue.enqueue",
        return_value="task-1",
    ) as enqueue:
        assert enqueue_runtime_reconcile() == "task-1"

    enqueue.assert_called_once_with(
        "default",
        "runtime.reconcile",
        {},
        idempotency_key="runtime-reconcile:58411840",
    )


def test_runtime_reconcile_worker_rejects_payload_and_returns_report():
    """验证对账 worker 拒绝意外载荷并以固定 limit 执行、返回报告字典。"""
    from src.apps.workers.handlers import handle_runtime_reconcile

    report = MagicMock()
    report.to_dict.return_value = {
        "examined": 1,
        "released": 1,
        "pending_confirmation": 0,
        "released_resource_ids": ("resource-1",),
    }
    service = MagicMock()
    service.run.return_value = report
    with patch(
        "src.apps.core.runtime_control.reconcile."
        "RuntimeReconcileService.default",
        return_value=service,
    ):
        result = handle_runtime_reconcile({})

    assert result == report.to_dict.return_value
    service.run.assert_called_once_with(limit=100)
    with pytest.raises(ValueError, match="payload"):
        handle_runtime_reconcile({"unexpected": True})


@pytest.mark.django_db
def test_default_reconcile_without_candidates_does_not_load_control_secret(settings, tmp_path):
    """验证无候选租约时默认对账不读取控制密钥，直接返回空报告。"""
    from src.apps.core.runtime_control.reconcile import RuntimeReconcileService

    settings.RUNTIME_CONTROL_SECRET_FILE = str(tmp_path / "missing-secret")

    assert RuntimeReconcileService.default().run(limit=10).to_dict() == {
        "examined": 0,
        "released": 0,
        "pending_confirmation": 0,
        "released_resource_ids": (),
    }


@pytest.mark.django_db(transaction=True)
def test_default_reconcile_with_candidate_still_requires_control_secret(settings, tmp_path):
    """验证存在过期候选租约时默认对账必须能加载控制密钥，否则报错。"""
    from src.apps.core.runtime_control.reconcile import RuntimeReconcileService

    _expired_runtime()
    settings.RUNTIME_CONTROL_SECRET_FILE = str(tmp_path / "missing-secret")

    with pytest.raises(ValueError, match="regular file"):
        RuntimeReconcileService.default().run(limit=10)


def _expired_runtime():
    """构造一条已过期（expires_at 在过去）的运行时租约，返回绑定、主机与当前时间。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    binding = RuntimeControlService(gateway_client=FakeGateway()).start(
        owner_plugin_id="owner-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="runtime-reconcile-expired-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    now = timezone.now()
    RuntimeLease.objects.filter(pk=binding.lease_id).update(
        renewed_at=now - timedelta(minutes=4),
        expires_at=now - timedelta(minutes=1),
    )
    return binding, host, now


@pytest.mark.django_db(transaction=True)
def test_expired_lease_reconcile_releases_capacity_only_after_agent_confirms_absent():
    """验证过期租约仅在 Gateway 确认运行时已缺席后才释放容量并释放租约。"""
    from src.apps.core.runtime_control.models import RuntimeLeaseState, RuntimeLease
    from src.apps.core.runtime_control.reconcile import RuntimeReconcileService

    binding, host, now = _expired_runtime()
    gateway = AbsenceGateway()

    result = RuntimeReconcileService(
        gateway_client=gateway,
        clock=lambda: now,
    ).run(limit=10)

    assert result.to_dict() == {
        "examined": 1,
        "released": 1,
        "pending_confirmation": 0,
        "released_resource_ids": (binding.resource_id,),
    }
    lease = RuntimeLease.objects.get(pk=binding.lease_id)
    assert lease.state == RuntimeLeaseState.RELEASED
    assert lease.release_reason == "lease_lost"
    host.refresh_from_db()
    assert host.running_count == 0
    assert host.allocated_cpu_millicores == 0
    call = gateway.calls[0]
    assert call["host_id"] == str(host.id)
    assert "node_uuid" not in repr(call)
    assert call["command"] == {
        "schema_version": 1,
        "request_id": str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"runtime-absence:{binding.lease_id}:{binding.fencing_epoch}",
            )
        ),
        "resource_id": binding.resource_id,
        "lease_id": binding.lease_id,
        "maximum_fencing_epoch": binding.fencing_epoch,
        "placement_version": binding.placement_version,
        "reason": "lease_expired",
    }


@pytest.mark.django_db(transaction=True)
def test_expired_lease_reconcile_keeps_capacity_until_retry_confirms_absence():
    """验证 Gateway 不可用时保留容量并标记待确认，恢复后重试才释放。"""
    from src.apps.core.runtime_control.models import RuntimeLeaseState, RuntimeLease
    from src.apps.core.runtime_control.reconcile import RuntimeReconcileService

    binding, host, now = _expired_runtime()
    gateway = AbsenceGateway(fail=True)
    service = RuntimeReconcileService(
        gateway_client=gateway,
        clock=lambda: now,
    )

    first = service.run(limit=10)
    lease = RuntimeLease.objects.get(pk=binding.lease_id)
    assert first.pending_confirmation == 1
    assert lease.state == RuntimeLeaseState.EXPIRED
    host.refresh_from_db()
    assert host.running_count == 1
    assert host.allocated_cpu_millicores > 0

    gateway.fail = False
    second = service.run(limit=10)
    lease.refresh_from_db()
    host.refresh_from_db()
    assert second.released == 1
    assert lease.state == RuntimeLeaseState.RELEASED
    assert host.running_count == 0
    assert service.run(limit=10).examined == 0


@pytest.mark.django_db(transaction=True)
def test_one_newest_absence_proof_releases_all_expired_epochs_for_resource():
    """验证同一资源最新一次缺席确认可释放其全部过期纪元的租约。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLeaseState, RuntimeLease
    from src.apps.core.runtime_control.reconcile import RuntimeReconcileService
    from src.apps.core.runtime_control.services import RuntimeLeaseService

    first, host, now = _expired_runtime()
    RuntimeLeaseService(clock=lambda: now).mark_expired(
        lease_id=first.lease_id,
        fencing_epoch=first.fencing_epoch,
        placement_version=first.placement_version,
        now=now,
    )
    pool_id = str(
        RuntimeLease.objects.get(pk=first.lease_id).placement.pool_id
    )
    second = RuntimeControlService(gateway_client=FakeGateway()).prepare(
        owner_plugin_id="owner-plugin",
        pool_id=pool_id,
        request_id=str(uuid.uuid4()),
        idempotency_key="runtime-reconcile-expired-start-0002",
        spec_value=runtime_spec_payload(secret_files=[]),
    )
    RuntimeLease.objects.filter(pk=second.lease_id).update(
        renewed_at=now - timedelta(minutes=4),
        expires_at=now - timedelta(minutes=1),
    )
    gateway = AbsenceGateway()

    result = RuntimeReconcileService(
        gateway_client=gateway,
        clock=lambda: now,
    ).run(limit=10)

    assert result.to_dict() == {
        "examined": 2,
        "released": 1,
        "pending_confirmation": 0,
        "released_resource_ids": (first.resource_id,),
    }
    assert [call["command"]["maximum_fencing_epoch"] for call in gateway.calls] == [
        second.fencing_epoch
    ]
    assert set(
        RuntimeLease.objects.filter(
            resource_id=first.resource_id
        ).values_list("state", flat=True)
    ) == {RuntimeLeaseState.RELEASED}
    host.refresh_from_db()
    assert host.running_count == 0
    assert host.starting_count == 0
    assert host.allocated_cpu_millicores == 0


@pytest.mark.django_db(transaction=True)
def test_newer_runtime_activation_releases_superseded_expired_capacity():
    """验证新运行时激活时以 superseded_by_new_lease 释放被取代的过期容量。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLeaseState, RuntimeLease
    from src.apps.core.runtime_control.services import RuntimeLeaseService

    binding, host, now = _expired_runtime()
    RuntimeLeaseService(clock=lambda: now).mark_expired(
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        now=now,
    )
    host.refresh_from_db()
    original_cpu = host.allocated_cpu_millicores
    assert original_cpu > 0

    newer = RuntimeControlService(gateway_client=FakeGateway()).start(
        owner_plugin_id="owner-plugin",
        pool_id=str(RuntimeLease.objects.get(pk=binding.lease_id).placement.pool_id),
        request_id=str(uuid.uuid4()),
        idempotency_key="runtime-reconcile-superseding-start-0002",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )

    old_lease = RuntimeLease.objects.get(pk=binding.lease_id)
    assert old_lease.state == RuntimeLeaseState.RELEASED
    assert old_lease.release_reason == "superseded_by_new_lease"
    host.refresh_from_db()
    assert host.running_count == 1
    assert host.starting_count == 0
    assert host.allocated_cpu_millicores == original_cpu
    assert newer.fencing_epoch > binding.fencing_epoch
