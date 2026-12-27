"""Runtime Host 强制释放恢复测试：隔离与双人审批流程、Guard 确认路径、离线证据不足拒绝。"""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from django.utils import timezone

from .test_runtime_control_plane import (
    FakeGateway,
    _runtime_inventory,
)
from src.apps.core.runtime_control.tests.support import runtime_spec_payload


@pytest.mark.django_db(transaction=True)
def test_permanently_offline_host_requires_quarantine_and_two_person_approval_before_release():
    """验证永久离线 Host 须先隔离并经双人审批通过后才能释放租约与容量。"""
    from src.apps.core.runtime_control.control_plane import (
        RuntimeControlService,
    )
    from src.apps.core.runtime_control.host_recovery import (
        RuntimeHostRecoveryService,
    )
    from src.apps.core.runtime_control.models import (
        RuntimeHostStatus,
        RuntimeLeaseState,
        RuntimePlacement,
        RuntimeHost,
        RuntimeLease,
    )

    pool, host = _runtime_inventory()
    binding = RuntimeControlService(gateway_client=FakeGateway()).start(
        owner_plugin_id="owner-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="host-recovery-runtime-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    now = timezone.now()
    RuntimeHost.objects.filter(id=host.id).update(
        status=RuntimeHostStatus.OFFLINE,
        last_seen_at=now - timedelta(hours=2),
    )
    approvals = {}
    gateway_calls = []

    def create_approval(value):
        """假审批创建回调：记录审批条目并返回 pending 状态。"""
        approval_id = str(uuid.uuid4())
        approvals[approval_id] = {
            "status": "pending",
            "subject_type": "runtime_host_force_release",
            "subject_id": value["subject_id"],
            "required_reviewers": value["required_reviewers"],
        }
        return {"uuid": approval_id, "status": "pending"}

    service = RuntimeHostRecoveryService(
        gateway_client=type(
            "Gateway",
            (),
            {
                "quarantine_host_instance": lambda _self, value: (
                    gateway_calls.append(value)
                    or {
                        "status": "quarantined",
                        "host_id": value["host_id"],
                        "host_instance_id": value["host_instance_id"],
                        "revoked_route_count": 1,
                    }
                )
            },
        )(),
        create_approval=create_approval,
        resolve_approval=lambda approval_id: approvals[approval_id],
        clock=lambda: now,
        minimum_offline_seconds=600,
    )
    evidence = {
        "network_isolated": True,
        "storage_fenced": True,
        "power_state_verified": True,
        "certificate_revocation_requested": True,
        "evidence_reference": "incident://resource-host/INC-2026-0714",
    }
    requested = service.request_force_release(
        host_id=str(host.id),
        actor_user_id=101,
        idempotency_key="host-force-release-request-0001",
        reason="Host hardware failed and was physically isolated",
        evidence=evidence,
    )

    assert requested.state == "pending_approval"
    assert requested.approval_request_uuid is not None
    assert approvals[str(requested.approval_request_uuid)]["required_reviewers"] == 2
    host.refresh_from_db()
    assert host.status == RuntimeHostStatus.QUARANTINED
    assert host.draining is True
    assert gateway_calls[0]["host_instance_id"] == str(host.host_instance_id)

    with pytest.raises(RuntimeError, match="approved"):
        service.execute_force_release(
            operation_id=str(requested.id),
            actor_user_id=202,
        )
    approvals[str(requested.approval_request_uuid)]["status"] = "approved"
    completed = service.execute_force_release(
        operation_id=str(requested.id),
        actor_user_id=202,
    )

    assert completed.state == "completed"
    assert completed.released_lease_count == 1
    lease = RuntimeLease.objects.get(id=binding.lease_id)
    assert lease.state == RuntimeLeaseState.RELEASED
    assert lease.release_reason == "permanent_host_isolated"
    assert lease.forced_with_unsaved_risk is True
    assert RuntimePlacement.objects.get(id=lease.placement_id).is_current is False
    host.refresh_from_db()
    assert host.allocated_cpu_millicores == 0
    assert host.allocated_memory_bytes == 0
    assert host.allocated_disk_bytes == 0
    assert host.running_count == 0
    assert host.starting_count == 0


@pytest.mark.django_db(transaction=True)
def test_default_guard_confirmation_releases_host(monkeypatch):
    """默认审批后端走 Guard 确认，确认后由 outbox 完成强制释放。"""
    from src.apps.core.guard.models import (
        GuardConfirmation,
        GuardOutbox,
    )
    from src.apps.core.guard.services import dispatch
    from src.apps.core.guard.services.entry import GuardEntry
    from src.apps.core.runtime_control.host_recovery import RuntimeHostRecoveryService
    from src.apps.core.runtime_control.models import RuntimeHost, RuntimeHostStatus
    from src.apps.user_manager.models import User

    _pool, host = _runtime_inventory()
    now = timezone.now()
    RuntimeHost.objects.filter(id=host.id).update(
        status=RuntimeHostStatus.OFFLINE,
        last_seen_at=now - timedelta(hours=2),
    )
    user = User.objects.create(
        userName="host-recovery-guard-user",
        password="x",
        passwordSalt="x",
        disable=False,
    )
    monkeypatch.setattr(
        "src.apps.core.guard.confirm.offline.issue_ticket",
        lambda **_kwargs: "host-recovery-ticket",
    )
    service = RuntimeHostRecoveryService(
        gateway_client=type(
            "Gateway",
            (),
            {
                "quarantine_host_instance": lambda _self, value: {
                    "status": "quarantined",
                    "host_id": value["host_id"],
                    "host_instance_id": value["host_instance_id"],
                    "revoked_route_count": 0,
                }
            },
        )(),
        clock=lambda: now,
        minimum_offline_seconds=600,
    )
    operation = service.request_force_release(
        host_id=str(host.id),
        actor_user_id=user.id,
        idempotency_key="host-force-release-guard-0001",
        reason="Host hardware failed and was physically isolated",
        evidence={
            "network_isolated": True,
            "storage_fenced": True,
            "power_state_verified": True,
            "certificate_revocation_requested": True,
            "evidence_reference": "incident://resource-host/INC-2026-0714",
        },
    )

    assert operation.state == "pending_approval"
    confirmation = GuardConfirmation.objects.get(id=operation.approval_request_uuid)
    assert confirmation.kind_id == "runtime.host.force_release"
    GuardEntry().confirm(
        str(confirmation.id),
        actor_user_id=user.id,
        phrase="force_release",
        step_up_method="totp",
    )
    past = timezone.now() - timedelta(seconds=1)
    GuardConfirmation.objects.filter(id=confirmation.id).update(cooldown_until=past)
    GuardOutbox.objects.update(next_attempt_at=past)
    dispatch.dispatch_due(limit=5)

    operation.refresh_from_db()
    assert operation.state == "completed"
    assert operation.released_lease_count == 0


@pytest.mark.django_db(transaction=True)
def test_force_release_rejects_recent_or_unproven_host_isolation():
    """验证离线时长不足或隔离证据不完整时拒绝强制释放请求。"""
    from src.apps.core.runtime_control.host_recovery import (
        RuntimeHostRecoveryService,
    )
    from src.apps.core.runtime_control.models import RuntimeHostStatus, RuntimeHost

    _pool, host = _runtime_inventory()
    now = timezone.now()
    RuntimeHost.objects.filter(id=host.id).update(
        status=RuntimeHostStatus.OFFLINE,
        last_seen_at=now - timedelta(seconds=60),
    )
    service = RuntimeHostRecoveryService(
        gateway_client=object(),
        create_approval=lambda value: pytest.fail(f"unexpected approval {value}"),
        resolve_approval=lambda value: pytest.fail(f"unexpected resolve {value}"),
        clock=lambda: now,
        minimum_offline_seconds=600,
    )
    evidence = {
        "network_isolated": True,
        "storage_fenced": False,
        "power_state_verified": True,
        "certificate_revocation_requested": True,
        "evidence_reference": "incident://resource-host/INC-2026-0714",
    }
    with pytest.raises(ValueError, match="evidence"):
        service.request_force_release(
            host_id=str(host.id),
            actor_user_id=101,
            idempotency_key="host-force-release-request-0002",
            reason="Host failure",
            evidence=evidence,
        )
