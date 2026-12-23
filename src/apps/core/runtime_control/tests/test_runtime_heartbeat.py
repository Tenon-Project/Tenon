from __future__ import annotations

import datetime as dt
import uuid

import pytest


NOW = dt.datetime(2026, 7, 14, 12, 0, tzinfo=dt.UTC)


def _ready_host():
    from src.apps.core.runtime_control.models import (
        RuntimeHostStatus,
        RuntimeHost,
        RuntimeHostCertificate,
    )

    host = RuntimeHost.objects.create(
        display_name="heartbeat-host",
        host_kind="dedicated",
        host_instance_id=uuid.uuid4(),
        status=RuntimeHostStatus.READY,
        architecture="x86_64",
        labels={"resource": "enabled"},
        capabilities={},
        storage_modes=["node_local"],
        agent_version="1.0.0",
        agent_digest="sha256:" + "a" * 64,
        client_cert_sha256="b" * 64,
        certificate_serial="42",
        capability_verified_at=NOW - dt.timedelta(minutes=4),
        probe_expires_at=NOW + dt.timedelta(seconds=1),
        last_seen_at=NOW - dt.timedelta(minutes=4),
        cpu_capacity_millicores=8000,
        memory_capacity_bytes=16 * 1024**3,
        disk_capacity_bytes=200 * 1024**3,
        max_running=8,
        max_starting=2,
    )
    RuntimeHostCertificate.objects.create(
        host=host,
        host_instance_id=host.host_instance_id,
        fingerprint_sha256="b" * 64,
        certificate_serial="42",
        state="active",
        issued_at=NOW - dt.timedelta(days=1),
        expires_at=NOW + dt.timedelta(days=29),
    )
    return host


def _payload(host, **overrides):
    value = {
        "schema_version": 1,
        "host_id": str(host.id),
        "host_instance_id": str(host.host_instance_id),
        "agent_version": "1.0.0",
        "agent_digest": "sha256:" + "a" * 64,
        "certificate_fingerprint_sha256": "b" * 64,
        "certificate_serial": "42",
        "observed_at": int(NOW.timestamp()),
    }
    value.update(overrides)
    return value


@pytest.mark.django_db(transaction=True)
def test_authenticated_host_heartbeat_refreshes_liveness_without_changing_identity():
    from src.apps.core.runtime_control.heartbeat import (
        RuntimeHostHeartbeatService,
    )

    host = _ready_host()
    result = RuntimeHostHeartbeatService(clock=lambda: NOW).touch(
        _payload(host)
    )

    assert result == {"accepted": True}
    host.refresh_from_db()
    assert host.last_seen_at == NOW
    assert host.probe_expires_at == NOW + dt.timedelta(seconds=90)
    assert host.client_cert_sha256 == "b" * 64


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    "override",
    (
        {"host_instance_id": str(uuid.uuid4())},
        {"certificate_serial": "43"},
        {"certificate_fingerprint_sha256": "c" * 64},
        {"agent_digest": "sha256:" + "c" * 64},
        {"observed_at": int(NOW.timestamp()) - 120},
    ),
)
def test_host_heartbeat_rejects_stale_or_mismatched_identity(override):
    from src.apps.core.runtime_control.heartbeat import (
        RuntimeHostHeartbeatService,
    )

    host = _ready_host()
    with pytest.raises(ValueError):
        RuntimeHostHeartbeatService(clock=lambda: NOW).touch(
            _payload(host, **override)
        )


@pytest.mark.django_db(transaction=True)
def test_fresh_authenticated_zfs_probe_updates_capability_not_replayed_probe_time():
    from src.apps.core.runtime_control.heartbeat import RuntimeHostHeartbeatService

    host = _ready_host()
    capability = {
        "schema_version": 1, "contract": "runtime.v1", "host_id": str(host.id),
        "host_instance_id": str(host.host_instance_id), "agent_version": host.agent_version,
        "agent_digest": host.agent_digest, "architecture": host.architecture,
        "challenge": "challenge-0123456789abcdef0123456789abcdef", "reported_at": int(NOW.timestamp()),
        "container": True, "non_root": True, "cgroup_v2": True, "disk_hard_quota": True,
        "inode_quota": False, "io_limit": True, "network_namespace": True, "reverse_proxy": True,
        "reverse_tunnel": True, "storage_modes": ["node_local"], "storage_backend": "zfs_dataset",
        "disk_quota_metric": "referenced_bytes",
    }
    service = RuntimeHostHeartbeatService(clock=lambda: NOW)
    for bad in ({**capability, "host_instance_id": str(uuid.uuid4())},
                {**capability, "inode_quota": True},
                {**capability, "reported_at": int(NOW.timestamp()) - 121}):
        with pytest.raises(ValueError):
            service.touch(_payload(host, capability=bad))
    service.touch(_payload(host, capability=capability))
    host.refresh_from_db()
    assert host.capability_verified_at == NOW and host.capabilities == capability
    later = NOW + dt.timedelta(minutes=5)
    RuntimeHostHeartbeatService(clock=lambda: later).touch(
        _payload(host, observed_at=int(later.timestamp()), capability=capability))
    host.refresh_from_db()
    assert host.capability_verified_at == NOW and host.last_seen_at == later
    assert host.probe_expires_at == later + dt.timedelta(seconds=90)
    reconnected = {**capability, "challenge": "challenge-new-0123456789abcdef0123456789abcdef",
                   "reported_at": int(later.timestamp())}
    RuntimeHostHeartbeatService(clock=lambda: later).touch(
        _payload(host, observed_at=int(later.timestamp()), capability=reconnected))
    host.refresh_from_db()
    assert host.capabilities == reconnected and host.capability_verified_at == NOW
    with pytest.raises(ValueError):
        RuntimeHostHeartbeatService(clock=lambda: later).touch(
            _payload(host, observed_at=int(later.timestamp()), capability={**capability, "challenge": "challenge-changed-0123456789abcdef0123456789abcdef"}))
    next_probe = later + dt.timedelta(seconds=1)
    named = {**reconnected, "reported_at": int(next_probe.timestamp()), "storage_backend": "named",
             "disk_quota_metric": "logical_bytes", "disk_hard_quota": False}
    RuntimeHostHeartbeatService(clock=lambda: next_probe).touch(
        _payload(host, observed_at=int(next_probe.timestamp()), capability=named))
    host.refresh_from_db()
    assert host.capabilities == named and host.capability_verified_at == next_probe
