"""运行时宿主心跳契约测试：活性刷新、身份绑定校验与能力探测时效。"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest


NOW = dt.datetime(2026, 7, 14, 12, 0, tzinfo=dt.UTC)


def _ready_host():
    """构造一台 READY 状态、带活跃证书与能力校验时间的宿主夹具。"""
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
    """构造心跳请求载荷，可用 overrides 覆盖字段以模拟异常上报。"""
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
    """已认证宿主心跳只刷新活性时间，不改变身份绑定字段。"""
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
def test_frequent_heartbeats_coalesce_writes_but_recheck_certificate():
    """高频心跳合并写入但每次仍复验证书状态。"""
    from django.db import connection
    from django.test.utils import CaptureQueriesContext
    from src.apps.core.runtime_control.heartbeat import RuntimeHostHeartbeatService

    host = _ready_host()
    with CaptureQueriesContext(connection) as queries:
        for second in range(0, 60, 5):
            now = NOW + dt.timedelta(seconds=second)
            service = RuntimeHostHeartbeatService(clock=lambda: now)
            service.touch(_payload(host, observed_at=int(now.timestamp())))
    sql = [query["sql"].upper() for query in queries]
    assert sum(statement.startswith("UPDATE") for statement in sql) == 2
    if connection.features.has_select_for_update:
        assert sum("FOR UPDATE" in statement for statement in sql) == 2
    host.refresh_from_db()
    assert host.last_seen_at == NOW + dt.timedelta(seconds=30)
    host.runtime_certificates.update(state="revoked")
    with pytest.raises(ValueError, match="certificate"):
        service.touch(_payload(host, observed_at=int(now.timestamp())))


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
    """实例 ID、证书序列号/指纹、agent 摘要或观测时间过期时心跳被拒绝。"""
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
    """新鲜的能力探测更新 capabilities 但不重复刷新能力校验时间，重放探测被拒绝。"""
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


def _freshness_report(host,now,challenge):
    """构造指定挑战值的完整能力探测报告字典。"""
    return {
        'schema_version': 1, 'contract': 'runtime.v1', 'host_id': str(host.id),
        'host_instance_id': str(host.host_instance_id), 'agent_version': host.agent_version,
        'agent_digest': host.agent_digest, 'architecture': host.architecture,
        'challenge': challenge, 'reported_at': int(now.timestamp()),
        'container': True, 'non_root': True, 'cgroup_v2': True, 'disk_hard_quota': True,
        'inode_quota': False, 'io_limit': True, 'network_namespace': True, 'reverse_proxy': True,
        'reverse_tunnel': True, 'storage_modes': ['node_local'], 'storage_backend': 'zfs_dataset',
        'disk_quota_metric': 'referenced_bytes',
    }

@pytest.mark.django_db(transaction=True)
def test_slow_panel_does_not_accept_stale_proof_but_new_challenge_recovers(monkeypatch):
    """面板响应缓慢导致探测过期时拒绝陈旧证明，换新挑战后恢复正常接收。"""
    import hashlib, hmac, json
    from types import SimpleNamespace
    from django.test import RequestFactory
    from src.apps.core.runtime_control import heartbeat as HEARTBEAT, views as VIEWS
    host=_ready_host()
    old_proof=_freshness_report(host,NOW,'challenge-0123456789abcdef0123456789abcdef')
    old_seen=host.last_seen_at
    secret=b'isolated-test-only-runtime-heartbeat-secret'
    path='/_internal/runtime/hosts/heartbeat'
    monkeypatch.setattr(VIEWS,'load_control_secret',lambda _file:secret)
    def send(now,capability,*,valid=True,**identity):
        """以指定时间发送一次带 HMAC 签名的签名心跳请求，返回状态码与响应体。"""
        timestamp=int(now.timestamp());nonce=uuid.uuid4().hex
        payload=json.dumps(_payload(host,observed_at=timestamp,capability=capability,**identity),sort_keys=True,separators=(',',':')).encode()
        signature=hmac.new(secret,f'v1\nPOST\n{path}\n{timestamp}\n{nonce}\n{hashlib.sha256(payload).hexdigest()}'.encode(),hashlib.sha256).hexdigest()
        monkeypatch.setattr(VIEWS,'time',SimpleNamespace(time=lambda:timestamp))
        monkeypatch.setattr(VIEWS,'RuntimeHostHeartbeatService',lambda:HEARTBEAT.RuntimeHostHeartbeatService(clock=lambda:now))
        response=VIEWS.runtime_host_heartbeat(RequestFactory().post(path,data=payload,content_type='application/json',HTTP_X_SM_CONTROL_TIMESTAMP=str(timestamp),HTTP_X_SM_CONTROL_NONCE=nonce,HTTP_X_SM_CONTROL_SIGNATURE=signature if valid else '0'*64))
        return response.status_code,json.loads(response.content)
    for delay in (100,130,160,190):
        later=NOW+dt.timedelta(seconds=delay)
        assert send(later,old_proof)==(409,{'ok':False,'error_code':'capability_report_stale'})
        host.refresh_from_db();assert host.last_seen_at==old_seen and host.capabilities!=old_proof
    assert send(later,old_proof,valid=False)==(403,{'ok':False,'error_code':'authentication_failed'})
    assert send(later,old_proof,host_instance_id=str(uuid.uuid4()))==(409,{'ok':False,'error_code':'binding_stale'})
    assert send(later,{**old_proof,'reported_at':int(later.timestamp())+31})==(409,{'ok':False,'error_code':'binding_stale'})
    fresh=NOW+dt.timedelta(seconds=200)
    fresh_proof=_freshness_report(host,fresh,'challenge-new-0123456789abcdef0123456789abcdef')
    assert send(fresh,fresh_proof)==(200,{'ok':True,'data':{'accepted':True}})
    host.refresh_from_db();assert host.capabilities==fresh_proof and host.last_seen_at==fresh
    verified=host.capability_verified_at
    repeat=fresh+dt.timedelta(minutes=5)
    assert send(repeat,fresh_proof)==(200,{'ok':True,'data':{'accepted':True}})
    host.refresh_from_db();assert host.capability_verified_at==verified and host.last_seen_at==repeat
    assert host.probe_expires_at==repeat+dt.timedelta(seconds=90)
