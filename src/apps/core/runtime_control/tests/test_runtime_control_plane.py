"""Runtime 控制面服务（启动/续期/停止/停机预告）与网关交互的测试。"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from src.apps.core.runtime_control.tests.support import runtime_spec_payload

from .test_runtime_contracts import (
    IMAGE_DIGEST,
    _create_inventory_host,
    _create_pool,
)


class FakeGateway:
    """记录调用并按脚本返回/抛错的假网关客户端。"""

    def __init__(self):
        """初始化各操作的调用记录与故障开关。"""
        self.starts = []
        self.stops = []
        self.renewals = []
        self.stop_notices = []
        self.fail_renew = False
        self.fail_stop_notice = False
        self.forced_with_unsaved_risk = False
        self.stop_notice_result = True
        self.start_error = None

    def start(self, payload):
        """记录启动载荷；预设 start_error 时抛出该异常。"""
        self.starts.append(payload)
        if self.start_error is not None:
            raise self.start_error
        return {"status": "running"}

    def stop(self, payload):
        """记录停止载荷并返回停止结果（含强制停止标记）。"""
        self.stops.append(payload)
        return {
            "status": "stopped",
            "forced_with_unsaved_risk": self.forced_with_unsaved_risk,
        }

    def renew(self, payload):
        """记录续期载荷；fail_renew 开启时抛出 RuntimeError。"""
        self.renewals.append(payload)
        if self.fail_renew:
            raise RuntimeError("renew failed")
        return {"status": "renewed"}

    def stop_notice(self, payload):
        """记录停机预告载荷；fail_stop_notice 开启时抛出 RuntimeError。"""
        self.stop_notices.append(payload)
        if self.fail_stop_notice:
            raise RuntimeError("stop notice gateway failed")
        return {
            "status": "notified",
            "notified": self.stop_notice_result,
            "resource_id": payload["command"]["resource_id"],
            "lease_id": payload["command"]["lease_id"],
            "fencing_epoch": payload["command"]["fencing_epoch"],
            "placement_version": payload["command"]["placement_version"],
        }


def _runtime_inventory():
    """创建带成员关系的池与合格主机，返回二者组合。"""
    from src.apps.core.runtime_control.models import RuntimePoolHostMembership

    pool = _create_pool()
    host = _create_inventory_host(labels={"resource": "enabled"})
    RuntimePoolHostMembership.objects.create(pool=pool, host=host)
    return pool, host


@pytest.mark.django_db(transaction=True)
def test_control_plane_start_is_idempotent_and_returns_no_physical_host_details():
    """验证启动幂等、返回绑定不含物理主机细节且主机计数随启动增加。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    request_id = str(uuid.uuid4())
    spec = runtime_spec_payload(secret_files=[])

    first = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key="control-start-idempotent-0001",
        spec_value=spec,
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    repeated = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key="control-start-idempotent-0001",
        spec_value=spec,
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )

    assert first == repeated
    assert first.state == "active"
    assert len(gateway.starts) == 1
    assert set(first.to_dict()) == {
        "resource_id",
        "placement_id",
        "lease_id",
        "fencing_epoch",
        "placement_version",
        "state",
        "expires_at",
    }
    assert "host" not in repr(first.to_dict())
    route = gateway.starts[0]["route"]
    assert route["host_id"] == str(host.id)
    assert route["host_instance_id"] == str(host.host_instance_id)
    assert RuntimeLease.objects.get(pk=first.lease_id).runtime_id.startswith(
        "runtime-"
    )
    assert RuntimeLease.objects.get(
        pk=first.lease_id
    ).placement.owner_plugin_id == "consumer-plugin"
    host.refresh_from_db()
    assert host.running_count == 1
    assert host.starting_count == 0


@pytest.mark.django_db(transaction=True)
def test_control_plane_rejects_cross_plugin_runtime_control():
    """验证其他插件以相同幂等键启动/续期/停止他人绑定时被 owner 校验拒绝。"""
    from src.apps.core.runtime_control.control_plane import (
        RuntimeControlError,
        RuntimeControlService,
    )

    pool, _host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    request_id = str(uuid.uuid4())
    binding = service.start(
        owner_plugin_id="owner-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key="control-owner-isolation-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )

    with pytest.raises(RuntimeControlError, match="owner"):
        service.start(
            owner_plugin_id="attacker-plugin",
            pool_id=str(pool.id),
            request_id=request_id,
            idempotency_key="control-owner-isolation-0001",
            spec_value=runtime_spec_payload(secret_files=[]),
            resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
        )
    with pytest.raises(RuntimeControlError, match="owner"):
        service.renew(
            owner_plugin_id="attacker-plugin",
            resource_id=binding.resource_id,
            lease_id=binding.lease_id,
            fencing_epoch=binding.fencing_epoch,
            placement_version=binding.placement_version,
        )
    with pytest.raises(RuntimeControlError, match="owner"):
        service.stop(
            owner_plugin_id="attacker-plugin",
            request_id=str(uuid.uuid4()),
            idempotency_key="control-owner-isolation-stop-0001",
            resource_id=binding.resource_id,
            lease_id=binding.lease_id,
            fencing_epoch=binding.fencing_epoch,
            placement_version=binding.placement_version,
            grace_seconds=30,
            reason="user_requested",
        )

    assert gateway.renewals == []
    assert gateway.stops == []


@pytest.mark.django_db(transaction=True)
def test_control_plane_prepare_reserves_once_and_start_commits_same_lease():
    """验证 prepare 只预留一次容量，start 提交同一租约且计数迁移正确。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    request_id = str(uuid.uuid4())
    secret_ref = "plugin-secret://consumer-plugin/runtime-capability/resource-active"
    spec = runtime_spec_payload(
        secret_files=[
            {
                "secret_ref": secret_ref,
                "mount_path": "/run/secrets/resource-capability",
                "mode": 0o400,
            }
        ]
    )

    prepared = service.prepare(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key="control-prepare-then-start-0001",
        spec_value=spec,
    )
    repeated = service.prepare(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key="control-prepare-then-start-0001",
        spec_value=spec,
    )

    assert prepared == repeated
    assert prepared.state == "acquiring"
    assert gateway.starts == []
    host.refresh_from_db()
    assert host.starting_count == 1
    assert host.running_count == 0

    started = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key="control-prepare-then-start-0001",
        spec_value=spec,
        resolve_secret=lambda ref: b"capability" if ref == secret_ref else b"",
    )

    assert started.lease_id == prepared.lease_id
    assert started.fencing_epoch == prepared.fencing_epoch
    assert started.state == "active"
    assert len(gateway.starts) == 1
    assert RuntimeLease.objects.count() == 1
    host.refresh_from_db()
    assert host.starting_count == 0
    assert host.running_count == 1


@pytest.mark.django_db(transaction=True)
def test_control_plane_prepare_never_changes_fencing_epoch_for_same_start_key():
    """验证同一启动幂等键重放 prepare 时不改变 fencing 纪元。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.control_plane import RuntimeControlService

    pool, _host = _runtime_inventory()
    now = timezone.now()
    clock_value = [now]
    service = RuntimeControlService(
        gateway_client=FakeGateway(),
        clock=lambda: clock_value[0],
    )
    request_id = str(uuid.uuid4())
    key = "control-prepare-expired-replay-0001"

    first = service.prepare(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key=key,
        spec_value=runtime_spec_payload(secret_files=[]),
    )
    clock_value[0] = now + timedelta(seconds=181)
    repeated = service.prepare(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=request_id,
        idempotency_key=key,
        spec_value=runtime_spec_payload(secret_files=[]),
    )

    assert repeated == first
    assert repeated.fencing_epoch == first.fencing_epoch


@pytest.mark.django_db(transaction=True)
def test_control_plane_resolves_secret_only_in_memory_and_stop_releases_capacity():
    """验证密钥仅在内存中一次性解析下发、不落库，停止后释放容量且幂等。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    gateway.forced_with_unsaved_risk = True
    service = RuntimeControlService(gateway_client=gateway)
    secret_ref = "plugin-secret://consumer-plugin/runtime/capability"
    spec = runtime_spec_payload(
        secret_files=[
            {
                "secret_ref": secret_ref,
                "mount_path": "/run/secrets/resource-capability",
                "mode": 0o400,
            }
        ]
    )
    start_request_id = str(uuid.uuid4())
    binding = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=start_request_id,
        idempotency_key="control-start-secret-0001",
        spec_value=spec,
        resolve_secret=lambda ref: b"one-shot-value" if ref == secret_ref else b"",
    )

    assert gateway.starts[0]["secret_values_base64"] == {
        secret_ref: "b25lLXNob3QtdmFsdWU="
    }
    assert {
        item["phase"]
        for item in gateway.starts[0]["observability"]["startup_phases"]
    } == {"placement", "lease"}
    assert gateway.starts[0]["observability"]["cache"] == []
    assert "resource_id" not in repr(gateway.starts[0]["observability"])
    lease = RuntimeLease.objects.get(pk=binding.lease_id)
    assert "one-shot-value" not in repr(lease.__dict__)

    stopped = service.stop(
        owner_plugin_id="consumer-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-secret-0001",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        grace_seconds=30,
        reason="user_requested",
    )

    assert stopped.state == "stopped"
    assert stopped.forced_with_unsaved_risk is True
    assert gateway.stops[0]["route"]["reason"] == "lease_revoked"
    repeated = service.stop(
        owner_plugin_id="consumer-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-secret-0001",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        grace_seconds=30,
        reason="user_requested",
    )
    assert repeated.forced_with_unsaved_risk is True
    assert len(gateway.stops) == 1
    lease.refresh_from_db()
    assert lease.state == "released"
    assert lease.forced_with_unsaved_risk is True
    host.refresh_from_db()
    assert host.running_count == 0
    assert host.allocated_cpu_millicores == 0


@pytest.mark.django_db(transaction=True)
def test_secret_resolution_failure_releases_starting_capacity_without_gateway_call():
    """验证密钥解析失败时不调用网关并释放已预留的启动容量。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    spec = runtime_spec_payload(
        secret_files=[
            {
                "secret_ref": "plugin-secret://consumer-plugin/runtime/missing",
                "mount_path": "/run/secrets/resource-capability",
                "mode": 0o400,
            }
        ]
    )

    with pytest.raises(KeyError, match="missing"):
        service.start(
            owner_plugin_id="consumer-plugin",
            pool_id=str(pool.id),
            request_id=str(uuid.uuid4()),
            idempotency_key="control-start-missing-0001",
            spec_value=spec,
            resolve_secret=lambda ref: (_ for _ in ()).throw(KeyError("missing")),
        )

    assert gateway.starts == []
    lease = RuntimeLease.objects.get(
        idempotency_key="control-start-missing-0001"
    )
    assert lease.state == "released"
    host.refresh_from_db()
    assert host.starting_count == 0
    assert host.allocated_memory_bytes == 0


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    ("status", "code", "expected_state", "expected_reason"),
    (
        (503, "runtime_start_failed_absent", "acquiring", ""),
        (400, "invalid_control_request", "acquiring", ""),
        (503, "runtime_start_failed_ambiguous", "acquiring", ""),
    ),
)
def test_dispatched_gateway_failure_keeps_capacity_until_expiry_absence_confirmation(
    status,
    code,
    expected_state,
    expected_reason,
):
    """验证已派发的网关启动失败按错误码决定保留或释放容量，直至缺席确认。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.gateway_client import GatewayControlError
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    gateway.start_error = GatewayControlError(
        f"Runtime Gateway returned status {status} ({code})",
        status=status,
        code=code,
    )
    service = RuntimeControlService(gateway_client=gateway)

    with pytest.raises(GatewayControlError, match=code):
        service.start(
            owner_plugin_id="consumer-plugin",
            pool_id=str(pool.id),
            request_id=str(uuid.uuid4()),
            idempotency_key=f"control-start-{code}-0001",
            spec_value=runtime_spec_payload(secret_files=[]),
            resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
        )

    lease = RuntimeLease.objects.get(
        idempotency_key=f"control-start-{code}-0001"
    )
    assert lease.state == expected_state
    assert lease.release_reason == expected_reason
    host.refresh_from_db()
    if expected_state == "released":
        assert host.starting_count == 0
        assert host.allocated_memory_bytes == 0
    else:
        assert host.starting_count == 1
        assert host.allocated_memory_bytes > 0


@pytest.mark.django_db(transaction=True)
def test_control_plane_renew_advances_active_lease_and_sends_only_logical_binding():
    """验证续期推进活跃租约期限，且下发给网关的仅是逻辑绑定信息。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, _host = _runtime_inventory()
    now = timezone.now()
    clock_value = [now]
    gateway = FakeGateway()
    service = RuntimeControlService(
        gateway_client=gateway,
        clock=lambda: clock_value[0],
    )
    binding = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="control-renew-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    before = RuntimeLease.objects.get(pk=binding.lease_id)
    previous_expiry = before.expires_at
    clock_value[0] = now + timedelta(seconds=60)

    renewed = service.renew(
        owner_plugin_id="consumer-plugin",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
    )

    assert renewed.state == "active"
    assert renewed.expires_at != binding.expires_at
    payload = gateway.renewals[0]
    assert payload == {
        "resource_id": binding.resource_id,
        "lease_id": binding.lease_id,
        "fencing_epoch": binding.fencing_epoch,
        "placement_version": binding.placement_version,
        "previous_expires_at": int(previous_expiry.timestamp()),
        "expires_at": int((now + timedelta(seconds=240)).timestamp()),
    }
    assert "host" not in repr(payload)


@pytest.mark.django_db(transaction=True)
def test_control_plane_renew_rejects_stale_binding_before_gateway_call():
    """验证过期绑定（纪元不匹配）的续期在调用网关前即被拒绝。"""
    from src.apps.core.runtime_control.control_plane import (
        RuntimeControlError,
        RuntimeControlService,
    )

    pool, _host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    binding = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="control-renew-stale-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )

    with pytest.raises(RuntimeControlError, match="stale"):
        service.renew(
            owner_plugin_id="consumer-plugin",
            resource_id=binding.resource_id,
            lease_id=binding.lease_id,
            fencing_epoch=binding.fencing_epoch + 1,
            placement_version=binding.placement_version,
        )

    assert gateway.renewals == []


@pytest.mark.django_db(transaction=True)
def test_control_plane_renew_retry_advances_after_uncertain_gateway_failure():
    """验证续期在网关结果不确定失败后重试，数据库期限不被提前推进。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, _host = _runtime_inventory()
    now = timezone.now()
    clock_value = [now]
    gateway = FakeGateway()
    service = RuntimeControlService(
        gateway_client=gateway,
        clock=lambda: clock_value[0],
    )
    binding = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="control-renew-retry-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    clock_value[0] = now + timedelta(seconds=60)
    gateway.fail_renew = True
    before_failure = RuntimeLease.objects.get(pk=binding.lease_id)

    with pytest.raises(RuntimeError, match="renew failed"):
        service.renew(
            owner_plugin_id="consumer-plugin",
            resource_id=binding.resource_id,
            lease_id=binding.lease_id,
            fencing_epoch=binding.fencing_epoch,
            placement_version=binding.placement_version,
        )

    after_failure = RuntimeLease.objects.get(pk=binding.lease_id)
    assert after_failure.renewed_at == before_failure.renewed_at
    assert after_failure.expires_at == before_failure.expires_at

    gateway.fail_renew = False
    renewed = service.renew(
        owner_plugin_id="consumer-plugin",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
    )
    assert renewed.state == "active"
    assert gateway.renewals[1] == gateway.renewals[0]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize('elapsed_microseconds', (0, 1, 100_000, 999_999, 1_000_000))
def test_control_plane_renew_retry_within_one_second_advances_wire_expiry(elapsed_microseconds: int) -> None:
    """本地完成写入重试时，秒级协议期限仍须严格前进。"""
    from django.utils import timezone
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, _host = _runtime_inventory()
    now = timezone.now().replace(microsecond=0)
    clock_value = [now]
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway, clock=lambda: clock_value[0])
    binding = service.start(
        owner_plugin_id='consumer-plugin', pool_id=str(pool.id), request_id=str(uuid.uuid4()),
        idempotency_key='control-renew-subsecond-0001',
        spec_value=runtime_spec_payload(secret_files=[]), resolve_secret=lambda ref: pytest.fail('unexpected secret'),
    )
    request = {
        'owner_plugin_id': 'consumer-plugin', 'resource_id': binding.resource_id,
        'lease_id': binding.lease_id, 'fencing_epoch': binding.fencing_epoch,
        'placement_version': binding.placement_version,
    }
    clock_value[0] = now + timedelta(seconds=60)
    first = service.renew(**request)
    first_row = RuntimeLease.objects.get(pk=binding.lease_id)
    clock_value[0] += timedelta(microseconds=elapsed_microseconds)
    second = service.renew(**request)
    second_row = RuntimeLease.objects.get(pk=binding.lease_id)
    assert second.expires_at != first.expires_at
    assert gateway.renewals[1]['previous_expires_at'] == gateway.renewals[0]['expires_at']
    assert gateway.renewals[1]['expires_at'] > gateway.renewals[0]['expires_at']
    assert int(second_row.expires_at.timestamp()) == gateway.renewals[1]['expires_at']
    assert second_row.renewed_at >= first_row.renewed_at + timedelta(seconds=1)
    assert second_row.state == 'active'


@pytest.mark.django_db(transaction=True)
def test_control_plane_notify_stop_imminent_routes_command_to_gateway():
    """活跃 lease 将 stop_notice 转发到 Gateway 并原样返回 notified 结果。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    binding = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-notice-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )

    assert service.notify_stop_imminent(
        owner_plugin_id="consumer-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-notice-0001",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        reason="idle_timeout",
        countdown_seconds=120,
    ) is True
    assert len(gateway.stop_notices) == 1
    payload = gateway.stop_notices[0]
    assert payload["host_id"] == str(host.id)
    assert payload["host_instance_id"] == str(host.host_instance_id)
    command = payload["command"]
    assert command["countdown_seconds"] == 120
    assert command["cancellable"] is True
    assert command["reason"] == "idle_timeout"

    gateway.stop_notice_result = False
    assert service.notify_stop_imminent(
        owner_plugin_id="consumer-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-notice-0002",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        reason="max_runtime",
        countdown_seconds=120,
    ) is False
    assert command["cancellable"] is True
    assert payload["command"]["cancellable"] is True

    gateway.fail_stop_notice = True
    assert service.notify_stop_imminent(
        owner_plugin_id="consumer-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-notice-0003",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        reason="max_runtime",
        countdown_seconds=120,
    ) is False


@pytest.mark.django_db(transaction=True)
def test_control_plane_notify_stop_imminent_rejects_owner_mismatch_and_stale_binding():
    """owner 不匹配抛错；stale fencing/非活跃 lease 返回 False 不外抛。"""
    from src.apps.core.runtime_control.control_plane import (
        RuntimeControlError,
        RuntimeControlService,
    )

    pool, _host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    binding = service.start(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-notice-owner-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]),
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )

    with pytest.raises(RuntimeControlError, match="owner"):
        service.notify_stop_imminent(
            owner_plugin_id="attacker-plugin",
            request_id=str(uuid.uuid4()),
            idempotency_key="control-stop-notice-attacker-0001",
            resource_id=binding.resource_id,
            lease_id=binding.lease_id,
            fencing_epoch=binding.fencing_epoch,
            placement_version=binding.placement_version,
            reason="idle_timeout",
            countdown_seconds=120,
        )
    assert gateway.stop_notices == []

    with pytest.raises(RuntimeControlError, match="stale"):
        service.notify_stop_imminent(
            owner_plugin_id="consumer-plugin",
            request_id=str(uuid.uuid4()),
            idempotency_key="control-stop-notice-stale-0001",
            resource_id=binding.resource_id,
            lease_id=binding.lease_id,
            fencing_epoch=binding.fencing_epoch + 1,
            placement_version=binding.placement_version,
            reason="idle_timeout",
            countdown_seconds=120,
        )
    assert gateway.stop_notices == []

    service.stop(
        owner_plugin_id="consumer-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-notice-stop-0001",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        grace_seconds=30,
        reason="user_requested",
    )
    assert service.notify_stop_imminent(
        owner_plugin_id="consumer-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="control-stop-notice-inactive-0001",
        resource_id=binding.resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        reason="idle_timeout",
        countdown_seconds=120,
    ) is False
    assert gateway.stop_notices == []


@pytest.mark.django_db(transaction=True)
def test_save_blocked_stop_restores_only_live_lease_and_allows_renew_and_retry():
    """验证保存受阻的停止仅恢复活跃租约状态，且允许续期与再次停止。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.gateway_client import GatewayControlError
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    binding = service.start(owner_plugin_id="consumer-plugin", pool_id=str(pool.id),
        request_id=str(uuid.uuid4()), idempotency_key="control-save-blocked-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]), resolve_secret=lambda _: b"")
    before = RuntimeLease.objects.get(pk=binding.lease_id)
    def refuse(payload):
        """模拟网关以保存受阻错误拒绝停止。"""
        assert RuntimeLease.objects.get(pk=binding.lease_id).state == "revoking"
        raise GatewayControlError("blocked", status=409, code="runtime_stop_save_blocked")
    original_stop = gateway.stop
    gateway.stop = refuse
    fields = dict(owner_plugin_id="consumer-plugin", resource_id=binding.resource_id,
        lease_id=binding.lease_id, fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version, grace_seconds=30, reason="user_requested")
    blocked = service.stop(request_id=str(uuid.uuid4()), idempotency_key="control-save-blocked-stop-0001", **fields)
    assert blocked.state == "running"
    assert blocked.to_dict()["error_code"] == "runtime_stop_save_blocked"
    assert blocked.forced_with_unsaved_risk is False
    restored = RuntimeLease.objects.get(pk=binding.lease_id)
    assert restored.state == "active" and restored.release_reason == ""
    assert restored.expires_at == before.expires_at and restored.runtime_id == before.runtime_id
    assert restored.capacity_running and restored.allocated_cpu_millicores == before.allocated_cpu_millicores
    host.refresh_from_db()
    assert host.running_count == 1
    renewed = service.renew(**{k: fields[k] for k in (
        "owner_plugin_id", "resource_id", "lease_id", "fencing_epoch", "placement_version")})
    assert renewed.state == "active"
    gateway.stop = original_stop
    result = service.stop(request_id=str(uuid.uuid4()), idempotency_key="control-save-blocked-stop-0002", **fields)
    assert result.state == "stopped" and "error_code" not in result.to_dict()
    assert RuntimeLease.objects.get(pk=binding.lease_id).state == "released"
    host.refresh_from_db()
    assert host.running_count == 0


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("gateway_status,gateway_code,reason", [
    (503, "runtime_stop_failed", "user_requested"),
    (409, "different_error", "user_requested"),
    (409, "runtime_stop_save_blocked", "security_update"),
])
def test_stop_only_exact_voluntary_save_block_reactivates_lease(gateway_status, gateway_code, reason):
    """验证只有精确的自愿保存受阻错误才回活租约，其他停止失败保持 revoking。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.gateway_client import GatewayControlError
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway = FakeGateway()
    service = RuntimeControlService(gateway_client=gateway)
    binding = service.start(owner_plugin_id="consumer-plugin", pool_id=str(pool.id),
        request_id=str(uuid.uuid4()), idempotency_key="control-save-other-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]), resolve_secret=lambda _: b"")
    def refuse(_payload):
        """按参数化状态码与错误码抛出网关停止失败。"""
        raise GatewayControlError("failure", status=gateway_status, code=gateway_code)
    gateway.stop = refuse
    with pytest.raises(GatewayControlError):
        service.stop(owner_plugin_id="consumer-plugin", resource_id=binding.resource_id,
            lease_id=binding.lease_id, fencing_epoch=binding.fencing_epoch,
            placement_version=binding.placement_version, grace_seconds=30, reason=reason,
            request_id=str(uuid.uuid4()), idempotency_key="control-save-other-stop-0001")
    assert RuntimeLease.objects.get(pk=binding.lease_id).state == "revoking"


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("change", ["expired", "released"])
def test_save_blocked_reply_does_not_resurrect_expired_or_released_lease(change):
    """验证保存受阻回复不会复活已过期或已释放的租约。"""
    from django.utils import timezone
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.gateway_client import GatewayControlError
    from src.apps.core.runtime_control.services import LeaseStateConflict
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, _host = _runtime_inventory()
    gateway = FakeGateway()
    current_time = [timezone.now()]
    service = RuntimeControlService(gateway_client=gateway, clock=lambda: current_time[0])
    binding = service.start(owner_plugin_id="consumer-plugin", pool_id=str(pool.id),
        request_id=str(uuid.uuid4()), idempotency_key="control-save-stale-start-0001",
        spec_value=runtime_spec_payload(secret_files=[]), resolve_secret=lambda _: b"")
    def refuse(_payload):
        """先将租约置为过期或已释放，再抛出保存受阻错误。"""
        if change == "expired":
            current_time[0] = RuntimeLease.objects.get(pk=binding.lease_id).expires_at + timedelta(seconds=1)
        else:
            service._leases.release(lease_id=binding.lease_id, fencing_epoch=binding.fencing_epoch,
                placement_version=binding.placement_version, reason="lease_lost")
        raise GatewayControlError("blocked", status=409, code="runtime_stop_save_blocked")
    gateway.stop = refuse
    with pytest.raises(LeaseStateConflict):
        service.stop(owner_plugin_id="consumer-plugin", resource_id=binding.resource_id,
            lease_id=binding.lease_id, fencing_epoch=binding.fencing_epoch,
            placement_version=binding.placement_version, grace_seconds=30, reason="user_requested",
            request_id=str(uuid.uuid4()), idempotency_key="control-save-stale-stop-0001")
    assert RuntimeLease.objects.get(pk=binding.lease_id).state != "active"
