from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.core.capabilities import build_runtime_capability_set


def _gateway(permissions=()):
    permission_set = set(permissions)
    context = SimpleNamespace(
        permissions=permission_set,
        capability_set=build_runtime_capability_set("sample-plugin", {}, tuple(permission_set)),
        workers=SimpleNamespace(),
        has_permission=lambda permission: permission in permission_set,
    )
    return PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-plugin", context=context, plugin_dir="."),
        {},
    )


@pytest.mark.django_db(transaction=True)
def test_expiry_is_not_confirmed_runtime_absence(monkeypatch):
    from datetime import timedelta
    import uuid
    from django.utils import timezone
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.tests.test_runtime_control_plane import FakeGateway, _runtime_inventory
    from src.apps.core.runtime_control.tests.support import runtime_spec_payload

    pool, _ = _runtime_inventory()
    service = RuntimeControlService(gateway_client=FakeGateway())
    request_id = str(uuid.uuid4())
    spec = runtime_spec_payload(secret_files=[])
    prepared = service.prepare(owner_plugin_id='sample-plugin', pool_id=str(pool.id), request_id=request_id,
        idempotency_key=f'absence:{request_id}', spec_value=spec)
    from src.plugin_sdk.time import parse_datetime_value

    after_expiry = parse_datetime_value(prepared.expires_at) + timedelta(seconds=1)
    monkeypatch.setattr(timezone, 'now', lambda: after_expiry)
    gateway = _gateway({'runtime.lease.read'})
    assert gateway.call('runtime.lease.resolve', spec['resource_id'])['active'] is False
    assert gateway.call('runtime.lease.absence', spec['resource_id']) == {'resource_id': spec['resource_id'], 'absent': False}
    service.cancel_start(owner_plugin_id='sample-plugin', resource_id=spec['resource_id'], request_id=request_id,
        idempotency_key=f'absence:{request_id}')
    assert gateway.call('runtime.lease.absence', spec['resource_id']) == {'resource_id': spec['resource_id'], 'absent': True}


def test_runtime_absence_requires_explicit_lease_permission():
    import uuid

    with pytest.raises(PermissionError):
        _gateway({'runtime.read'}).call('runtime.lease.absence', str(uuid.uuid4()))


@pytest.mark.django_db
def test_runtime_pool_catalog_is_enabled_and_sanitized():
    from src.apps.core.runtime_control.models import RuntimePool

    visible = RuntimePool.objects.create(
        name="visible-runtime-pool",
        enabled=True,
        priority=10,
        target_kind="panel_local",
        architectures=["x86_64"],
        security_mode="hostile_multi_tenant",
        storage_mode="shared",
        health="healthy",
        draining=False,
    )
    RuntimePool.objects.create(
        name="disabled-runtime-pool",
        enabled=False,
        priority=20,
        target_kind="panel_local",
        architectures=["x86_64"],
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
        health="healthy",
    )

    result = _gateway({"runtime.read"}).call(
        "runtime.pools.list",
        {"user_id": 101, "username": "member", "is_superuser": False},
    )
    assert result == (
        {
            "id": str(visible.id),
            "name": "visible-runtime-pool",
            "target_kind": "panel_local",
            "storage_mode": "shared",
            "architectures": ["x86_64"],
            "health": "healthy",
            "draining": False,
            "available": False,
        },
    )
    serialized = repr(result)
    assert "node_group" not in serialized
    assert "fixed_node" not in serialized
    assert "host_id" not in serialized
    assert "fencing_epoch" not in serialized
    assert "proxy_endpoint" not in serialized


def test_runtime_pool_catalog_requires_explicit_permission():
    with pytest.raises(PermissionError, match="runtime.read"):
        _gateway().call(
            "runtime.pools.list",
            {"user_id": 101, "username": "member", "is_superuser": False},
        )


def test_public_sdk_context_routes_resource_pool_catalog_without_private_gateway_api():
    from src.plugin_sdk.context import PluginContext

    calls = []

    class Gateway:
        # PluginContext 直接读取 gateway.plugin_dir；替身须与真实网关契约一致。
        plugin_dir = "/tmp/plugin-under-test"
        permissions = {"runtime.read"}

        def has_permission(self, permission):
            return permission in self.permissions

        def call(self, operation, *args):
            calls.append((operation, args))
            return ()

    actor = {"user_id": 101, "username": "member", "is_superuser": False}
    context = PluginContext("sample-plugin", Gateway())

    assert context.call_capability("runtime.pools.list", actor) == ()
    assert calls == [("runtime.pools.list", (actor,))]


@pytest.mark.django_db(transaction=True)
def test_runtime_lease_summary_exposes_epoch_without_physical_placement():
    import uuid
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.core.runtime_control.models import (
        RuntimePlacement,
        RuntimeHost,
        RuntimeLease,
        RuntimePool,
    )

    resource_id = str(uuid.uuid4())
    now = timezone.now()
    pool = RuntimePool.objects.create(
        name="lease-summary-pool",
        target_kind="dedicated_hosts",
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
        architectures=["x86_64"],
        allowed_image_digests=["sha256:" + "a" * 64],
    )
    host = RuntimeHost.objects.create(
        display_name="lease-summary-host",
        host_kind="dedicated",
        host_instance_id=uuid.uuid4(),
        status="ready",
        architecture="x86_64",
        control_endpoint_ref=f"runtime-control://{uuid.uuid4()}",
    )
    placement = RuntimePlacement.objects.create(
        resource_id=resource_id,
        owner_plugin_id="sample-plugin",
        pool=pool,
        host=host,
        target_kind="dedicated_hosts",
        host_instance_id=host.host_instance_id,
        architecture="x86_64",
        storage_mode="node_local",
        storage_location_ref=f"resource-volume://{resource_id}",
        image_digest="sha256:" + "a" * 64,
        security_profile_version=1,
        proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{resource_id}",
        version=3,
        is_current=True,
    )
    lease = RuntimeLease.objects.create(
        resource_id=resource_id,
        placement=placement,
        placement_version=3,
        host=host,
        holder_gateway_id="gateway-test",
        fencing_epoch=9,
        state="active",
        idempotency_key=f"lease-{uuid.uuid4().hex}",
        spec_sha256="b" * 64,
        issued_at=now,
        renewed_at=now,
        expires_at=now + timedelta(minutes=3),
    )

    result = _gateway({"runtime.lease.read"}).call(
        "runtime.lease.resolve",
        resource_id,
    )

    assert result == {
        "resource_id": resource_id,
        "lease_id": str(lease.id),
        "fencing_epoch": 9,
        "placement_version": 3,
        "active": True,
        "expires_at": lease.expires_at.isoformat(),
    }
    serialized = repr(result)
    assert "host" not in serialized
    assert "node" not in serialized
    assert "endpoint" not in serialized


@pytest.mark.django_db(transaction=True)
def test_runtime_lease_summary_hides_other_plugin_lease():
    import uuid
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.core.runtime_control.models import (
        RuntimePlacement,
        RuntimeHost,
        RuntimeLease,
        RuntimePool,
    )

    resource_id = str(uuid.uuid4())
    now = timezone.now()
    pool = RuntimePool.objects.create(
        name="foreign-lease-summary-pool",
        target_kind="dedicated_hosts",
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
        architectures=["x86_64"],
        allowed_image_digests=["sha256:" + "a" * 64],
    )
    host = RuntimeHost.objects.create(
        display_name="foreign-lease-summary-host",
        host_kind="dedicated",
        host_instance_id=uuid.uuid4(),
        status="ready",
        architecture="x86_64",
        control_endpoint_ref=f"runtime-control://{uuid.uuid4()}",
    )
    placement = RuntimePlacement.objects.create(
        resource_id=resource_id,
        owner_plugin_id="other-plugin",
        pool=pool,
        host=host,
        target_kind="dedicated_hosts",
        host_instance_id=host.host_instance_id,
        architecture="x86_64",
        storage_mode="node_local",
        storage_location_ref=f"resource-volume://{resource_id}",
        image_digest="sha256:" + "a" * 64,
        security_profile_version=1,
        proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{resource_id}",
        version=3,
        is_current=True,
    )
    RuntimeLease.objects.create(
        resource_id=resource_id,
        placement=placement,
        placement_version=3,
        host=host,
        holder_gateway_id="gateway-test",
        fencing_epoch=9,
        state="active",
        idempotency_key=f"lease-{uuid.uuid4().hex}",
        spec_sha256="b" * 64,
        issued_at=now,
        renewed_at=now,
        expires_at=now + timedelta(minutes=3),
    )

    assert _gateway({"runtime.lease.read"}).call(
        "runtime.lease.resolve",
        resource_id,
    ) == {
        "resource_id": resource_id,
        "lease_id": None,
        "fencing_epoch": 0,
        "placement_version": 0,
        "active": False,
        "expires_at": None,
    }


def test_runtime_lease_summary_requires_explicit_permission():
    import uuid

    with pytest.raises(PermissionError, match="runtime.lease.read"):
        _gateway().call("runtime.lease.resolve", str(uuid.uuid4()))
