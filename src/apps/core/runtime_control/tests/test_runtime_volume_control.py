"""运行时卷控制测试：恢复点创建、镜像迁移、恢复回滚与卷删除幂等。"""

from __future__ import annotations

import uuid

import pytest

from .test_runtime_control_plane import (
    FakeGateway,
    _runtime_inventory,
)
from src.apps.core.runtime_control.tests.support import runtime_spec_payload


def _recovery_request(resource_id: str, volume_ref: str) -> dict[str, object]:
    """构造创建恢复点的标准请求字段。"""
    return {
        "schema_version": 1,
        "resource_id": resource_id,
        "volume_ref": volume_ref,
        "source_template_id": str(uuid.uuid4()),
        "target_template_id": str(uuid.uuid4()),
        "source_image_digest": "sha256:" + "a" * 64,
        "source_extension_digest": "sha256:" + "b" * 64,
        "source_config_schema_version": 1,
        "source_volume_schema_version": 1,
        "target_config_schema_version": 2,
        "target_volume_schema_version": 3,
        "idempotency_key": "resource-image-migration:test",
    }


class FakeVolumeGateway:
    """记录卷控制调用的网关替身，覆盖删除、恢复点与迁移操作。"""

    def __init__(self) -> None:
        """初始化五类操作记录列表。"""
        self.recoveries = []
        self.migrations = []
        self.restores = []
        self.deletions = []
        self.volume_deletions = []

    def delete_volume(self, payload):
        """记录卷删除请求并返回删除成功结果。"""
        self.volume_deletions.append(payload)
        command = payload["command"]
        return {
            "status": "volume_deleted",
            "resource_id": command["resource_id"],
            "volume_ref": command["volume_ref"],
            "deleted": True,
        }

    def create_recovery_point(self, payload):
        """记录恢复点创建请求并返回就绪结果。"""
        self.recoveries.append(payload)
        command = payload["command"]
        return {
            "status": "recovery_ready",
            "resource_id": command["resource_id"],
            "recovery_ref": (
                f"resource-recovery://{command['resource_id']}/upgrade-v2"
            ),
            "volume_ref": command["volume_ref"],
            "git_head": "c" * 40,
            "dirty_hash": "sha256:" + "d" * 64,
            "extensions": [],
        }

    def migrate_volume(self, payload):
        """记录卷迁移请求并返回迁移就绪与健康检查结果。"""
        self.migrations.append(payload)
        command = payload["command"]
        return {
            "status": "migration_ready",
            "resource_id": command["resource_id"],
            "recovery_ref": command["recovery_ref"],
            "volume_ref": command["volume_ref"],
            "target_config_schema_version": command[
                "target_config_schema_version"
            ],
            "target_volume_schema_version": command[
                "target_volume_schema_version"
            ],
            "healthcheck_passed": True,
        }

    def restore_recovery_point(self, payload):
        """记录恢复点回滚请求并返回恢复成功结果。"""
        self.restores.append(payload)
        command = payload["command"]
        return {
            "status": "restored",
            "resource_id": command["resource_id"],
            "recovery_ref": command["recovery_ref"],
            "volume_ref": command["volume_ref"],
            "restored": True,
        }

    def delete_recovery_point(self, payload):
        """记录恢复点删除请求并返回删除成功结果。"""
        self.deletions.append(payload)
        command = payload["command"]
        return {
            "status": "recovery_deleted",
            "resource_id": command["resource_id"],
            "recovery_ref": command["recovery_ref"],
            "volume_ref": command["volume_ref"],
            "deleted": True,
        }


@pytest.mark.django_db(transaction=True)
def test_volume_control_resolves_current_placement_hides_host_and_requires_absent_runtime():
    """卷控制解析当前放置、隐藏 host 信息且要求运行时时已停止。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.volume_control import (
        RuntimeVolumeControlError,
        RuntimeVolumeControlService,
    )

    pool, host = _runtime_inventory()
    lifecycle_gateway = FakeGateway()
    lifecycle = RuntimeControlService(gateway_client=lifecycle_gateway)
    resource_id = str(uuid.uuid4())
    original = runtime_spec_payload(secret_files=[])
    spec = runtime_spec_payload(
        resource_id=resource_id,
        secret_files=[],
        volume={
            **original["volume"],
            "volume_ref": f"resource-volume://{resource_id}",
        },
    )
    binding = lifecycle.start(
        owner_plugin_id="owner-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="volume-control-start-0001",
        spec_value=spec,
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    gateway = FakeVolumeGateway()
    service = RuntimeVolumeControlService(gateway_client=gateway)
    recovery = _recovery_request(resource_id, spec["volume"]["volume_ref"])

    with pytest.raises(RuntimeVolumeControlError, match="absent"):
        service.create_recovery_point(
            owner_plugin_id="owner-plugin",
            value=recovery,
        )

    lifecycle.stop(
        owner_plugin_id="owner-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="volume-control-stop-0001",
        resource_id=resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        grace_seconds=0,
        reason="admin_forced",
    )
    result = service.create_recovery_point(
        owner_plugin_id="owner-plugin",
        value=recovery,
    )

    assert result == {
        "resource_id": resource_id,
        "recovery_ref": f"resource-recovery://{resource_id}/upgrade-v2",
        "volume_ref": spec["volume"]["volume_ref"],
        "git_head": "c" * 40,
        "dirty_hash": "sha256:" + "d" * 64,
        "extensions": [],
    }
    assert gateway.recoveries[0]["host_id"] == str(host.id)
    assert gateway.recoveries[0]["host_instance_id"] == str(host.host_instance_id)
    assert gateway.recoveries[0]["placement_version"] == binding.placement_version
    assert "host_id" not in repr(result)

    with pytest.raises(RuntimeVolumeControlError, match="owner"):
        service.create_recovery_point(
            owner_plugin_id="other-plugin",
            value=recovery,
        )
    with pytest.raises(ValueError, match="fields"):
        service.create_recovery_point(
            owner_plugin_id="owner-plugin",
            value={**recovery, "host_id": str(host.id)},
        )


@pytest.mark.django_db(transaction=True)
def test_volume_control_routes_migrate_and_restore_with_strict_recovery_binding():
    """迁移与恢复严格按恢复点绑定路由，删除后各操作只触达一次网关。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.volume_control import (
        RuntimeVolumeControlService,
    )

    pool, _host = _runtime_inventory()
    lifecycle = RuntimeControlService(gateway_client=FakeGateway())
    resource_id = str(uuid.uuid4())
    original = runtime_spec_payload(secret_files=[])
    spec = runtime_spec_payload(
        resource_id=resource_id,
        secret_files=[],
        volume={
            **original["volume"],
            "volume_ref": f"resource-volume://{resource_id}",
        },
    )
    binding = lifecycle.start(
        owner_plugin_id="owner-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="volume-control-start-0002",
        spec_value=spec,
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    lifecycle.stop(
        owner_plugin_id="owner-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="volume-control-stop-0002",
        resource_id=resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        grace_seconds=0,
        reason="admin_forced",
    )
    gateway = FakeVolumeGateway()
    service = RuntimeVolumeControlService(gateway_client=gateway)
    recovery = _recovery_request(resource_id, spec["volume"]["volume_ref"])
    created = service.create_recovery_point(
        owner_plugin_id="owner-plugin",
        value=recovery,
    )
    migrate = {
        "schema_version": 1,
        "resource_id": resource_id,
        "volume_ref": recovery["volume_ref"],
        "recovery_ref": created["recovery_ref"],
        "source_template_id": recovery["source_template_id"],
        "target_template_id": recovery["target_template_id"],
        "source_config_schema_version": 1,
        "source_volume_schema_version": 1,
        "target_config_schema_version": 2,
        "target_volume_schema_version": 3,
        "idempotency_key": recovery["idempotency_key"],
    }
    migrated = service.migrate_volume(
        owner_plugin_id="owner-plugin",
        value=migrate,
    )
    restored = service.restore_recovery_point(
        owner_plugin_id="owner-plugin",
        value={
            "schema_version": 1,
            "resource_id": resource_id,
            "volume_ref": recovery["volume_ref"],
            "recovery_ref": created["recovery_ref"],
            "source_template_id": recovery["source_template_id"],
            "target_template_id": recovery["target_template_id"],
            "idempotency_key": recovery["idempotency_key"],
            "reason": "migration_failed",
        },
    )
    deleted = service.delete_recovery_point(
        owner_plugin_id="owner-plugin",
        value={
            "schema_version": 1,
            "resource_id": resource_id,
            "volume_ref": recovery["volume_ref"],
            "recovery_ref": created["recovery_ref"],
            "source_template_id": recovery["source_template_id"],
            "target_template_id": recovery["target_template_id"],
            "idempotency_key": recovery["idempotency_key"],
        },
    )

    assert migrated["healthcheck_passed"] is True
    assert restored["restored"] is True
    assert deleted["deleted"] is True
    assert len(gateway.migrations) == 1
    assert len(gateway.restores) == 1
    assert len(gateway.deletions) == 1


def _volume_delete_request(resource_id: str, volume_ref: str) -> dict[str, object]:
    """构造卷删除请求字段。"""
    return {
        "schema_version": 1,
        "resource_id": resource_id,
        "volume_ref": volume_ref,
        "idempotency_key": "resource-volume-delete:test",
    }


@pytest.mark.django_db(transaction=True)
def test_volume_control_delete_is_idempotent_when_resource_never_placed():
    """删除一个从未获得 runtime（无 current Placement）的资源应幂等成功。

    覆盖创建阶段失败、从未分配 runtime 的工作区执行删除的恢复路径：
    受管持久卷从未创建，无删除目标，直接返回成功而不触达网关。
    """
    from src.apps.core.runtime_control.volume_control import (
        RuntimeVolumeControlService,
    )

    _runtime_inventory()
    gateway = FakeVolumeGateway()
    service = RuntimeVolumeControlService(gateway_client=gateway)
    resource_id = str(uuid.uuid4())
    volume_ref = f"resource-volume://{resource_id}"

    result = service.delete_volume(
        owner_plugin_id="owner-plugin",
        value=_volume_delete_request(resource_id, volume_ref),
    )

    assert result == {
        "resource_id": resource_id,
        "volume_ref": volume_ref,
        "deleted": True,
    }
    # 幂等 no-op：不触达网关、不做真实 purge
    assert gateway.volume_deletions == []


@pytest.mark.django_db(transaction=True)
def test_volume_control_delete_normal_path_purges_via_gateway():
    """有 current Placement 时删除应经网关真实 purge 并返回 deleted。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.volume_control import (
        RuntimeVolumeControlService,
    )

    pool, _host = _runtime_inventory()
    lifecycle = RuntimeControlService(gateway_client=FakeGateway())
    resource_id = str(uuid.uuid4())
    original = runtime_spec_payload(secret_files=[])
    spec = runtime_spec_payload(
        resource_id=resource_id,
        secret_files=[],
        volume={
            **original["volume"],
            "volume_ref": f"resource-volume://{resource_id}",
        },
    )
    binding = lifecycle.start(
        owner_plugin_id="owner-plugin",
        pool_id=str(pool.id),
        request_id=str(uuid.uuid4()),
        idempotency_key="volume-control-start-0003",
        spec_value=spec,
        resolve_secret=lambda ref: pytest.fail(f"unexpected secret {ref}"),
    )
    lifecycle.stop(
        owner_plugin_id="owner-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="volume-control-stop-0003",
        resource_id=resource_id,
        lease_id=binding.lease_id,
        fencing_epoch=binding.fencing_epoch,
        placement_version=binding.placement_version,
        grace_seconds=0,
        reason="admin_forced",
    )
    gateway = FakeVolumeGateway()
    service = RuntimeVolumeControlService(gateway_client=gateway)
    volume_ref = spec["volume"]["volume_ref"]

    result = service.delete_volume(
        owner_plugin_id="owner-plugin",
        value=_volume_delete_request(resource_id, volume_ref),
    )

    assert result == {
        "resource_id": resource_id,
        "volume_ref": volume_ref,
        "deleted": True,
    }
    assert len(gateway.volume_deletions) == 1
    assert gateway.volume_deletions[0]["placement_version"] == binding.placement_version

    from src.apps.core.runtime_control.models import RuntimePlacement
    from src.apps.core.runtime_control.volume_control import RuntimeVolumeControlError
    from django.utils import timezone

    RuntimePlacement.objects.filter(resource_id=resource_id).update(
        is_current=False, released_at=timezone.now(),
    )
    with pytest.raises(RuntimeVolumeControlError, match="current Placement"):
        service.delete_volume(
            owner_plugin_id="owner-plugin",
            value=_volume_delete_request(resource_id, volume_ref),
        )
    assert len(gateway.volume_deletions) == 1


@pytest.mark.django_db(transaction=True)
def test_volume_control_recovery_delete_still_requires_placement():
    """幂等放宽仅限 delete：recovery.delete 无 Placement 仍须报错。"""
    from src.apps.core.runtime_control.volume_control import (
        RuntimeVolumeControlError,
        RuntimeVolumeControlService,
    )

    _runtime_inventory()
    gateway = FakeVolumeGateway()
    service = RuntimeVolumeControlService(gateway_client=gateway)
    resource_id = str(uuid.uuid4())
    volume_ref = f"resource-volume://{resource_id}"

    with pytest.raises(RuntimeVolumeControlError, match="Placement is unavailable"):
        service.delete_recovery_point(
            owner_plugin_id="owner-plugin",
            value={
                "schema_version": 1,
                "resource_id": resource_id,
                "volume_ref": volume_ref,
                "recovery_ref": f"resource-recovery://{resource_id}/upgrade-v2",
                "source_template_id": str(uuid.uuid4()),
                "target_template_id": str(uuid.uuid4()),
                "idempotency_key": "resource-volume-recovery-delete:test",
            },
        )
    assert gateway.deletions == []
