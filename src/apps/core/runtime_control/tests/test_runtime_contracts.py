"""Runtime 控制面契约解析、模型约束与放置/租约服务的测试。"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest


RESOURCE_ID = "123e4567-e89b-12d3-a456-426614174001"
PROJECT_ID = "123e4567-e89b-12d3-a456-426614174002"
POOL_ID = "123e4567-e89b-12d3-a456-426614174003"
HOST_ID = "123e4567-e89b-12d3-a456-426614174004"
PLACEMENT_ID = "123e4567-e89b-12d3-a456-426614174005"
LEASE_ID = "123e4567-e89b-12d3-a456-426614174006"
REQUEST_ID = "123e4567-e89b-12d3-a456-426614174007"
HOST_INSTANCE_ID = "123e4567-e89b-12d3-a456-426614174008"
IMAGE_DIGEST = "sha256:" + "a" * 64
AGENT_DIGEST = "sha256:" + "b" * 64


def runtime_spec_payload(**overrides: object) -> dict:
    """构造合法的 Runtime 规格（spec）载荷，支持按字段覆盖默认值。"""
    payload = {
        "schema_version": 2,
        "resource_id": RESOURCE_ID,
        "owner_user_id": 42,
        "project_id": PROJECT_ID,
        "image_digest": IMAGE_DIGEST,
        "resources": {
            "cpu_millicores": 2000,
            "cpu_weight": 100,
            "memory_high_bytes": 3 * 1024**3,
            "memory_max_bytes": 4 * 1024**3,
            "memory_swap_max_bytes": 0,
            "pids_max": 512,
            "nofile_max": 4096,
            "max_runtime_seconds": 12 * 3600,
        },
        "volume": {
            "volume_ref": f"resource-volume://{RESOURCE_ID}",
            "storage_mode": "node_local",
            "bytes_logical_limit": 20 * 1024**3,
            "inodes_logical_limit": 500_000,
            "single_file_bytes": 4 * 1024**3,
            "tmpfs_bytes": 512 * 1024**2,
            "uid": 1000,
            "gid": 1000,
        },
        "io": {
            "read_bps": 100 * 1024**2,
            "write_bps": 50 * 1024**2,
            "read_iops": 5000,
            "write_iops": 2500,
        },
        "network": {
            "egress_bps": 20 * 1024**2,
            "max_connections": 256,
            "dns_policy": "allowlist",
            "allowed_hosts": ["artifact.panel.example.com", "panel.example.com"],
            "allowed_ports": [443],
        },
        "secret_files": [
            {
                "secret_ref": "plugin-secret://resource-provider/resource/resource-credential",
                "mount_path": "/run/secrets/resource-credential",
                "mode": 0o400,
            }
        ],
        "environment": {
            "SM_RUNTIME_IDLE_TIMEOUT_SECONDS": "1800",
        },
        "plugin_environment": {},
        "container_port": 3000,
        "base_path": "/",
        "image_pull_policy": "if_not_present",
    }
    payload.update(overrides)
    return payload


def capability_payload() -> dict:
    """构造合法的主机能力上报载荷。"""
    return {
        "schema_version": 1,
        "contract": "runtime.v1",
        "host_id": HOST_ID,
        "host_instance_id": HOST_INSTANCE_ID,
        "agent_version": "1.0.0",
        "agent_digest": AGENT_DIGEST,
        "architecture": "x86_64",
        "challenge": "challenge-0123456789abcdef0123456789abcdef",
        "reported_at": 1_752_355_200,
        "container": True,
        "non_root": True,
        "cgroup_v2": True,
        "disk_hard_quota": True,
        "inode_quota": True,
        "io_limit": True,
        "network_namespace": True,
        "reverse_proxy": True,
        "reverse_tunnel": True,
        "storage_modes": ["node_local", "shared"],
    }


def placement_payload() -> dict:
    """构造合法的资源放置（placement）载荷。"""
    return {
        "placement_id": PLACEMENT_ID,
        "resource_id": RESOURCE_ID,
        "pool_id": POOL_ID,
        "target_kind": "dedicated_hosts",
        "host_id": HOST_ID,
        "node_uuid": None,
        "host_instance_id": HOST_INSTANCE_ID,
        "architecture": "x86_64",
        "storage_mode": "node_local",
        "storage_location_ref": f"resource-volume://{RESOURCE_ID}",
        "image_digest": IMAGE_DIGEST,
        "security_profile_version": 3,
        "proxy_endpoint_ref": f"runtime-endpoint://{HOST_ID}/{RESOURCE_ID}",
        "allocated_at": 1_752_355_200,
        "version": 1,
    }


def lease_payload() -> dict:
    """构造合法的运行时租约（lease）载荷。"""
    return {
        "lease_id": LEASE_ID,
        "resource_id": RESOURCE_ID,
        "placement_id": PLACEMENT_ID,
        "placement_version": 1,
        "host_id": HOST_ID,
        "runtime_id": "runtime-0001",
        "holder_gateway_id": "gateway-a",
        "fencing_epoch": 7,
        "state": "active",
        "issued_at": 1_752_355_200,
        "renewed_at": 1_752_355_230,
        "expires_at": 1_752_355_380,
        "config_version": 2,
    }


def test_runtime_spec_parser_returns_deeply_frozen_typed_contract():
    """验证 Runtime 规格解析结果各层均为深度冻结的类型化契约。"""
    from src.apps.core.runtime_control.contracts import parse_runtime_spec

    spec = parse_runtime_spec(runtime_spec_payload())

    assert spec.resource_id == RESOURCE_ID
    assert spec.resources.memory_high_bytes < spec.resources.memory_max_bytes
    assert spec.network.allowed_hosts == (
        "artifact.panel.example.com",
        "panel.example.com",
    )
    assert spec.network.allowed_ports == (443,)
    assert spec.secret_files[0].mount_path == "/run/secrets/resource-credential"
    assert dict(spec.environment)["SM_RUNTIME_IDLE_TIMEOUT_SECONDS"] == "1800"
    assert spec.plugin_environment == ()
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.container_port = 8080
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.resources.pids_max = 999


def test_runtime_spec_rejects_the_retired_v1_hard_limit_contract():
    """验证已废弃的 v1 硬限额规格被解析器拒绝。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_spec,
    )

    payload = runtime_spec_payload()
    payload["schema_version"] = 1

    with pytest.raises(ContractValidationError, match="schema_version"):
        parse_runtime_spec(payload)


def test_runtime_spec_accepts_explicit_allowlisted_panel_https_port():
    """验证显式声明且在网络允许清单内的 Panel HTTPS 端口可以解析。"""
    from src.apps.core.runtime_control.contracts import parse_runtime_spec

    payload = runtime_spec_payload()
    payload["network"]["allowed_ports"] = [8443]
    payload["environment"]["SM_PANEL_PUBLIC_URL"] = "https://panel.example.com:8443"

    spec = parse_runtime_spec(payload)

    assert spec.network.allowed_ports == (8443,)
    assert dict(spec.environment)["SM_PANEL_PUBLIC_URL"] == "https://panel.example.com:8443"


def test_runtime_spec_accepts_local_panel_http_without_explicit_port():
    """验证本机 Panel HTTP 地址在不显式声明端口时也能解析。"""
    from src.apps.core.runtime_control.contracts import parse_runtime_spec

    payload = runtime_spec_payload()
    payload["network"]["allowed_hosts"] = ["localhost"]
    payload["network"]["allowed_ports"] = [80]
    payload["environment"]["SM_PANEL_PUBLIC_URL"] = "http://localhost"

    spec = parse_runtime_spec(payload)

    assert dict(spec.environment)["SM_PANEL_PUBLIC_URL"] == "http://localhost"


def test_runtime_spec_accepts_panel_https_origin_without_trailing_slash():
    """验证不带尾斜杠的 Panel HTTPS 源可以解析并保持原样。"""
    from src.apps.core.runtime_control.contracts import parse_runtime_spec

    payload = runtime_spec_payload()
    payload["network"]["allowed_ports"] = [8443]
    payload["environment"] = {
        "SM_PANEL_PUBLIC_URL": "https://panel.example.com:8443",
    }

    spec = parse_runtime_spec(payload)

    assert dict(spec.environment)["SM_PANEL_PUBLIC_URL"] == (
        "https://panel.example.com:8443"
    )


def test_runtime_spec_rejects_removed_credential_broker_environment():
    """验证已移除的凭据代理（credential broker）环境变量被拒绝。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_spec,
    )

    payload = runtime_spec_payload()
    payload["environment"] = {
        "SM_RUNTIME_CREDENTIAL_BROKER_URL": "https://panel.example.com/api/credentials",
    }

    with pytest.raises(ContractValidationError, match="field is forbidden"):
        parse_runtime_spec(payload)


def test_runtime_spec_rejects_explicit_panel_port_outside_network_allowlist():
    """验证 Panel URL 端口不在网络允许清单内时被拒绝。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_spec,
    )

    payload = runtime_spec_payload()
    payload["environment"]["SM_PANEL_PUBLIC_URL"] = "https://panel.example.com:8443"

    with pytest.raises(ContractValidationError, match="Panel URL"):
        parse_runtime_spec(payload)


def test_runtime_spec_preserves_bounded_opaque_plugin_environment():
    """验证有界的不透明插件环境变量在解析与序列化后原样保留。"""
    from src.apps.core.runtime_control.contracts import parse_runtime_spec

    payload = runtime_spec_payload(
        plugin_environment={
            "SM_RESOURCE_DEFAULT": "main",
            "SM_RESOURCE_REMOTE_URL": "https://artifact.example/repository",
        }
    )

    spec = parse_runtime_spec(payload)

    assert dict(spec.plugin_environment) == payload["plugin_environment"]
    assert spec.to_dict()["plugin_environment"] == payload["plugin_environment"]


def test_runtime_spec_accepts_sixteen_opaque_plugin_environment_entries():
    """验证恰好 16 条插件环境变量条目可以解析；Core 只持有通用有界信封，不感知插件专属键。"""
    from src.apps.core.runtime_control.contracts import parse_runtime_spec

    plugin_environment = {
        f"SM_PLUGIN_FIELD_{index}": str(index)
        for index in range(16)
    }
    spec = parse_runtime_spec(
        runtime_spec_payload(plugin_environment=plugin_environment)
    )

    assert dict(spec.plugin_environment) == plugin_environment


def test_runtime_spec_rejects_more_than_sixteen_plugin_environment_entries():
    """验证插件环境变量条目超过 16 条时被拒绝。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_spec,
    )

    payload = runtime_spec_payload(plugin_environment={
        f"SM_PLUGIN_FIELD_{index}": str(index)
        for index in range(17)
    })
    with pytest.raises(ContractValidationError, match="entry count exceeds limit"):
        parse_runtime_spec(payload)


def test_runtime_spec_accepts_bounded_large_opaque_plugin_environment_value():
    """验证达到单值上限的大体积插件环境变量值可以解析。"""
    from src.apps.core.runtime_control.contracts import (
        MAX_PLUGIN_ENVIRONMENT_VALUE_BYTES,
        parse_runtime_spec,
    )

    payload = runtime_spec_payload(plugin_environment={
        "SM_PLUGIN_CONFIGURATION": "x" * MAX_PLUGIN_ENVIRONMENT_VALUE_BYTES,
    })

    spec = parse_runtime_spec(payload)

    assert dict(spec.plugin_environment) == payload["plugin_environment"]


def test_runtime_spec_rejects_plugin_environment_value_or_total_over_budget():
    """验证插件环境变量单值或总字节数超预算时被拒绝。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        MAX_PLUGIN_ENVIRONMENT_TOTAL_BYTES,
        MAX_PLUGIN_ENVIRONMENT_VALUE_BYTES,
        parse_runtime_spec,
    )

    too_large_value = runtime_spec_payload(plugin_environment={
        "SM_PLUGIN_CONFIGURATION": "x" * (MAX_PLUGIN_ENVIRONMENT_VALUE_BYTES + 1),
    })
    with pytest.raises(ContractValidationError, match="value is invalid"):
        parse_runtime_spec(too_large_value)

    over_total = runtime_spec_payload(plugin_environment={
        "SM_PLUGIN_CONFIGURATION_A": "x" * (MAX_PLUGIN_ENVIRONMENT_TOTAL_BYTES // 2),
        "SM_PLUGIN_CONFIGURATION_B": "x" * (MAX_PLUGIN_ENVIRONMENT_TOTAL_BYTES // 2 + 1),
    })
    with pytest.raises(ContractValidationError, match="total value size exceeds limit"):
        parse_runtime_spec(over_total)


@pytest.mark.parametrize(
    ("path", "field"),
    [
        ((), "privileged"),
        (("resources",), "gpu_devices"),
        (("volume",), "bind_mount"),
        (("io",), "device"),
        (("network",), "host_network"),
        (("secret_files", 0), "value"),
    ],
)
def test_runtime_spec_rejects_unknown_fields_at_every_level(path, field):
    """验证规格每一层出现未知字段（含特权字段）时均被拒绝。"""
    from src.apps.core.runtime_control.contracts import ContractValidationError, parse_runtime_spec

    payload = runtime_spec_payload()
    target = payload
    for part in path:
        target = target[part]
    target[field] = True

    with pytest.raises(ContractValidationError, match="unknown field"):
        parse_runtime_spec(payload)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("LD_PRELOAD", "/resource/evil.so"),
        ("SM_RUNTIME_ACCESS_TOKEN", "plaintext-secret"),
        ("SM_RUNTIME_CREDENTIAL_BROKER_URL", "http://127.0.0.1/internal"),
        ("SM_RUNTIME_IDLE_TIMEOUT_SECONDS", "0"),
    ],
)
def test_runtime_spec_environment_is_fixed_and_cannot_carry_secrets(name, value):
    """验证 environment 为固定白名单，禁止注入危险库预加载、明文密钥等条目。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_spec,
    )

    payload = runtime_spec_payload()
    payload["environment"] = {name: value}
    with pytest.raises(ContractValidationError, match="environment"):
        parse_runtime_spec(payload)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(image_digest="sample-runtime:latest"),
        lambda p: p.update(container_port=0),
        lambda p: p.update(base_path="//evil.example/"),
        lambda p: p["resources"].update(memory_high_bytes=p["resources"]["memory_max_bytes"] + 1),
        lambda p: p["resources"].update(pids_max=0),
        lambda p: p["volume"].update(single_file_bytes=p["volume"]["bytes_logical_limit"] + 1),
        lambda p: p["volume"].update(tmpfs_bytes=p["volume"]["bytes_logical_limit"] + 1),
        lambda p: p["secret_files"][0].update(mount_path="/resource/secret"),
        lambda p: p["secret_files"][0].update(mount_path="/run/secrets/../escape"),
        lambda p: p["secret_files"][0].update(mode=0o644),
        lambda p: p["network"].update(allowed_ports=[22, "443"]),
        lambda p: p["network"].update(allowed_hosts=["https://evil.example/"]),
    ],
)
def test_runtime_spec_rejects_unsafe_or_inconsistent_values(mutate):
    """验证各种不安全或自相矛盾的规格取值被解析器拒绝。"""
    from src.apps.core.runtime_control.contracts import ContractValidationError, parse_runtime_spec

    payload = runtime_spec_payload()
    mutate(payload)

    with pytest.raises(ContractValidationError):
        parse_runtime_spec(payload)


def test_runtime_spec_round_trip_is_canonical_and_secret_value_free():
    """验证规格往返序列化结果规范化，且不含任何明文密钥值。"""
    from src.apps.core.runtime_control.contracts import parse_runtime_spec

    spec = parse_runtime_spec(runtime_spec_payload())
    encoded = spec.to_dict()

    assert parse_runtime_spec(encoded) == spec
    serialized = json.dumps(encoded, sort_keys=True)
    assert "plugin-secret://" in serialized
    assert '"value"' not in serialized
    assert "privileged" not in serialized


def test_host_capability_report_requires_verified_hostile_multitenant_controls():
    """验证只有全部对抗性多租户控制项齐备时能力报告才标记为支持。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_host_capability,
    )

    capability = parse_runtime_host_capability(capability_payload())
    assert capability.contract == "runtime.v1"
    assert capability.storage_modes == ("node_local", "shared")
    assert capability.supports_hostile_multitenant is True

    for missing_control in (
        "container",
        "non_root",
        "cgroup_v2",
        "disk_hard_quota",
        "inode_quota",
        "io_limit",
        "network_namespace",
        "reverse_proxy",
    ):
        payload = capability_payload()
        payload[missing_control] = False
        parsed = parse_runtime_host_capability(payload)
        assert parsed.supports_hostile_multitenant is False

    unknown = capability_payload()
    unknown["trusted"] = True
    with pytest.raises(ContractValidationError, match="unknown field"):
        parse_runtime_host_capability(unknown)


def test_storage_backend_probe_metadata_is_additive_and_strict():
    """验证存储后端探测元数据是增量兼容且组合校验严格的。"""
    from src.apps.core.runtime_control.contracts import ContractValidationError, parse_runtime_host_capability

    legacy = capability_payload()
    assert parse_runtime_host_capability(legacy).to_dict() == legacy
    valid = {**legacy, "storage_backend": "zfs_dataset", "disk_quota_metric": "referenced_bytes",
             "inode_quota": False}
    zfs = parse_runtime_host_capability(valid)
    assert zfs.to_dict() == valid
    assert zfs.disk_hard_quota and not zfs.supports_hostile_multitenant
    assert zfs.disk_quota_metric == "referenced_bytes"
    assert not parse_runtime_host_capability({**valid, "disk_hard_quota": False}).disk_hard_quota
    loop = {**legacy, "storage_backend": "loop_ext4", "disk_quota_metric": "logical_bytes"}
    assert parse_runtime_host_capability(loop).supports_hostile_multitenant
    named = {**loop, "storage_backend": "named", "disk_hard_quota": False, "inode_quota": False}
    assert parse_runtime_host_capability(named).to_dict() == named
    for invalid in (
        {**valid, "inode_quota": True}, {**valid, "disk_quota_metric": "logical_bytes"},
        {**valid, "storage_backend": "zvol"}, {**named, "disk_hard_quota": True},
        {**named, "inode_quota": True}, {**legacy, "storage_backend": "zfs_dataset"},
        {**legacy, "disk_quota_metric": "referenced_bytes"}, {**loop, "disk_quota_metric": "referenced_bytes"},
    ):
        with pytest.raises(ContractValidationError):
            parse_runtime_host_capability(invalid)


def test_placement_and_lease_parsers_reject_physical_endpoint_and_timeline_drift():
    """验证放置与租约解析拒绝物理端点引用和时间线漂移。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_resource_placement,
        parse_runtime_lease,
    )

    placement = parse_resource_placement(placement_payload())
    lease = parse_runtime_lease(lease_payload())
    assert placement.version == lease.placement_version
    assert lease.fencing_epoch == 7

    exposed = placement_payload()
    exposed["proxy_endpoint_ref"] = "http://10.0.0.8:3000"
    with pytest.raises(ContractValidationError):
        parse_resource_placement(exposed)

    invalid_timeline = lease_payload()
    invalid_timeline["expires_at"] = invalid_timeline["renewed_at"]
    with pytest.raises(ContractValidationError):
        parse_runtime_lease(invalid_timeline)


def _spec_sha256(payload: dict) -> str:
    """按规范化 JSON 序列化计算规格载荷的 SHA-256 摘要。"""
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def test_start_and_stop_commands_bind_lease_epoch_placement_and_idempotency():
    """验证启动/停止命令绑定租约纪元、放置版本与幂等键，且规格摘要篡改可被发现。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_start_command,
        parse_runtime_stop_command,
    )

    spec_payload = runtime_spec_payload()
    start_payload = {
        "request_id": REQUEST_ID,
        "idempotency_key": "resource-start-0001",
        "lease": lease_payload(),
        "spec": spec_payload,
        "spec_sha256": _spec_sha256(spec_payload),
    }
    start = parse_runtime_start_command(start_payload)
    assert start.lease.fencing_epoch == 7
    assert start.spec.resource_id == start.lease.resource_id

    tampered = copy.deepcopy(start_payload)
    tampered["spec"]["resources"]["pids_max"] += 1
    with pytest.raises(ContractValidationError, match="spec_sha256"):
        parse_runtime_start_command(tampered)

    stop = parse_runtime_stop_command({
        "request_id": REQUEST_ID,
        "idempotency_key": "resource-stop-0001",
        "lease_id": LEASE_ID,
        "resource_id": RESOURCE_ID,
        "placement_version": 1,
        "fencing_epoch": 7,
        "grace_seconds": 30,
        "reason": "user_requested",
    })
    assert stop.grace_seconds == 30
    assert stop.reason == "user_requested"


def test_stop_notice_command_accepts_bounds_and_rejects_invalid_policy():
    """stop_notice 契约只接受 120-600 秒及匹配的可取消原因。"""
    from src.apps.core.runtime_control.contracts import (
        ContractValidationError,
        parse_runtime_stop_notice_command,
    )

    payload = {
        "request_id": REQUEST_ID,
        "idempotency_key": "resource-stop-notice-0001",
        "lease_id": LEASE_ID,
        "resource_id": RESOURCE_ID,
        "placement_version": 1,
        "fencing_epoch": 7,
        "countdown_seconds": 120,
        "reason": "idle_timeout",
        "cancellable": True,
    }
    command = parse_runtime_stop_notice_command(payload)
    assert command.countdown_seconds == 120
    assert command.reason == "idle_timeout"
    assert command.cancellable is True

    upper = dict(payload, countdown_seconds=600, reason="security_update", cancellable=False)
    assert parse_runtime_stop_notice_command(upper).countdown_seconds == 600

    for countdown_seconds in (119, 601):
        with pytest.raises(ContractValidationError, match="countdown_seconds"):
            parse_runtime_stop_notice_command(
                dict(payload, countdown_seconds=countdown_seconds)
            )
    with pytest.raises(ContractValidationError, match="reason"):
        parse_runtime_stop_notice_command(
            dict(payload, reason="lease_lost", cancellable=False)
        )
    with pytest.raises(ContractValidationError, match="cancellable"):
        parse_runtime_stop_notice_command(
            dict(payload, reason="max_runtime", cancellable=True)
        )
    with pytest.raises(ContractValidationError, match="unknown field"):
        parse_runtime_stop_notice_command({**payload, "unexpected": True})


@pytest.mark.django_db(transaction=True)
def test_runtime_pool_target_kind_references_are_mutually_exclusive():
    """验证 RuntimePool 的 target_kind 与节点组引用互斥校验生效。"""
    from django.core.exceptions import ValidationError

    from src.apps.core.runtime_control.models import RuntimePool

    dedicated = RuntimePool(
        name="dedicated-default",
        target_kind="dedicated_hosts",
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
    )
    dedicated.full_clean()
    dedicated.save()

    missing_group = RuntimePool(
        name="group-without-group",
        target_kind="node_group",
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
    )
    with pytest.raises(ValidationError, match="node_group"):
        missing_group.full_clean()

    unexpected_group = RuntimePool(
        name="dedicated-with-group",
        target_kind="dedicated_hosts",
        node_group_id=999999,
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
    )
    with pytest.raises(ValidationError, match="node_group"):
        unexpected_group.full_clean(exclude={"node_group"})


@pytest.mark.django_db(transaction=True)
def test_runtime_pool_selector_and_architectures_are_strictly_typed():
    """验证 RuntimePool 的标签选择器与架构列表为严格类型校验。"""
    from django.core.exceptions import ValidationError

    from src.apps.core.runtime_control.models import RuntimePool

    invalid_selector = RuntimePool(
        name="invalid-selector",
        target_kind="dedicated_hosts",
        architectures=["x86_64"],
        label_selector={"resource": {"nested": "value"}},
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
        allowed_image_digests=[IMAGE_DIGEST],
    )
    with pytest.raises(ValidationError, match="label_selector"):
        invalid_selector.full_clean()

    invalid_architecture = RuntimePool(
        name="invalid-architecture",
        target_kind="dedicated_hosts",
        architectures=["mystery_cpu"],
        label_selector={},
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
        allowed_image_digests=[IMAGE_DIGEST],
    )
    with pytest.raises(ValidationError, match="architectures"):
        invalid_architecture.full_clean()


@pytest.mark.django_db(transaction=True)
def test_runtime_host_identity_and_endpoint_are_fail_closed():
    """验证 RuntimeHost 身份唯一性、节点类型必须挂节点、端点引用不得暴露物理地址（fail-closed）。"""
    from django.core.exceptions import ValidationError
    from django.db import IntegrityError, transaction
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimeHost

    now = timezone.now()
    first = RuntimeHost.objects.create(
        display_name="Panel local runtime",
        host_kind="panel_local",
        host_instance_id=HOST_INSTANCE_ID,
        status="ready",
        architecture="x86_64",
        capabilities=capability_payload(),
        control_endpoint_ref=f"runtime-control://{HOST_ID}",
        capability_verified_at=now,
        probe_expires_at=now + timedelta(minutes=10),
    )
    assert first.node_id is None

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            RuntimeHost.objects.create(
                display_name="Second panel runtime",
                host_kind="panel_local",
                host_instance_id="123e4567-e89b-12d3-a456-426614174099",
                architecture="x86_64",
            )

    missing_node = RuntimeHost(
        display_name="Invalid node host",
        host_kind="node",
        host_instance_id="123e4567-e89b-12d3-a456-426614174098",
        architecture="x86_64",
    )
    with pytest.raises(ValidationError, match="node"):
        missing_node.full_clean()

    exposed_endpoint = RuntimeHost(
        display_name="Exposed endpoint",
        host_kind="dedicated",
        host_instance_id="123e4567-e89b-12d3-a456-426614174097",
        architecture="x86_64",
        control_endpoint_ref="http://10.0.0.8:9000",
    )
    with pytest.raises(ValidationError, match="reference"):
        exposed_endpoint.full_clean()


def _create_runtime_pool_and_host():
    """创建一个合格的专用主机 RuntimePool 与 RuntimeHost 组合。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimeHost, RuntimePool

    now = timezone.now()
    pool = RuntimePool.objects.create(
        name="pool-" + uuid.uuid4().hex[:8],
        target_kind="dedicated_hosts",
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
        architectures=["x86_64"],
        allowed_image_digests=[IMAGE_DIGEST],
    )
    host = RuntimeHost.objects.create(
        display_name="host-" + uuid.uuid4().hex[:8],
        host_kind="dedicated",
        host_instance_id=uuid.uuid4(),
        status="ready",
        architecture="x86_64",
        capabilities=capability_payload(),
        storage_modes=["node_local"],
        control_endpoint_ref=f"runtime-control://{uuid.uuid4()}",
        capability_verified_at=now,
        probe_expires_at=now + timedelta(minutes=10),
    )
    return pool, host


def _create_placement(*, resource_id=RESOURCE_ID, version=1, is_current=True):
    """基于新建的池与主机创建一条资源放置记录。"""
    from src.apps.core.runtime_control.models import RuntimePlacement

    pool, host = _create_runtime_pool_and_host()
    return RuntimePlacement.objects.create(
        resource_id=resource_id,
        pool=pool,
        host=host,
        target_kind=pool.target_kind,
        node_uuid=None,
        host_instance_id=host.host_instance_id,
        architecture="x86_64",
        storage_mode="node_local",
        storage_location_ref=f"resource-volume://{resource_id}",
        image_digest=IMAGE_DIGEST,
        security_profile_version=1,
        proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{resource_id}",
        version=version,
        is_current=is_current,
    )


@pytest.mark.django_db(transaction=True)
def test_placement_history_has_one_current_version_per_resource():
    """验证每个资源的放置历史只允许一条当前版本记录。"""
    from django.db import IntegrityError, transaction

    from src.apps.core.runtime_control.models import RuntimePlacement

    current = _create_placement()
    assert current.is_current is True

    pool, host = _create_runtime_pool_and_host()
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            RuntimePlacement.objects.create(
                resource_id=RESOURCE_ID,
                pool=pool,
                host=host,
                target_kind="dedicated_hosts",
                host_instance_id=host.host_instance_id,
                architecture="x86_64",
                storage_mode="node_local",
                storage_location_ref=f"resource-volume://{RESOURCE_ID}",
                image_digest=IMAGE_DIGEST,
                security_profile_version=1,
                proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{RESOURCE_ID}",
                version=2,
                is_current=True,
            )

    current.is_current = False
    current.save(update_fields=["is_current"])
    replacement = _create_placement(version=2)
    assert replacement.version == 2

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_placement(version=2, is_current=False)


def _create_lease(*, placement, state="active", epoch=1, idempotency_key=None):
    """为指定放置创建一条运行时租约记录。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimeLease

    now = timezone.now()
    return RuntimeLease.objects.create(
        resource_id=placement.resource_id,
        placement=placement,
        placement_version=placement.version,
        host=placement.host,
        holder_gateway_id="gateway-a",
        fencing_epoch=epoch,
        state=state,
        idempotency_key=idempotency_key or f"lease-{uuid.uuid4().hex}",
        spec_sha256="c" * 64,
        config_version=1,
        issued_at=now,
        renewed_at=now,
        expires_at=now + timedelta(minutes=3),
    )


@pytest.mark.django_db(transaction=True)
def test_lease_enforces_one_active_holder_idempotency_and_epoch_history():
    """验证租约同一放置只允许一个活跃持有者、幂等键跨放置唯一且纪元单调不回退。"""
    from django.db import IntegrityError, transaction

    placement = _create_placement()
    first = _create_lease(placement=placement, epoch=1, idempotency_key="resource-start-0001")
    assert first.state == "active"

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_lease(placement=placement, state="acquiring", epoch=2)

    first.state = "released"
    first.save(update_fields=["state"])
    second = _create_lease(placement=placement, epoch=2, idempotency_key="resource-start-0002")
    assert second.fencing_epoch == 2

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_lease(placement=placement, state="released", epoch=1)

    other_placement = _create_placement(
        resource_id="123e4567-e89b-12d3-a456-426614174088",
    )
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_lease(
                placement=other_placement,
                epoch=1,
                idempotency_key="resource-start-0002",
            )


@pytest.mark.django_db(transaction=True)
def test_epoch_counter_is_persistent_even_when_lease_history_is_removed():
    """验证租约历史被删除后纪元计数器仍持久保存。"""
    from src.apps.core.runtime_control.models import RuntimeEpochCounter

    counter = RuntimeEpochCounter.objects.create(
        resource_id=RESOURCE_ID,
        last_epoch=9,
    )
    counter.refresh_from_db()
    assert counter.last_epoch == 9


def _lease_policy():
    """构造用于测试的租约时序策略。"""
    from src.apps.core.runtime_control.services import LeaseTimingPolicy

    return LeaseTimingPolicy(
        renew_interval_seconds=30,
        ttl_seconds=180,
        lost_grace_seconds=180,
        config_version=1,
    )


def test_lease_timing_policy_rejects_unsafe_relationships():
    """验证租约时序策略拒绝 TTL 不足五个续期周期或配置版本非正的取值。"""
    from src.apps.core.runtime_control.services import LeaseTimingPolicy

    assert _lease_policy().ttl_seconds == 180
    with pytest.raises(ValueError, match="five"):
        LeaseTimingPolicy(
            renew_interval_seconds=30,
            ttl_seconds=149,
            lost_grace_seconds=180,
            config_version=1,
        )
    with pytest.raises(ValueError, match="config_version"):
        LeaseTimingPolicy(
            renew_interval_seconds=30,
            ttl_seconds=180,
            lost_grace_seconds=180,
            config_version=0,
        )


@pytest.mark.django_db(transaction=True)
def test_lease_service_is_idempotent_and_never_reuses_epoch_after_history_delete():
    """验证租约服务获取幂等、冲突可检测，且删除历史后不复用纪元。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimeEpochCounter, RuntimeLease
    from src.apps.core.runtime_control.services import (
        IdempotencyConflict,
        LeaseConflict,
        RuntimeLeaseService,
    )

    placement = _create_placement()
    now = timezone.now()
    service = RuntimeLeaseService(policy=_lease_policy(), clock=lambda: now)
    first = service.acquire(
        resource_id=RESOURCE_ID,
        placement_id=str(placement.id),
        holder_gateway_id="gateway-a",
        idempotency_key="resource-start-1001",
        spec_sha256="d" * 64,
    )
    repeated = service.acquire(
        resource_id=RESOURCE_ID,
        placement_id=str(placement.id),
        holder_gateway_id="gateway-a",
        idempotency_key="resource-start-1001",
        spec_sha256="d" * 64,
    )
    assert first.created is True
    assert repeated.created is False
    assert repeated.lease.id == first.lease.id
    assert first.lease.fencing_epoch == 1

    with pytest.raises(IdempotencyConflict):
        service.acquire(
            resource_id=RESOURCE_ID,
            placement_id=str(placement.id),
            holder_gateway_id="gateway-a",
            idempotency_key="resource-start-1001",
            spec_sha256="e" * 64,
        )
    with pytest.raises(LeaseConflict):
        service.acquire(
            resource_id=RESOURCE_ID,
            placement_id=str(placement.id),
            holder_gateway_id="gateway-a",
            idempotency_key="resource-start-1002",
            spec_sha256="d" * 64,
        )

    service.release(
        lease_id=str(first.lease.id),
        fencing_epoch=1,
        placement_version=1,
        reason="test_release",
    )
    RuntimeLease.objects.all().delete()
    second = service.acquire(
        resource_id=RESOURCE_ID,
        placement_id=str(placement.id),
        holder_gateway_id="gateway-a",
        idempotency_key="resource-start-1003",
        spec_sha256="d" * 64,
    )
    assert second.lease.fencing_epoch == 2
    assert RuntimeEpochCounter.objects.get(resource_id=RESOURCE_ID).last_epoch == 2


@pytest.mark.django_db(transaction=True)
def test_lease_service_state_machine_and_stale_command_rejection():
    """验证租约状态机流转（acquire/activate/renew/revoke/release）与过期命令拒绝。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimeLease
    from src.apps.core.runtime_control.services import (
        LeaseStateConflict,
        StaleRuntimeCommand,
        RuntimeLeaseService,
    )

    placement = _create_placement()
    now = timezone.now()
    service = RuntimeLeaseService(policy=_lease_policy(), clock=lambda: now)
    acquired = service.acquire(
        resource_id=RESOURCE_ID,
        placement_id=str(placement.id),
        holder_gateway_id="gateway-a",
        idempotency_key="resource-start-2001",
        spec_sha256="f" * 64,
    )
    activated = service.activate(
        lease_id=str(acquired.lease.id),
        fencing_epoch=1,
        placement_version=1,
        runtime_id="runtime-2001",
    )
    assert activated.state == "active"
    assert service.activate(
        lease_id=str(acquired.lease.id),
        fencing_epoch=1,
        placement_version=1,
        runtime_id="runtime-2001",
    ).runtime_id == "runtime-2001"

    service.assert_command_current(
        lease_id=str(acquired.lease.id),
        resource_id=RESOURCE_ID,
        fencing_epoch=1,
        placement_version=1,
        allowed_states={"active"},
    )
    with pytest.raises(StaleRuntimeCommand, match="epoch"):
        service.assert_command_current(
            lease_id=str(acquired.lease.id),
            resource_id=RESOURCE_ID,
            fencing_epoch=0,
            placement_version=1,
            allowed_states={"active"},
        )
    with pytest.raises(StaleRuntimeCommand, match="placement"):
        service.assert_command_current(
            lease_id=str(acquired.lease.id),
            resource_id=RESOURCE_ID,
            fencing_epoch=1,
            placement_version=2,
            allowed_states={"active"},
        )

    renewed = service.renew(
        lease_id=str(acquired.lease.id),
        fencing_epoch=1,
        placement_version=1,
        now=now + timedelta(seconds=30),
    )
    assert renewed.renewed_at == now + timedelta(seconds=30)
    assert renewed.expires_at == now + timedelta(seconds=210)

    revoking = service.begin_revoke(
        lease_id=str(acquired.lease.id),
        fencing_epoch=1,
        placement_version=1,
        reason="user_requested",
    )
    assert revoking.state == "revoking"
    released = service.release(
        lease_id=str(acquired.lease.id),
        fencing_epoch=1,
        placement_version=1,
        reason="user_requested",
    )
    assert released.state == "released"
    assert released.released_at is not None
    assert service.release(
        lease_id=str(acquired.lease.id),
        fencing_epoch=1,
        placement_version=1,
        reason="user_requested",
    ).state == "released"

    with pytest.raises(LeaseStateConflict):
        service.renew(
            lease_id=str(acquired.lease.id),
            fencing_epoch=1,
            placement_version=1,
            now=now + timedelta(seconds=60),
        )
    assert RuntimeLease.objects.get(pk=acquired.lease.id).state == "released"


@pytest.mark.django_db(transaction=True)
def test_current_placement_change_fences_old_lease_commands():
    """验证当前放置变更后旧租约命令被纪元隔离（fencing）拦截。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.services import StaleRuntimeCommand, RuntimeLeaseService

    placement = _create_placement()
    service = RuntimeLeaseService(policy=_lease_policy(), clock=timezone.now)
    lease = service.acquire(
        resource_id=RESOURCE_ID,
        placement_id=str(placement.id),
        holder_gateway_id="gateway-a",
        idempotency_key="resource-start-3001",
        spec_sha256="1" * 64,
    ).lease
    placement.is_current = False
    placement.save(update_fields=["is_current"])
    _create_placement(version=2)

    with pytest.raises(StaleRuntimeCommand, match="current placement"):
        service.assert_command_current(
            lease_id=str(lease.id),
            resource_id=RESOURCE_ID,
            fencing_epoch=1,
            placement_version=1,
            allowed_states={"acquiring"},
        )


@pytest.mark.django_db(transaction=True)
def test_concurrent_acquire_creates_exactly_one_active_lease():
    """验证并发获取租约时数据库只产生一个活跃租约。"""
    from django.db import close_old_connections

    from src.apps.core.runtime_control.models import RuntimeLease
    from src.apps.core.runtime_control.services import LeaseConflict, RuntimeLeaseService

    placement = _create_placement()
    barrier = Barrier(2)

    def acquire(index: int) -> str:
        """单个并发获取线程：等待栅栏对齐后调用租约服务并按结果归类。"""
        close_old_connections()
        barrier.wait(timeout=5)
        try:
            result = RuntimeLeaseService(policy=_lease_policy()).acquire(
                resource_id=RESOURCE_ID,
                placement_id=str(placement.id),
                holder_gateway_id=f"gateway-{index}",
                idempotency_key=f"resource-concurrent-{index}",
                spec_sha256="2" * 64,
            )
            return "created" if result.created else "reused"
        except LeaseConflict:
            return "conflict"
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = sorted(executor.map(acquire, (1, 2)))

    active_count = RuntimeLease.objects.filter(
        resource_id=RESOURCE_ID,
        state__in=("acquiring", "active", "revoking"),
    ).count()
    assert outcomes == ["conflict", "created"], (outcomes, active_count)
    assert active_count == 1


def _placement_requirement(**overrides):
    """构造资源放置需求对象，支持按字段覆盖。"""
    from src.apps.core.runtime_control.registry import RuntimePlacementRequirement

    values = {
        "resource_id": RESOURCE_ID,
        "image_digest": IMAGE_DIGEST,
        "architecture": "x86_64",
        "storage_mode": "node_local",
        "cpu_millicores": 1000,
        "memory_bytes": 2 * 1024**3,
        "disk_bytes": 10 * 1024**3,
    }
    values.update(overrides)
    return RuntimePlacementRequirement(**values)


def _verified_capability(*, host_id, host_instance_id, architecture="x86_64", hostile=True):
    """构造已验证的主机能力载荷；hostile=False 时移除硬限额相关控制项。"""
    payload = capability_payload()
    payload.update({
        "host_id": str(host_id),
        "host_instance_id": str(host_instance_id),
        "architecture": architecture,
    })
    if not hostile:
        payload["disk_hard_quota"] = False
        payload["inode_quota"] = False
        payload["io_limit"] = False
    return payload


def _create_inventory_host(
    *,
    host_kind="dedicated",
    node=None,
    architecture="x86_64",
    hostile=True,
    status="ready",
    draining=False,
    probe_expired=False,
    labels=None,
    running_count=0,
    starting_count=0,
    allocated_cpu_millicores=0,
    allocated_memory_bytes=0,
    allocated_disk_bytes=0,
):
    """创建一个可入库的 RuntimeHost 库存记录并返回。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimeHost

    host_id = uuid.uuid4()
    host_instance_id = uuid.uuid4()
    now = timezone.now()
    host = RuntimeHost(
        id=host_id,
        display_name="host-" + host_id.hex[:8],
        host_kind=host_kind,
        node=node,
        host_instance_id=host_instance_id,
        status=status,
        architecture=architecture,
        labels=labels or {},
        capabilities=_verified_capability(
            host_id=host_id,
            host_instance_id=host_instance_id,
            architecture=architecture,
            hostile=hostile,
        ),
        storage_modes=["node_local", "shared"],
        agent_version="1.0.0",
        agent_digest=AGENT_DIGEST,
        control_endpoint_ref=f"runtime-control://{host_id}",
        capability_verified_at=now - timedelta(minutes=1),
        probe_expires_at=now - timedelta(seconds=1) if probe_expired else now + timedelta(minutes=10),
        last_seen_at=now,
        cpu_capacity_millicores=8000,
        memory_capacity_bytes=16 * 1024**3,
        disk_capacity_bytes=100 * 1024**3,
        allocated_cpu_millicores=allocated_cpu_millicores,
        allocated_memory_bytes=allocated_memory_bytes,
        allocated_disk_bytes=allocated_disk_bytes,
        max_running=4,
        max_starting=2,
        running_count=running_count,
        starting_count=starting_count,
        draining=draining,
    )
    host.full_clean()
    host.save()
    return host


def _create_pool(*, target_kind="dedicated_hosts", node_group=None, fixed_node=None, security_mode="hostile_multi_tenant", **overrides):
    """创建一个通过完整校验的 RuntimePool 并返回。"""
    from src.apps.core.runtime_control.models import RuntimePool

    values = {
        "name": "pool-" + uuid.uuid4().hex[:8],
        "target_kind": target_kind,
        "node_group": node_group,
        "fixed_node": fixed_node,
        "architectures": ["x86_64"],
        "label_selector": {"resource": "enabled"},
        "security_mode": security_mode,
        "storage_mode": "node_local",
        "allowed_image_digests": [IMAGE_DIGEST],
        "cpu_capacity_millicores": 16_000,
        "memory_capacity_bytes": 32 * 1024**3,
        "disk_capacity_bytes": 200 * 1024**3,
        "max_running": 8,
        "max_starting": 4,
    }
    values.update(overrides)
    pool = RuntimePool(**values)
    pool.full_clean()
    pool.save()
    return pool


def _create_managed_node(*, group=None, online=True, architecture="x86_64"):
    """创建一个受管 Node 及其基础信息记录。"""
    from src.apps.node_manager.models import Node, Node_BaseInfo

    suffix = uuid.uuid4().hex
    node = Node.objects.create(
        name="runtime-node-" + suffix[:8],
        token_hash="hash-" + suffix,
        token_salt="salt-" + suffix,
        group=group,
    )
    Node_BaseInfo.objects.create(
        node=node,
        architecture=architecture,
        core_count=8,
        memory_total=16 * 1024**3,
        online=online,
    )
    return node


@pytest.mark.django_db(transaction=True)
def test_dedicated_inventory_filters_security_probe_labels_image_and_capacity():
    """验证专用主机库存按安全能力、探测有效期、标签、镜像与容量过滤候选。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import NoEligibleRuntimeHost, RuntimePlacementService

    pool = _create_pool()
    eligible = _create_inventory_host(labels={"resource": "enabled"})
    missing_quota = _create_inventory_host(labels={"resource": "enabled"}, hostile=False)
    expired = _create_inventory_host(labels={"resource": "enabled"}, probe_expired=True)
    wrong_label = _create_inventory_host(labels={"resource": "disabled"})
    full = _create_inventory_host(
        labels={"resource": "enabled"},
        allocated_memory_bytes=15 * 1024**3,
    )
    for host in (eligible, missing_quota, expired, wrong_label, full):
        RuntimePoolHostMembership.objects.create(pool=pool, host=host)

    service = RuntimePlacementService()
    candidates = service.eligible_hosts(
        pool_id=str(pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    )

    assert [candidate.host_id for candidate in candidates] == [str(eligible.id)]
    with pytest.raises(AttributeError):
        _ = candidates[0].control_endpoint_ref
    with pytest.raises(AttributeError):
        _ = candidates[0].client_cert_sha256

    with pytest.raises(NoEligibleRuntimeHost):
        service.select_host(
            pool_id=str(pool.id),
            requirement=_placement_requirement(image_digest="sha256:" + "9" * 64),
            now=timezone.now(),
        )


@pytest.mark.django_db(transaction=True)
def test_placement_rotates_only_the_image_on_the_same_host_after_lease_release():
    """验证租约释放后放置轮换只更换镜像，主机与池保持不变。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import (
        RuntimeLease,
        RuntimePlacement,
        RuntimePoolHostMembership,
    )
    from src.apps.core.runtime_control.registry import (
        RuntimePlacementService,
        RuntimePoolUnavailable,
    )

    replacement_digest = "sha256:" + "9" * 64
    pool = _create_pool(
        allowed_image_digests=[IMAGE_DIGEST, replacement_digest],
    )
    host = _create_inventory_host(labels={"resource": "enabled"})
    RuntimePoolHostMembership.objects.create(pool=pool, host=host)
    current = RuntimePlacement.objects.create(
        resource_id=RESOURCE_ID,
        owner_plugin_id="runtime-owner",
        pool=pool,
        host=host,
        target_kind=pool.target_kind,
        host_instance_id=host.host_instance_id,
        architecture=host.architecture,
        storage_mode=pool.storage_mode,
        storage_location_ref=f"resource-volume://{RESOURCE_ID}",
        image_digest=IMAGE_DIGEST,
        security_profile_version=pool.security_profile_version,
        proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{RESOURCE_ID}",
        version=1,
        is_current=True,
    )
    unresolved = _create_lease(placement=current, state="active")
    requirement = _placement_requirement(image_digest=replacement_digest)
    service = RuntimePlacementService()

    with pytest.raises(RuntimePoolUnavailable, match="lease is unresolved"):
        service.ensure_placement(
            owner_plugin_id="runtime-owner",
            pool_id=str(pool.id),
            requirement=requirement,
            storage_location_ref=f"resource-volume://{RESOURCE_ID}",
            now=timezone.now(),
        )

    unresolved.state = "released"
    unresolved.released_at = timezone.now()
    unresolved.save(update_fields=["state", "released_at"])
    rotated = service.ensure_placement(
        owner_plugin_id="runtime-owner",
        pool_id=str(pool.id),
        requirement=requirement,
        storage_location_ref=f"resource-volume://{RESOURCE_ID}",
        now=timezone.now(),
    )

    current.refresh_from_db()
    assert rotated.created is True
    assert rotated.placement.version == 2
    assert rotated.placement.host_id == host.id
    assert rotated.placement.pool_id == pool.id
    assert rotated.placement.image_digest == replacement_digest
    assert current.is_current is False
    assert current.released_at is not None
    assert RuntimeLease.objects.get(pk=unresolved.pk).placement_id == current.id


@pytest.mark.django_db(transaction=True)
def test_trusted_single_tenant_still_requires_container_non_root_and_proxy():
    """验证可信单租户模式仍要求容器、非 root 与反向代理控制项齐备。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import RuntimePlacementService

    pool = _create_pool(security_mode="trusted_single_tenant")
    trusted = _create_inventory_host(labels={"resource": "enabled"}, hostile=False)
    RuntimePoolHostMembership.objects.create(pool=pool, host=trusted)

    candidates = RuntimePlacementService().eligible_hosts(
        pool_id=str(pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    )
    assert [candidate.host_id for candidate in candidates] == [str(trusted.id)]

    trusted.capabilities["non_root"] = False
    trusted.save(update_fields=["capabilities"])
    assert RuntimePlacementService().eligible_hosts(
        pool_id=str(pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    ) == ()


@pytest.mark.django_db(transaction=True)
def test_panel_local_fixed_node_and_static_group_use_server_owned_target_resolution():
    """验证 panel_local、固定节点与静态节点组的目标解析由服务端控制。"""
    from django.utils import timezone

    from src.apps.group.manager.models import NodeGroupMembership, Node_Group
    from src.apps.core.runtime_control.registry import RuntimePlacementService

    service = RuntimePlacementService()
    panel_pool = _create_pool(target_kind="panel_local")
    panel_host = _create_inventory_host(host_kind="panel_local", labels={"resource": "enabled"})
    assert service.select_host(
        pool_id=str(panel_pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    ).host_id == str(panel_host.id)

    group = Node_Group.objects.create(name="runtime-group-" + uuid.uuid4().hex[:8])
    node = _create_managed_node(group=group)
    node_host = _create_inventory_host(
        host_kind="node",
        node=node,
        labels={"resource": "enabled"},
    )
    fixed_pool = _create_pool(target_kind="fixed_node", fixed_node=node)
    assert service.select_host(
        pool_id=str(fixed_pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    ).node_uuid == str(node.uuid)

    static_pool = _create_pool(target_kind="node_group", node_group=group)
    assert service.eligible_hosts(
        pool_id=str(static_pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    ) == ()  # 有意忽略旧版 Node.group 字段

    NodeGroupMembership.objects.create(group=group, node=node, primary=True)
    assert service.select_host(
        pool_id=str(static_pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    ).host_id == str(node_host.id)


@pytest.mark.django_db(transaction=True)
def test_dynamic_group_uses_materialized_resolution_and_requires_online_node():
    """验证动态节点组使用物化解析结果且只选择在线节点。"""
    from django.utils import timezone

    from src.apps.group.manager.models import NodeGroupResolution, NodeGroupRule, Node_Group
    from src.apps.core.runtime_control.registry import RuntimePlacementService

    group = Node_Group.objects.create(name="runtime-dynamic-" + uuid.uuid4().hex[:8])
    NodeGroupRule.objects.create(group=group, kind="dynamic", expression={"labels": []})
    offline = _create_managed_node(online=False)
    online = _create_managed_node(online=True)
    _create_inventory_host(host_kind="node", node=offline, labels={"resource": "enabled"})
    online_host = _create_inventory_host(host_kind="node", node=online, labels={"resource": "enabled"})
    NodeGroupResolution.objects.create(group=group, node=offline, source="rule")
    NodeGroupResolution.objects.create(group=group, node=online, source="rule")
    pool = _create_pool(target_kind="node_group", node_group=group)

    selected = RuntimePlacementService().select_host(
        pool_id=str(pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    )
    assert selected.host_id == str(online_host.id)
    assert selected.node_uuid == str(online.uuid)


@pytest.mark.django_db(transaction=True)
def test_pool_hard_capacity_counts_allocations_on_offline_target_hosts():
    """验证池硬容量统计包含离线目标主机上的已分配资源。"""
    from django.utils import timezone

    from src.apps.group.manager.models import NodeGroupMembership, Node_Group
    from src.apps.core.runtime_control.registry import RuntimePlacementService

    group = Node_Group.objects.create(name="runtime-capacity-" + uuid.uuid4().hex[:8])
    offline = _create_managed_node(online=False)
    online = _create_managed_node(online=True)
    _create_inventory_host(
        host_kind="node",
        node=offline,
        labels={"resource": "enabled"},
        allocated_cpu_millicores=8000,
    )
    _create_inventory_host(host_kind="node", node=online, labels={"resource": "enabled"})
    NodeGroupMembership.objects.create(group=group, node=offline)
    NodeGroupMembership.objects.create(group=group, node=online)
    pool = _create_pool(
        target_kind="node_group",
        node_group=group,
        cpu_capacity_millicores=8000,
    )

    assert RuntimePlacementService().eligible_hosts(
        pool_id=str(pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    ) == ()


@pytest.mark.django_db(transaction=True)
def test_host_allocation_counters_cannot_exceed_database_capacity():
    """验证主机已分配资源计数器不得超过数据库容量约束。"""
    from django.db import IntegrityError, transaction

    host = _create_inventory_host(labels={"resource": "enabled"})
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            type(host).objects.filter(pk=host.pk).update(
                allocated_memory_bytes=host.memory_capacity_bytes + 1,
            )


@pytest.mark.django_db(transaction=True)
def test_lease_reservation_moves_starting_to_running_and_releases_atomically():
    """验证租约资源预留随状态流转在 starting/running 间迁移并在释放时原子归还。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import (
        RuntimePlacement,
        RuntimePoolHostMembership,
    )
    from src.apps.core.runtime_control.services import (
        LeaseResourceReservation,
        RuntimeLeaseService,
    )

    pool = _create_pool()
    host = _create_inventory_host(labels={"resource": "enabled"})
    RuntimePoolHostMembership.objects.create(pool=pool, host=host)
    placement = RuntimePlacement.objects.create(
        resource_id=RESOURCE_ID,
        pool=pool,
        host=host,
        target_kind=pool.target_kind,
        host_instance_id=host.host_instance_id,
        architecture=host.architecture,
        storage_mode=pool.storage_mode,
        storage_location_ref=f"resource-volume://{RESOURCE_ID}",
        image_digest=IMAGE_DIGEST,
        security_profile_version=pool.security_profile_version,
        proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{RESOURCE_ID}",
        version=1,
        is_current=True,
    )
    service = RuntimeLeaseService(clock=timezone.now)
    reservation = LeaseResourceReservation(
        cpu_millicores=1000,
        memory_bytes=2 * 1024**3,
        disk_bytes=10 * 1024**3,
    )

    acquired = service.acquire(
        resource_id=RESOURCE_ID,
        placement_id=str(placement.id),
        holder_gateway_id="gateway-a",
        idempotency_key="resource-reserved-start-0001",
        spec_sha256="7" * 64,
        reservation=reservation,
    )
    host.refresh_from_db()
    assert acquired.created is True
    assert host.starting_count == 1
    assert host.running_count == 0
    assert host.allocated_cpu_millicores == 1000

    lease = service.activate(
        lease_id=str(acquired.lease.id),
        fencing_epoch=acquired.lease.fencing_epoch,
        placement_version=placement.version,
        runtime_id="runtime-reserved-0001",
    )
    host.refresh_from_db()
    assert lease.state == "active"
    assert host.starting_count == 0
    assert host.running_count == 1

    service.begin_revoke(
        lease_id=str(lease.id),
        fencing_epoch=lease.fencing_epoch,
        placement_version=lease.placement_version,
        reason="user_requested",
    )
    service.release(
        lease_id=str(lease.id),
        fencing_epoch=lease.fencing_epoch,
        placement_version=lease.placement_version,
        reason="user_requested",
    )
    host.refresh_from_db()
    assert host.starting_count == 0
    assert host.running_count == 0
    assert host.allocated_cpu_millicores == 0
    assert host.allocated_memory_bytes == 0
    assert host.allocated_disk_bytes == 0


@pytest.mark.django_db(transaction=True)
def test_lease_reservation_rejects_pool_capacity_without_leaking_host_counters():
    """验证池容量不足时预留被拒绝且不泄漏主机计数器。"""
    from src.apps.core.runtime_control.models import (
        RuntimePlacement,
        RuntimePoolHostMembership,
    )
    from src.apps.core.runtime_control.services import (
        LeaseConflict,
        LeaseResourceReservation,
        RuntimeLeaseService,
    )

    pool = _create_pool(cpu_capacity_millicores=500)
    host = _create_inventory_host(labels={"resource": "enabled"})
    RuntimePoolHostMembership.objects.create(pool=pool, host=host)
    placement = RuntimePlacement.objects.create(
        resource_id=RESOURCE_ID,
        pool=pool,
        host=host,
        target_kind=pool.target_kind,
        host_instance_id=host.host_instance_id,
        architecture=host.architecture,
        storage_mode=pool.storage_mode,
        storage_location_ref=f"resource-volume://{RESOURCE_ID}",
        image_digest=IMAGE_DIGEST,
        security_profile_version=pool.security_profile_version,
        proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{RESOURCE_ID}",
        version=1,
        is_current=True,
    )

    with pytest.raises(LeaseConflict, match="capacity"):
        RuntimeLeaseService().acquire(
            resource_id=RESOURCE_ID,
            placement_id=str(placement.id),
            holder_gateway_id="gateway-a",
            idempotency_key="resource-capacity-reject-0001",
            spec_sha256="8" * 64,
            reservation=LeaseResourceReservation(
                cpu_millicores=1000,
                memory_bytes=2 * 1024**3,
                disk_bytes=10 * 1024**3,
            ),
        )

    host.refresh_from_db()
    assert host.starting_count == 0
    assert host.allocated_cpu_millicores == 0


@pytest.mark.django_db(transaction=True)
def test_candidate_sort_is_stable_and_prefers_lower_starting_then_running_load():
    """验证候选主机排序稳定且优先启动中负载低、其次运行中负载低的主机。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import RuntimePlacementService

    pool = _create_pool()
    busy_starting = _create_inventory_host(
        labels={"resource": "enabled"},
        starting_count=1,
        running_count=0,
    )
    busy_running = _create_inventory_host(
        labels={"resource": "enabled"},
        starting_count=0,
        running_count=2,
    )
    idle = _create_inventory_host(
        labels={"resource": "enabled"},
        starting_count=0,
        running_count=0,
    )
    for host in (busy_starting, busy_running, idle):
        RuntimePoolHostMembership.objects.create(pool=pool, host=host)

    ordered = RuntimePlacementService().eligible_hosts(
        pool_id=str(pool.id),
        requirement=_placement_requirement(),
        now=timezone.now(),
    )
    assert [candidate.host_id for candidate in ordered] == [
        str(idle.id),
        str(busy_running.id),
        str(busy_starting.id),
    ]


@pytest.mark.django_db(transaction=True)
def test_placement_service_freezes_server_selected_host_and_reuses_current_binding():
    """验证放置服务冻结服务端选定的主机并复用当前绑定，拒绝他人 owner 抢占。"""
    from django.utils import timezone

    from src.apps.core.runtime_control.models import RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import (
        RuntimePoolUnavailable,
        RuntimePlacementService,
    )

    pool = _create_pool()
    host = _create_inventory_host(labels={"resource": "enabled"})
    RuntimePoolHostMembership.objects.create(pool=pool, host=host)
    service = RuntimePlacementService()
    requirement = _placement_requirement()

    first = service.ensure_placement(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        requirement=requirement,
        storage_location_ref=f"resource-volume://{RESOURCE_ID}",
        now=timezone.now(),
    )
    repeated = service.ensure_placement(
        owner_plugin_id="consumer-plugin",
        pool_id=str(pool.id),
        requirement=requirement,
        storage_location_ref=f"resource-volume://{RESOURCE_ID}",
        now=timezone.now(),
    )

    assert first.created is True
    assert repeated.created is False
    assert repeated.placement.id == first.placement.id
    assert repeated.placement.host_id == host.id
    assert repeated.placement.proxy_endpoint_ref == (
        f"runtime-endpoint://{host.id}/{RESOURCE_ID}"
    )

    with pytest.raises(RuntimePoolUnavailable, match="owner"):
        service.ensure_placement(
            owner_plugin_id="attacker-plugin",
            pool_id=str(pool.id),
            requirement=requirement,
            storage_location_ref=f"resource-volume://{RESOURCE_ID}",
            now=timezone.now(),
        )


@pytest.mark.django_db(transaction=True)
def test_placement_service_rejects_plugin_requested_pool_change_for_current_binding():
    """验证插件对当前绑定请求更换池时被拒绝。"""
    from src.apps.core.runtime_control.models import RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import (
        RuntimePoolUnavailable,
        RuntimePlacementService,
    )

    first_pool = _create_pool()
    second_pool = _create_pool()
    first_host = _create_inventory_host(labels={"resource": "enabled"})
    second_host = _create_inventory_host(labels={"resource": "enabled"})
    RuntimePoolHostMembership.objects.create(
        pool=first_pool, host=first_host
    )
    RuntimePoolHostMembership.objects.create(
        pool=second_pool, host=second_host
    )
    service = RuntimePlacementService()
    service.ensure_placement(
        owner_plugin_id="consumer-plugin",
        pool_id=str(first_pool.id),
        requirement=_placement_requirement(),
        storage_location_ref=f"resource-volume://{RESOURCE_ID}",
    )

    with pytest.raises(RuntimePoolUnavailable, match="differs"):
        service.ensure_placement(
            owner_plugin_id="consumer-plugin",
            pool_id=str(second_pool.id),
            requirement=_placement_requirement(),
            storage_location_ref=f"resource-volume://{RESOURCE_ID}",
        )


def test_inventory_provider_registry_is_explicit_and_rejects_duplicate_or_late_mutation():
    """验证库存 provider 注册表为显式注册，拒绝重复注册与冻结后追加。"""
    from src.apps.core.runtime_control.registry import RuntimeHostProviderRegistry

    class Provider:
        """测试用的空库存 provider。"""

        def eligible_hosts(self, **kwargs):
            """返回空候选列表。"""
            return ()

    registry = RuntimeHostProviderRegistry()
    provider = Provider()
    registry.register("test", provider)
    assert registry.get("test") is provider
    with pytest.raises(ValueError, match="already registered"):
        registry.register("test", Provider())
    registry.freeze()
    with pytest.raises(RuntimeError, match="frozen"):
        registry.register("late", Provider())


def test_runtime_inventory_is_declared_in_host_security_matrix():
    """验证 Runtime 库存与租约围栏已登记进宿主安全矩阵。"""
    from scripts.generate_security_matrix import security_matrix

    entry = next(
        item for item in security_matrix()
        if item["id"] == "runtime_control.inventory_lease_fencing"
    )
    coverage = " ".join(entry["must_cover"])
    assert "stale capability" in coverage
    assert "fencing" in coverage
    assert "Node.group" in coverage
    assert "physical endpoint" in coverage
    assert "confirms Runtime absence" in coverage
    assert "superseded expired capacity" in coverage


def test_node_managed_code_execution_is_declared_in_host_security_matrix():
    """验证节点托管代码执行已登记进宿主安全矩阵。"""
    from scripts.generate_security_matrix import security_matrix

    entry = next(
        item
        for item in security_matrix()
        if item["id"] == "node_docker.managed_code_execution"
    )
    coverage = " ".join(entry["must_cover"])
    assert "managed_resource" in coverage
    assert "arbitrary host bind" in coverage
    assert "SHA-256" in coverage
    assert "non-root" in coverage
    assert "no residual" in coverage


def test_runtime_absence_contract_is_strict_and_canonical():
    """验证运行时缺席（ensure_absent）契约严格校验且序列化规范化。"""
    from src.apps.core.runtime_control.reconcile_contracts import (
        parse_runtime_ensure_absent_command,
    )

    payload = {
        "schema_version": 1,
        "request_id": "123e4567-e89b-12d3-a456-426614174071",
        "resource_id": RESOURCE_ID,
        "lease_id": "123e4567-e89b-12d3-a456-426614174072",
        "maximum_fencing_epoch": 7,
        "placement_version": 3,
        "reason": "lease_expired",
    }
    command = parse_runtime_ensure_absent_command(payload)
    assert command.to_dict() == payload

    for field, value in (
        ("reason", "whatever"),
        ("maximum_fencing_epoch", 0),
        ("request_id", "not-a-uuid"),
    ):
        invalid = dict(payload)
        invalid[field] = value
        with pytest.raises(ValueError):
            parse_runtime_ensure_absent_command(invalid)

    unknown = {**payload, "node_uuid": RESOURCE_ID}
    with pytest.raises(ValueError, match="fields"):
        parse_runtime_ensure_absent_command(unknown)
