"""运行时主机注册测试：一次性令牌签发、CSR 绑定签名、能力校验与证书吊销。"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from src.apps.core.runtime_control.pki import (
    generate_runtime_pki_key,
    signing_hash_algorithm,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.utils import timezone


AGENT_DIGEST = "sha256:" + "a" * 64
NOW = dt.datetime(2026, 7, 14, 12, 0, tzinfo=dt.UTC)


class FakeGateway:
    """记录信任与吊销调用的网关替身。"""

    def __init__(self):
        """初始化信任与吊销两个调用记录列表。"""
        self.trusted = []
        self.revoked = []

    def trust_host_certificate(self, payload):
        """记录主机证书信任请求并返回信任结果。"""
        self.trusted.append(payload)
        return {
            "status": "trusted",
            "host_id": payload["host_id"],
            "host_instance_id": payload["host_instance_id"],
        }

    def revoke_host_certificate(self, payload):
        """记录主机证书吊销请求并返回吊销结果。"""
        self.revoked.append(payload)
        return {
            "status": "revoked",
            "host_id": payload["host_id"],
            "host_instance_id": payload["host_instance_id"],
        }


def _ca_files(tmp_path):
    """生成自签测试 CA 证书与私钥文件并返回路径对。"""
    key = generate_runtime_pki_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Runtime Test CA")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, algorithm=signing_hash_algorithm(key))
    )
    cert_file = tmp_path / "ca.pem"
    key_file = tmp_path / "ca.key"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file, key_file


def _csr(host_id: str, host_instance_id: str):
    """生成带 SPIFFE URI  SAN 的主机 CSR，返回私钥与 PEM 文本。"""
    key = generate_runtime_pki_key()
    uri = (
        "spiffe://tenon/runtime/host/"
        f"{host_id}/instance/{host_instance_id}"
    )
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, f"runtime-agent-{host_id}")]
            )
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]),
            critical=False,
        )
        .sign(key, algorithm=signing_hash_algorithm(key))
    )
    return key, request.public_bytes(serialization.Encoding.PEM).decode()


def _capability(host, challenge: str, **overrides):
    """构造完整能力声明载荷，可用 overrides 覆盖个别字段。"""
    value = {
        "schema_version": 1,
        "contract": "runtime.v1",
        "host_id": str(host.id),
        "host_instance_id": str(host.host_instance_id),
        "agent_version": "1.0.0",
        "agent_digest": AGENT_DIGEST,
        "architecture": host.architecture,
        "challenge": challenge,
        "reported_at": int(NOW.timestamp()),
        "container": True,
        "non_root": True,
        "cgroup_v2": True,
        "disk_hard_quota": True,
        "inode_quota": True,
        "io_limit": True,
        "network_namespace": True,
        "reverse_proxy": True,
        "reverse_tunnel": True,
        "storage_modes": list(host.storage_modes),
    }
    value.update(overrides)
    return value


def _host():
    """创建一台容量充足的专用测试主机。"""
    from src.apps.core.runtime_control.models import (
        RuntimeHostKind,
        RuntimeHost,
    )

    return RuntimeHost.objects.create(
        display_name="enrollment-host",
        host_kind=RuntimeHostKind.DEDICATED,
        host_instance_id=uuid.uuid4(),
        architecture="x86_64",
        labels={"resource": "enabled"},
        capabilities={},
        storage_modes=["node_local"],
        cpu_capacity_millicores=8000,
        memory_capacity_bytes=16 * 1024**3,
        disk_capacity_bytes=200 * 1024**3,
        max_running=8,
        max_starting=2,
    )


def _service(tmp_path, gateway):
    """构造使用测试 CA 与固定时钟的注册服务实例。"""
    from src.apps.core.runtime_control.enrollment import (
        RuntimeEnrollmentService,
    )
    from src.apps.user_manager.models import User

    User.objects.get_or_create(
        id=101,
        defaults={
            "userName": "runtime-admin",
            "realName": "Runtime Admin",
            "email": "runtime-admin@test.invalid",
            "password": "test",
            "passwordSalt": "runtime-enrollment-test-salt",
            "disable": False,
            "isNewUser": False,
        },
    )

    cert_file, key_file = _ca_files(tmp_path)
    return RuntimeEnrollmentService(
        gateway_client=gateway,
        ca_certificate_file=cert_file,
        ca_private_key_file=key_file,
        allowed_agent_digests=frozenset({AGENT_DIGEST}),
        gateway_server_name="resource-gateway.internal",
        gateway_certificate_sha256="b" * 64,
        clock=lambda: NOW,
    )


@pytest.mark.django_db(transaction=True)
def test_one_time_enrollment_signs_bound_csr_and_activates_gateway_trust(tmp_path):
    """一次性注册：签发绑定 CSR 的证书、激活网关信任且令牌只能消费一次。"""
    from src.apps.core.runtime_control.models import (
        RuntimeHostStatus,
        RuntimeEnrollmentToken,
        RuntimeHostCertificate,
    )

    host = _host()
    gateway = FakeGateway()
    service = _service(tmp_path, gateway)
    issued = service.issue_token(
        host_id=str(host.id),
        actor_user_id=101,
        ttl_seconds=600,
    )
    assert issued["token"].startswith("wrte_")
    assert len(issued["challenge"]) >= 32
    token_row = RuntimeEnrollmentToken.objects.get(host=host)
    assert issued["token"] not in token_row.token_hash
    assert token_row.token_hash_prefix == token_row.token_hash[:16]

    _private_key, csr_pem = _csr(str(host.id), str(host.host_instance_id))
    result = service.enroll(
        token=issued["token"],
        csr_pem=csr_pem,
        capability_value=_capability(host, issued["challenge"]),
    )

    certificate = x509.load_pem_x509_certificate(result["certificate_pem"].encode())
    assert certificate.extensions.get_extension_for_class(
        x509.ExtendedKeyUsage
    ).value == x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])
    assert result["gateway_server_name"] == "resource-gateway.internal"
    assert result["gateway_control_host"] == "resource-gateway.internal"
    assert result["gateway_certificate_sha256"] == "b" * 64
    assert result["gateway_control_port"] == 8443
    host.refresh_from_db()
    assert host.status == RuntimeHostStatus.READY
    assert host.client_cert_sha256 == certificate.fingerprint(hashes.SHA256()).hex()
    assert host.capability_verified_at == timezone.make_aware(
        NOW.replace(tzinfo=None), timezone=dt.UTC
    )
    assert len(gateway.trusted) == 2
    assert [item["status"] for item in gateway.trusted] == ["verifying", "ready"]
    assert RuntimeHostCertificate.objects.get(host=host).state == "active"
    token_row.refresh_from_db()
    assert token_row.consumed_at is not None

    with pytest.raises(ValueError, match="invalid or expired"):
        service.enroll(
            token=issued["token"],
            csr_pem=csr_pem,
            capability_value=_capability(host, issued["challenge"]),
        )


@pytest.mark.django_db(transaction=True)
def test_enrollment_rejects_wrong_identity_digest_and_capability_challenge(tmp_path):
    """错误 CSR 身份、Agent 摘要或 challenge 均被注册拒绝。"""
    host = _host()
    service = _service(tmp_path, FakeGateway())
    issued = service.issue_token(
        host_id=str(host.id), actor_user_id=101, ttl_seconds=600
    )
    _key, wrong_csr = _csr(str(uuid.uuid4()), str(host.host_instance_id))
    _key, valid_csr = _csr(str(host.id), str(host.host_instance_id))

    with pytest.raises(ValueError, match="CSR identity"):
        service.enroll(
            token=issued["token"],
            csr_pem=wrong_csr,
            capability_value=_capability(host, issued["challenge"]),
        )
    with pytest.raises(ValueError, match="digest"):
        service.enroll(
            token=issued["token"],
            csr_pem=valid_csr,
            capability_value=_capability(
                host, issued["challenge"], agent_digest="sha256:" + "c" * 64
            ),
        )
    with pytest.raises(ValueError, match="challenge"):
        service.enroll(
            token=issued["token"],
            csr_pem=valid_csr,
            capability_value=_capability(host, "wrong-" + issued["challenge"]),
        )


@pytest.mark.django_db(transaction=True)
def test_hostile_pool_enrollment_requires_all_hard_isolation_capabilities(tmp_path):
    """敌意多租户池要求主机具备全部硬隔离能力，缺一项即拒绝。"""
    from src.apps.core.runtime_control.models import (
        RuntimePool,
        RuntimePoolHostMembership,
    )

    host = _host()
    pool = RuntimePool.objects.create(
        name="hostile-pool",
        target_kind="dedicated_hosts",
        architectures=["x86_64"],
        label_selector={"resource": "enabled"},
        security_mode="hostile_multi_tenant",
        storage_mode="node_local",
        allowed_image_digests=["sha256:" + "d" * 64],
        cpu_capacity_millicores=8000,
        memory_capacity_bytes=16 * 1024**3,
        disk_capacity_bytes=200 * 1024**3,
        max_running=8,
        max_starting=2,
        network_policy={},
    )
    RuntimePoolHostMembership.objects.create(pool=pool, host=host)
    service = _service(tmp_path, FakeGateway())
    issued = service.issue_token(
        host_id=str(host.id), actor_user_id=101, ttl_seconds=600
    )
    _key, csr_pem = _csr(str(host.id), str(host.host_instance_id))

    with pytest.raises(ValueError, match="hostile multi-tenant"):
        service.enroll(
            token=issued["token"],
            csr_pem=csr_pem,
            capability_value=_capability(
                host,
                issued["challenge"],
                disk_hard_quota=False,
            ),
        )


@pytest.mark.django_db(transaction=True)
def test_admin_revocation_blocks_gateway_before_marking_certificate_revoked(tmp_path):
    """管理员吊销：网关先阻断，主机与证书状态随后落库为已吊销。"""
    from src.apps.core.runtime_control.models import (
        RuntimeHostStatus,
        RuntimeHostCertificate,
    )

    host = _host()
    gateway = FakeGateway()
    service = _service(tmp_path, gateway)
    issued = service.issue_token(
        host_id=str(host.id), actor_user_id=101, ttl_seconds=600
    )
    _key, csr_pem = _csr(str(host.id), str(host.host_instance_id))
    service.enroll(
        token=issued["token"],
        csr_pem=csr_pem,
        capability_value=_capability(host, issued["challenge"]),
    )
    host.refresh_from_db()
    gateway.trusted.clear()
    gateway.revoked.clear()

    result = service.revoke_host(
        host_id=str(host.id),
        actor_user_id=101,
        reason="Runtime Host was decommissioned",
    )

    assert result == {"host_id": str(host.id), "status": "revoked"}
    assert gateway.trusted[0]["status"] == "offline"
    assert gateway.revoked[0]["certificate_serial"] == host.certificate_serial
    host.refresh_from_db()
    assert host.status == RuntimeHostStatus.REVOKED
    assert host.draining is True
    assert RuntimeHostCertificate.objects.get(host=host).state == "revoked"


def test_security_matrix_covers_runtime_host_enrollment_rotation_and_heartbeat():
    """安全矩阵覆盖注册、CSR、证书轮换、心跳与网关重启等要点。"""
    from scripts.generate_security_matrix import security_matrix

    entry = next(
        item
        for item in security_matrix()
        if item["id"] == "runtime_control.inventory_lease_fencing"
    )
    coverage = " ".join(entry["must_cover"])
    assert "one-time enrollment" in coverage
    assert "CSR" in coverage
    assert "certificate rotation" in coverage
    assert "heartbeat" in coverage
    assert "Gateway restart" in coverage
    assert "Panel-local bootstrap" in coverage
    assert "host-network" in coverage
    assert "image digest" in coverage
