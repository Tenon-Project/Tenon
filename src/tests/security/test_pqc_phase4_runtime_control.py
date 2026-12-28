"""Phase 4 Workspace Runtime 后量子迁移与抗降级安全测试。"""

from __future__ import annotations

import base64
import datetime as dt
import json
import sys
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

_TRAINING_PYTHON = str(
    Path(__file__).resolve().parents[2]
    / "plugins"
    / "training"
    / "training-workspace"
    / "python"
)
if _TRAINING_PYTHON not in sys.path:
    sys.path.insert(0, _TRAINING_PYTHON)

from src.apps.core.runtime_control.gateway_tickets import (
    RUNTIME_TICKET_DOMAIN_SEPARATOR,
    RUNTIME_TICKET_VERSION,
    GatewayTicketIssuer,
)
from src.apps.core.runtime_control.pki import (
    is_allowed_runtime_pki_private_key,
    is_allowed_runtime_pki_public_key,
    public_keys_equal,
    verify_x509_certificate_signature,
)
from src.apps.core.runtime_control.release_attestation import RuntimeReleaseVerifier
from workspace_runtime_gateway.control import (
    CertificateIdentityError,
    RuntimePeerCertificateVerifier,
    TrustedRuntimeHost,
)
from workspace_runtime_gateway.security import GatewayTicketVerifier, TicketValidationError


def test_runtime_ticket_wrt2_mldsa87_and_rejects_wrt1_ed25519():
    """网关票据使用 wrt2 + ML-DSA-87 签发验签，旧 wrt1 与 Ed25519 被拒。"""
    now = 1_752_355_200
    sk = MLDSA87PrivateKey.generate()
    issuer = GatewayTicketIssuer("rt-pqc-1", sk)
    claims = {
        "schema_version": 1,
        "aud": "resource-gateway",
        "iat": now,
        "nbf": now - 1,
        "exp": now + 59,
        "ticket_id": str(uuid.uuid4()),
        "nonce": "nonce_0123456789abcdef0123456789",
        "resource_id": str(uuid.uuid4()),
        "user_id": 7,
        "lease_id": str(uuid.uuid4()),
        "fencing_epoch": 2,
        "placement_version": 1,
        "route_version": 1,
        "scopes": ["ide.connect"],
    }
    token = issuer.issue(claims)
    assert token.startswith(f"{RUNTIME_TICKET_VERSION}.rt-pqc-1.")
    assert RUNTIME_TICKET_VERSION == "wrt2"
    assert RUNTIME_TICKET_DOMAIN_SEPARATOR == b"tenon.runtime.ticket.v2\x00"

    verifier = GatewayTicketVerifier(
        public_keys={"rt-pqc-1": sk.public_key()},
        audience="resource-gateway",
        max_ttl_seconds=60,
    )
    verified = verifier.verify(token, now=now)
    assert verified.user_id == 7

    # 降级拒止：旧版 wrt1 与 Ed25519 公钥均必须失败
    forged_v1 = "wrt1." + token.split(".", 1)[1]
    with pytest.raises(TicketValidationError, match="version"):
        verifier.verify(forged_v1, now=now)

    ed_sk = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(TypeError, match="ML-DSA-87"):
        GatewayTicketVerifier(public_keys={"ed": ed_sk.public_key()})  # type: ignore[arg-type]


def test_runtime_release_attestation_v2_mldsa87_and_rejects_v1():
    """发布认证使用 v2 schema 与 ML-DSA-87，旧域和 v1 schema 一律拒止。"""
    now = dt.datetime(2026, 7, 14, 2, 0, 0, tzinfo=dt.UTC)
    sk = MLDSA87PrivateKey.generate()
    attestation = {
        "schema_version": 2,
        "key_id": "rel-pqc-1",
        "issued_at": int(now.timestamp()) - 60,
        "name": "runtime-base",
        "version": 8,
        "image_digest": "sha256:" + "a" * 64,
        "extension_digest": "sha256:" + "b" * 64,
        "architectures": ["x86_64"],
        "runtime_defaults": {"image_pull_policy": "never"},
        "config_schema_version": 2,
        "volume_schema_version": 3,
        "min_gateway_version": "1.2.0",
        "min_agent_version": "1.3.0",
        "min_protocol_version": 2,
        "sbom_ref": "minio-object://resource-releases/runtime-base-v8.sbom.json",
        "vulnerability_report": {
            "scanner": "trivy",
            "scanned_at": int(now.timestamp()) - 120,
            "critical_count": 0,
            "high_count": 0,
            "report_digest": "sha256:" + "c" * 64,
        },
    }
    canonical = json.dumps(
        attestation,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    sig = base64.urlsafe_b64encode(
        sk.sign(b"TENON_RUNTIME_RELEASE_V2\0" + canonical)
    ).rstrip(b"=").decode("ascii")
    assert len(sig) == 6170

    verifier = RuntimeReleaseVerifier({"rel-pqc-1": sk.public_key()}, now=lambda: now)
    result = verifier.verify({"attestation": attestation, "signature": sig})
    assert result["version"] == 8

    # 旧版 DOMAIN / schema_version 1 拒止
    attestation_v1 = {**attestation, "schema_version": 1}
    canonical_v1 = json.dumps(
        attestation_v1,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    sig_v1_domain = base64.urlsafe_b64encode(
        sk.sign(b"TENON_RUNTIME_RELEASE_V1\0" + canonical_v1)
    ).rstrip(b"=").decode("ascii")
    with pytest.raises(ValueError, match="signature"):
        verifier.verify({"attestation": attestation_v1, "signature": sig_v1_domain})

    sig_v2_domain_on_v1_schema = base64.urlsafe_b64encode(
        sk.sign(b"TENON_RUNTIME_RELEASE_V2\0" + canonical_v1)
    ).rstrip(b"=").decode("ascii")
    with pytest.raises(ValueError, match="schema version"):
        verifier.verify({"attestation": attestation_v1, "signature": sig_v2_domain_on_v1_schema})


def test_runtime_pki_allows_mldsa87_and_ecdsa_p384_and_rejects_ed25519_rsa():
    """Runtime PKI 只允许 ML-DSA-87 与 ECDSA P-384，拒绝 Ed25519 与 RSA。"""
    mldsa_sk = MLDSA87PrivateKey.generate()
    p384_sk = ec.generate_private_key(ec.SECP384R1())
    p256_sk = ec.generate_private_key(ec.SECP256R1())
    ed_sk = ed25519.Ed25519PrivateKey.generate()
    rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    assert is_allowed_runtime_pki_private_key(mldsa_sk) is True
    assert is_allowed_runtime_pki_public_key(mldsa_sk.public_key()) is True
    assert is_allowed_runtime_pki_private_key(p384_sk) is True
    assert is_allowed_runtime_pki_public_key(p384_sk.public_key()) is True
    assert public_keys_equal(mldsa_sk.public_key(), mldsa_sk.public_key()) is True

    assert is_allowed_runtime_pki_private_key(p256_sk) is False
    assert is_allowed_runtime_pki_public_key(ed_sk.public_key()) is False
    assert is_allowed_runtime_pki_private_key(rsa_sk) is False

    # 构造 ML-DSA-87 的 CA 与叶子证书，直接验证 X.509 签名校验可用
    now = dt.datetime(2026, 7, 14, 12, 0, tzinfo=dt.UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PQC Runtime CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(mldsa_sk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(mldsa_sk, None)
    )
    leaf_sk = MLDSA87PrivateKey.generate()
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Agent")]))
        .issuer_name(ca_name)
        .public_key(leaf_sk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier("spiffe://tenon/runtime/host/h1/instance/i1")]
            ),
            critical=False,
        )
        .sign(mldsa_sk, None)
    )
    verify_x509_certificate_signature(ca_cert.public_key(), leaf_cert)

    # Ed25519 CA 签发的 Ed25519 叶子证书必须被对端证书校验器拒绝
    ed_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Legacy Ed25519 CA")])
    ed_ca = (
        x509.CertificateBuilder()
        .subject_name(ed_ca_name)
        .issuer_name(ed_ca_name)
        .public_key(ed_sk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ed_sk, None)
    )
    ed_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Ed Leaf")]))
        .issuer_name(ed_ca_name)
        .public_key(ed_sk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier("spiffe://tenon/runtime/host/h1/instance/i1")]
            ),
            critical=False,
        )
        .sign(ed_sk, None)
    )
    peer_verifier = RuntimePeerCertificateVerifier(
        ca_certificates_pem=(ed_ca.public_bytes(serialization.Encoding.PEM),),
        clock=lambda: now,
    )
    with pytest.raises(CertificateIdentityError, match="invalid"):
        peer_verifier.verify_agent(
            ed_leaf.public_bytes(serialization.Encoding.PEM),
            TrustedRuntimeHost(
                host_id="h1",
                host_instance_id="i1",
                certificate_fingerprint_sha256=ed_leaf.fingerprint(hashes.SHA256()).hex(),
                certificate_serial=str(ed_leaf.serial_number),
                status="ready",
            ),
        )
