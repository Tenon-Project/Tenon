"""节点 mTLS 可信代理与证书绑定测试。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from src.apps.auth.api.auth.node_mtls import verify_node_mtls_identity


def _client_certificate() -> tuple[str, str]:
    """生成测试客户端证书及 SHA-256 指纹。"""
    private_key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "node-test")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(private_key, algorithm=None)
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return quote(pem, safe=""), certificate.fingerprint(hashes.SHA256()).hex()


def test_required_mtls_accepts_verified_certificate_from_trusted_proxy() -> None:
    """可信反代完成链验证且指纹绑定时应通过。"""
    encoded_certificate, fingerprint = _client_certificate()
    request = SimpleNamespace(META={
        "REMOTE_ADDR": "127.0.0.1",
        "HTTP_X_SSL_CLIENT_VERIFY": "SUCCESS",
        "HTTP_X_SSL_CLIENT_CERT": encoded_certificate,
        "HTTP_X_NODE_MTLS_PROXY_SECRET": "p" * 32,
    })
    node = SimpleNamespace(tls_client_cert_sha256=fingerprint)
    with patch.dict("os.environ", {
        "NODE_MTLS_MODE": "required",
        "NODE_MTLS_TRUSTED_PROXY_CIDRS": "127.0.0.1/32",
        "NODE_MTLS_PROXY_SECRET": "p" * 32,
    }, clear=False):
        assert verify_node_mtls_identity(request, node) == (True, "")


def test_forged_certificate_headers_from_untrusted_client_are_rejected() -> None:
    """直连客户端不得伪造 Nginx 证书验证头。"""
    encoded_certificate, fingerprint = _client_certificate()
    request = SimpleNamespace(META={
        "REMOTE_ADDR": "203.0.113.10",
        "HTTP_X_SSL_CLIENT_VERIFY": "SUCCESS",
        "HTTP_X_SSL_CLIENT_CERT": encoded_certificate,
        "HTTP_X_NODE_MTLS_PROXY_SECRET": "p" * 32,
    })
    node = SimpleNamespace(tls_client_cert_sha256=fingerprint)
    with patch.dict("os.environ", {
        "NODE_MTLS_MODE": "required",
        "NODE_MTLS_TRUSTED_PROXY_CIDRS": "127.0.0.1/32",
        "NODE_MTLS_PROXY_SECRET": "p" * 32,
    }, clear=False):
        valid, error = verify_node_mtls_identity(request, node)
    assert valid is False
    assert "可信" in error


def test_required_mtls_rejects_node_without_bound_certificate() -> None:
    """required 模式不得退回仅 HMAC 认证。"""
    request = SimpleNamespace(META={"REMOTE_ADDR": "127.0.0.1"})
    node = SimpleNamespace(tls_client_cert_sha256="")
    with patch.dict("os.environ", {"NODE_MTLS_MODE": "required"}, clear=False):
        valid, error = verify_node_mtls_identity(request, node)
    assert valid is False
    assert "未绑定" in error


def test_optional_mtls_preserves_unbound_node_migration_path() -> None:
    """optional 模式仅对已绑定节点强制证书，便于渐进迁移。"""
    request = SimpleNamespace(META={"REMOTE_ADDR": "203.0.113.10"})
    node = SimpleNamespace(tls_client_cert_sha256="")
    with patch.dict("os.environ", {"NODE_MTLS_MODE": "optional"}, clear=False):
        assert verify_node_mtls_identity(request, node) == (True, "")


def test_trusted_proxy_cidr_cannot_forge_certificate_headers_without_secret() -> None:
    """即使命中可信 CIDR，缺少独立反代密钥也不得接受证书头。"""
    encoded_certificate, fingerprint = _client_certificate()
    request = SimpleNamespace(META={
        "REMOTE_ADDR": "127.0.0.1",
        "HTTP_X_SSL_CLIENT_VERIFY": "SUCCESS",
        "HTTP_X_SSL_CLIENT_CERT": encoded_certificate,
        "HTTP_X_NODE_MTLS_PROXY_SECRET": "wrong-secret",
    })
    node = SimpleNamespace(tls_client_cert_sha256=fingerprint)
    with patch.dict("os.environ", {
        "NODE_MTLS_MODE": "required",
        "NODE_MTLS_TRUSTED_PROXY_CIDRS": "127.0.0.1/32",
        "NODE_MTLS_PROXY_SECRET": "p" * 32,
    }, clear=False):
        valid, error = verify_node_mtls_identity(request, node)
    assert valid is False
    assert "代理身份" in error
