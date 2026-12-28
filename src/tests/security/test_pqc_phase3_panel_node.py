"""Phase 3 Panel ↔ Node 后量子协议切换安全测试。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from django.test import override_settings

from src.apps.auth.api.auth.node_auth import verify_node_signature
from src.apps.core.crypto.symmetric import encrypt_ephemeral_token
from src.apps.node_manager.services.terminal_credentials import TerminalCredentialService
from src.apps.plugin.core.node_bundle_signing import (
    BUNDLE_SIGNATURE_SCHEMA,
    BUNDLE_SIGNATURE_SCHEME,
    NodePluginBundleSigner,
)
from src.util.signUtil import generate_signature as panel_generate_signature
from src.util.signUtil import verify_signature as panel_verify_signature


def _node_repo_root() -> Path:
    """返回伴生 Node 仓库的根目录路径。"""
    return Path(__file__).resolve().parents[3] / "node"


def test_panel_node_bundle_signing_mldsa87_roundtrip_and_ed25519_rejected():
    """插件包用 ML-DSA-87 签名可跨仓验签，旧 ed25519/v1 被降级拒止。"""
    node_root = str(_node_repo_root())
    if node_root not in sys.path:
        sys.path.insert(0, node_root)
    from node_agent.plugins.bundle_trust import verify_bundle_signature
    from node_agent.protocol.parsers import parse_plugin_sync

    signer = NodePluginBundleSigner.from_seed(bytes(range(32)))
    assert signer.key_id.startswith("mldsa87:")
    descriptor = signer.public_key_descriptor()

    sig_fields = signer.sign(
        plugin_id="demo-plugin",
        version="1.0.0",
        sha256="a" * 64,
        size_bytes=128,
        archive_format="tar.gz",
        sync_request_id="2ae19ef2-8df6-4a62-9ded-e6423cf7ed71",
        lifetime_seconds=300,
    )
    assert sig_fields["signature_schema"] == BUNDLE_SIGNATURE_SCHEMA == "tenon.node-plugin-bundle.v2"
    assert sig_fields["signature_scheme"] == BUNDLE_SIGNATURE_SCHEME == "ml-dsa-87"
    assert len(base64.b64decode(str(sig_fields["bundle_signature"]))) == 4627

    payload = parse_plugin_sync({
        "plugin_id": "demo-plugin",
        "version": "1.0.0",
        "bundle_url": "https://objects.invalid/demo.tar.gz",
        "sha256": "a" * 64,
        "size_bytes": 128,
        "archive_format": "tar.gz",
        "sync_request_id": "2ae19ef2-8df6-4a62-9ded-e6423cf7ed71",
        **sig_fields,
    })
    cfg = {"plugin_runtime": {"trusted_signing_keys": [descriptor]}}
    verify_bundle_signature(payload, config_getter=lambda: cfg)

    # 降级拒止：旧版 ed25519 / v1 schema 必须被 Node 拒绝
    downgraded = parse_plugin_sync({
        **payload.__dict__,
        "signature_schema": "tenon.node-plugin-bundle.v1",
        "signature_scheme": "ed25519",
    })
    with pytest.raises(ValueError, match="不受支持"):
        verify_bundle_signature(downgraded, config_getter=lambda: cfg)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
def test_panel_node_hmac_sha512_cross_verify_and_sha256_rejected():
    """Panel 与 Node 的 HMAC-SHA512 签名互验通过，旧 SHA-256 一律拒绝。"""
    node_root = str(_node_repo_root())
    if node_root not in sys.path:
        sys.path.insert(0, node_root)
    from node_agent.protocol.signing import generate_signature as agent_generate_signature
    from node_agent.protocol.signing import verify_signature as agent_verify_signature
    from utils.auth import generate_node_signature
    from utils.signUtil import generate_signature as node_generate_signature
    from utils.signUtil import verify_signature as node_verify_signature

    secret = "shared-node-secret-2026"
    action = "execute:run_shell"
    payload = {"cmd": "uname -a"}

    # Panel 签 -> Node 验；Node 签 -> Panel 验；覆盖 node_agent.protocol.signing 与 utils.signUtil
    p_sig = panel_generate_signature(secret, action, payload)
    assert len(p_sig["signature"]) == 128
    assert node_verify_signature(secret, action, payload, p_sig) is True
    assert agent_verify_signature(secret, action, payload, p_sig) is True

    n_sig = node_generate_signature(secret, action, payload)
    assert len(n_sig["signature"]) == 128
    assert panel_verify_signature(secret, action, payload, n_sig, nonce_scope="scope-1") is True

    a_sig = agent_generate_signature(secret, action, payload)
    assert len(a_sig["signature"]) == 128
    assert panel_verify_signature(secret, action, payload, a_sig, nonce_scope="scope-2") is True

    # 拒绝旧 HMAC-SHA256 签名
    legacy_msg = f"{action}:{p_sig['timestamp']}:legacy-nonce:{hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()}"
    legacy_sig = {
        "timestamp": p_sig["timestamp"],
        "nonce": "legacy-nonce",
        "signature": hmac.new(secret.encode(), legacy_msg.encode(), hashlib.sha256).hexdigest(),
    }
    assert panel_verify_signature(secret, action, payload, legacy_sig) is False
    assert node_verify_signature(secret, action, payload, legacy_sig) is False
    assert agent_verify_signature(secret, action, payload, legacy_sig) is False

    # Node Auth HMAC-SHA512 互验及 SHA-256 拒止
    auth_sig = generate_node_signature("node-1", secret)
    assert len(auth_sig["signature"]) == 128
    assert verify_node_signature(secret, "node-1", auth_sig["timestamp"], auth_sig["signature"], auth_sig["nonce"]) is True
    legacy_auth = hmac.new(
        secret.encode(),
        f"node-1:{auth_sig['timestamp']}:{auth_sig['nonce']}".encode(),
        hashlib.sha256,
    ).hexdigest()
    assert verify_node_signature(secret, "node-1", auth_sig["timestamp"], legacy_auth, auth_sig["nonce"]) is False


def test_panel_node_terminal_ephemeral_aes256gcm_and_fernet_rejected():
    """终端临时凭据用 AES-256-GCM 信封传输，旧 Fernet 票据被拒绝。"""
    node_root = str(_node_repo_root())
    if node_root not in sys.path:
        sys.path.insert(0, node_root)
    from utils.crypto import NodeCryptoError, decrypt_ephemeral_token

    token = "node-secret-token"
    encrypted = encrypt_ephemeral_token(
        token.encode("utf-8"),
        {"password": "ssh-root-pass"},
        domain="node_terminal_credential",
        ttl_seconds=TerminalCredentialService.ttl_seconds if hasattr(TerminalCredentialService, "ttl_seconds") else 30,
    )
    assert encrypted.startswith("enc:v2:")
    data = decrypt_ephemeral_token(
        token.encode("utf-8"),
        encrypted,
        domain="node_terminal_credential",
        max_age_seconds=45,
    )
    assert data["password"] == "ssh-root-pass"

    # 旧 Fernet 票据必须被 Node 拒绝
    legacy_key = base64.urlsafe_b64encode(hashlib.sha256(token.encode("utf-8")).digest())
    legacy_ct = Fernet(legacy_key).encrypt(b'{"password":"x","issued_at":1,"expires_at":9999999999}').decode("utf-8")
    with pytest.raises(NodeCryptoError):
        decrypt_ephemeral_token(
            token.encode("utf-8"),
            legacy_ct,
            domain="node_terminal_credential",
            max_age_seconds=45,
        )
