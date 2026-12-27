"""运行时发布声明测试：ML-DSA 签名验证、篡改拒绝与公钥文件加载。"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey


DOMAIN = b"TENON_RUNTIME_RELEASE_V2\0"


def _attestation(now: datetime) -> dict[str, object]:
    """构造一份完整的发布声明（attestation）测试数据。"""
    return {
        "schema_version": 2,
        "key_id": "release-key-2026",
        "issued_at": int(now.timestamp()) - 60,
        "name": "runtime-base",
        "version": 7,
        "image_digest": "sha256:" + "a" * 64,
        "extension_digest": "sha256:" + "b" * 64,
        "architectures": ["x86_64", "loongarch64"],
        "runtime_defaults": {"image_pull_policy": "never"},
        "config_schema_version": 2,
        "volume_schema_version": 3,
        "min_gateway_version": "1.2.0",
        "min_agent_version": "1.3.0",
        "min_protocol_version": 2,
        "sbom_ref": "minio-object://resource-releases/runtime-base-v7.sbom.json",
        "vulnerability_report": {
            "scanner": "trivy",
            "scanned_at": int(now.timestamp()) - 120,
            "critical_count": 0,
            "high_count": 0,
            "report_digest": "sha256:" + "c" * 64,
        },
    }


def _signed(private_key: MLDSA87PrivateKey, attestation: dict[str, object]):
    """对规范化后的发布声明做 ML-DSA 签名并返回声明与签名字典。"""
    canonical = json.dumps(
        attestation,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    signature = private_key.sign(DOMAIN + canonical)
    return {
        "attestation": attestation,
        "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
    }


def _verifier(public_key, now):
    """构造使用指定公钥与固定时钟的发布声明验证器。"""
    try:
        from src.apps.core.runtime_control.release_attestation import (
            RuntimeReleaseVerifier,
        )
    except ModuleNotFoundError:
        pytest.fail("RuntimeReleaseVerifier is not implemented")
    return RuntimeReleaseVerifier(
        {"release-key-2026": public_key},
        now=lambda: now,
        max_age_seconds=7 * 24 * 3600,
    )


def test_release_attestation_verifies_ed25519_and_returns_normalized_provenance():
    """合法签名验证通过并返回归一化的溯源字段。"""
    now = datetime(2026, 7, 14, 2, 0, 0, tzinfo=timezone.utc)
    private_key = MLDSA87PrivateKey.generate()
    attestation = _attestation(now)

    result = _verifier(private_key.public_key(), now).verify(
        _signed(private_key, attestation)
    )

    assert {key: value for key, value in result.items() if key not in {
        "signature_ref", "attestation_hash",
    }} == {
        "name": "runtime-base",
        "version": 7,
        "image_digest": "sha256:" + "a" * 64,
        "extension_digest": "sha256:" + "b" * 64,
        "architectures": ["x86_64", "loongarch64"],
        "runtime_defaults": {"image_pull_policy": "never"},
        "config_schema_version": 2,
        "volume_schema_version": 3,
        "min_gateway_version": "1.2.0",
        "min_agent_version": "1.3.0",
        "min_protocol_version": 2,
        "sbom_ref": "minio-object://resource-releases/runtime-base-v7.sbom.json",
        "release_key_id": "release-key-2026",
        "vulnerability_state": "clean",
        "verified_at": now,
    }
    assert result["signature_ref"] == (
        "resource-release://release-key-2026/" + result["attestation_hash"]
    )
    assert len(result["attestation_hash"]) == 64


def test_release_attestation_rejects_tampering_unknown_fields_and_vulnerabilities():
    """篡改字段、未知字段与存在漏洞的报告均被验证拒绝。"""
    from cryptography.exceptions import InvalidSignature

    now = datetime(2026, 7, 14, 2, 0, 0, tzinfo=timezone.utc)
    private_key = MLDSA87PrivateKey.generate()
    verifier = _verifier(private_key.public_key(), now)
    signed = _signed(private_key, _attestation(now))

    signed["attestation"]["version"] = 8
    with pytest.raises((ValueError, InvalidSignature), match="signature"):
        verifier.verify(signed)

    unknown = _attestation(now)
    unknown["unexpected"] = True
    with pytest.raises(ValueError, match="fields"):
        verifier.verify(_signed(private_key, unknown))

    vulnerable = _attestation(now)
    vulnerable["vulnerability_report"] = {
        **vulnerable["vulnerability_report"],
        "critical_count": 1,
    }
    with pytest.raises(ValueError, match="vulnerabil"):
        verifier.verify(_signed(private_key, vulnerable))


def test_release_attestation_preserves_signed_template_definition_metadata():
    """签名声明中的模板定义元数据原样透传。"""
    now = datetime(2026, 7, 14, 2, 0, 0, tzinfo=timezone.utc)
    private_key = MLDSA87PrivateKey.generate()
    attestation = _attestation(now)
    attestation["template_definition"] = {
        "lifecycle": "persistent",
        "startup_command": "code-server --bind-addr 0.0.0.0:8080",
        "health_check_path": "/healthz",
        "editor": "code-server",
        "code_repository_integration": True,
    }

    result = _verifier(private_key.public_key(), now).verify(
        _signed(private_key, attestation)
    )

    assert result["template_definition"] == attestation["template_definition"]


def test_release_public_key_file_loader_is_strict_and_supports_rotation(tmp_path):
    """公钥文件严格加载：支持多 key 轮换，重复 key_id 拒绝。"""
    from src.apps.core.runtime_control.release_attestation import (
        load_runtime_release_public_keys,
    )

    old_key = MLDSA87PrivateKey.generate().public_key()
    new_key = MLDSA87PrivateKey.generate().public_key()

    def encoded(public_key):
        """将公钥编码为 base64 原始字节文本。"""
        raw = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    path = tmp_path / "release-public-keys.json"
    path.write_text(
        json.dumps({
            "schema_version": 1,
            "keys": [
                {"key_id": "old", "public_key_base64": encoded(old_key)},
                {"key_id": "new", "public_key_base64": encoded(new_key)},
            ],
        }),
        encoding="utf-8",
    )

    assert tuple(load_runtime_release_public_keys(path)) == ("old", "new")

    path.write_text(
        json.dumps({
            "schema_version": 1,
            "keys": [
                {"key_id": "duplicate", "public_key_base64": encoded(old_key)},
                {"key_id": "duplicate", "public_key_base64": encoded(new_key)},
            ],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate"):
        load_runtime_release_public_keys(path)
