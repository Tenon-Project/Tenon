"""Phase 2 ML-KEM-1024 密码传输安全与跨语言互操作测试。"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from django.test import override_settings

from src.apps.core.crypto.password_kem import (
    KEM_ALGORITHM_LABEL,
    KEM_ENVELOPE_VERSION,
    PasswordKemError,
    decrypt_password_envelope,
    encrypt_password_envelope,
    get_active_public_key_bundle,
)
from src.util.cache_keys import CACHE_KEY_PWD_KEM_ACTIVE


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
def test_password_kem_roundtrip_dual_window_and_tamper_rejection():
    """口令信封可往返解密，密钥轮换后宽限窗口仍可读，篡改一律拒绝。"""
    from django.core.cache import cache

    cache.clear()
    bundle1 = get_active_public_key_bundle()
    assert bundle1["envelope_version"] == KEM_ENVELOPE_VERSION
    assert bundle1["algorithm"] == KEM_ALGORITHM_LABEL

    # 同一活跃窗口返回同一公钥 key_id
    bundle1_again = get_active_public_key_bundle()
    assert bundle1_again["key_id"] == bundle1["key_id"]

    envelope1 = encrypt_password_envelope("My$ecretP@ss2026", bundle1)
    assert envelope1.startswith(f"pqc1.{bundle1['key_id']}.")
    assert decrypt_password_envelope(envelope1) == "My$ecretP@ss2026"

    # 模拟 active 密钥到期轮换（删除 active 指针但保留宽限密钥窗口），旧信封仍可在宽限期解密
    cache.delete(CACHE_KEY_PWD_KEM_ACTIVE)
    bundle2 = get_active_public_key_bundle()
    assert bundle2["key_id"] != bundle1["key_id"]
    assert decrypt_password_envelope(envelope1) == "My$ecretP@ss2026"

    # 拒绝旧 RSA Base64、错误版本、错误 key_id、篡改 AAD/密文
    with pytest.raises(PasswordKemError):
        decrypt_password_envelope("legacyRsaBase64Ciphertext==")
    with pytest.raises(PasswordKemError):
        decrypt_password_envelope(envelope1.replace("pqc1.", "rsa1.", 1))
    with pytest.raises(PasswordKemError):
        decrypt_password_envelope(envelope1.replace(bundle1["key_id"], bundle2["key_id"], 1))

    parts = envelope1.split(".")
    parts[4] = parts[4][:-2] + ("AA" if parts[4][-2:] != "AA" else "BB")
    with pytest.raises(PasswordKemError):
        decrypt_password_envelope(".".join(parts))


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
def test_password_kem_python_node_noble_cross_interop():
    """验证前端 @noble/post-quantum + @noble/ciphers 生成的 pqc1 信封可被 Python 后端正确解密。"""
    from django.core.cache import cache

    cache.clear()
    bundle = get_active_public_key_bundle()
    web_dir = Path(__file__).resolve().parents[3] / "web_develop"
    script = (
        "import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';"
        "import { gcm } from '@noble/ciphers/aes.js';"
        "import { hkdf } from '@noble/hashes/hkdf.js';"
        "import { sha384 } from '@noble/hashes/sha2.js';"
        "import crypto from 'node:crypto';"
        f"const bundle = {json.dumps(bundle)};"
        "const pub = new Uint8Array(Buffer.from(bundle.public_key, 'base64'));"
        "const { cipherText, sharedSecret } = ml_kem1024.encapsulate(pub);"
        "const aesKey = hkdf(sha384, sharedSecret, Buffer.from(bundle.key_id, 'ascii'), Buffer.from('tenon.pwd.transport.pqc1', 'ascii'), 32);"
        "const nonce = crypto.randomBytes(12);"
        "const aad = Buffer.from(`pqc1.${bundle.key_id}`, 'ascii');"
        "const aeadCt = gcm(aesKey, nonce, aad).encrypt(new TextEncoder().encode('CrossInterop#2026!'));"
        "const b64u = (u) => Buffer.from(u).toString('base64url');"
        "console.log(`pqc1.${bundle.key_id}.${b64u(cipherText)}.${b64u(nonce)}.${b64u(aeadCt)}`);"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(web_dir),
        check=True,
        capture_output=True,
        text=True,
    )
    envelope = proc.stdout.strip()
    assert envelope.startswith(f"pqc1.{bundle['key_id']}.")
    assert decrypt_password_envelope(envelope) == "CrossInterop#2026!"
