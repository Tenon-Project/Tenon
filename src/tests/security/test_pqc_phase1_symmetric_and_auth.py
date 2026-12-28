"""Phase 1 后量子密码基础设施与认证加固安全测试。"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import jwt
import pytest
from cryptography.fernet import Fernet
from django.core.management import call_command
from django.test import override_settings

from src.apps.container_image.models import DockerRegistryAccount
from src.apps.container_image.utils.crypto import (
    decrypt_registry_password,
    encrypt_registry_password,
)
from src.apps.core.crypto.symmetric import (
    CryptoSymmetricError,
    LegacyCipherRejectedError,
    SymmetricCipher,
    is_v2_ciphertext,
)
from src.apps.install.api import config_manager
from src.apps.node_manager.models import Node, NodeSshCredential
from src.apps.node_manager.services.node_installer.credential_store import (
    decrypt_text as decrypt_ssh_text,
    encrypt_text as encrypt_ssh_text,
)
from src.apps.node_manager.utils.nodeUtil import (
    decrypt_node_token_secret,
    encrypt_node_token_secret,
)
from src.apps.plugin.core.secrets import SecretService
from src.apps.plugin.models import Plugin, PluginSecret
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import verify_username_and_password
from src.util.jwtUtils import (
    JWT_ALGORITHM,
    JWT_SECRET,
    TokenInvalid,
    generate_access_token,
    verify_token,
)
from src.util.passwordUtils import encrypt_password, needs_password_rehash, verify_password


def test_symmetric_cipher_roundtrip_tamper_and_domain_isolation():
    """对称加解密可往返，篡改密文与跨域解密均失败。"""
    c1 = SymmetricCipher(b"super-secret-master-key", domain="node_token")
    c2 = SymmetricCipher(b"super-secret-master-key", domain="plugin_secret")

    ct = c1.encrypt("hello-secret")
    assert is_v2_ciphertext(ct)
    assert c1.decrypt(ct) == b"hello-secret"

    # 域隔离：不同 domain 密钥及 AAD 均不同
    with pytest.raises(CryptoSymmetricError):
        c2.decrypt(ct)

    # 篡改密文认证失败
    tampered = ct[:-2] + ("AA" if ct[-2:] != "AA" else "BB")
    with pytest.raises(CryptoSymmetricError):
        c1.decrypt(tampered)


def test_legacy_fernet_read_and_rejection_policy(monkeypatch):
    """旧 Fernet 密文按开关决定可读或拒绝。"""
    master = b"master-key-for-legacy-test"
    legacy_key = base64.urlsafe_b64encode(hashlib.sha256(master).digest())
    legacy_token = Fernet(legacy_key).encrypt(b"legacy-secret-value").decode("utf-8")

    cipher = SymmetricCipher(master, domain="node_token")
    monkeypatch.setenv("TENON_ALLOW_LEGACY_FERNET_READ", "1")
    assert cipher.decrypt(legacy_token, legacy_fernet_key=legacy_key) == b"legacy-secret-value"

    monkeypatch.setenv("TENON_ALLOW_LEGACY_FERNET_READ", "0")
    with pytest.raises(LegacyCipherRejectedError):
        cipher.decrypt(legacy_token, legacy_fernet_key=legacy_key)


@pytest.mark.django_db
def test_migrate_crypto_secrets_reencrypts_legacy_fernet_rows(tmp_path, monkeypatch):
    """迁移命令把各类存量 Fernet 密文统一重加密为 v2 格式。"""
    from django.conf import settings

    secret_bytes = settings.SECRET_KEY.encode("utf-8")
    legacy_key = base64.urlsafe_b64encode(hashlib.sha256(secret_bytes).digest())
    legacy_fernet = Fernet(legacy_key)

    node = Node.objects.create(
        name="legacy-node",
        token_hash="h",
        token_salt="s",
        token_ciphertext=legacy_fernet.encrypt(b"raw-node-token").decode("utf-8"),
    )
    NodeSshCredential.objects.create(
        node=node,
        host="127.0.0.1",
        port=22,
        username="root",
        auth_method=1,
        secret_ciphertext=legacy_fernet.encrypt(b"ssh-pass").decode("utf-8"),
        passphrase_ciphertext="",
    )
    reg = DockerRegistryAccount.objects.create(
        name="legacy-reg",
        registry_url="https://reg.example.com",
        username="u",
        auth_enabled=True,
        encrypted_password=legacy_fernet.encrypt(b"reg-pass").decode("utf-8"),
    )
    plugin = Plugin.objects.create(
        name="legacy-plug",
        version="1.0.0",
        directory_name="legacy_plug",
    )
    svc = SecretService()
    legacy_plugin_ct = Fernet(svc._get_legacy_fernet_key()).encrypt(b"plug-val").decode("utf-8")
    psec = PluginSecret.objects.create(
        plugin=plugin,
        namespace="default",
        key="api_key",
        encrypted_value=legacy_plugin_ct,
        key_version=1,
    )

    cfg_path = tmp_path / "config.json"
    bootstrap_raw = b"b" * 32
    bootstrap_b64 = base64.urlsafe_b64encode(bootstrap_raw).decode("ascii")
    cfg_payload = {
        "installed": True,
        "security": {"config_encryption_key": bootstrap_b64},
        "database": {
            "password": {
                config_manager.ENCRYPTED_VALUE_MARKER: config_manager.ENCRYPTED_VALUE_VERSION,
                "value": Fernet(base64.urlsafe_b64encode(bootstrap_raw)).encrypt(b"db-secret").decode("utf-8"),
            }
        },
    }
    cfg_path.write_text(json.dumps(cfg_payload), encoding="utf-8")
    monkeypatch.setattr(config_manager, "CONFIG_FILE", cfg_path)
    monkeypatch.setattr(config_manager, "_ensure_data_dir", lambda: tmp_path.mkdir(parents=True, exist_ok=True))

    # 先 dry-run 不修改磁盘/DB
    call_command("migrate_crypto_secrets", "--dry-run", "--verify")
    node.refresh_from_db()
    assert node.token_ciphertext.startswith("gAAAAA")

    # 正式迁移
    call_command("migrate_crypto_secrets", "--verify")
    node.refresh_from_db()
    reg.refresh_from_db()
    psec.refresh_from_db()
    cred = NodeSshCredential.objects.get(node=node)

    assert is_v2_ciphertext(node.token_ciphertext)
    assert is_v2_ciphertext(cred.secret_ciphertext)
    assert is_v2_ciphertext(reg.encrypted_password)
    assert is_v2_ciphertext(psec.encrypted_value)

    migrated_cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    assert is_v2_ciphertext(migrated_cfg["database"]["password"]["value"])

    # 关闭旧 Fernet 读取后全部仍可正常解密
    monkeypatch.setenv("TENON_ALLOW_LEGACY_FERNET_READ", "0")
    assert decrypt_node_token_secret(node.token_ciphertext) == "raw-node-token"
    assert decrypt_ssh_text(cred.secret_ciphertext) == "ssh-pass"
    assert decrypt_registry_password(reg.encrypted_password) == "reg-pass"
    assert svc.decrypt(psec.encrypted_value) == "plug-val"
    assert config_manager.decrypt_config_secret(migrated_cfg["database"]["password"]) == "db-secret"


@pytest.mark.django_db
@override_settings(
    PASSWORD_HASH_ARGON2_MEMORY_COST=65536,
    PASSWORD_HASH_ARGON2_ITERATIONS=3,
    PASSWORD_HASH_ARGON2_LANES=4,
)
def test_argon2id_hashing_and_transparent_rehash_from_pbkdf2():
    """口令使用 Argon2id 哈希，存量 PBKDF2 用户登录后透明升级。"""
    # 默认生产参数（m=65536, t=3, p=4）完整验证
    hashed, salt = encrypt_password("CorrectHorseBatteryStaple!2026")
    assert hashed.startswith("argon2id$v=19$m=65536,t=3,p=4$")
    assert not needs_password_rehash(hashed)
    assert verify_password(hashed, "CorrectHorseBatteryStaple!2026", salt)
    assert not verify_password(hashed, "wrong-password", salt)

    # 存量 PBKDF2 用户首次登录校验通过并透明升级
    legacy_salt = "legacy_salt_123456"
    legacy_hash = hashlib.pbkdf2_hmac("sha256", b"OldUserPass!99", legacy_salt.encode("utf-8"), 100000).hex()
    user = User.objects.create(
        userName="legacy_pbkdf2_user",
        password=legacy_hash,
        passwordSalt=legacy_salt,
    )
    assert needs_password_rehash(user.password)
    assert verify_username_and_password(user, "OldUserPass!99") is True
    user.refresh_from_db()
    assert user.password.startswith("argon2id$")
    assert not needs_password_rehash(user.password)
    assert verify_username_and_password(user, "OldUserPass!99") is True


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
def test_jwt_hs512_enforced_and_hs256_rejected():
    """JWT 强制使用 HS512，同密钥降级的 HS256 令牌被拒绝。"""
    assert JWT_ALGORITHM == "HS512"
    token = generate_access_token(user_id=7, username="alice")
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "HS512"
    payload = verify_token(token, token_type="access")
    assert payload.user_id == 7

    # 降级攻击：用相同密钥签发 HS256 必须被拒绝
    downgraded = jwt.encode(
        {
            "sub": "jti-hs256",
            "user_id": 7,
            "username": "alice",
            "type": "access",
            "is_node": False,
            "iat": 1700000000,
            "exp": 9999999999,
        },
        JWT_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(TokenInvalid):
        verify_token(downgraded, token_type="access")
