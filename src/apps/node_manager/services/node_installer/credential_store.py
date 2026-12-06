from __future__ import annotations

import base64
import hashlib

from django.conf import settings

from src.apps.core.crypto.symmetric import CryptoSymmetricError, SymmetricCipher
from src.apps.node_manager.models import Node, NodeSshCredential
from src.apps.node_manager.services.node_installer.contracts import PlainSshCredential, SshCredentialInput


def _credential_cipher() -> tuple[SymmetricCipher, bytes]:
    secret_bytes = settings.SECRET_KEY.encode("utf-8")
    key_material = hashlib.sha256(secret_bytes).digest()
    return (
        SymmetricCipher(secret_bytes, domain="node_ssh_credential"),
        base64.urlsafe_b64encode(key_material),
    )


def encrypt_text(value: str | None) -> str:
    if not value:
        return ""
    cipher, _ = _credential_cipher()
    return cipher.encrypt(str(value).encode("utf-8"))


def decrypt_text(ciphertext: str | None) -> str:
    if not ciphertext:
        return ""
    cipher, legacy_key = _credential_cipher()
    try:
        return cipher.decrypt(str(ciphertext), legacy_fernet_key=legacy_key).decode("utf-8")
    except CryptoSymmetricError as exc:
        raise ValueError("SSH 凭据密文无法解密") from exc


def mask_text(value: str | None) -> str:
    if not value:
        return ""
    text = str(value)
    if len(text) <= 6:
        return "***"
    return f"{text[:2]}***{text[-2:]}"


def _normalize_auth_method(value: int | str) -> int:
    if value in ("password", "1", 1, NodeSshCredential.AuthMethod.PASSWORD):
        return int(NodeSshCredential.AuthMethod.PASSWORD)
    if value in ("private_key", "2", 2, NodeSshCredential.AuthMethod.PRIVATE_KEY):
        return int(NodeSshCredential.AuthMethod.PRIVATE_KEY)
    raise ValueError("不支持的 SSH 认证方式")


def credential_to_plain(credential: NodeSshCredential) -> PlainSshCredential:
    secret = decrypt_text(credential.secret_ciphertext)
    passphrase = decrypt_text(credential.passphrase_ciphertext)
    if int(credential.auth_method) == int(NodeSshCredential.AuthMethod.PASSWORD):
        return PlainSshCredential(
            host=credential.host,
            port=int(credential.port),
            username=credential.username,
            auth_method=int(credential.auth_method),
            password=secret,
            host_key_sha256=credential.host_key_sha256,
        )
    return PlainSshCredential(
        host=credential.host,
        port=int(credential.port),
        username=credential.username,
        auth_method=int(credential.auth_method),
        private_key=secret,
        passphrase=passphrase,
        host_key_sha256=credential.host_key_sha256,
    )


def upsert_credential(
    node: Node,
    credential: SshCredentialInput | PlainSshCredential,
    *,
    host_key_sha256: str = "",
) -> NodeSshCredential:
    auth_method = _normalize_auth_method(credential.auth_method)
    existing = load_credential(node)
    existing_host_key = existing.host_key_sha256 if existing else ""
    should_keep_host_key = existing_host_key and not host_key_sha256
    if auth_method == int(NodeSshCredential.AuthMethod.PASSWORD):
        secret = credential.password
        passphrase = ""
    else:
        secret = credential.private_key
        passphrase = credential.passphrase
    record, _ = NodeSshCredential.objects.update_or_create(
        node=node,
        defaults={
            "host": str(credential.host or "").strip(),
            "port": int(credential.port or 22),
            "username": str(credential.username or "root").strip() or "root",
            "auth_method": auth_method,
            "secret_ciphertext": encrypt_text(secret),
            "passphrase_ciphertext": encrypt_text(passphrase),
            "host_key_sha256": existing_host_key if should_keep_host_key else str(host_key_sha256 or credential.host_key_sha256 or ""),
        },
    )
    return record


def delete_credential(node: Node) -> bool:
    deleted, _ = NodeSshCredential.objects.filter(node=node).delete()
    return bool(deleted)


def load_credential(node: Node) -> NodeSshCredential | None:
    return NodeSshCredential.objects.filter(node=node).first()


def read_plain_credential(node: Node) -> PlainSshCredential:
    credential = load_credential(node)
    if credential is None:
        raise ValueError("SSH 凭据不存在")
    return credential_to_plain(credential)


def mask_credential(credential: NodeSshCredential | None) -> dict:
    if credential is None:
        return {"exists": False}
    return {
        "exists": True,
        "host": credential.host,
        "port": credential.port,
        "username": credential.username,
        "auth_method": credential.auth_method,
        "host_key_sha256": credential.host_key_sha256,
        "updated_at": credential.updated_at.isoformat() if credential.updated_at else None,
    }


def credential_snapshot(node: Node) -> dict:
    return mask_credential(load_credential(node))
