"""节点 SSH 凭据存储：落库凭据的加解密与 Redis 临时凭据暂存。"""
from __future__ import annotations

import base64
import hashlib

from django.conf import settings
from django.core.cache import cache

from src.apps.core.crypto.symmetric import (
    CryptoSymmetricError,
    SymmetricCipher,
    decrypt_ephemeral_token,
    encrypt_ephemeral_token,
)
from src.apps.node_manager.models import Node, NodeSshCredential
from src.apps.node_manager.services.node_installer.contracts import PlainSshCredential, SshCredentialInput
from src.util.cache_keys import (
    CACHE_PREFIX_INSTALL_EPHEMERAL_SSH,
    CACHE_TTL_INSTALL_EPHEMERAL_SSH,
)

EPHEMERAL_SSH_DOMAIN = "node_install_ephemeral_ssh"


def _credential_cipher() -> tuple[SymmetricCipher, bytes]:
    """构造凭据加密器与遗留 Fernet 密钥材料（用于旧密文兼容解密）。"""
    secret_bytes = settings.SECRET_KEY.encode("utf-8")
    key_material = hashlib.sha256(secret_bytes).digest()
    return (
        SymmetricCipher(secret_bytes, domain="node_ssh_credential"),
        base64.urlsafe_b64encode(key_material),
    )


def encrypt_text(value: str | None) -> str:
    """加密明文字符串；空值返回空串。"""
    if not value:
        return ""
    cipher, _ = _credential_cipher()
    return cipher.encrypt(str(value).encode("utf-8"))


def decrypt_text(ciphertext: str | None) -> str:
    """解密密文；空值返回空串。

    Raises:
        ValueError: 密文无法解密。
    """
    if not ciphertext:
        return ""
    cipher, legacy_key = _credential_cipher()
    try:
        return cipher.decrypt(str(ciphertext), legacy_fernet_key=legacy_key).decode("utf-8")
    except CryptoSymmetricError as exc:
        raise ValueError("SSH 凭据密文无法解密") from exc


def mask_text(value: str | None) -> str:
    """对敏感文本做首尾保留式脱敏。"""
    if not value:
        return ""
    text = str(value)
    if len(text) <= 6:
        return "***"
    return f"{text[:2]}***{text[-2:]}"


def _normalize_auth_method(value: int | str) -> int:
    """把认证方式输入归一化为枚举值。

    Raises:
        ValueError: 认证方式不受支持。
    """
    if value in ("password", "1", 1, NodeSshCredential.AuthMethod.PASSWORD):
        return int(NodeSshCredential.AuthMethod.PASSWORD)
    if value in ("private_key", "2", 2, NodeSshCredential.AuthMethod.PRIVATE_KEY):
        return int(NodeSshCredential.AuthMethod.PRIVATE_KEY)
    raise ValueError("不支持的 SSH 认证方式")


def credential_to_plain(credential: NodeSshCredential) -> PlainSshCredential:
    """把落库凭据解密还原为明文执行凭据。"""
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
    """创建或更新节点 SSH 凭据，端点不变时保留既有主机指纹。"""
    auth_method = _normalize_auth_method(credential.auth_method)
    next_host = str(credential.host or "").strip()
    next_port = int(credential.port or 22)
    existing = load_credential(node)
    same_endpoint = bool(
        existing
        and existing.host == next_host
        and int(existing.port) == next_port
    )
    existing_host_key = existing.host_key_sha256 if same_endpoint else ""
    explicit_host_key = str(host_key_sha256 or credential.host_key_sha256 or "").strip()
    resolved_host_key = explicit_host_key or existing_host_key
    if auth_method == int(NodeSshCredential.AuthMethod.PASSWORD):
        secret = credential.password
        passphrase = ""
    else:
        secret = credential.private_key
        passphrase = credential.passphrase
    record, _ = NodeSshCredential.objects.update_or_create(
        node=node,
        defaults={
            "host": next_host,
            "port": next_port,
            "username": str(credential.username or "root").strip() or "root",
            "auth_method": auth_method,
            "secret_ciphertext": encrypt_text(secret),
            "passphrase_ciphertext": encrypt_text(passphrase),
            "host_key_sha256": resolved_host_key,
        },
    )
    return record


def _ephemeral_ssh_key(task_id: str) -> str:
    """构造临时 SSH 凭据的 Redis 缓存键。"""
    return f"{CACHE_PREFIX_INSTALL_EPHEMERAL_SSH}{str(task_id or '').strip()}"


def store_ephemeral_ssh_credential(
    task_id: str,
    credential: SshCredentialInput | PlainSshCredential,
    *,
    ttl_seconds: int = CACHE_TTL_INSTALL_EPHEMERAL_SSH,
) -> None:
    """把未落库（或一次性）的 SSH 凭据加密暂存到 Redis，供 worker 鉴权验证后按策略落库。"""
    normalized_task_id = str(task_id or "").strip()
    if not normalized_task_id:
        raise ValueError("task_id 不能为空")
    auth_method = _normalize_auth_method(credential.auth_method)
    payload = {
        "task_id": normalized_task_id,
        "host": str(credential.host or "").strip(),
        "port": int(credential.port or 22),
        "username": str(credential.username or "root").strip() or "root",
        "auth_method": auth_method,
        "password": str(credential.password or "") if auth_method == int(NodeSshCredential.AuthMethod.PASSWORD) else "",
        "private_key": str(credential.private_key or "") if auth_method == int(NodeSshCredential.AuthMethod.PRIVATE_KEY) else "",
        "passphrase": str(credential.passphrase or "") if auth_method == int(NodeSshCredential.AuthMethod.PRIVATE_KEY) else "",
        "host_key_sha256": str(credential.host_key_sha256 or "").strip(),
    }
    ttl = max(60, int(ttl_seconds))
    token = encrypt_ephemeral_token(
        settings.SECRET_KEY.encode("utf-8"),
        payload=payload,
        domain=EPHEMERAL_SSH_DOMAIN,
        ttl_seconds=ttl,
    )
    cache.set(_ephemeral_ssh_key(normalized_task_id), token, timeout=ttl)


def load_ephemeral_ssh_credential(task_id: str) -> PlainSshCredential | None:
    """读取并解密临时 SSH 凭据；不存在、过期或篡改时删除缓存并返回 None。"""
    normalized_task_id = str(task_id or "").strip()
    if not normalized_task_id:
        return None
    key = _ephemeral_ssh_key(normalized_task_id)
    token = cache.get(key)
    if not token:
        return None
    try:
        payload = decrypt_ephemeral_token(
            settings.SECRET_KEY.encode("utf-8"),
            str(token),
            domain=EPHEMERAL_SSH_DOMAIN,
            max_age_seconds=CACHE_TTL_INSTALL_EPHEMERAL_SSH,
        )
    except (CryptoSymmetricError, ValueError, TypeError):
        cache.delete(key)
        return None
    if str(payload.get("task_id") or "") != normalized_task_id:
        cache.delete(key)
        return None
    return PlainSshCredential(
        host=str(payload.get("host") or ""),
        port=int(payload.get("port") or 22),
        username=str(payload.get("username") or "root"),
        auth_method=int(payload.get("auth_method") or 1),
        password=str(payload.get("password") or ""),
        private_key=str(payload.get("private_key") or ""),
        passphrase=str(payload.get("passphrase") or ""),
        host_key_sha256=str(payload.get("host_key_sha256") or ""),
    )


def clear_ephemeral_ssh_credential(task_id: str) -> None:
    """删除任务的临时 SSH 凭据缓存。"""
    normalized_task_id = str(task_id or "").strip()
    if normalized_task_id:
        cache.delete(_ephemeral_ssh_key(normalized_task_id))


def delete_credential(node: Node) -> bool:
    """删除节点已保存的 SSH 凭据，返回是否确有删除。"""
    deleted, _ = NodeSshCredential.objects.filter(node=node).delete()
    return bool(deleted)


def load_credential(node: Node) -> NodeSshCredential | None:
    """读取节点已保存的 SSH 凭据记录。"""
    return NodeSshCredential.objects.filter(node=node).first()


def read_plain_credential(node: Node) -> PlainSshCredential:
    """读取并解密节点已保存的 SSH 凭据。

    Raises:
        ValueError: 节点没有已保存凭据。
    """
    credential = load_credential(node)
    if credential is None:
        raise ValueError("SSH 凭据不存在")
    return credential_to_plain(credential)


def mask_credential(credential: NodeSshCredential | None) -> dict:
    """返回凭据的存在性与脱敏摘要，不含任何秘密材料。"""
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
    """返回节点凭据的脱敏快照（不存在时 exists=False）。"""
    return mask_credential(load_credential(node))
