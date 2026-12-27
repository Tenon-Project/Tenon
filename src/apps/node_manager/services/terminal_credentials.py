"""终端 SSH 密码解封与节点短期重加密凭证服务。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.apps.core.crypto.password_kem import decrypt_password_envelope
from src.apps.core.crypto.symmetric import encrypt_ephemeral_token
from src.apps.node_manager.utils.nodeUtil import get_node_token_secret
from src.util.logger import Log


class TerminalCredentialError(RuntimeError):
    """终端 SSH 密码解析或节点侧再加密失败。"""


@dataclass(frozen=True)
class TerminalCredentialService:
    """终端 SSH 密码解封与节点短期重加密服务。"""

    ttl_seconds: int

    def password_from_payload(self, payload: Any) -> str:
        """从请求载荷解密终端 SSH 密码，拒绝明文 password 字段。"""
        data = payload if isinstance(payload, dict) else {}
        encrypted_password = data.get("encrypted_password")
        if encrypted_password:
            try:
                return decrypt_password_envelope(encrypted_password)
            except Exception as exc:
                Log.warning(f"终端SSH密码解密失败: {exc}")
                raise TerminalCredentialError("终端SSH密码解密失败") from exc
        if "password" in data:
            raise TerminalCredentialError("终端SSH密码必须使用 encrypted_password 传输")
        return ""

    def encrypt_for_node(self, node, password: str | None) -> str:
        """用节点密钥把密码重加密为短期令牌，供节点侧使用。"""
        if password in (None, ""):
            return ""
        node_token = get_node_token_secret(node)
        if not node_token:
            raise TerminalCredentialError("无法获取节点密钥，拒绝转发终端密码")
        return encrypt_ephemeral_token(
            node_token.encode("utf-8"),
            {"password": str(password)},
            domain="node_terminal_credential",
            ttl_seconds=self.ttl_seconds,
        )


TERMINAL_CREDENTIAL_TTL_SECONDS = 30
terminal_credential_service = TerminalCredentialService(ttl_seconds=TERMINAL_CREDENTIAL_TTL_SECONDS)
