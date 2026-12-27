"""目标 API 绑定、短期签名的后台最终用户调用委托。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

from src.apps.plugin.ports.invocation_delegation import (
    InvocationDelegationIssueRequest,
    InvocationDelegationLease,
)


MAX_INVOCATION_DELEGATION_TTL_SECONDS = 600


def _b64encode(value: bytes) -> str:
    """进行 URL 安全的 Base64 编码（去掉尾部填充符）。"""
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    """进行 URL 安全的 Base64 解码（自动补齐填充符）。"""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class InvocationDelegationCodec:
    """调用委托编解码器：签发与校验绑定目标 API 和最终用户的短期 HMAC 签名引用。"""

    def __init__(self, signing_key: bytes, *, clock=time.time) -> None:
        """初始化签名密钥与时钟源；密钥不足 16 字节即拒绝。"""
        if type(signing_key) is not bytes or len(signing_key) < 16:
            raise ValueError("调用委托签名密钥至少需要 16 字节")
        if not callable(clock):
            raise TypeError("clock 必须可调用")
        self._key = signing_key
        self._clock = clock

    def issue(self, request: InvocationDelegationIssueRequest) -> InvocationDelegationLease:
        """签发调用委托：把请求载荷与 nonce 签名后编码为短期引用串。

        Raises:
            TypeError: 请求类型不符。
            ValueError: 已过期或有效期超过 600 秒上限。
        """
        if type(request) is not InvocationDelegationIssueRequest:
            raise TypeError("调用委托签发请求类型无效")
        now = int(self._clock())
        if request.expires_at <= now:
            raise ValueError("调用委托已过期")
        if request.expires_at > now + MAX_INVOCATION_DELEGATION_TTL_SECONDS:
            raise ValueError("调用委托有效期不能超过 600 秒")
        payload = {
            "version": 1,
            "issuer_plugin_id": request.issuer_plugin_id,
            "caller_plugin_id": request.caller_plugin_id,
            "target_plugin_id": request.target_plugin_id,
            "api_name": request.api_name,
            "final_user_id": request.final_user_id,
            "project_ids": list(request.project_ids),
            "purpose": request.purpose,
            "issued_at": now,
            "expires_at": request.expires_at,
            "nonce": secrets.token_urlsafe(18),
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._key, body, hashlib.sha256).digest()
        return InvocationDelegationLease(
            reference=f"{_b64encode(body)}.{_b64encode(signature)}",
            expires_at=request.expires_at,
        )

    def validate(
        self,
        reference: str,
        *,
        caller_plugin_id: str,
        target_plugin_id: str,
        api_name: str,
        expected_purpose: str,
    ) -> dict[str, object]:
        """校验委托引用：验签、时效与调用方/目标/API/用途绑定全部通过才返回委托事实。

        Returns:
            含签发方、最终用户、项目、用途与 delegation_id 的字典。

        Raises:
            PermissionError: 引用无效、过期或绑定不匹配。
        """
        if type(reference) is not str or not reference or len(reference) > 4096:
            raise PermissionError("invocation_delegation_invalid")
        try:
            body_part, signature_part = reference.split(".", 1)
            body = _b64decode(body_part)
            signature = _b64decode(signature_part)
        except Exception as exc:
            raise PermissionError("invocation_delegation_invalid") from exc
        if _b64encode(body) != body_part or _b64encode(signature) != signature_part:
            raise PermissionError("invocation_delegation_invalid")
        expected = hmac.new(self._key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise PermissionError("invocation_delegation_invalid")
        try:
            payload = json.loads(body)
        except Exception as exc:
            raise PermissionError("invocation_delegation_invalid") from exc
        if type(payload) is not dict or payload.get("version") != 1:
            raise PermissionError("invocation_delegation_invalid")
        try:
            request = InvocationDelegationIssueRequest(
                issuer_plugin_id=payload["issuer_plugin_id"],
                caller_plugin_id=payload["caller_plugin_id"],
                target_plugin_id=payload["target_plugin_id"],
                api_name=payload["api_name"],
                final_user_id=payload["final_user_id"],
                project_ids=tuple(payload["project_ids"]),
                purpose=payload["purpose"],
                expires_at=payload["expires_at"],
            )
            issued_at = payload["issued_at"]
            nonce = payload["nonce"]
        except (KeyError, TypeError, ValueError) as exc:
            raise PermissionError("invocation_delegation_invalid") from exc
        if type(issued_at) is not int or type(nonce) is not str or not nonce:
            raise PermissionError("invocation_delegation_invalid")
        now = int(self._clock())
        if issued_at > now or request.expires_at <= now:
            raise PermissionError("invocation_delegation_expired")
        if request.expires_at - issued_at > MAX_INVOCATION_DELEGATION_TTL_SECONDS:
            raise PermissionError("invocation_delegation_invalid")
        if (
            request.caller_plugin_id != caller_plugin_id
            or request.target_plugin_id != target_plugin_id
            or request.api_name != api_name
            or request.purpose != expected_purpose
        ):
            raise PermissionError("invocation_delegation_binding_mismatch")
        return {
            "issuer_plugin_id": request.issuer_plugin_id,
            "final_user_id": request.final_user_id,
            "project_ids": request.project_ids,
            "purpose": request.purpose,
            "delegation_id": hashlib.sha256(reference.encode("utf-8")).hexdigest(),
        }


def default_invocation_delegation_signing_key() -> bytes:
    """从 Django SECRET_KEY 派生调用委托的默认签名密钥。"""
    from django.conf import settings

    return hashlib.sha256(
        f"tenon:invocation-delegation:v1:{settings.SECRET_KEY}".encode("utf-8")
    ).digest()


__all__ = (
    "InvocationDelegationCodec",
    "MAX_INVOCATION_DELEGATION_TTL_SECONDS",
    "default_invocation_delegation_signing_key",
)
