"""一次性、目标绑定的插件 Secret 委托宿主实现。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone

from src.apps.plugin.ports.secret_delegation import (
    SecretDelegationAcceptRequest,
    SecretDelegationIssueRequest,
    SecretDelegationLease,
)
from src.apps.plugin.ports.secrets import (
    SecretDeleteRequest,
    SecretLookupRequest,
    SecretWriteRequest,
    SecretClaimRequest,
    SecretClaimReference,
)
from src.plugin_sdk.errors import PluginConflictError
from src.util.datetime_utils import ensure_aware_datetime


_MAX_TTL_SECONDS = 600
_METADATA_DIGEST = "secret_delegation_digest"


def _b64encode(value: bytes) -> str:
    """将字节串进行 URL 安全 Base64 编码并去除填充。"""
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    """解码 URL 安全 Base64 字符串为字节串。"""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class _TokenCodec:
    """委托 Secret token 的签名编解码器。"""

    def __init__(self, key: bytes) -> None:
        """初始化编解码器并校验签名密钥。

        Args:
            key: 用于 HMAC 签名的密钥字节。

        Raises:
            ValueError: 密钥不是字节串或长度不足 16 字节。
        """
        if not isinstance(key, bytes) or len(key) < 16:
            raise ValueError("Secret 委托签名密钥至少需要 16 字节")
        self._key = key

    def encode(self, payload: dict[str, object]) -> str:
        """将 payload 签名并编码为不透明 token。

        Args:
            payload: 待编码的委托载荷字典。

        Returns:
            形如「body.signature」的 token 字符串。
        """
        body = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        signature = hmac.new(self._key, body, hashlib.sha256).digest()
        return f"{_b64encode(body)}.{_b64encode(signature)}"

    def decode(self, token: str) -> dict[str, object]:
        """校验签名并解码 token 为委托载荷。

        Args:
            token: 待解码的 token 字符串。

        Returns:
            解码后的载荷字典。

        Raises:
            PermissionError: token 无效或签名校验失败。
        """
        try:
            body_part, signature_part = token.split(".", 1)
            body = _b64decode(body_part)
            signature = _b64decode(signature_part)
        except Exception as exc:
            raise PermissionError("secret_delegation_invalid") from exc
        expected = hmac.new(self._key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise PermissionError("secret_delegation_invalid")
        try:
            payload = json.loads(body)
        except Exception as exc:
            raise PermissionError("secret_delegation_invalid") from exc
        if not isinstance(payload, dict):
            raise PermissionError("secret_delegation_invalid")
        return payload


class SecretDelegationPortAdapter:
    """在宿主内复制加密 Secret，插件双方只交换短期不透明 token。"""

    def __init__(self, *, secret_port, signing_key: bytes, clock) -> None:
        """初始化委托适配器。

        Args:
            secret_port: Secret 端口实现。
            signing_key: token 签名密钥。
            clock: 返回当前时间戳的时钟函数。
        """
        self._secrets = secret_port
        self._codec = _TokenCodec(signing_key)
        self._clock = clock

    @staticmethod
    def _lookup(plugin_id: str, namespace: str, key: str) -> SecretLookupRequest:
        """构造 Secret 查询请求。

        Args:
            plugin_id: 插件标识。
            namespace: 命名空间。
            key: Secret 键。

        Returns:
            对应的 Secret 查询请求。
        """
        return SecretLookupRequest(
            plugin_id=plugin_id,
            namespace=namespace,
            key=key,
        )

    def issue(self, request: SecretDelegationIssueRequest) -> SecretDelegationLease:
        """签发 Secret 委托租约，生成目标绑定的不透明 token。

        Args:
            request: 委托签发请求。

        Returns:
            包含 token 与目标信息的委托租约。

        Raises:
            ValueError: 委托已过期、超过有效期上限或超过源 Secret 有效期。
            PermissionError: 源 Secret 不可用。
        """
        if not isinstance(request, SecretDelegationIssueRequest):
            request = SecretDelegationIssueRequest(**dict(request or {}))
        now = int(self._clock())
        if request.expires_at <= now:
            raise ValueError("Secret 委托已过期")
        if request.expires_at > now + _MAX_TTL_SECONDS:
            raise ValueError("Secret 委托有效期不能超过 600 秒")
        source = self._secrets.describe(self._lookup(
            request.issuer_plugin_id,
            request.source_namespace,
            request.source_key,
        ))
        if (
            str(source.plugin_id) != request.issuer_plugin_id
            or bool(source.revoked)
        ):
            raise PermissionError("secret_delegation_source_unavailable")
        source_expiry = source.expires_at
        if source_expiry is not None:
            source_expiry = ensure_aware_datetime(source_expiry)
            if int(source_expiry.timestamp()) < request.expires_at:
                raise ValueError("Secret 委托不能超过源 Secret 有效期")
        payload = {
            "issuer_plugin_id": request.issuer_plugin_id,
            "target_plugin_id": request.target_plugin_id,
            "source_namespace": request.source_namespace,
            "source_key": request.source_key,
            "target_namespace": request.target_namespace,
            "target_key": request.target_key,
            "purpose": request.purpose,
            "expires_at": request.expires_at,
            "retain_source": request.retain_source,
        }
        return SecretDelegationLease(
            token=self._codec.encode(payload),
            issuer_plugin_id=request.issuer_plugin_id,
            target_plugin_id=request.target_plugin_id,
            target_namespace=request.target_namespace,
            target_key=request.target_key,
            purpose=request.purpose,
            expires_at=request.expires_at,
        )

    def accept(self, request: SecretDelegationAcceptRequest):
        """接受 Secret 委托：校验 token 与预期后在目标命名空间落地副本。

        Args:
            request: 委托接受请求。

        Returns:
            目标命名空间中认领或新存储的 Secret 引用。

        Raises:
            PermissionError: token 无效、目标不匹配、预期不符、已过期或源不可用。
        """
        if not isinstance(request, SecretDelegationAcceptRequest):
            request = SecretDelegationAcceptRequest(**dict(request or {}))
        payload = self._codec.decode(request.token)
        try:
            parsed = SecretDelegationIssueRequest(**payload)
        except (TypeError, ValueError) as exc:
            raise PermissionError("secret_delegation_invalid") from exc
        if parsed.target_plugin_id != request.target_plugin_id:
            raise PermissionError("secret_delegation_target_mismatch")
        if (
            parsed.target_namespace != request.expected_target_namespace
            or parsed.target_key != request.expected_target_key
            or parsed.purpose != request.expected_purpose
        ):
            raise PermissionError("secret_delegation_expectation_mismatch")
        if parsed.expires_at <= int(self._clock()):
            raise PermissionError("secret_delegation_expired")
        digest = hashlib.sha256(request.token.encode("utf-8")).hexdigest()
        target_lookup = self._lookup(
            parsed.target_plugin_id,
            parsed.target_namespace,
            parsed.target_key,
        )
        source_lookup = self._lookup(
            parsed.issuer_plugin_id,
            parsed.source_namespace,
            parsed.source_key,
        )
        if parsed.retain_source:
            return self._accept_retained(parsed, source_lookup, digest)
        try:
            existing = self._secrets.describe(target_lookup)
        except KeyError:
            existing = None
        if existing is not None:
            metadata = dict(existing.metadata or {})
            if metadata.get(_METADATA_DIGEST) == digest:
                return existing
            raise PermissionError("secret_delegation_target_conflict")
        try:
            source = self._secrets.resolve(source_lookup)
        except KeyError:
            raise PermissionError("secret_delegation_source_unavailable")
        if (
            str(source.plugin_id) != parsed.issuer_plugin_id
            or str(source.namespace) != parsed.source_namespace
            or str(source.key) != parsed.source_key
            or not isinstance(source.value, str)
            or not source.value
        ):
            raise PermissionError("secret_delegation_source_mismatch")
        accepted = self._secrets.store(SecretWriteRequest(
            plugin_id=parsed.target_plugin_id,
            namespace=parsed.target_namespace,
            key=parsed.target_key,
            value=source.value,
            metadata={
                _METADATA_DIGEST: digest,
                "secret_delegation_issuer": parsed.issuer_plugin_id,
                "secret_delegation_purpose": parsed.purpose,
            },
            expires_at=datetime.fromtimestamp(parsed.expires_at, timezone.utc),
        ))
        self._secrets.delete(SecretDeleteRequest(
            plugin_id=parsed.issuer_plugin_id,
            namespace=parsed.source_namespace,
            key=parsed.source_key,
        ))
        return accepted

    def _accept_retained(self, parsed: SecretDelegationIssueRequest, source_lookup: SecretLookupRequest, digest: str) -> SecretClaimReference:
        """恢复已接受的同一副本，或按一致源事实首次认领。"""
        target = self._lookup(parsed.target_plugin_id, parsed.target_namespace, parsed.target_key)
        metadata = {_METADATA_DIGEST: digest, 'secret_delegation_issuer': parsed.issuer_plugin_id,
            'secret_delegation_purpose': parsed.purpose, 'secret_delegation_retain_source': True}
        expiry = datetime.fromtimestamp(parsed.expires_at, timezone.utc)
        try:
            existing = self._secrets.describe(target)
        except KeyError:
            existing = None
        if existing is not None:
            if existing.revoked or dict(existing.metadata) != metadata or existing.expires_at != expiry:
                raise PluginConflictError('secret_delegation_target_conflict')
            try:
                value = self._secrets.resolve(target).value
            except KeyError as error:
                raise PluginConflictError('secret_delegation_target_unavailable') from error
        else:
            value = 'delegated-copy'
        claim = SecretClaimRequest(
            plugin_id=parsed.target_plugin_id, namespace=parsed.target_namespace, key=parsed.target_key,
            value=value, claim_token=f'delegation-{digest}', allow_reclaim=False,
            metadata=metadata, expires_at=expiry)
        if existing is not None:
            return self._secrets.claim(claim)
        try:
            return self._secrets.claim_from(claim, source_lookup)
        except KeyError as error:
            raise PermissionError('secret_delegation_source_unavailable') from error


def default_secret_delegation_signing_key() -> bytes:
    """派生默认的 Secret 委托签名密钥。

    Returns:
        基于 Django SECRET_KEY 派生的签名字节。
    """
    from django.conf import settings

    return hashlib.sha256(
        f"tenon:secret-delegation:v1:{settings.SECRET_KEY}".encode("utf-8")
    ).digest()


__all__ = [
    "SecretDelegationPortAdapter",
    "default_secret_delegation_signing_key",
]
