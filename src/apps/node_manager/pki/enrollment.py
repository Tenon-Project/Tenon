"""节点 mTLS 证书引导签发（Enrollment）、Bootstrap Token 与续期服务。"""
from __future__ import annotations

import hashlib
import hmac
import math
import os
import secrets
import time
import uuid as _uuid
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, NodeBootstrapToken, NodeCertificate
from src.apps.node_manager.pki.ca import (
    NodePkiError,
    get_active_ca,
    sign_leaf_certificate,
)
from src.apps.node_manager.utils.nodeUtil import get_node_token_secret
from src.util.cache_keys import (
    CACHE_KEY_NODE_AUTH_NONCE,
    CACHE_PREFIX_NODE_ENROLL_RATE,
    CACHE_TTL_NODE_ENROLL_RATE,
)
from src.util.logger import Log
from src.util.redis_client import get_redis_client

_MAX_CSR_BYTES = 16 * 1024
_ALLOWED_EC_CURVES = frozenset({"secp256r1", "secp384r1", "secp521r1"})
_ALLOWED_ENROLL_TIME_DRIFT = 300
_DEFAULT_BOOTSTRAP_TTL_SECONDS = 900
_MIN_BOOTSTRAP_TTL_SECONDS = 60
_MAX_BOOTSTRAP_TTL_SECONDS = 86400
_ENROLL_RATE_LIMIT_PER_IP = 30
_ENROLL_RATE_LIMIT_PER_NODE = 15


class NodePkiEnrollmentError(RuntimeError):
    """节点证书注册/续期基础异常。"""

    def __init__(self, message: str, *, code: str = "PKI_ENROLLMENT_ERROR", http_status: int = 400):
        """以错误码与 HTTP 状态码初始化注册异常。"""
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status


class EnrollmentValidationError(NodePkiEnrollmentError):
    """CSR 校验失败异常（HTTP 400）。"""

    def __init__(self, message: str, *, code: str = "INVALID_CSR"):
        """以默认 ``INVALID_CSR`` 错误码初始化。"""
        super().__init__(message, code=code, http_status=400)


class EnrollmentAuthError(NodePkiEnrollmentError):
    """节点注册认证失败异常（HTTP 401）。"""

    def __init__(self, message: str, *, code: str = "NODE_ENROLL_UNAUTHORIZED"):
        """以默认 ``NODE_ENROLL_UNAUTHORIZED`` 错误码初始化。"""
        super().__init__(message, code=code, http_status=401)


class EnrollmentNotFoundError(NodePkiEnrollmentError):
    """节点不存在异常（HTTP 404）。"""

    def __init__(self, message: str, *, code: str = "NODE_NOT_FOUND"):
        """以默认 ``NODE_NOT_FOUND`` 错误码初始化。"""
        super().__init__(message, code=code, http_status=404)


class EnrollmentRateLimitedError(NodePkiEnrollmentError):
    """注册限流异常（HTTP 429）。"""

    def __init__(self, message: str = "请求过于频繁，请稍后重试"):
        """以默认限流提示初始化。"""
        super().__init__(message, code="RATE_LIMITED", http_status=429)


def resolve_gateway_grpc_endpoint() -> str:
    """解析下发给节点的 Gateway gRPC 接入端点。"""
    return str(
        os.getenv("TENON_GATEWAY_GRPC_ENDPOINT")
        or os.getenv("GATEWAY_GRPC_ENDPOINT")
        or ""
    ).strip()


def _is_supported_ed25519_public_key(public_key: object) -> bool:
    """判断公钥是否为受支持的 Ed25519 公钥（32 字节原始编码）。"""
    if not type(public_key).__module__.endswith(".ed25519"):
        return False
    try:
        raw = public_key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return isinstance(raw, bytes) and len(raw) == 32
    except Exception:
        return False


def validate_csr(csr_pem: str) -> x509.CertificateSigningRequest:
    """校验 CSR PEM 格式、自签名与公钥强度（RSA>=2048 / ECDSA>=P-256 / Ed25519）。"""
    if not isinstance(csr_pem, str):
        raise EnrollmentValidationError("csr_pem 必须是字符串")
    encoded = csr_pem.encode("utf-8")
    if not (1 <= len(encoded) <= _MAX_CSR_BYTES):
        raise EnrollmentValidationError("csr_pem 为空或超过 16KiB 限制")
    try:
        csr = x509.load_pem_x509_csr(encoded)
    except Exception as exc:
        raise EnrollmentValidationError("csr_pem 不是合法的 PEM X.509 CSR") from exc

    if not csr.is_signature_valid:
        raise EnrollmentValidationError("CSR 签名自检失败")

    public_key = csr.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < 2048:
            raise EnrollmentValidationError("RSA 公钥强度不足，至少需 2048 位")
        return csr
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve_name = str(getattr(public_key.curve, "name", "") or "").lower()
        if curve_name not in _ALLOWED_EC_CURVES:
            raise EnrollmentValidationError("ECDSA 公钥曲线不受支持，至少需为 P-256")
        return csr
    if _is_supported_ed25519_public_key(public_key):
        return csr

    raise EnrollmentValidationError("CSR 公钥算法不受支持（仅支持 RSA>=2048、ECDSA>=P-256 或 Ed25519）")


def _hash_bootstrap_token(raw_token: str) -> str:
    """计算 Bootstrap Token 明文的 SHA-256 哈希。"""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _enroll_canonical_message(node_uuid: str, timestamp: str, nonce: str, csr_pem: str) -> bytes:
    """构造注册证明签名用的规范化消息（``节点UUID:时间戳:nonce:CSR-SHA512``）。

    Args:
        node_uuid: 节点 UUID。
        timestamp: 请求时间戳。
        nonce: 随机 nonce。
        csr_pem: CSR PEM 文本。

    Returns:
        UTF-8 编码的规范化消息字节。
    """
    csr_sha512 = hashlib.sha512(csr_pem.encode("utf-8")).hexdigest()
    return f"{node_uuid}:{timestamp}:{nonce}:{csr_sha512}".encode("utf-8")


def sign_node_enroll_proof(
    node_token: str,
    node_uuid: str,
    csr_pem: str,
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """使用存量 node_token 为节点证书注册生成 HMAC-SHA512 证明载荷。"""
    ts = str(timestamp if timestamp is not None else int(time.time()))
    used_nonce = nonce or secrets.token_hex(16)
    msg = _enroll_canonical_message(str(node_uuid), ts, used_nonce, csr_pem)
    signature = hmac.new(node_token.encode("utf-8"), msg, hashlib.sha512).hexdigest()
    return {
        "timestamp": ts,
        "nonce": used_nonce,
        "signature": signature,
    }


def _claim_enroll_nonce(node_uuid: str, nonce: str) -> bool:
    """以 NX 方式在时间窗内认领 nonce，防止注册证明重放。

    Args:
        node_uuid: 节点 UUID。
        nonce: 待认领的 nonce。

    Returns:
        认领是否成功；nonce 已使用或缓存不可用时返回 False。
    """
    nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()[:32]
    key = f"{CACHE_KEY_NODE_AUTH_NONCE}:enroll:{node_uuid}:{nonce_hash}"
    ttl = _ALLOWED_ENROLL_TIME_DRIFT + 30
    try:
        client = get_redis_client(key=key, write=True)
        return bool(client.set(key, "1", ex=ttl, nx=True))
    except ImproperlyConfigured:
        try:
            return bool(cache.add(key, "1", timeout=ttl))
        except Exception:
            return False
    except Exception:
        return False


def verify_node_enroll_proof(
    node: Node,
    csr_pem: str,
    *,
    timestamp: str,
    nonce: str,
    signature: str,
) -> bool:
    """校验存量 node_token 的 HMAC-SHA512 证明（防篡改、防重放）。"""
    if not (timestamp and nonce and signature):
        return False
    if not isinstance(nonce, str) or not isinstance(signature, str):
        return False
    if len(nonce) < 8 or len(nonce) > 128 or len(signature) != 128:
        return False
    try:
        req_time = float(timestamp)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(req_time) or abs(time.time() - req_time) > _ALLOWED_ENROLL_TIME_DRIFT:
        return False

    node_token = get_node_token_secret(node)
    if not node_token:
        return False

    msg = _enroll_canonical_message(str(node.uuid), str(timestamp), nonce, csr_pem)
    expected = hmac.new(node_token.encode("utf-8"), msg, hashlib.sha512).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return False
    return _claim_enroll_nonce(str(node.uuid), nonce)


def _increment_rate_counter(key: str, ttl: int) -> int:
    """递增限流计数器并设置 TTL。

    Args:
        key: 计数器缓存键。
        ttl: 计数器 TTL（秒）。

    Returns:
        递增后的计数值。
    """
    try:
        client = get_redis_client(key=key, write=True)
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.expire(key, ttl, nx=True)
        count, _ = pipe.execute()
        return int(count)
    except ImproperlyConfigured:
        if cache.add(key, 1, timeout=ttl):
            return 1
        return int(cache.incr(key))


def enforce_enroll_rate_limit(client_ip: str, node_uuid: str) -> None:
    """对匿名注册端点按来源 IP 与目标 node_uuid 执行限流。"""
    window = CACHE_TTL_NODE_ENROLL_RATE
    try:
        if client_ip:
            ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:24]
            ip_count = _increment_rate_counter(
                f"{CACHE_PREFIX_NODE_ENROLL_RATE}ip:{ip_hash}",
                window,
            )
            if ip_count > _ENROLL_RATE_LIMIT_PER_IP:
                raise EnrollmentRateLimitedError()
        if node_uuid:
            node_count = _increment_rate_counter(
                f"{CACHE_PREFIX_NODE_ENROLL_RATE}node:{node_uuid}",
                window,
            )
            if node_count > _ENROLL_RATE_LIMIT_PER_NODE:
                raise EnrollmentRateLimitedError()
    except EnrollmentRateLimitedError:
        raise
    except Exception as exc:
        Log.warning(f"[NodePKI] 注册限流计数器异常: {exc}")


def issue_bootstrap_token(
    node_uuid: str,
    *,
    created_by=None,
    ttl_seconds: int = _DEFAULT_BOOTSTRAP_TTL_SECONDS,
) -> dict[str, object]:
    """为指定节点签发一次性 Bootstrap Token（明文仅返回一次，DB 只存 SHA-256）。"""
    try:
        parsed_uuid = _uuid.UUID(str(node_uuid))
    except (ValueError, TypeError, AttributeError) as exc:
        raise EnrollmentNotFoundError("节点不存在") from exc

    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not (_MIN_BOOTSTRAP_TTL_SECONDS <= ttl_seconds <= _MAX_BOOTSTRAP_TTL_SECONDS)
    ):
        raise EnrollmentValidationError(
            f"ttl_seconds 必须在 {_MIN_BOOTSTRAP_TTL_SECONDS}~{_MAX_BOOTSTRAP_TTL_SECONDS} 秒之间",
            code="INVALID_TTL",
        )

    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_bootstrap_token(raw_token)
    now = timezone.now()
    expires_at = now + timedelta(seconds=ttl_seconds)

    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=parsed_uuid).first()
        if node is None:
            raise EnrollmentNotFoundError("节点不存在")
        row = NodeBootstrapToken.objects.create(
            node=node,
            token_hash=token_hash,
            expires_at=expires_at,
            created_by=created_by,
        )
        actor_id = getattr(created_by, "id", None)
        _node_uuid = str(node.uuid)
        _token_id = str(row.token_id)

        def _audit():
            """事务提交后写签发审计；无操作者时回落系统日志。"""
            try:
                from src.apps.core.audit.publisher import default_audit_publisher

                if actor_id is not None:
                    default_audit_publisher.write_audit(
                        actor_id,
                        "签发节点引导令牌",
                        "节点管理",
                        f"UUID: {_node_uuid} TokenID: {_token_id}",
                    )
                else:
                    default_audit_publisher.write_system_log(
                        1,
                        "节点管理",
                        f"签发节点引导令牌 UUID: {_node_uuid} TokenID: {_token_id}",
                    )
            except Exception as exc:
                Log.warning(f"[NodePKI] 签发引导令牌审计失败: {exc}")

        transaction.on_commit(_audit)

    return {
        "token_id": str(row.token_id),
        "node_uuid": str(node.uuid),
        "bootstrap_token": raw_token,
        "expires_at": expires_at.isoformat(),
    }


def enroll_node(
    *,
    node_uuid: str,
    csr_pem: str,
    bootstrap_token: str | None = None,
    timestamp: str | None = None,
    nonce: str | None = None,
    signature: str | None = None,
    client_ip: str = "",
) -> dict[str, object]:
    """使用一次性 Bootstrap Token 或存量 node_token HMAC 证明为节点签发 mTLS 叶证书。"""
    try:
        parsed_uuid = _uuid.UUID(str(node_uuid))
    except (ValueError, TypeError, AttributeError) as exc:
        raise EnrollmentValidationError("node_uuid 格式无效", code="INVALID_NODE_UUID") from exc

    normalized_uuid = str(parsed_uuid)
    enforce_enroll_rate_limit(client_ip, normalized_uuid)
    csr = validate_csr(csr_pem)

    has_bootstrap = bool(bootstrap_token)
    has_hmac = bool(timestamp or nonce or signature)
    if has_bootstrap == has_hmac:
        raise EnrollmentValidationError(
            "必须二选一提供 bootstrap_token 或 node_token HMAC 签名证明",
            code="INVALID_AUTH_PROOF",
        )

    ca = get_active_ca(auto_init=True)
    if ca is None:
        raise NodePkiError("活跃 CA 初始化失败")

    now = timezone.now()
    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=parsed_uuid).first()
        if node is None:
            raise EnrollmentAuthError("节点凭证校验失败")

        if has_bootstrap:
            token_hash = _hash_bootstrap_token(str(bootstrap_token))
            token_row = (
                NodeBootstrapToken.objects.select_for_update()
                .filter(token_hash=token_hash)
                .first()
            )
            if (
                token_row is None
                or str(token_row.node_id) != normalized_uuid
                or token_row.used_at is not None
                or token_row.expires_at <= now
            ):
                raise EnrollmentAuthError("Bootstrap Token 无效、已使用或已过期")

            updated = NodeBootstrapToken.objects.filter(
                pk=token_row.pk,
                used_at__isnull=True,
                expires_at__gt=now,
            ).update(used_at=now)
            if updated != 1:
                raise EnrollmentAuthError("Bootstrap Token 已被消费")
        else:
            if not verify_node_enroll_proof(
                node,
                csr_pem,
                timestamp=str(timestamp or ""),
                nonce=str(nonce or ""),
                signature=str(signature or ""),
            ):
                raise EnrollmentAuthError("节点 HMAC 签名证明校验失败")

        cert, cert_pem, serial_hex, fingerprint = sign_leaf_certificate(
            ca,
            csr,
            node_uuid=normalized_uuid,
            validity_days=30,
        )
        NodeCertificate.objects.create(
            serial_number=serial_hex,
            node=node,
            authority=ca,
            fingerprint_sha256=fingerprint,
            issued_at=cert.not_valid_before_utc,
            expires_at=cert.not_valid_after_utc,
        )
        node.tls_client_cert_sha256 = fingerprint
        node.save(update_fields=["tls_client_cert_sha256"])

        _node_name = node.name
        _serial = serial_hex

        def _audit():
            """事务提交后写节点证书注册系统日志。"""
            try:
                from src.apps.core.audit.publisher import default_audit_publisher

                default_audit_publisher.write_system_log(
                    1,
                    "节点管理",
                    f"节点 mTLS 证书注册: {_node_name}({normalized_uuid}) Serial: {_serial}",
                )
            except Exception as exc:
                Log.warning(f"[NodePKI] 注册审计记录失败: {exc}")

        transaction.on_commit(_audit)

    return {
        "client_cert_pem": cert_pem,
        "ca_chain_pem": ca.cert_pem,
        "serial_number": serial_hex,
        "expires_at": cert.not_valid_after_utc.isoformat(),
        "gateway_grpc_endpoint": resolve_gateway_grpc_endpoint(),
    }


def renew_node_certificate(
    node_uuid: str,
    csr_pem: str,
    current_cert_serial: str,
) -> dict[str, object]:
    """校验证书归属与吊销状态后，为节点签发新的 30 天 mTLS 叶证书。"""
    try:
        parsed_uuid = _uuid.UUID(str(node_uuid))
    except (ValueError, TypeError, AttributeError) as exc:
        raise EnrollmentValidationError("node_uuid 格式无效", code="INVALID_NODE_UUID") from exc

    normalized_serial = str(current_cert_serial or "").strip().lower().lstrip("0") or ""
    raw_serial = str(current_cert_serial or "").strip().lower()
    if not raw_serial:
        raise EnrollmentValidationError("current_cert_serial 不能为空", code="INVALID_SERIAL")

    csr = validate_csr(csr_pem)
    ca = get_active_ca(auto_init=True)
    if ca is None:
        raise NodePkiError("活跃 CA 初始化失败")

    normalized_uuid = str(parsed_uuid)
    now = timezone.now()
    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=parsed_uuid).first()
        if node is None:
            raise EnrollmentAuthError("节点不存在或证书无效")

        serial_candidates = {raw_serial}
        if normalized_serial:
            serial_candidates.add(normalized_serial)
        current_cert = (
            NodeCertificate.objects.select_for_update()
            .filter(node=node, serial_number__in=serial_candidates)
            .first()
        )
        if current_cert is None:
            raise EnrollmentAuthError("原证书不存在或不属于该节点")
        if current_cert.revoked_at is not None:
            raise EnrollmentAuthError("原证书已被吊销，拒绝续期")
        if current_cert.expires_at <= now:
            raise EnrollmentAuthError("原证书已过期，请使用引导令牌重新注册")

        cert, cert_pem, serial_hex, fingerprint = sign_leaf_certificate(
            ca,
            csr,
            node_uuid=normalized_uuid,
            validity_days=30,
        )
        NodeCertificate.objects.create(
            serial_number=serial_hex,
            node=node,
            authority=ca,
            fingerprint_sha256=fingerprint,
            issued_at=cert.not_valid_before_utc,
            expires_at=cert.not_valid_after_utc,
        )
        # 续期成功后旧证书立即失效，避免被窃取的旧证书在剩余有效期内继续连接。
        from src.apps.node_manager.pki.revocation import publish_revoked_certificates

        current_cert.revoked_at = now
        current_cert.save(update_fields=["revoked_at"])
        revoked_entries = [(current_cert.serial_number, current_cert.expires_at.timestamp())]
        transaction.on_commit(
            lambda: publish_revoked_certificates(
                normalized_uuid,
                revoked_entries,
                "superseded_by_renewal",
                notify_gateway=True,
            )
        )
        node.tls_client_cert_sha256 = fingerprint
        node.save(update_fields=["tls_client_cert_sha256"])

        _node_name = node.name
        _serial = serial_hex

        def _audit():
            """事务提交后写节点证书续期系统日志。"""
            try:
                from src.apps.core.audit.publisher import default_audit_publisher

                default_audit_publisher.write_system_log(
                    1,
                    "节点管理",
                    f"节点 mTLS 证书续期: {_node_name}({normalized_uuid}) NewSerial: {_serial}",
                )
            except Exception as exc:
                Log.warning(f"[NodePKI] 续期审计记录失败: {exc}")

        transaction.on_commit(_audit)

    return {
        "client_cert_pem": cert_pem,
        "ca_chain_pem": ca.cert_pem,
        "serial_number": serial_hex,
        "expires_at": cert.not_valid_after_utc.isoformat(),
        "gateway_grpc_endpoint": resolve_gateway_grpc_endpoint(),
    }


__all__ = [
    "EnrollmentAuthError",
    "EnrollmentNotFoundError",
    "EnrollmentRateLimitedError",
    "EnrollmentValidationError",
    "NodePkiEnrollmentError",
    "enforce_enroll_rate_limit",
    "enroll_node",
    "issue_bootstrap_token",
    "renew_node_certificate",
    "resolve_gateway_grpc_endpoint",
    "sign_node_enroll_proof",
    "validate_csr",
    "verify_node_enroll_proof",
]
