"""节点 PKI/CA 对外与网关内部接口（/api/auth/node/ca, enroll, renew-cert）。"""
from __future__ import annotations

import hashlib
import hmac
import os
from functools import cache
from threading import Lock

from django.http import HttpRequest, HttpResponse
from django.utils.cache import get_conditional_response, patch_cache_control, patch_vary_headers

from src.apps.node_manager.pki.ca import NodePkiError, get_active_ca
from src.apps.node_manager.pki.enrollment import (
    NodePkiEnrollmentError,
    enroll_node,
    renew_node_certificate,
)
from src.util.Request import getClientIp
from src.util.logger import Log
from src.util.response_serializers import api_error, api_fail, api_success

_GATEWAY_SECRET_HEADER = "HTTP_X_TENON_GATEWAY_SECRET"
_GATEWAY_INTERNAL_SECRET_ENV = "TENON_GATEWAY_INTERNAL_SECRET"
_POLICY_SNAPSHOT_LOCK = Lock()


def get_active_node_ca(request: HttpRequest):
    """公开只读端点：返回当前活跃节点 CA 公钥 PEM 与指纹。

    Args:
        request: 传入的 HTTP 请求对象。

    Returns:
        包含 CA PEM、SHA-256 指纹、来源与有效期的响应，不可用时返回 503。
    """
    try:
        ca = get_active_ca(auto_init=True)
        if ca is None:
            return api_error(message="节点 CA 尚未就绪", code="PKI_CA_UNAVAILABLE", http_status=503)
    except NodePkiError as exc:
        Log.error(f"[NodePKI] 读取活跃 CA 失败: {exc}")
        return api_error(message="节点 CA 不可用", code="PKI_CA_UNAVAILABLE", http_status=503)

    return api_success(
        data={
            "ca_pem": ca.cert_pem,
            "fingerprint_sha256": ca.fingerprint_sha256,
            "source": ca.source,
            "not_before": ca.not_before.isoformat(),
            "not_after": ca.not_after.isoformat(),
        }
    )


def enroll_node_certificate(request: HttpRequest):
    """节点免登录注册端点：使用 bootstrap_token 或存量 node_token HMAC 证明换取 mTLS 证书。

    Args:
        request: 携带已校验注册载荷的 HTTP 请求对象。

    Returns:
        成功时返回签发的证书材料响应，失败时返回错误响应。
    """
    data = dict(getattr(request, "validated_data", None) or {})
    client_ip = getClientIp(request) or ""

    try:
        result = enroll_node(
            node_uuid=str(data.get("node_uuid") or ""),
            csr_pem=str(data.get("csr_pem") or ""),
            bootstrap_token=data.get("bootstrap_token"),
            timestamp=data.get("timestamp"),
            nonce=data.get("nonce"),
            signature=data.get("signature"),
            client_ip=client_ip,
        )
    except NodePkiEnrollmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
    except NodePkiError as exc:
        Log.error(f"[NodePKI] 签发节点证书失败: {exc}")
        return api_error(message="证书签发服务不可用", code="PKI_ERROR", http_status=503)

    return api_success(data=result)


def renew_node_certificate_internal(request: HttpRequest):
    """网关内部调用端点：校验 X-Tenon-Gateway-Secret 后为节点续期 mTLS 证书。

    Args:
        request: 携带 ``X-Tenon-Gateway-Secret`` 请求头与续期载荷的 HTTP 请求。

    Returns:
        成功时返回续期后的证书材料响应，鉴权或 PKI 失败时返回错误响应。
    """
    expected_secret = str(os.getenv(_GATEWAY_INTERNAL_SECRET_ENV) or "")
    if not expected_secret:
        return api_fail(
            message="网关内部认证密钥未配置",
            code="GATEWAY_SECRET_NOT_CONFIGURED",
            http_status=403,
        )
    actual_secret = str(request.META.get(_GATEWAY_SECRET_HEADER) or "")
    if not actual_secret or not hmac.compare_digest(actual_secret, expected_secret):
        return api_fail(
            message="网关内部身份校验失败",
            code="GATEWAY_AUTH_FAILED",
            http_status=403,
        )

    data = dict(getattr(request, "validated_data", None) or {})
    try:
        result = renew_node_certificate(
            node_uuid=str(data.get("node_uuid") or ""),
            csr_pem=str(data.get("csr_pem") or ""),
            current_cert_serial=str(data.get("current_cert_serial") or ""),
        )
    except NodePkiEnrollmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
    except NodePkiError as exc:
        Log.error(f"[NodePKI] 续期节点证书失败: {exc}")
        return api_error(message="证书签发服务不可用", code="PKI_ERROR", http_status=503)

    return api_success(data=result)


@cache
def _node_method_policy_snapshot() -> tuple[bytes, str]:
    """在每个进程内仅序列化一次不可变的生成策略集合。

    Returns:
        ``(json_body_bytes, etag_header_value)`` 二元组。
    """
    from src.gen.tenon_proto.method_policy import METHOD_POLICIES

    policies = [
        {
            "full_method": policy.full_method,
            "service": policy.service,
            "method": policy.method,
            "critical": policy.critical,
            "permission_code": policy.permission_code,
            "safe_flag": policy.safe_flag,
            "default_timeout_ms": policy.default_timeout_ms,
            "audit_category": policy.audit_category,
            "client_streaming": policy.client_streaming,
            "server_streaming": policy.server_streaming,
        }
        for policy in METHOD_POLICIES.values()
        if policy.service.startswith("tenon.node.v1.")
    ]
    body = api_success(data={"policies": policies}).content
    return body, f'"sha256-{hashlib.sha256(body).hexdigest()}"'


def get_node_method_policies(request: HttpRequest):
    """向已认证的网关提供当前由 proto 生成的节点 RPC 策略。

    Args:
        request: 携带 ``X-Tenon-Gateway-Secret`` 与可选条件 ETag 头的 HTTP 请求。

    Returns:
        带 ETag 与 Vary 头的 JSON 响应（或 304）；网关鉴权失败时返回 403。
    """
    expected_secret = str(os.getenv(_GATEWAY_INTERNAL_SECRET_ENV) or "")
    actual_secret = str(request.META.get(_GATEWAY_SECRET_HEADER) or "")
    if not expected_secret or not actual_secret or not hmac.compare_digest(actual_secret, expected_secret):
        return api_fail(
            message="网关内部身份校验失败",
            code="GATEWAY_AUTH_FAILED",
            http_status=403,
        )

    with _POLICY_SNAPSHOT_LOCK:
        body, etag = _node_method_policy_snapshot()
    response = HttpResponse(body, content_type="application/json")
    response["ETag"] = etag
    patch_cache_control(response, private=True, no_cache=True)
    patch_vary_headers(response, ["X-Tenon-Gateway-Secret"])
    return get_conditional_response(request, etag=etag, response=response)


__all__ = [
    "enroll_node_certificate",
    "get_active_node_ca",
    "get_node_method_policies",
    "renew_node_certificate_internal",
]
