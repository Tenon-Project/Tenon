"""插件网关副本内部同步与可信运行时端点上报接口。

仅允许内网可信网关副本（双向 TLS 反代认证头或内部 HMAC 签名证明）与受管运行时调用；
任何携带公共 Nginx 入站标记或仅自报 gateway_id 的请求一律拒绝。
"""
from __future__ import annotations

from collections.abc import Mapping
import hashlib
import hmac
import ipaddress
import os
import time
import uuid

from django.core.cache import cache
from django.http import HttpRequest
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from src.apps.core.http.trusted_ingress import (
    TRUSTED_INGRESS_TOKEN_META_KEY,
    TRUSTED_INGRESS_VERIFIED_META_KEY,
    TRUSTED_INGRESS_VERIFIED_VALUE,
)
from src.apps.node_manager.utils.nodeUtil import (
    get_node_by_uuid,
    get_node_token_secret,
)
from src.apps.plugin.models import GatewayEndpoint
from src.apps.plugin.ports.gateway import EndpointAttestation
from src.apps.plugin.services.gateway.changes import (
    ChangeCursorExpiredError,
    SnapshotExpiredError,
    StaleBootIdError,
    build_gateway_snapshot,
    list_changes_after,
    record_gateway_ack,
)
from src.apps.plugin.services.gateway.endpoints import (
    bind_endpoint,
    invalidate_endpoint,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginValidationError,
)
from src.util.cache_keys import (
    CACHE_PREFIX_GW_SVC_AUTH_RATE,
    CACHE_TTL_GW_SVC_AUTH_RATE,
)
from src.util.response_serializers import api_error, api_fail, api_success


_GATEWAY_SECRET_ENV = "TENON_GATEWAY_INTERNAL_SECRET"
_GATEWAY_SECRET_FALLBACK_ENV = "GATEWAY_INTERNAL_SECRET"
_HEADER_GATEWAY_SECRET = "HTTP_X_TENON_GATEWAY_SECRET"
_HEADER_VERIFIED_GATEWAY_ID = "HTTP_X_TENON_VERIFIED_GATEWAY_ID"
_HEADER_GATEWAY_ID = "HTTP_X_TENON_GATEWAY_ID"
_HEADER_GATEWAY_BOOT_ID = "HTTP_X_TENON_GATEWAY_BOOT_ID"
_HEADER_GATEWAY_TS = "HTTP_X_TENON_GATEWAY_TS"
_HEADER_GATEWAY_SIG = "HTTP_X_TENON_GATEWAY_SIG"
_MAX_CLOCK_SKEW_SECONDS = 300

_PRIVATE_SOURCE_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _internal_secret() -> str:
    """读取网关内部共享密钥；未配置时返回空串（fail-closed）。"""
    return str(os.getenv(_GATEWAY_SECRET_ENV) or os.getenv(_GATEWAY_SECRET_FALLBACK_ENV) or "").strip()


def _is_internal_source_address(remote_addr: str) -> bool:
    """检查请求来源 IP 是否属于本机回环或容器内网网段。"""
    cleaned = remote_addr.strip()
    if not cleaned or cleaned == "testclient":
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in _PRIVATE_SOURCE_NETS)


def compute_gateway_internal_signature(
    *,
    secret: str,
    method: str,
    path: str,
    gateway_id: str,
    boot_id: str,
    timestamp_sec: int,
) -> str:
    """计算网关副本内部请求的 HMAC-SHA256 身份签名。"""
    canonical = f"{method.upper()}:{path}:{gateway_id}:{boot_id}:{int(timestamp_sec)}"
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _is_public_nginx_ingress(request: HttpRequest) -> bool:
    """检查请求是否经由公共 Nginx 外部反向代理进入（内部同步接口一律拒绝公网入口）。"""
    return bool(
        request.META.get(TRUSTED_INGRESS_TOKEN_META_KEY)
        or request.META.get(TRUSTED_INGRESS_VERIFIED_META_KEY) == TRUSTED_INGRESS_VERIFIED_VALUE
    )


def _authenticate_gateway_replica(request: HttpRequest) -> tuple[str, str] | None:
    """核验内网来源、网关密钥与经过密码学/mTLS 证明的 gateway_id（绝不信任仅自报 ID）。"""
    if _is_public_nginx_ingress(request):
        return None
    remote_addr = str(request.META.get("REMOTE_ADDR") or "")
    if not _is_internal_source_address(remote_addr):
        return None

    expected_secret = _internal_secret()
    if not expected_secret:
        return None
    provided_secret = str(request.META.get(_HEADER_GATEWAY_SECRET) or "")
    if not provided_secret or not hmac.compare_digest(provided_secret, expected_secret):
        return None

    boot_id = str(request.META.get(_HEADER_GATEWAY_BOOT_ID) or "").strip()
    # 通道 1：内部专用 mTLS 反代已验明证书 CN/SAN 并注入受保护头
    mtls_verified_gw = str(request.META.get(_HEADER_VERIFIED_GATEWAY_ID) or "").strip()
    if mtls_verified_gw:
        return mtls_verified_gw, boot_id

    # 通道 2：Go 网关直接持内部密钥对 (method, path, gateway_id, boot_id, ts) 出具 HMAC 证明
    claimed_gw = str(request.META.get(_HEADER_GATEWAY_ID) or "").strip()
    raw_ts = str(request.META.get(_HEADER_GATEWAY_TS) or "").strip()
    provided_sig = str(request.META.get(_HEADER_GATEWAY_SIG) or "").strip()
    if not claimed_gw or not raw_ts or not provided_sig:
        return None
    try:
        ts_val = int(raw_ts)
    except ValueError:
        return None
    if abs(int(time.time()) - ts_val) > _MAX_CLOCK_SKEW_SECONDS:
        return None
    expected_sig = compute_gateway_internal_signature(
        secret=expected_secret,
        method=str(request.method or "GET"),
        path=str(request.path_info or ""),
        gateway_id=claimed_gw,
        boot_id=boot_id,
        timestamp_sec=ts_val,
    )
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None
    return claimed_gw, boot_id


def _collect_node_sign_keys_for_endpoints(endpoints: object) -> dict[str, str]:
    """按响应中引用的未撤销节点端点动态提取内存态节点签名密钥（不入库、不入快照缓存）。"""
    if not isinstance(endpoints, list):
        return {}
    node_uuids: set[str] = set()
    for item in endpoints:
        if not isinstance(item, Mapping):
            continue
        if item.get("transport") != "node" or item.get("revoked_at") is not None:
            continue
        raw_uuid = item.get("node_uuid")
        if type(raw_uuid) is str and raw_uuid.strip():
            node_uuids.add(raw_uuid.strip().lower())

    out: dict[str, str] = {}
    for nu in sorted(node_uuids):
        node = get_node_by_uuid(nu)
        if node is None:
            continue
        secret = get_node_token_secret(node)
        if secret:
            out[nu] = str(secret)
    return out


def _collect_node_sign_keys_for_changes(changes: object) -> dict[str, str]:
    """从增量变更列表中提取涉及到的节点端点并解析对应节点签名密钥。"""
    if not isinstance(changes, list):
        return {}
    endpoints: list[Mapping[str, object]] = []
    for chg in changes:
        if not isinstance(chg, Mapping):
            continue
        payload = chg.get("payload")
        if isinstance(payload, Mapping):
            ep = payload.get("endpoint")
            if isinstance(ep, Mapping):
                endpoints.append(ep)
    return _collect_node_sign_keys_for_endpoints(endpoints)


class _GatewayInternalBaseView(APIView):
    """内部网关同步端点基类：禁用用户 JWT，强制内部双向认证或签名身份。"""

    authentication_classes: tuple = ()
    permission_classes: tuple = ()

    def initial(self, request: Request, *args, **kwargs) -> None:
        """执行网关身份校验并绑定可信 ``gateway_id``。"""
        if _is_public_nginx_ingress(request._request):
            self._denied_response = api_error(message="Not Found", code="NOT_FOUND", http_status=404)
            return
        auth_pair = _authenticate_gateway_replica(request._request)
        if auth_pair is None:
            self._denied_response = api_fail(
                message="内部网关身份校验失败",
                code="GATEWAY_INTERNAL_AUTH_FAILED",
                http_status=403,
            )
            return
        self._denied_response = None
        self._verified_gateway_id, self._verified_boot_id = auth_pair
        super().initial(request, *args, **kwargs)

    def dispatch(self, request: HttpRequest, *args, **kwargs) -> Response:  # type: ignore[override]
        """拦截未通过内部认证的请求并附加禁止缓存头。"""
        self._denied_response = None
        self._verified_gateway_id = ""
        self._verified_boot_id = ""
        resp = super().dispatch(request, *args, **kwargs)
        if self._denied_response is not None:
            resp = self._denied_response
        resp["Cache-Control"] = "no-store"
        return resp


class GatewaySnapshotView(_GatewayInternalBaseView):
    """网关副本拉取一致性全量快照接口（支持按 ``snapshot_id`` 分页）。"""

    def get(self, request: Request) -> Response:
        """返回一致性快照页。"""
        if self._denied_response is not None:
            return self._denied_response
        params = request.query_params.dict()
        unknown = set(params.keys()) - {"snapshot_id", "page", "page_size"}
        if unknown:
            return api_error(message="包含未知查询参数", code="invalid_query", http_status=400)
        try:
            page = int(params.get("page", "1"))
            page_size = int(params.get("page_size", "500"))
        except ValueError:
            return api_error(message="分页参数必须是整数", code="invalid_pagination", http_status=400)

        snapshot_id = str(params.get("snapshot_id") or "").strip() or None
        try:
            data = build_gateway_snapshot(
                gateway_id=self._verified_gateway_id,
                boot_id=self._verified_boot_id,
                snapshot_id=snapshot_id,
                page=page,
                page_size=page_size,
            )
            enriched = dict(data)
            enriched["node_sign_keys"] = _collect_node_sign_keys_for_endpoints(enriched.get("endpoints"))
            return api_success(data=enriched)
        except SnapshotExpiredError as exc:
            return api_fail(message=str(exc), code="snapshot_expired", http_status=410)
        except StaleBootIdError as exc:
            return api_fail(message=str(exc), code="stale_boot_id", http_status=409)
        except ValueError as exc:
            return api_error(message=str(exc), code="invalid_pagination", http_status=400)


class GatewayChangesView(_GatewayInternalBaseView):
    """网关副本按修订游标增量拉取变更接口。"""

    def get(self, request: Request) -> Response:
        """返回 ``after`` 之后的有序修订变更；游标过旧或存在缺口时返回 410。"""
        if self._denied_response is not None:
            return self._denied_response
        params = request.query_params.dict()
        unknown = set(params.keys()) - {"after", "limit"}
        if unknown:
            return api_error(message="包含未知查询参数", code="invalid_query", http_status=400)
        try:
            after_rev = int(params.get("after", "0"))
            limit = int(params.get("limit", "500"))
        except ValueError:
            return api_error(message="after 与 limit 必须是整数", code="invalid_query", http_status=400)

        try:
            data = list_changes_after(after_revision=after_rev, limit=limit)
            enriched = dict(data)
            enriched["node_sign_keys"] = _collect_node_sign_keys_for_changes(enriched.get("changes"))
            return api_success(data=enriched)
        except ChangeCursorExpiredError as exc:
            return api_fail(message=str(exc), code="cursor_expired", http_status=410)
        except ValueError as exc:
            return api_error(message=str(exc), code="invalid_query", http_status=400)


class GatewayAckView(_GatewayInternalBaseView):
    """网关副本上报已应用修订水位接口。"""

    def post(self, request: Request) -> Response:
        """核对可信网关身份、单调推进水位并激活已达标路由。"""
        if self._denied_response is not None:
            return self._denied_response
        body = request.data
        if not isinstance(body, Mapping):
            return api_error(message="请求体必须是 JSON 对象", code="invalid_body", http_status=400)
        allowed = {"gateway_id", "boot_id", "applied_revision", "errors"}
        if set(body.keys()) - allowed:
            return api_error(message="请求体包含未知字段", code="unknown_fields", http_status=400)

        body_gw = body.get("gateway_id")
        if body_gw is not None and str(body_gw).strip() != self._verified_gateway_id:
            return api_fail(message="自报 gateway_id 与认证身份不符", code="gateway_id_mismatch", http_status=403)

        boot_id = str(body.get("boot_id") or self._verified_boot_id or "").strip()
        if not boot_id or (self._verified_boot_id and boot_id != self._verified_boot_id):
            return api_error(message="boot_id 缺失或与签名头不一致", code="invalid_boot_id", http_status=400)

        applied_rev = body.get("applied_revision")
        if type(applied_rev) is not int or isinstance(applied_rev, bool) or applied_rev < 0:
            return api_error(message="applied_revision 必须是非负整数", code="invalid_revision", http_status=400)

        raw_errors = body.get("errors", [])
        if not isinstance(raw_errors, list) or any(type(item) is not str for item in raw_errors):
            return api_error(message="errors 必须是字符串列表", code="invalid_errors", http_status=400)

        try:
            result = record_gateway_ack(
                gateway_id=self._verified_gateway_id,
                boot_id=boot_id,
                applied_revision=applied_rev,
                errors=raw_errors,
            )
            return api_success(data=result)
        except StaleBootIdError as exc:
            return api_fail(message=str(exc), code="stale_boot_id", http_status=409)
        except ValueError as exc:
            return api_error(message=str(exc), code="invalid_ack", http_status=400)


class GatewayEndpointReportView(APIView):
    """可信运行时通道上报/同步节点受管端点绑定与退出失效接口（插件与普通用户不可调用）。"""

    authentication_classes: tuple = ()
    permission_classes: tuple = ()

    def _authenticate_runtime_or_node(self, request: HttpRequest) -> tuple[str, str | None] | None:
        """校验内网网关/运行时身份，或节点凭自身 node_token 对本节点端点的 HMAC 签名。"""
        if _is_public_nginx_ingress(request):
            return None
        remote_addr = str(request.META.get("REMOTE_ADDR") or "")
        if not _is_internal_source_address(remote_addr):
            return None

        gw_auth = _authenticate_gateway_replica(request)
        if gw_auth is not None:
            return ("gateway", None)

        node_uuid_raw = str(request.META.get("HTTP_X_TENON_NODE_UUID") or "").strip().lower()
        ts_raw = str(request.META.get("HTTP_X_TENON_NODE_TS") or "").strip()
        sig_raw = str(request.META.get("HTTP_X_TENON_NODE_SIG") or "").strip()
        if not node_uuid_raw or not ts_raw or not sig_raw:
            return None
        try:
            uuid.UUID(node_uuid_raw)
            ts_val = int(ts_raw)
        except ValueError:
            return None
        if abs(int(time.time()) - ts_val) > _MAX_CLOCK_SKEW_SECONDS:
            return None
        node = get_node_by_uuid(node_uuid_raw)
        if node is None:
            return None
        node_secret = get_node_token_secret(node)
        if not node_secret:
            return None
        canonical = f"{str(request.method or 'GET').upper()}:{request.path_info}:{node_uuid_raw}:{ts_val}"
        expected = hmac.new(node_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig_raw, expected):
            return None
        return ("node", node_uuid_raw)

    def get(self, request: Request) -> Response:
        """供在线节点同步面板已批准归属到该节点的受管/授权端点列表。"""
        if _is_public_nginx_ingress(request._request):
            return api_error(message="Not Found", code="NOT_FOUND", http_status=404)
        auth_ctx = self._authenticate_runtime_or_node(request._request)
        if auth_ctx is None:
            return api_fail(
                message="内部运行时或节点身份校验失败",
                code="GATEWAY_INTERNAL_AUTH_FAILED",
                http_status=403,
            )
        role, bound_node_uuid = auth_ctx
        params = request.query_params.dict()
        if set(params.keys()) - {"node_uuid"}:
            return api_error(message="包含未知查询参数", code="invalid_query", http_status=400)
        requested_node = str(params.get("node_uuid") or bound_node_uuid or "").strip().lower()
        try:
            node_uuid_obj = uuid.UUID(requested_node)
        except ValueError:
            return api_error(message="node_uuid 格式非法", code="invalid_node_uuid", http_status=400)
        if role == "node" and str(node_uuid_obj) != bound_node_uuid:
            return api_fail(message="禁止跨节点拉取端点绑定", code="cross_node_forbidden", http_status=403)

        qs = (
            GatewayEndpoint.objects.select_related("policy")
            .filter(transport="node", node_uuid=node_uuid_obj)
            .order_by("generation", "id")
        )
        items = [
            {
                "id": str(ep.id),
                "binding_ref": str(ep.binding_ref),
                "owner_plugin_id": ep.policy.owner_plugin_id,
                "service": ep.policy.service,
                "instance_id": ep.instance_id,
                "generation": int(ep.generation),
                "proof_kind": ep.proof_kind,
                "scheme": ep.scheme,
                "target_host": ep.target_host,
                "target_port": int(ep.target_port),
                "expires_at": ep.expires_at.timestamp() if ep.expires_at else None,
                "revoked": ep.revoked_at is not None,
            }
            for ep in qs
        ]
        resp = api_success(data={"node_uuid": str(node_uuid_obj), "endpoints": items})
        resp["Cache-Control"] = "no-store"
        return resp

    def post(self, request: Request) -> Response:
        """按 ``event_key`` 幂等去重后登记或撤销受管端点绑定。"""
        if _is_public_nginx_ingress(request._request):
            return api_error(message="Not Found", code="NOT_FOUND", http_status=404)
        auth_ctx = self._authenticate_runtime_or_node(request._request)
        if auth_ctx is None:
            return api_fail(
                message="内部网关身份校验失败",
                code="GATEWAY_INTERNAL_AUTH_FAILED",
                http_status=403,
            )
        role, bound_node_uuid = auth_ctx
        body = request.data
        if not isinstance(body, Mapping):
            return api_error(message="请求体必须是 JSON 对象", code="invalid_body", http_status=400)

        allowed = {
            "event_key",
            "action",
            "owner_plugin_id",
            "service",
            "resource_id",
            "binding",
            "transport",
            "node_uuid",
            "instance_id",
            "generation",
            "binding_ref",
            "scheme",
            "target_host",
            "target_port",
            "host_instance_id",
            "placement_version",
            "port_name",
        }
        if set(body.keys()) - allowed:
            return api_error(message="包含未知字段", code="unknown_fields", http_status=400)

        if role == "node":
            body_node = str(body.get("node_uuid") or "").strip().lower()
            if not body_node or body_node != bound_node_uuid:
                return api_fail(message="节点仅可上报自身受管端点", code="cross_node_forbidden", http_status=403)

        event_key = body.get("event_key")
        action = body.get("action")
        if type(event_key) is not str or not 1 <= len(event_key.strip()) <= 128:
            return api_error(message="event_key 必填", code="invalid_event_key", http_status=400)
        if action not in {"bind", "invalidate"}:
            return api_error(message="action 仅支持 bind 或 invalidate", code="invalid_action", http_status=400)

        dedupe_hash = hashlib.sha256(f"ep-report:{event_key.strip()}".encode("utf-8")).hexdigest()[:40]
        dedupe_cache_key = f"{CACHE_PREFIX_GW_SVC_AUTH_RATE}ep:{dedupe_hash}"
        cached_reply = cache.get(dedupe_cache_key)
        if isinstance(cached_reply, dict):
            return api_success(data=cached_reply)

        try:
            if action == "invalidate":
                instance_id = str(body.get("instance_id") or "").strip()
                gen_raw = body.get("generation")
                gen_val = int(gen_raw) if type(gen_raw) is int and not isinstance(gen_raw, bool) else None
                node_raw = str(body.get("node_uuid") or "").strip() or None
                revoked = invalidate_endpoint(instance_id, gen_val, node_uuid=node_raw)
                reply: dict[str, object] = {"action": "invalidate", "revoked": revoked}
            else:
                binding_raw = str(body.get("binding_ref") or "").strip()
                if not binding_raw:
                    binding_raw = str(uuid.uuid5(uuid.NAMESPACE_URL, f"ep:{body.get('node_uuid')}:{body.get('instance_id')}:{body.get('target_port')}"))
                attestation = EndpointAttestation(
                    owner_plugin_id=str(body.get("owner_plugin_id") or ""),
                    service=str(body.get("service") or ""),
                    resource_id=str(body.get("resource_id") or ""),
                    binding=str(body.get("binding") or ""),
                    transport=str(body.get("transport") or "node"),
                    instance_id=str(body.get("instance_id") or ""),
                    generation=int(body["generation"]) if type(body.get("generation")) is int else -1,
                    binding_ref=binding_raw,
                    scheme=str(body.get("scheme") or "http"),
                    target_host=str(body.get("target_host") or "127.0.0.1"),
                    target_port=int(body["target_port"]) if type(body.get("target_port")) is int else 0,
                    node_uuid=str(body.get("node_uuid") or "").strip() or None,
                    host_instance_id=str(body.get("host_instance_id") or "").strip() or None,
                    placement_version=int(body["placement_version"]) if type(body.get("placement_version")) is int else None,
                    port_name=str(body.get("port_name") or ""),
                )
                ref = bind_endpoint(attestation)
                reply = {
                    "action": "bind",
                    "endpoint": {
                        "id": ref.id,
                        "generation": ref.generation,
                        "expires_at": ref.expires_at,
                        "status": ref.status,
                    },
                }
        except (ValueError, PluginValidationError) as exc:
            return api_error(message=str(exc), code="validation_error", http_status=400)
        except PluginPermissionError as exc:
            return api_fail(message=str(exc), code="permission_denied", http_status=403)
        except PluginNotFoundError as exc:
            return api_error(message=str(exc), code="not_found", http_status=404)
        except PluginConflictError as exc:
            return api_fail(message=str(exc), code="conflict", http_status=409)

        cache.set(dedupe_cache_key, reply, timeout=max(CACHE_TTL_GW_SVC_AUTH_RATE, 300))
        return api_success(data=reply)
