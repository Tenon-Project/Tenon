"""Tenon Django 控制面 -> Go Gateway 内部 gRPC 客户端。

职责：
1. 直接从 Redis Hash ``sm:gw:route:<node_uuid>`` 解析目标节点所在 Go 网关的 ``internal_grpc_addr``；
   无路由时（即使配置了 ``TENON_GATEWAY_INTERNAL_ADDR`` 也需校验节点确实连接于该兜底网关，
   否则立即按路由失败返回 ``NODE_OFFLINE``）。
2. 自动注入内部网关鉴权 metadata ``x-tenon-gateway-secret``。
3. 查询 ``src.gen.tenon_proto.method_policy.METHOD_POLICIES[full_method]``：对
   ``critical=True`` 的节点 RPC 通过注入的 ``NodeSigningSecretProvider`` 获取节点 ``node_token``，
   调用 ``src.util.proto_signing.sign_proto_envelope`` 生成签名 headers 并写入 ``forward_metadata``。
4. 联动 ``BackpressureEnforcer`` 做每节点并发背压占位与释放。
5. 维护按 ``(id(running_loop), host, port)`` 隔离的线程安全 HTTP/2 ``Channel`` 连接池，
   自动剔除已关闭事件循环或传输故障的通道，并提供 ``close_all()`` / ``close_all_sync()``。
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import threading
import time
import uuid as _uuid
import weakref
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar
from urllib.parse import urlparse

from asgiref.sync import async_to_sync, sync_to_async
from django.conf import settings
from django.core.cache import cache
from google.protobuf.message import Message
from grpclib import GRPCError, Status
from grpclib.client import Channel

from src.apps.performance.enforcer import BackpressureEnforcer
from src.gen.tenon_proto.method_policy import METHOD_POLICIES, RpcMethodPolicy
from src.gen.tenon_proto.tenon.internal.v1 import gateway_control_pb2
from src.gen.tenon_proto.tenon.internal.v1.gateway_control_grpc import GatewayInternalServiceStub
from src.util.cache_keys import CACHE_PREFIX_NODE_ROUTE
from src.util.logger import Log
from src.util.proto_signing import sign_proto_envelope
from src.util.redis_client import get_redis_client

TResponse = TypeVar("TResponse", bound=Message)

HEADER_GATEWAY_SECRET = "x-tenon-gateway-secret"
HEADER_ACTOR_USER_ID = "x-tenon-actor-user-id"
HEADER_TRACE_ID = "x-tenon-trace-id"


class NodeSigningSecretProvider(Protocol):
    """由上层（如 node_manager）注入的节点签名密钥解析协议，保持 core 中性边界。"""

    def get_signing_secret(self, node_uuid: str) -> str:
        """返回指定节点的签名密钥；缺失或节点不存在时应抛出 ``GatewayRpcError``。"""


_signing_secret_lock = threading.Lock()
_default_signing_secret_provider: NodeSigningSecretProvider | None = None


def register_node_signing_secret_provider(provider: NodeSigningSecretProvider | None) -> None:
    """注册默认节点签名密钥提供器（通常由 ``NodeManagerConfig.ready`` 调用）。"""
    global _default_signing_secret_provider
    with _signing_secret_lock:
        _default_signing_secret_provider = provider


def get_node_signing_secret_provider() -> NodeSigningSecretProvider | None:
    """获取已注册的默认节点签名密钥提供器（未注册时返回 None）。"""
    with _signing_secret_lock:
        return _default_signing_secret_provider


class GatewayRpcError(RuntimeError):
    """内部 gRPC 调用或节点路由/背压/签名失败异常。"""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        node_uuid: str = "",
        full_method: str = "",
        grpc_code: int = 0,
    ):
        """初始化异常并规范化错误码、节点 UUID 与方法全名等结构化字段。

        Args:
            code: 面板内部错误码。
            message: 人类可读的错误描述。
            node_uuid: 目标节点 UUID（可选）。
            full_method: 目标 gRPC 方法全名（可选）。
            grpc_code: 底层 gRPC 状态码（可选）。
        """
        super().__init__(message)
        self.code = str(code or "GATEWAY_RPC_ERROR")
        self.message = str(message or "")
        self.node_uuid = str(node_uuid or "")
        self.full_method = str(full_method or "")
        self.grpc_code = int(grpc_code or 0)


@dataclass(frozen=True)
class GatewayRpcResult:
    """内部 Unary RPC 的结构化响应。"""

    ok: bool
    grpc_code: int
    error_message: str
    response_protobuf: bytes
    latency_ms: int
    gateway_addr: str = ""
    message: Message | None = None


@dataclass(frozen=True)
class GatewayStreamChunk:
    """内部 Server-Stream RPC 的单帧结构化响应。"""

    seq: int
    response_protobuf: bytes
    eof: bool
    grpc_code: int
    error_message: str
    message: Message | None = None


@dataclass(frozen=True)
class _PooledChannelEntry:
    """连接池中的单个 HTTP/2 通道条目（含所属事件循环的弱引用）。"""

    channel: Channel
    loop_ref: weakref.ref[asyncio.AbstractEventLoop]
    host: str
    port: int


class _ChannelPool:
    """按 ``(id(running_loop), host, port)`` 复用的线程安全 HTTP/2 连接池。"""

    def __init__(self) -> None:
        """初始化空连接池与互斥锁。"""
        self._lock = threading.Lock()
        self._entries: dict[tuple[int, str, int], _PooledChannelEntry] = {}

    def get(self, host: str, port: int) -> tuple[Channel, tuple[int, str, int]]:
        """获取（或新建）指向 ``host:port`` 的池化通道。

        先清理已关闭事件循环的陈旧条目；同一事件循环重复调用复用同一通道。

        Args:
            host: 网关主机名或 IP。
            port: 网关端口。

        Returns:
            (通道, 池内键) 二元组。
        """
        loop = asyncio.get_running_loop()
        key = (id(loop), host, int(port))
        to_close: list[Channel] = []
        with self._lock:
            stale_keys: list[tuple[int, str, int]] = []
            for entry_key, entry in self._entries.items():
                loop_obj = entry.loop_ref()
                if loop_obj is None or loop_obj.is_closed():
                    stale_keys.append(entry_key)
                    to_close.append(entry.channel)
            for stale_key in stale_keys:
                self._entries.pop(stale_key, None)

            existing = self._entries.get(key)
            if existing is not None:
                channel = existing.channel
            else:
                channel = Channel(host, int(port))
                self._entries[key] = _PooledChannelEntry(
                    channel=channel,
                    loop_ref=weakref.ref(loop),
                    host=host,
                    port=int(port),
                )

        for stale_ch in to_close:
            try:
                stale_ch.close()
            except Exception:
                pass
        return channel, key

    def evict(self, key: tuple[int, str, int], channel: Channel | None = None) -> None:
        """从池中剔除指定条目并关闭其通道（传入 channel 时校验对象一致）。

        Args:
            key: 池内键 ``(id(running_loop), host, port)``。
            channel: 可选的通道对象，提供时仅剔除与之相同的条目。
        """
        evicted: _PooledChannelEntry | None = None
        with self._lock:
            current = self._entries.get(key)
            if current is not None and (channel is None or current.channel is channel):
                evicted = self._entries.pop(key, None)
        if evicted is not None:
            try:
                evicted.channel.close()
            except Exception:
                pass

    def close_all(self) -> int:
        """关闭池中全部通道。

        Returns:
            实际成功关闭的通道数量。
        """
        with self._lock:
            entries = list(self._entries.values())
            self._entries.clear()
        closed = 0
        for entry in entries:
            try:
                entry.channel.close()
                closed += 1
            except Exception:
                pass
        return closed


def _internal_secret() -> str:
    """读取 Go 网关内部鉴权密钥（环境变量优先，settings 兜底）。"""
    return (
        os.environ.get("TENON_GATEWAY_INTERNAL_SECRET")
        or os.environ.get("GATEWAY_INTERNAL_SECRET")
        or getattr(settings, "TENON_GATEWAY_INTERNAL_SECRET", "")
        or ""
    ).strip()


def _fallback_gateway_addr() -> str:
    """读取兜底网关 gRPC 地址（环境变量优先，settings 兜底）。"""
    return (
        os.environ.get("TENON_GATEWAY_INTERNAL_ADDR")
        or os.environ.get("GATEWAY_INTERNAL_GRPC_ADDR")
        or getattr(settings, "TENON_GATEWAY_INTERNAL_ADDR", "")
        or ""
    ).strip()


def _parse_host_port(addr: str) -> tuple[str, int]:
    """解析网关 gRPC 地址字符串为主机与端口二元组。

    支持 ``host:port``、``[ipv6]:port``、带 ``grpc://`` scheme 的 URL 等形态；
    端口缺省为 9443。

    Args:
        addr: 网关地址字符串。

    Returns:
        (主机, 端口) 二元组。

    Raises:
        GatewayRpcError: 地址为空或无法解析出主机。
    """
    raw = str(addr or "").strip()
    if not raw:
        raise GatewayRpcError("GATEWAY_ADDR_INVALID", "网关 gRPC 地址为空")
    raw_for_parse = raw if "://" in raw else f"grpc://{raw}"
    parsed = urlparse(raw_for_parse)
    host = parsed.hostname or ""
    port = parsed.port
    if not host:
        if raw.startswith("[") and "]" in raw:
            end = raw.index("]")
            host = raw[1:end]
            rest = raw[end + 1 :]
            if rest.startswith(":"):
                port = int(rest[1:])
        elif ":" in raw:
            host, port_str = raw.rsplit(":", 1)
            port = int(port_str)
    if not host:
        raise GatewayRpcError("GATEWAY_ADDR_INVALID", f"无法解析网关地址: {addr!r}")
    if port is None:
        port = 9443
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    return host, int(port)


def _decode_redis_scalar(raw: Any) -> Any:
    """将 Redis 返回的 bytes 标量解码为 str，其余类型原样返回。"""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def _read_gateway_route_from_redis(node_uuid: str) -> dict[str, Any] | None:
    """从 Redis 读取节点网关路由 Hash（兼容 JSON 字符串形态）。

    依次尝试 Redis Hash ``hgetall``、Redis 字符串 ``get``（JSON）、Django cache，
    全部失败时返回 None。

    Args:
        node_uuid: 目标节点 UUID（内部已规范化）。

    Returns:
        路由字段字典（含 ``internal_grpc_addr`` 等），无路由时返回 None。
    """
    normalized = str(node_uuid or "").strip().lower()
    if not normalized:
        return None
    route_key = f"{CACHE_PREFIX_NODE_ROUTE}{normalized}"

    try:
        client = get_redis_client(write=False)
    except Exception:
        client = None

    if client is not None:
        try:
            raw_hash = client.hgetall(route_key)
            if isinstance(raw_hash, dict) and raw_hash:
                return {
                    str(_decode_redis_scalar(k)): _decode_redis_scalar(v)
                    for k, v in raw_hash.items()
                }
        except Exception:
            pass
        try:
            raw_val = _decode_redis_scalar(client.get(route_key))
            if isinstance(raw_val, str) and raw_val.strip():
                parsed = json.loads(raw_val)
                if isinstance(parsed, dict):
                    return parsed
        except Exception:
            pass

    try:
        cached = cache.get(route_key)
    except Exception:
        cached = None
    if isinstance(cached, dict):
        return cached
    if isinstance(cached, str) and cached.strip():
        try:
            parsed = json.loads(cached)
            return parsed if isinstance(parsed, dict) else None
        except (TypeError, ValueError):
            return None
    return None


def _lookup_method_policy(full_method: str) -> RpcMethodPolicy | None:
    """按方法全名查询 RPC 方法策略（critical、默认超时等）。"""
    return METHOD_POLICIES.get(str(full_method or "").strip())


def _resolve_timeout_ms(
    policy: RpcMethodPolicy | None,
    timeout_ms: int | None,
) -> int:
    """解析生效超时毫秒数：显式超时优先，其次方法策略默认值，最后 15000ms。

    Args:
        policy: 方法策略（可为 None）。
        timeout_ms: 调用方显式指定的超时（可为 None）。

    Returns:
        生效的超时毫秒数。
    """
    if timeout_ms is not None and int(timeout_ms) > 0:
        return int(timeout_ms)
    if policy is not None and int(policy.default_timeout_ms or 0) > 0:
        return int(policy.default_timeout_ms)
    return 15000


def _encode_request(request: Message | bytes) -> bytes:
    """将 protobuf 消息或原始字节编码为请求字节串。

    Args:
        request: protobuf Message 或 bytes/bytearray。

    Returns:
        确定性序列化的请求字节串。

    Raises:
        TypeError: 请求载荷类型不受支持。
    """
    if isinstance(request, (bytes, bytearray)):
        return bytes(request)
    if isinstance(request, Message):
        return request.SerializeToString(deterministic=True)
    raise TypeError(f"Unsupported request payload type: {type(request).__name__}")


def _status_code(status: Any) -> int:
    """从 gRPC Status 对象（或数值）提取整数状态码。"""
    val = getattr(status, "value", status)
    if isinstance(val, tuple):
        return int(val[0])
    return int(val)


def _map_grpc_status_code(grpc_code: int, error_message: str) -> str:
    """将 gRPC 状态码映射为面板内部错误码（NODE_OFFLINE 等）。

    Args:
        grpc_code: gRPC 整数状态码。
        error_message: 错误描述文本（用于兜底判断节点离线）。

    Returns:
        面板内部错误码字符串。
    """
    if (grpc_code == _status_code(Status.FAILED_PRECONDITION)
            and error_message == "tenon-output-batch-guard: node protocol mismatch before send"):
        return "OUTPUT_BATCH_PROTOCOL_MISMATCH_BEFORE_SEND"
    if grpc_code == _status_code(Status.UNAVAILABLE):
        return "NODE_OFFLINE"
    if grpc_code == _status_code(Status.DEADLINE_EXCEEDED):
        return "NODE_RPC_TIMEOUT"
    if grpc_code == _status_code(Status.PERMISSION_DENIED):
        return "PERMISSION_DENIED"
    if grpc_code == _status_code(Status.UNAUTHENTICATED):
        return "GATEWAY_AUTH_FAILED"
    if grpc_code == _status_code(Status.INVALID_ARGUMENT):
        return "INVALID_ARGUMENT"
    if grpc_code == _status_code(Status.UNIMPLEMENTED):
        return "UNIMPLEMENTED"
    msg_lower = (error_message or "").lower()
    if "offline" in msg_lower or "not connected" in msg_lower:
        return "NODE_OFFLINE"
    return "NODE_RPC_FAILED"


def map_grpc_status_code(grpc_code: int, error_message: str) -> str:
    """将 gRPC 状态码映射为面板内部错误码。

    供流式 RPC 消费方（如节点进程快照）复用，保证与 unary 路径的错误码
    口径一致（PERMISSION_DENIED / NODE_OFFLINE / NODE_RPC_TIMEOUT 等）。
    """
    return _map_grpc_status_code(grpc_code, error_message)


class GatewayGrpcClient:
    """面向 Go Gateway ``GatewayInternalService`` 的内部 gRPC 客户端（含长连接池）。"""

    def __init__(
        self,
        *,
        internal_secret: str | None = None,
        fallback_addr: str | None = None,
        backpressure_enforcer: type[BackpressureEnforcer] = BackpressureEnforcer,
        signing_secret_provider: NodeSigningSecretProvider | None = None,
    ):
        """初始化客户端并创建独立连接池。

        Args:
            internal_secret: 显式网关鉴权密钥（None 时从环境/配置读取）。
            fallback_addr: 显式兜底网关地址（None 时从环境/配置读取）。
            backpressure_enforcer: 节点并发背压执行器类。
            signing_secret_provider: 显式节点签名密钥提供器（None 时用全局注册值）。
        """
        self._explicit_secret = internal_secret
        self._explicit_fallback_addr = fallback_addr
        self._backpressure = backpressure_enforcer
        self._explicit_signing_provider = signing_secret_provider
        self._pool = _ChannelPool()

    def _get_secret(self) -> str:
        """获取生效的网关内部鉴权密钥（显式值优先）。"""
        if self._explicit_secret is not None:
            return self._explicit_secret.strip()
        return _internal_secret()

    def _get_fallback_addr(self) -> str:
        """获取生效的兜底网关地址（显式值优先）。"""
        if self._explicit_fallback_addr is not None:
            return self._explicit_fallback_addr.strip()
        return _fallback_gateway_addr()

    def _auth_metadata(self) -> list[tuple[str, str]]:
        """构建网关注入鉴权 metadata（密钥为空时返回空列表）。"""
        secret = self._get_secret()
        if not secret:
            return []
        return [(HEADER_GATEWAY_SECRET, secret)]

    def _acquire_channel(self, addr: str) -> tuple[Channel, tuple[int, str, int]]:
        """解析网关地址并从连接池获取通道。"""
        host, port = _parse_host_port(addr)
        return self._pool.get(host, port)

    def _evict_channel(self, key: tuple[int, str, int], channel: Channel) -> None:
        """剔除并关闭指定池内通道。"""
        self._pool.evict(key, channel)

    async def close_all(self) -> int:
        """关闭连接池中所有长连接。"""
        return self._pool.close_all()

    def close_all_sync(self) -> int:
        """同步关闭连接池中所有长连接。"""
        return self._pool.close_all()

    def _resolve_signing_secret(self, node_uuid: str) -> str:
        """通过签名密钥提供器解析节点 node_token。

        Args:
            node_uuid: 目标节点 UUID。

        Returns:
            节点签名密钥字符串。

        Raises:
            GatewayRpcError: 提供器未注册（NODE_SIGNING_PROVIDER_MISSING）或节点密钥缺失（NODE_TOKEN_MISSING）。
        """
        provider = self._explicit_signing_provider or get_node_signing_secret_provider()
        if provider is None:
            raise GatewayRpcError(
                "NODE_SIGNING_PROVIDER_MISSING",
                "未注册节点签名密钥提供器",
                node_uuid=node_uuid,
            )
        token = str(provider.get_signing_secret(node_uuid) or "").strip()
        if not token:
            raise GatewayRpcError(
                "NODE_TOKEN_MISSING",
                "目标节点缺少签名密钥",
                node_uuid=node_uuid,
            )
        return token

    async def resolve_gateway_addr(self, node_uuid: str) -> str:
        """解析目标节点路由到的 Go 网关 ``internal_grpc_addr``。"""
        normalized = str(node_uuid or "").strip().lower()
        if not normalized:
            raise GatewayRpcError("NODE_OFFLINE", "节点 UUID 不能为空", node_uuid=normalized)

        route = await sync_to_async(_read_gateway_route_from_redis, thread_sensitive=False)(normalized)
        if isinstance(route, dict):
            addr = str(route.get("internal_grpc_addr") or "").strip()
            if addr:
                return addr

        fallback_addr = self._get_fallback_addr()
        if not fallback_addr:
            raise GatewayRpcError(
                "NODE_OFFLINE",
                "节点当前不在线（未找到网关路由）",
                node_uuid=normalized,
            )

        try:
            stats = await self.get_gateway_stats([normalized], gateway_addr=fallback_addr)
        except GatewayRpcError:
            raise GatewayRpcError(
                "NODE_OFFLINE",
                "节点当前不在线（无网关路由且兜底网关不可达）",
                node_uuid=normalized,
            )
        connected = any(
            str(item.node_uuid or "").strip().lower() == normalized
            for item in stats.nodes
        )
        if not connected:
            raise GatewayRpcError(
                "NODE_OFFLINE",
                "节点当前不在线（无网关路由且未连接兜底网关）",
                node_uuid=normalized,
            )
        return fallback_addr

    async def _build_forward_metadata(
        self,
        *,
        node_uuid: str,
        full_method: str,
        raw_request_bytes: bytes,
        actor_user_id: str | int | None,
        trace_id: str | None,
        extra_metadata: Mapping[str, str] | None,
    ) -> dict[str, str]:
        """构建转发 metadata：操作者、trace、额外头，critical 方法附节点签名头。

        Args:
            node_uuid: 目标节点 UUID（规范化后）。
            full_method: gRPC 方法全名。
            raw_request_bytes: 已编码的请求字节串（用于签名）。
            actor_user_id: 发起操作的用户 ID（可选）。
            trace_id: 链路追踪 ID（可选）。
            extra_metadata: 调用方附加的转发头（可选）。

        Returns:
            转发 metadata 字典。
        """
        forward: dict[str, str] = {}
        if extra_metadata:
            for k, v in extra_metadata.items():
                key = str(k or "").strip().lower()
                if key:
                    forward[key] = str(v)
        if actor_user_id not in (None, ""):
            forward[HEADER_ACTOR_USER_ID] = str(actor_user_id)
        if trace_id:
            forward[HEADER_TRACE_ID] = str(trace_id)

        policy = _lookup_method_policy(full_method)
        if policy is not None and policy.critical:
            node_token = await sync_to_async(self._resolve_signing_secret, thread_sensitive=True)(node_uuid)
            sign_headers = sign_proto_envelope(node_token, full_method, raw_request_bytes)
            forward.update(sign_headers)
        return forward

    async def invoke_unary(
        self,
        node_uuid: str,
        full_method: str,
        request: Message | bytes,
        *,
        response_cls: type[TResponse] | None = None,
        timeout_ms: int | None = None,
        actor_user_id: str | int | None = None,
        trace_id: str | None = None,
        extra_metadata: Mapping[str, str] | None = None,
        bypass_backpressure: bool = False,
        gateway_addr: str | None = None,
    ) -> GatewayRpcResult:
        """调用节点 Unary RPC：解析网关路由、占背压名额、签名转发并返回结构化结果。

        Args:
            node_uuid: 目标节点 UUID。
            full_method: gRPC 方法全名。
            request: protobuf 请求消息或原始字节。
            response_cls: 期望的响应类型（提供时解析为 Message）。
            timeout_ms: 显式超时毫秒数（None 时用方法策略默认值）。
            actor_user_id: 发起操作的用户 ID（可选）。
            trace_id: 链路追踪 ID（None 时自动生成）。
            extra_metadata: 附加转发头（可选）。
            bypass_backpressure: 是否跳过节点并发背压占位。
            gateway_addr: 显式网关地址（None 时自动解析路由）。

        Returns:
            结构化 Unary RPC 结果。

        Raises:
            GatewayRpcError: 路由失败、背压超限或 gRPC/网络故障。
        """
        normalized = str(node_uuid or "").strip().lower()
        policy = _lookup_method_policy(full_method)
        effective_timeout_ms = _resolve_timeout_ms(policy, timeout_ms)
        raw_request_bytes = _encode_request(request)
        effective_trace = str(trace_id or _uuid.uuid4().hex)

        addr = gateway_addr or await self.resolve_gateway_addr(normalized)
        forward_meta = await self._build_forward_metadata(
            node_uuid=normalized,
            full_method=full_method,
            raw_request_bytes=raw_request_bytes,
            actor_user_id=actor_user_id,
            trace_id=effective_trace,
            extra_metadata=extra_metadata,
        )

        acquired = False
        if not bypass_backpressure:
            acquired = await sync_to_async(self._backpressure.try_acquire, thread_sensitive=False)(normalized)
            if not acquired:
                raise GatewayRpcError(
                    "NODE_BACKPRESSURE_LIMIT_EXCEEDED",
                    "节点请求并发达到上限，请稍后重试",
                    node_uuid=normalized,
                    full_method=full_method,
                )

        channel, pool_key = self._acquire_channel(addr)
        started = time.monotonic()
        try:
            stub = GatewayInternalServiceStub(channel)
            rpc_timeout = max(1.0, effective_timeout_ms / 1000.0 + 2.0)
            req = gateway_control_pb2.InvokeNodeUnaryRequest(
                node_uuid=normalized,
                full_method=full_method,
                request_protobuf=raw_request_bytes,
                timeout_ms=effective_timeout_ms,
                actor_user_id=str(actor_user_id) if actor_user_id not in (None, "") else "",
                trace_id=effective_trace,
                forward_metadata=forward_meta,
            )
            resp = await stub.InvokeNodeUnary(
                req,
                timeout=rpc_timeout,
                metadata=self._auth_metadata(),
            )
            parsed_msg: Message | None = None
            if resp.ok and response_cls is not None:
                parsed_msg = response_cls()
                if resp.response_protobuf:
                    parsed_msg.ParseFromString(resp.response_protobuf)
            return GatewayRpcResult(
                ok=bool(resp.ok),
                grpc_code=int(resp.grpc_code or 0),
                error_message=str(resp.error_message or ""),
                response_protobuf=bytes(resp.response_protobuf or b""),
                latency_ms=int(resp.latency_ms or int((time.monotonic() - started) * 1000)),
                gateway_addr=addr,
                message=parsed_msg,
            )
        except GRPCError as exc:
            grpc_code = _status_code(exc.status)
            if exc.status in (Status.UNAVAILABLE, Status.INTERNAL):
                self._evict_channel(pool_key, channel)
            code = _map_grpc_status_code(grpc_code, str(exc.message or ""))
            raise GatewayRpcError(
                code,
                str(exc.message or exc.status.name),
                node_uuid=normalized,
                full_method=full_method,
                grpc_code=grpc_code,
            ) from exc
        except OSError as exc:
            self._evict_channel(pool_key, channel)
            raise GatewayRpcError(
                "NODE_OFFLINE",
                f"无法连接目标网关 {addr}: {exc}",
                node_uuid=normalized,
                full_method=full_method,
            ) from exc
        except Exception:
            self._evict_channel(pool_key, channel)
            raise
        finally:
            if acquired:
                try:
                    await sync_to_async(self._backpressure.decrement_pending, thread_sensitive=False)(normalized)
                except Exception as exc:
                    Log.warning(f"归还节点背压计数失败 node={normalized}: {exc}")

    def invoke_unary_sync(
        self,
        node_uuid: str,
        full_method: str,
        request: Message | bytes,
        *,
        response_cls: type[TResponse] | None = None,
        timeout_ms: int | None = None,
        actor_user_id: str | int | None = None,
        trace_id: str | None = None,
        extra_metadata: Mapping[str, str] | None = None,
        bypass_backpressure: bool = False,
        gateway_addr: str | None = None,
    ) -> GatewayRpcResult:
        """同步包装：在同步上下文中调用 :meth:`invoke_unary`。

        Args:
            node_uuid: 目标节点 UUID。
            full_method: gRPC 方法全名。
            request: protobuf 请求消息或原始字节。
            response_cls: 期望的响应类型。
            timeout_ms: 显式超时毫秒数。
            actor_user_id: 发起操作的用户 ID。
            trace_id: 链路追踪 ID。
            extra_metadata: 附加转发头。
            bypass_backpressure: 是否跳过节点并发背压占位。
            gateway_addr: 显式网关地址。

        Returns:
            结构化 Unary RPC 结果。

        Raises:
            GatewayRpcError: 路由失败、背压超限或 gRPC/网络故障。
        """
        return async_to_sync(self.invoke_unary)(
            node_uuid,
            full_method,
            request,
            response_cls=response_cls,
            timeout_ms=timeout_ms,
            actor_user_id=actor_user_id,
            trace_id=trace_id,
            extra_metadata=extra_metadata,
            bypass_backpressure=bypass_backpressure,
            gateway_addr=gateway_addr,
        )

    async def invoke_server_stream(
        self,
        node_uuid: str,
        full_method: str,
        request: Message | bytes,
        *,
        response_cls: type[TResponse] | None = None,
        timeout_ms: int | None = None,
        actor_user_id: str | int | None = None,
        trace_id: str | None = None,
        extra_metadata: Mapping[str, str] | None = None,
        bypass_backpressure: bool = False,
        gateway_addr: str | None = None,
    ) -> AsyncIterator[GatewayStreamChunk]:
        """调用节点 Server-Stream RPC：逐帧产出流式响应。

        Args:
            node_uuid: 目标节点 UUID。
            full_method: gRPC 方法全名。
            request: protobuf 请求消息或原始字节。
            response_cls: 每帧期望的响应类型（提供时解析为 Message）。
            timeout_ms: 显式超时毫秒数（None 时用方法策略默认值）。
            actor_user_id: 发起操作的用户 ID（可选）。
            trace_id: 链路追踪 ID（None 时自动生成）。
            extra_metadata: 附加转发头（可选）。
            bypass_backpressure: 是否跳过节点并发背压占位。
            gateway_addr: 显式网关地址（None 时自动解析路由）。

        Yields:
            单帧结构化流式响应。

        Raises:
            GatewayRpcError: 路由失败、背压超限或 gRPC/网络故障。
        """
        normalized = str(node_uuid or "").strip().lower()
        policy = _lookup_method_policy(full_method)
        effective_timeout_ms = _resolve_timeout_ms(policy, timeout_ms)
        raw_request_bytes = _encode_request(request)
        effective_trace = str(trace_id or _uuid.uuid4().hex)

        addr = gateway_addr or await self.resolve_gateway_addr(normalized)
        forward_meta = await self._build_forward_metadata(
            node_uuid=normalized,
            full_method=full_method,
            raw_request_bytes=raw_request_bytes,
            actor_user_id=actor_user_id,
            trace_id=effective_trace,
            extra_metadata=extra_metadata,
        )

        acquired = False
        if not bypass_backpressure:
            acquired = await sync_to_async(self._backpressure.try_acquire, thread_sensitive=False)(normalized)
            if not acquired:
                raise GatewayRpcError(
                    "NODE_BACKPRESSURE_LIMIT_EXCEEDED",
                    "节点请求并发达到上限，请稍后重试",
                    node_uuid=normalized,
                    full_method=full_method,
                )

        channel, pool_key = self._acquire_channel(addr)
        try:
            stub = GatewayInternalServiceStub(channel)
            rpc_timeout = max(1.0, effective_timeout_ms / 1000.0 + 5.0)
            req = gateway_control_pb2.InvokeNodeServerStreamRequest(
                node_uuid=normalized,
                full_method=full_method,
                request_protobuf=raw_request_bytes,
                timeout_ms=effective_timeout_ms,
                actor_user_id=str(actor_user_id) if actor_user_id not in (None, "") else "",
                trace_id=effective_trace,
                forward_metadata=forward_meta,
            )
            async with stub.InvokeNodeServerStream.open(
                timeout=rpc_timeout,
                metadata=self._auth_metadata(),
            ) as stream:
                await stream.send_message(req, end=True)
                async for chunk in stream:
                    parsed_msg: Message | None = None
                    if response_cls is not None and chunk.response_protobuf:
                        parsed_msg = response_cls()
                        parsed_msg.ParseFromString(chunk.response_protobuf)
                    yield GatewayStreamChunk(
                        seq=int(chunk.seq or 0),
                        response_protobuf=bytes(chunk.response_protobuf or b""),
                        eof=bool(chunk.eof),
                        grpc_code=int(chunk.grpc_code or 0),
                        error_message=str(chunk.error_message or ""),
                        message=parsed_msg,
                    )
        except GRPCError as exc:
            grpc_code = _status_code(exc.status)
            if exc.status in (Status.UNAVAILABLE, Status.INTERNAL):
                self._evict_channel(pool_key, channel)
            code = _map_grpc_status_code(grpc_code, str(exc.message or ""))
            raise GatewayRpcError(
                code,
                str(exc.message or exc.status.name),
                node_uuid=normalized,
                full_method=full_method,
                grpc_code=grpc_code,
            ) from exc
        except OSError as exc:
            self._evict_channel(pool_key, channel)
            raise GatewayRpcError(
                "NODE_OFFLINE",
                f"无法连接目标网关 {addr}: {exc}",
                node_uuid=normalized,
                full_method=full_method,
            ) from exc
        except Exception:
            self._evict_channel(pool_key, channel)
            raise
        finally:
            if acquired:
                try:
                    await sync_to_async(self._backpressure.decrement_pending, thread_sensitive=False)(normalized)
                except Exception as exc:
                    Log.warning(f"归还节点背压计数失败 node={normalized}: {exc}")

    def invoke_server_stream_sync(
        self,
        node_uuid: str,
        full_method: str,
        request: Message | bytes,
        *,
        response_cls: type[TResponse] | None = None,
        timeout_ms: int | None = None,
        actor_user_id: str | int | None = None,
        trace_id: str | None = None,
        extra_metadata: Mapping[str, str] | None = None,
        bypass_backpressure: bool = False,
        gateway_addr: str | None = None,
        max_frames: int | None = None,
    ) -> list[GatewayStreamChunk]:
        """同步包装：收集流式 RPC 全部分帧为列表。

        Args:
            node_uuid: 目标节点 UUID。
            full_method: gRPC 方法全名。
            request: protobuf 请求消息或原始字节。
            response_cls: 每帧期望的响应类型。
            timeout_ms: 显式超时毫秒数。
            actor_user_id: 发起操作的用户 ID。
            trace_id: 链路追踪 ID。
            extra_metadata: 附加转发头。
            bypass_backpressure: 是否跳过节点并发背压占位。
            gateway_addr: 显式网关地址。
            max_frames: 最多收集帧数（None 时收集到流结束）。

        Returns:
            收集到的帧列表。

        Raises:
            GatewayRpcError: 路由失败、背压超限或 gRPC/网络故障。
        """

        async def _collect() -> list[GatewayStreamChunk]:
            """迭代流直到 EOF 或达到 max_frames，返回帧列表。"""
            frames: list[GatewayStreamChunk] = []
            async for chunk in self.invoke_server_stream(
                node_uuid,
                full_method,
                request,
                response_cls=response_cls,
                timeout_ms=timeout_ms,
                actor_user_id=actor_user_id,
                trace_id=trace_id,
                extra_metadata=extra_metadata,
                bypass_backpressure=bypass_backpressure,
                gateway_addr=gateway_addr,
            ):
                frames.append(chunk)
                if max_frames is not None and len(frames) >= max_frames:
                    break
                if chunk.eof:
                    break
            return frames

        return async_to_sync(_collect)()

    async def disconnect_node(
        self,
        node_uuid: str,
        reason: str = "panel_disconnect",
        *,
        gateway_addr: str | None = None,
    ) -> bool:
        """通过网关断开指定节点连接。

        Args:
            node_uuid: 目标节点 UUID。
            reason: 断开原因描述。
            gateway_addr: 显式网关地址（None 时自动解析路由）。

        Returns:
            网关是否确认断开成功。

        Raises:
            GatewayRpcError: 路由失败或 gRPC/网络故障。
        """
        normalized = str(node_uuid or "").strip().lower()
        addr = gateway_addr or await self.resolve_gateway_addr(normalized)
        channel, pool_key = self._acquire_channel(addr)
        try:
            stub = GatewayInternalServiceStub(channel)
            ack = await stub.DisconnectNode(
                gateway_control_pb2.DisconnectNodeRequest(
                    node_uuid=normalized,
                    reason=str(reason or "panel_disconnect"),
                ),
                timeout=5.0,
                metadata=self._auth_metadata(),
            )
            return bool(ack.ok)
        except GRPCError as exc:
            if exc.status in (Status.UNAVAILABLE, Status.INTERNAL):
                self._evict_channel(pool_key, channel)
            grpc_code = _status_code(exc.status)
            raise GatewayRpcError(
                _map_grpc_status_code(grpc_code, str(exc.message or "")),
                str(exc.message or exc.status.name),
                node_uuid=normalized,
                full_method="/tenon.internal.v1.GatewayInternalService/DisconnectNode",
                grpc_code=grpc_code,
            ) from exc
        except OSError as exc:
            self._evict_channel(pool_key, channel)
            raise GatewayRpcError(
                "NODE_OFFLINE",
                f"无法连接目标网关 {addr}: {exc}",
                node_uuid=normalized,
                full_method="/tenon.internal.v1.GatewayInternalService/DisconnectNode",
            ) from exc

    def disconnect_node_sync(
        self,
        node_uuid: str,
        reason: str = "panel_disconnect",
        *,
        gateway_addr: str | None = None,
    ) -> bool:
        """同步包装：在同步上下文中调用 :meth:`disconnect_node`。

        Args:
            node_uuid: 目标节点 UUID。
            reason: 断开原因描述。
            gateway_addr: 显式网关地址。

        Returns:
            网关是否确认断开成功。

        Raises:
            GatewayRpcError: 路由失败或 gRPC/网络故障。
        """
        return async_to_sync(self.disconnect_node)(
            node_uuid,
            reason=reason,
            gateway_addr=gateway_addr,
        )

    async def output_batch_gateway(self, node_uuid: str, *, minimum_protocol: int = 31, probe_guard=False) -> str | None:
        """Return the live guard-capable gateway or leave negotiation disabled."""
        if minimum_protocol not in (31, 32):
            raise ValueError("unsupported reliable output protocol guard")
        addr = await self.resolve_gateway_addr(node_uuid)
        channel, pool_key = self._acquire_channel(addr)
        try:
            stub = GatewayInternalServiceStub(channel)
            async with stub.GetGatewayStats.open(timeout=3.0, metadata=self._auth_metadata()) as stream:
                await stream.send_message(gateway_control_pb2.GetGatewayStatsRequest(node_uuids=[node_uuid]), end=True)
                await stream.recv_initial_metadata()
                metadata = stream.initial_metadata or {}
                stats = await stream.recv_message()
            capability = ("x-tenon-output-gap-probe-guard" if probe_guard else
                          "x-tenon-output-gap-guard" if minimum_protocol == 32 else "x-tenon-output-batch-guard")
            if metadata.get(capability) != "1" or stats is None:
                return None
            return addr if any(item.node_uuid == node_uuid and item.protocol_version >= minimum_protocol for item in stats.nodes) else None
        except (GRPCError, OSError):
            self._evict_channel(pool_key, channel)
            return None

    async def get_gateway_stats(
        self,
        node_uuids: list[str] | tuple[str, ...] = (),
        *,
        gateway_addr: str | None = None,
    ) -> gateway_control_pb2.GetGatewayStatsResponse:
        """查询网关统计信息（含各节点连接状态）。

        Args:
            node_uuids: 需要过滤的节点 UUID 列表（空表示全部）。
            gateway_addr: 目标网关地址（None 时用兜底地址）。

        Returns:
            网关统计响应。

        Raises:
            GatewayRpcError: 未指定网关地址或 gRPC/网络故障。
        """
        addr = str(gateway_addr or self._get_fallback_addr()).strip()
        if not addr:
            raise GatewayRpcError("GATEWAY_ADDR_INVALID", "未指定网关地址")
        channel, pool_key = self._acquire_channel(addr)
        try:
            stub = GatewayInternalServiceStub(channel)
            return await stub.GetGatewayStats(
                gateway_control_pb2.GetGatewayStatsRequest(
                    node_uuids=[str(u).strip().lower() for u in node_uuids if str(u).strip()],
                ),
                timeout=3.0,
                metadata=self._auth_metadata(),
            )
        except GRPCError as exc:
            if exc.status in (Status.UNAVAILABLE, Status.INTERNAL):
                self._evict_channel(pool_key, channel)
            grpc_code = _status_code(exc.status)
            raise GatewayRpcError(
                _map_grpc_status_code(grpc_code, str(exc.message or "")),
                str(exc.message or exc.status.name),
                full_method="/tenon.internal.v1.GatewayInternalService/GetGatewayStats",
                grpc_code=grpc_code,
            ) from exc
        except OSError as exc:
            self._evict_channel(pool_key, channel)
            raise GatewayRpcError(
                "NODE_OFFLINE",
                f"无法连接网关 {addr}: {exc}",
                full_method="/tenon.internal.v1.GatewayInternalService/GetGatewayStats",
            ) from exc


    def get_gateway_stats_sync(
        self,
        node_uuids: list[str] | tuple[str, ...] = (),
        *,
        gateway_addr: str | None = None,
    ) -> gateway_control_pb2.GetGatewayStatsResponse:
        """同步包装：在同步上下文中调用 :meth:`get_gateway_stats`。

        Args:
            node_uuids: 需要过滤的节点 UUID 列表。
            gateway_addr: 目标网关地址。

        Returns:
            网关统计响应。

        Raises:
            GatewayRpcError: 未指定网关地址或 gRPC/网络故障。
        """
        return async_to_sync(self.get_gateway_stats)(
            list(node_uuids),
            gateway_addr=gateway_addr,
        )


default_gateway_client = GatewayGrpcClient()

__all__ = [
    "GatewayGrpcClient",
    "GatewayRpcError",
    "GatewayRpcResult",
    "GatewayStreamChunk",
    "HEADER_ACTOR_USER_ID",
    "HEADER_GATEWAY_SECRET",
    "HEADER_TRACE_ID",
    "NodeSigningSecretProvider",
    "default_gateway_client",
    "get_node_signing_secret_provider",
    "map_grpc_status_code",
    "register_node_signing_secret_provider",
]
