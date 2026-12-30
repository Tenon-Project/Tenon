#!/usr/bin/env python3
"""Tenon Go 网关 2,000 节点 mTLS gRPC + WebSocket 规模压测驱动器。

针对 ``node_gateway`` 与 Panel API 驱动真实并发虚拟节点：
1. PKI 引导 / mTLS 证书签发：经 ``GET /api/auth/node/ca`` 与
   ``POST /api/auth/node/enroll`` 完成（ECDSA P-256 + PKCS#10 CSR，缓存于 ``--pki-dir``）。
2. 每个虚拟节点建立双向 TLS 1.3 / mTLS HTTP/2 隧道：
   - 上行通道（``grpclib.client.Channel``）：发送 ``Handshake``、``Heartbeat`` 与
     覆盖全部 7 张 TDengine 超级表的 2s ``PushTelemetry`` 批次。
   - 反向通道（``TENON-REV-H2\\n{conn_epoch}\\n`` + ``grpclib.server.Server``）：
     承载反向 ``NodeLifecycleControlService``、``FileService/List`` 与
     ``TerminalService/OpenSession`` 回显探测。
3. 测量反向控制一元 RPC（经 ``GatewayInternalService/InvokeNodeUnary``）与
   上行 ``Heartbeat`` 一元 RPC 延迟（P50/P95/P99）。
4. 通过 ``POST /api/nodes/<uuid>/ws-ticket`` 并发建立浏览器终端会话，
   测量按键回显 P50/P95/P99。
5. 采集稳态 PostgreSQL ``pg_stat_database`` 事务增量（验证遥测稳态写库 TPS 接近 0）
   及 ``docker stats`` 网关内存占用。
"""
from __future__ import annotations

import argparse
import asyncio
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import random
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from typing import Any

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding
from cryptography.x509.oid import NameOID
import grpclib.client
import grpclib.const
import grpclib.server
import psycopg2
import websockets

REPO_ROOT = Path(__file__).resolve().parents[1]
NODE_ROOT = REPO_ROOT / "node"
if str(NODE_ROOT) not in sys.path:
    sys.path.insert(0, str(NODE_ROOT))

from node_agent.gen.tenon_proto.tenon.common.v1 import common_pb2  # noqa: E402
from node_agent.gen.tenon_proto.tenon.gateway.v1 import (  # noqa: E402
    lifecycle_grpc,
    lifecycle_pb2,
    telemetry_grpc,
    telemetry_pb2,
)
from node_agent.gen.tenon_proto.tenon.internal.v1 import (  # noqa: E402
    gateway_control_grpc,
    gateway_control_pb2,
)
from node_agent.gen.tenon_proto.tenon.node.v1 import (  # noqa: E402
    files_grpc,
    files_pb2,
    node_control_grpc,
    node_control_pb2,
    terminal_grpc,
    terminal_pb2,
)

REVERSE_PREFACE_PREFIX = "TENON-REV-H2"
PROTOCOL_VERSION = 30


@dataclass
class VirtualNodeSpec:
    """单个虚拟压测节点的身份、凭据与网关端点规格。"""
    node_uuid: str
    node_name: str
    bootstrap_token: str = ""
    node_token: str = ""
    ca_pem: str = ""
    cert_pem: str = ""
    key_pem: str = ""
    gateway_endpoint: str = ""


@dataclass
class BenchmarkMetrics:
    """规模压测期间累计的连接、遥测、延迟与资源指标。"""
    started_at: str = ""
    finished_at: str = ""
    nodes_requested: int = 0
    nodes_enrolled: int = 0
    nodes_connected: int = 0
    nodes_failed: int = 0
    telemetry_batches_sent: int = 0
    telemetry_samples_sent: int = 0
    telemetry_stream_errors: int = 0
    heartbeat_latencies_ms: list[float] = field(default_factory=list)
    reverse_unary_latencies_ms: list[float] = field(default_factory=list)
    reverse_unary_errors: int = 0
    terminals_requested: int = 0
    terminals_ready: int = 0
    terminals_failed: int = 0
    terminal_echo_latencies_ms: list[float] = field(default_factory=list)
    pg_xact_before: int | None = None
    pg_xact_after: int | None = None
    pg_steady_tps: float | None = None
    docker_stats: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def percentile(values: list[float], pct: float) -> float | None:
    """按线性插值计算给定样本列表的百分位数。

    Args:
        values: 数值样本列表。
        pct: 目标百分位（0–100）。

    Returns:
        保留三位小数的百分位值；样本为空时返回 ``None``。
    """
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    k = (len(ordered) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return round(ordered[f], 3)
    return round(ordered[f] * (c - k) + ordered[c] * (k - f), 3)


def summarize_latencies(values: list[float]) -> dict[str, Any]:
    """汇总延迟样本的数量、最小值、P50/P95/P99 与最大值。

    Args:
        values: 延迟样本列表（毫秒）。

    Returns:
        延迟统计摘要字典。
    """
    return {
        "count": len(values),
        "min_ms": round(min(values), 3) if values else None,
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "max_ms": round(max(values), 3) if values else None,
    }


def parse_host_port(addr: str, default_port: int) -> tuple[str, int]:
    """解析 IPv4/IPv6 或域名形式的 ``host:port`` 地址字符串。

    Args:
        addr: 待解析的端点地址字符串。
        default_port: 地址未显式指定端口时使用的默认端口。

    Returns:
        二元组 ``(host, port)``。
    """
    raw = addr.strip()
    if raw.startswith("[") and "]:" in raw:
        host, port_str = raw[1:].split("]:", 1)
        return host, int(port_str)
    if ":" in raw and raw.count(":") == 1:
        host, port_str = raw.split(":", 1)
        return host, int(port_str)
    return raw, default_port


def generate_ecdsa_csr(node_uuid: str, node_name: str) -> tuple[bytes, str]:
    """为虚拟节点生成 ECDSA P-256 私钥与 PKCS#10 CSR。

    Args:
        node_uuid: 节点唯一 UUID。
        node_name: 节点显示名称（可选填入 OU 与 SAN）。

    Returns:
        二元组 ``(private_key_pem_bytes, csr_pem_str)``。
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, node_uuid)]
    if node_name:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, node_name[:64]))
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attrs))
    san = [x509.DNSName(node_uuid)]
    if node_name:
        san.append(x509.DNSName(node_name))
    csr = builder.add_extension(x509.SubjectAlternativeName(san), critical=False).sign(
        private_key, hashes.SHA256()
    )
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return key_pem, csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


class _TrackedH2Protocol(asyncio.Protocol):
    """包装 grpclib HTTP/2 服务端协议以跟踪反向隧道关闭事件。"""

    def __init__(self, inner: asyncio.Protocol, closed_event: asyncio.Event) -> None:
        """初始化协议包装器。

        Args:
            inner: 被包装的 grpclib HTTP/2 协议实例。
            closed_event: 连接关闭时置位的异步事件。
        """
        self._inner = inner
        self._closed_event = closed_event

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """转发连接建立回调。

        Args:
            transport: 底层异步传输对象。
        """
        self._inner.connection_made(transport)

    def data_received(self, data: bytes) -> None:
        """转发收到的数据字节。

        Args:
            data: 入站原始字节数据。
        """
        self._inner.data_received(data)

    def eof_received(self) -> bool | None:
        """转发对端半关闭（EOF）通知。

        Returns:
            底层协议返回的 EOF 处理标志。
        """
        return self._inner.eof_received()

    def pause_writing(self) -> None:
        """转发暂停写入背压信号。"""
        self._inner.pause_writing()

    def resume_writing(self) -> None:
        """转发恢复写入信号。"""
        self._inner.resume_writing()

    def connection_lost(self, exc: Exception | None) -> None:
        """转发连接断开通知并确保置位关闭事件。

        Args:
            exc: 导致断开的异常对象，正常关闭时为 ``None``。
        """
        try:
            self._inner.connection_lost(exc)
        finally:
            self._closed_event.set()


class BenchLifecycleControlHandler(node_control_grpc.NodeLifecycleControlServiceBase):
    """用于压测反向通道的节点生命周期控制 gRPC 桩实现。"""

    async def PushInitConfig(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """接收初始化配置请求并返回成功应答。

        Args:
            stream: gRPC 服务端流对象。
        """
        await stream.recv_message()
        await stream.send_message(common_pb2.Ack(ok=True, code="OK", message="benchmark ok"))

    async def TriggerAgentUpgrade(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回模拟的 Agent 升级启动响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(
            node_control_pb2.TriggerAgentUpgradeResponse(
                request_id=req.request_id if req else "",
                status="started",
                version=req.version if req else "",
            )
        )

    async def DisconnectNode(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回节点断开确认应答。

        Args:
            stream: gRPC 服务端流对象。
        """
        await stream.recv_message()
        await stream.send_message(common_pb2.Ack(ok=True, code="OK", message="closed"))

    async def PrepareRemoteDesktop(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回模拟的远程桌面准备就绪响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(
            node_control_pb2.PrepareRemoteDesktopResponse(
                ok=True,
                session_id=req.session_id if req else "",
                message="ready",
            )
        )

    async def CloseRemoteDesktop(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回远程桌面关闭确认应答。

        Args:
            stream: gRPC 服务端流对象。
        """
        await stream.recv_message()
        await stream.send_message(common_pb2.Ack(ok=True, code="OK", message="closed"))


class BenchFileHandler(files_grpc.FileServiceBase):
    """用于压测反向通道的文件服务 gRPC 桩实现。"""

    async def List(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回空目录列表成功响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(
            files_pb2.FileListResponse(
                request_id=req.request_id if req else "",
                ok=True,
                path=req.path if req else "/",
            )
        )

    async def Read(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回成功的文件读取占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(files_pb2.FileReadResponse(request_id=req.request_id if req else "", ok=True))

    async def Write(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回成功的文件写入占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(files_pb2.FileOperationResponse(request_id=req.request_id if req else "", ok=True))

    async def Mkdir(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回成功的目录创建占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(files_pb2.FileOperationResponse(request_id=req.request_id if req else "", ok=True))

    async def Delete(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回成功的文件删除占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(files_pb2.FileOperationResponse(request_id=req.request_id if req else "", ok=True))

    async def Rename(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回成功的文件重命名占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(files_pb2.FileOperationResponse(request_id=req.request_id if req else "", ok=True))

    async def Chmod(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回成功的权限修改占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(files_pb2.FileOperationResponse(request_id=req.request_id if req else "", ok=True))

    async def UploadFile(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回成功的文件上传占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(files_pb2.FileOperationResponse(request_id=req.request_id if req else "", ok=True))

    async def DownloadClusterFile(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回集群文件下载任务成功应答。

        Args:
            stream: gRPC 服务端流对象。
        """
        req = await stream.recv_message()
        await stream.send_message(common_pb2.Ack(ok=True, code=req.task_id if req else "", message="ok"))

    async def DistributeBundle(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回 Bundle 分发成功应答。

        Args:
            stream: gRPC 服务端流对象。
        """
        await stream.recv_message()
        await stream.send_message(common_pb2.Ack(ok=True, code="OK", message="ok"))

    async def UploadArtifact(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """返回制品上传成功占位响应。

        Args:
            stream: gRPC 服务端流对象。
        """
        await stream.recv_message()
        await stream.send_message(files_pb2.UploadArtifactResponse(ok=True, message="ok"))


class BenchTerminalHandler(terminal_grpc.TerminalServiceBase):
    """立即回显终端输入帧的压测服务，用于确定性往返延迟测量。"""

    async def OpenSession(self, stream: grpclib.server.Stream[Any, Any]) -> None:
        """处理终端双向流，按需创建会话、回显输入或关闭会话。

        Args:
            stream: gRPC 双向流对象。
        """
        session_uuid = str(uuid.uuid4())
        async for frame in stream:
            kind = frame.WhichOneof("frame")
            if kind == "create_session":
                cs = frame.create_session
                await stream.send_message(
                    terminal_pb2.TerminalServerFrame(
                        session_created=terminal_pb2.TerminalSessionCreated(
                            index=cs.index,
                            uuid=session_uuid,
                        )
                    )
                )
            elif kind == "input":
                data = frame.input.data or frame.input.command.encode("utf-8")
                await stream.send_message(
                    terminal_pb2.TerminalServerFrame(
                        output=terminal_pb2.TerminalOutput(
                            uuid=session_uuid,
                            data=data,
                            output=data.decode("utf-8", errors="replace"),
                        )
                    )
                )
            elif kind == "close_session":
                await stream.send_message(
                    terminal_pb2.TerminalServerFrame(
                        session_closed=terminal_pb2.TerminalSessionClosed(
                            uuid=session_uuid,
                            reason="closed",
                        )
                    )
                )
                return


def build_telemetry_batch(node_uuid: str, seq: int) -> telemetry_pb2.TelemetryBatch:
    """构建覆盖全部 7 张 TDengine 超级表的合成遥测批次。

    Args:
        node_uuid: 虚拟节点 UUID。
        seq: 递增的批次序号。

    Returns:
        已填充示例数据的 ``TelemetryBatch`` 消息。
    """
    now_ms = int(time.time() * 1000)
    usage = telemetry_pb2.NodeUsageSample(
        ts_ms=now_ms,
        cpu_usage=round(25.0 + (seq % 50) * 0.5, 2),
        memory_total=64 * 1024**3,
        memory_used=24 * 1024**3 + (seq % 100) * 1024**2,
        swap_total=8 * 1024**3,
        swap_used=128 * 1024**2,
        disk_io_read=1024 * 1024 * (seq + 1),
        disk_io_write=512 * 1024 * (seq + 1),
        loadavg_1m=1.42,
        loadavg_5m=1.18,
        loadavg_15m=0.95,
        disk_partitions=[
            common_pb2.DiskPartition(
                device="/dev/nvme0n1p1",
                mount_point="/",
                fs_type="ext4",
                total=500 * 1024**3,
                used=180 * 1024**3,
                free=320 * 1024**3,
            ),
            common_pb2.DiskPartition(
                device="/dev/nvme1n1p1",
                mount_point="/data",
                fs_type="xfs",
                total=2000 * 1024**3,
                used=600 * 1024**3,
                free=1400 * 1024**3,
            ),
        ],
    )
    cores = [
        telemetry_pb2.CpuCoreSample(ts_ms=now_ms, core_index=i, usage=round(10.0 + ((seq + i) % 80), 1))
        for i in range(16)
    ]
    networks = [
        telemetry_pb2.NetworkSample(
            ts_ms=now_ms,
            port_name=f"eth{idx}",
            bytes_sent=10_000_000 + seq * 4096 * (idx + 1),
            bytes_recv=20_000_000 + seq * 8192 * (idx + 1),
        )
        for idx in range(2)
    ]
    accelerators = [
        telemetry_pb2.AcceleratorSample(
            ts_ms=now_ms,
            accelerator_id=f"gpu-{idx}",
            accelerator_type="gpu",
            vendor="NVIDIA",
            name="H100-80GB",
            device_index=idx,
            usage=40.0 + ((seq + idx) % 45),
            memory_total=80 * 1024**3,
            memory_used=(32 + idx) * 1024**3,
            memory_usage=40.0 + idx,
            temperature=55.0 + idx,
            power=210.0 + idx * 10.0,
            source="nvml",
            has_usage=True,
            has_memory_total=True,
            has_memory_used=True,
            has_memory_usage=True,
            has_temperature=True,
            has_power=True,
        )
        for idx in range(4)
    ]
    acc_procs = [
        telemetry_pb2.AcceleratorProcessSample(
            ts_ms=now_ms,
            accelerator_id=f"gpu-{idx}",
            pid=10000 + idx,
            container_id=f"ctr-{idx}",
            process_start_time_ns=1_700_000_000_000_000_000 + idx,
            gpu_mem_used_bytes=8 * 1024**3,
            sm_util_pct=35.0 + idx,
            enc_util_pct=2.0,
            dec_util_pct=1.0,
            job_id_hint="bench-job",
            has_gpu_mem_used_bytes=True,
            has_sm_util_pct=True,
            has_enc_util_pct=True,
            has_dec_util_pct=True,
        )
        for idx in range(4)
    ]
    disk_healths = [
        telemetry_pb2.DiskHealthSample(
            ts_ms=now_ms,
            device_fingerprint=f"nvme-{idx}",
            temperature_c=36 + idx,
            wear_level_percent=99,
            power_on_hours=1200 + seq,
            reallocated_sectors=0,
            status_code=0,
            has_temperature_c=True,
            has_wear_level_percent=True,
            has_power_on_hours=True,
            has_reallocated_sectors=True,
            has_status_code=True,
        )
        for idx in range(2)
    ]
    plugin_metrics = [
        telemetry_pb2.PluginMetricSample(
            ts_ms=now_ms,
            plugin_id="benchmark",
            project_id="default",
            stream="synthetic",
            entity_id=node_uuid,
            metric_name="qps",
            sequence=seq,
            numeric_value=100.0 + (seq % 20),
            source="scale-driver",
            partition=0,
            sample_key="qps",
        )
    ]
    return telemetry_pb2.TelemetryBatch(
        node_uuid=node_uuid,
        batch_seq=seq,
        sent_at_ms=now_ms,
        node_usages=[usage],
        cpu_cores=cores,
        networks=networks,
        accelerators=accelerators,
        accelerator_processes=acc_procs,
        disk_healths=disk_healths,
        plugin_metrics=plugin_metrics,
    )


async def authenticate_panel(
    session: aiohttp.ClientSession,
    panel_url: str,
    username: str,
    password: str,
) -> str:
    """登录 Panel API 并返回 JWT access token（优先使用公钥加密密码）。

    Args:
        session: 异步 HTTP 客户端会话。
        panel_url: Panel HTTP 基础地址。
        username: 管理员用户名。
        password: 管理员明文密码。

    Returns:
        JWT access token 字符串。

    Raises:
        RuntimeError: 登录接口返回错误或缺失 ``access`` 令牌时抛出。
    """
    base = panel_url.rstrip("/")
    async with session.get(f"{base}/api/auth/public-key") as resp:
        pk_payload = await resp.json()
    pk_data = pk_payload.get("data") if isinstance(pk_payload, dict) else None
    login_body: dict[str, Any] = {"username": username}
    if isinstance(pk_data, dict) and pk_data.get("public_key"):
        pub = serialization.load_pem_public_key(str(pk_data["public_key"]).encode("utf-8"))
        envelope = json.dumps(
            {
                "password": password,
                "key_id": pk_data.get("key_id", ""),
                "ts": int(time.time()),
            }
        ).encode("utf-8")
        cipher = pub.encrypt(  # type: ignore[union-attr]
            envelope,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        login_body["encrypted_password"] = base64.b64encode(cipher).decode("ascii")
    else:
        login_body["password"] = password

    async with session.post(f"{base}/api/auth/login", json=login_body) as resp:
        body = await resp.json()
        if resp.status >= 400 or not isinstance(body, dict) or not body.get("data", {}).get("access"):
            raise RuntimeError(f"Panel login failed ({resp.status}): {body}")
        return str(body["data"]["access"])


async def fetch_panel_ca(session: aiohttp.ClientSession, panel_url: str) -> str:
    """从 Panel 拉取节点 mTLS 根 CA 证书 PEM 文本。

    Args:
        session: 异步 HTTP 客户端会话。
        panel_url: Panel HTTP 基础地址。

    Returns:
        CA 证书 PEM 字符串。

    Raises:
        RuntimeError: 请求失败或响应缺少 ``ca_pem`` 时抛出。
    """
    base = panel_url.rstrip("/")
    async with session.get(f"{base}/api/auth/node/ca") as resp:
        body = await resp.json()
        if resp.status >= 400 or not body.get("data", {}).get("ca_pem"):
            raise RuntimeError(f"GET /api/auth/node/ca failed ({resp.status}): {body}")
        return str(body["data"]["ca_pem"])


async def ensure_virtual_node(
    session: aiohttp.ClientSession,
    panel_url: str,
    headers: dict[str, str],
    idx: int,
) -> VirtualNodeSpec:
    """在 Panel 创建压测虚拟节点并签发一次性 bootstrap token。

    Args:
        session: 异步 HTTP 客户端会话。
        panel_url: Panel HTTP 基础地址。
        headers: 包含管理员 Bearer JWT 的请求头字典。
        idx: 虚拟节点序号。

    Returns:
        填充了 UUID、引导令牌与网关端点的 ``VirtualNodeSpec``。

    Raises:
        RuntimeError: 创建节点或签发 bootstrap token 失败时抛出。
    """
    base = panel_url.rstrip("/")
    node_name = f"bench-node-{idx:04d}"
    async with session.post(
        f"{base}/api/nodes/",
        headers=headers,
        json={
            "node_name": node_name,
            "node_description": "gateway-scale-benchmark",
            "node_tags": ["benchmark"],
            "node_group": None,
            "node_auth_restrictions": {},
        },
    ) as resp:
        body = await resp.json()
        if resp.status >= 400 or not body.get("data", {}).get("uuid"):
            raise RuntimeError(f"Create node {node_name} failed ({resp.status}): {body}")
        node_uuid = str(body["data"]["uuid"])

    async with session.post(
        f"{base}/api/nodes/{node_uuid}/bootstrap-token",
        headers=headers,
        json={},
    ) as resp:
        bt_body = await resp.json()
        if resp.status >= 400 or not bt_body.get("data", {}).get("bootstrap_token"):
            raise RuntimeError(f"Mint bootstrap_token for {node_uuid} failed ({resp.status}): {bt_body}")
        return VirtualNodeSpec(
            node_uuid=node_uuid,
            node_name=node_name,
            bootstrap_token=str(bt_body["data"]["bootstrap_token"]),
            gateway_endpoint=str(bt_body["data"].get("gateway_grpc_endpoint") or ""),
        )


async def enroll_virtual_node(
    session: aiohttp.ClientSession,
    panel_url: str,
    spec: VirtualNodeSpec,
    default_ca_pem: str,
    pki_dir: Path,
) -> None:
    """为虚拟节点签发或复用缓存的 mTLS 客户端证书并落盘到 ``pki_dir``。

    Args:
        session: 异步 HTTP 客户端会话。
        panel_url: Panel HTTP 基础地址。
        spec: 待签发证书的虚拟节点规格（就地回填 PEM 字段）。
        default_ca_pem: 默认 CA 证书 PEM 文本。
        pki_dir: 证书缓存目录。

    Raises:
        RuntimeError: 节点缺少签发凭据或 ``enroll`` 接口返回失败时抛出。
    """
    cert_file = pki_dir / f"{spec.node_uuid}.crt"
    key_file = pki_dir / f"{spec.node_uuid}.key"
    ca_file = pki_dir / "ca.crt"

    if spec.cert_pem and spec.key_pem:
        cert_file.write_text(spec.cert_pem, encoding="utf-8")
        key_file.write_text(spec.key_pem, encoding="utf-8")
        os.chmod(key_file, 0o600)
        if spec.ca_pem or default_ca_pem:
            ca_file.write_text(spec.ca_pem or default_ca_pem, encoding="utf-8")
        return

    if cert_file.exists() and key_file.exists() and ca_file.exists():
        spec.cert_pem = cert_file.read_text(encoding="utf-8")
        spec.key_pem = key_file.read_text(encoding="utf-8")
        spec.ca_pem = ca_file.read_text(encoding="utf-8")
        return

    key_pem, csr_pem = generate_ecdsa_csr(spec.node_uuid, spec.node_name)
    enroll_body: dict[str, Any] = {
        "node_uuid": spec.node_uuid,
        "csr_pem": csr_pem,
    }
    if spec.bootstrap_token:
        enroll_body["bootstrap_token"] = spec.bootstrap_token
    elif spec.node_token:
        ts = str(int(time.time()))
        nonce = uuid.uuid4().hex
        msg = f"{spec.node_uuid}:{ts}:{nonce}".encode("utf-8")
        enroll_body["timestamp"] = ts
        enroll_body["nonce"] = nonce
        enroll_body["signature"] = hmac.new(
            spec.node_token.encode("utf-8"), msg, hashlib.sha256
        ).hexdigest()
    else:
        raise RuntimeError(f"Node {spec.node_uuid} lacks cert_pem, bootstrap_token, and node_token")

    base = panel_url.rstrip("/")
    async with session.post(f"{base}/api/auth/node/enroll", json=enroll_body) as resp:
        body = await resp.json()
        data = body.get("data") or {}
        if resp.status != 200 or body.get("status") != 1 or not data.get("client_cert_pem"):
            raise RuntimeError(f"Enroll {spec.node_uuid} failed ({resp.status})")
        spec.cert_pem = str(data["client_cert_pem"])
        spec.ca_pem = str(data.get("ca_chain_pem") or default_ca_pem)
        if default_ca_pem and spec.ca_pem.strip() != default_ca_pem.strip():
            raise RuntimeError("Enrollment CA differs from configured node CA")
        spec.key_pem = key_pem.decode("utf-8")
        if data.get("gateway_grpc_endpoint") and not spec.gateway_endpoint:
            spec.gateway_endpoint = str(data["gateway_grpc_endpoint"])

    cert_file.write_text(spec.cert_pem, encoding="utf-8")
    key_file.write_text(spec.key_pem, encoding="utf-8")
    os.chmod(key_file, 0o600)
    if spec.ca_pem and not ca_file.exists():
        ca_file.write_text(spec.ca_pem, encoding="utf-8")


def build_mtls_ssl_context(
    ca_file: Path,
    cert_file: Path,
    key_file: Path,
    *,
    check_hostname: bool,
    insecure_skip_verify: bool,
) -> ssl.SSLContext:
    """构建启用 HTTP/2 ALPN 的客户端 mTLS ``SSLContext``。

    Args:
        ca_file: CA 证书文件路径。
        cert_file: 客户端证书文件路径。
        key_file: 客户端私钥文件路径。
        check_hostname: 是否校验服务端证书主机名。
        insecure_skip_verify: 是否在本地自签测试中跳过服务端证书校验。

    Returns:
        配置完成的 ``ssl.SSLContext`` 实例。
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if insecure_skip_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.check_hostname = check_hostname
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(ca_file))
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    ctx.set_alpn_protocols(["h2"])
    return ctx


async def run_virtual_node(
    spec: VirtualNodeSpec,
    gateway_addr: str,
    pki_dir: Path,
    *,
    telemetry_interval: float,
    stop_event: asyncio.Event,
    ready_event: asyncio.Event,
    metrics: BenchmarkMetrics,
    check_hostname: bool,
    insecure_skip_verify: bool,
    server_hostname: str,
    telemetry_only: bool = False,
) -> None:
    """运行单个虚拟节点的上行与反向 HTTP/2 mTLS 隧道直至停止或断开。

    Args:
        spec: 虚拟节点身份与证书规格。
        gateway_addr: 默认 Go 网关 ``host:port`` 地址。
        pki_dir: 证书目录路径。
        telemetry_interval: 遥测批次发送间隔（秒）。
        stop_event: 通知压测结束的共享停止事件。
        ready_event: 节点完成建连或失败时置位的就绪事件。
        metrics: 共享压测指标聚合对象。
        check_hostname: 是否校验网关证书主机名。
        insecure_skip_verify: 是否跳过服务端证书校验。
        server_hostname: 可选的 TLS SNI / 主机名覆盖值。

    Raises:
        RuntimeError: 握手失败时在内部捕获并计入 ``metrics.nodes_failed``。
    """
    host, port = parse_host_port(spec.gateway_endpoint or gateway_addr, 8443)
    try:
        ipaddress.ip_address(host)
        effective_check_hostname = False
    except ValueError:
        effective_check_hostname = check_hostname

    ssl_ctx = build_mtls_ssl_context(
        pki_dir / "ca.crt",
        pki_dir / f"{spec.node_uuid}.crt",
        pki_dir / f"{spec.node_uuid}.key",
        check_hostname=effective_check_hostname and not server_hostname,
        insecure_skip_verify=insecure_skip_verify,
    )
    if server_hostname:
        ssl_ctx.check_hostname = not insecure_skip_verify

    uplink: grpclib.client.Channel | None = None
    downlink_transport: asyncio.BaseTransport | None = None
    grpc_server: grpclib.server.Server | None = None
    try:
        uplink = grpclib.client.Channel(host, port, ssl=ssl_ctx)
        lifecycle_stub = lifecycle_grpc.NodeLifecycleServiceStub(uplink)
        telemetry_stub = telemetry_grpc.NodeTelemetryServiceStub(uplink)

        hs_req = lifecycle_pb2.HandshakeRequest(
            node_uuid=spec.node_uuid,
            node_name=spec.node_name,
            protocol_version=PROTOCOL_VERSION,
            agent_version="bench-1.0.0",
            capabilities=["grpc_reverse_tunnel"] if telemetry_only else ["grpc_reverse_tunnel", "connect_terminal", "file_manager"],
            safe_flags={} if telemetry_only else {"connect_terminal": True, "file_manager": True},
            timestamp_ms=int(time.time() * 1000),
        )
        async with lifecycle_stub.Handshake.open() as hs_stream:
            await hs_stream.send_message(hs_req, end=True)
            await hs_stream.recv_initial_metadata()
            meta = hs_stream.initial_metadata or {}
            conn_epoch = str(meta.get("x-tenon-conn-epoch") or "")
            hs_resp = await hs_stream.recv_message()

        if hs_resp is None or not hs_resp.ok:
            raise RuntimeError(f"Handshake failed: {hs_resp.message if hs_resp else 'empty'}")
        if not conn_epoch:
            conn_epoch = str(hs_resp.code or f"epoch-{int(time.time() * 1000)}")

        handlers = [BenchLifecycleControlHandler()]
        if not telemetry_only:
            handlers.extend((BenchFileHandler(), BenchTerminalHandler()))
        grpc_server = grpclib.server.Server(handlers)
        sni = server_hostname or (host if effective_check_hostname else None)
        conn_kwargs: dict[str, Any] = {"ssl": ssl_ctx}
        if sni:
            conn_kwargs["server_hostname"] = sni
        reader, writer = await asyncio.open_connection(host, port, **conn_kwargs)
        writer.write(f"{REVERSE_PREFACE_PREFIX}\n{conn_epoch}\n".encode("ascii"))
        await writer.drain()

        downlink_closed = asyncio.Event()
        h2_proto = grpc_server._protocol_factory()
        tracked = _TrackedH2Protocol(h2_proto, downlink_closed)
        downlink_transport = writer.transport
        leftover = bytes(reader._buffer)
        if leftover:
            reader._buffer.clear()
        downlink_transport.set_protocol(tracked)
        tracked.connection_made(downlink_transport)
        if leftover:
            tracked.data_received(leftover)

        metrics.nodes_connected += 1
        ready_event.set()

        async def _telemetry_pump() -> None:
            """按固定间隔通过流式 RPC 持续上报合成遥测批次。"""
            seq = 1
            async with telemetry_stub.PushTelemetry.open() as t_stream:
                while not stop_event.is_set() and not downlink_closed.is_set():
                    batch = build_telemetry_batch(spec.node_uuid, seq)
                    await t_stream.send_message(batch)
                    metrics.telemetry_batches_sent += 1
                    metrics.telemetry_samples_sent += (
                        len(batch.node_usages)
                        + len(batch.cpu_cores)
                        + len(batch.networks)
                        + len(batch.accelerators)
                        + len(batch.accelerator_processes)
                        + len(batch.disk_healths)
                        + len(batch.plugin_metrics)
                    )
                    seq += 1
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=telemetry_interval)
                    except asyncio.TimeoutError:
                        continue
                await t_stream.end()
                await t_stream.recv_message()

        async def _heartbeat_pump() -> None:
            """每 10 秒发送一次上行心跳并记录一元 RPC 往返延迟。"""
            seq = 1
            while not stop_event.is_set() and not downlink_closed.is_set():
                t0 = time.perf_counter()
                await lifecycle_stub.Heartbeat(
                    lifecycle_pb2.HeartbeatRequest(
                        node_uuid=spec.node_uuid,
                        timestamp_ms=int(time.time() * 1000),
                        sequence=seq,
                    )
                )
                metrics.heartbeat_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                seq += 1
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=10.0)
                except asyncio.TimeoutError:
                    continue

        t_task = asyncio.create_task(_telemetry_pump())
        hb_task = asyncio.create_task(_heartbeat_pump())
        stop_wait = asyncio.create_task(stop_event.wait())
        dl_wait = asyncio.create_task(downlink_closed.wait())
        done, pending = await asyncio.wait(
            {t_task, hb_task, stop_wait, dl_wait},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for p in pending:
            p.cancel()
        for d in done:
            if d in (t_task, hb_task):
                exc = d.exception()
                if exc is not None:
                    metrics.telemetry_stream_errors += 1
                    if len(metrics.errors) < 25:
                        metrics.errors.append(f"{spec.node_uuid}: {exc}")
    except Exception as exc:
        metrics.nodes_failed += 1
        ready_event.set()
        if len(metrics.errors) < 25:
            metrics.errors.append(f"{spec.node_uuid}: {exc}")
    finally:
        if downlink_transport is not None:
            downlink_transport.close()
        if grpc_server is not None:
            grpc_server.close()
        if uplink is not None:
            uplink.close()


async def probe_reverse_unary_rpcs(
    internal_addrs: list[str],
    gateway_secret: str,
    node_uuids: list[str],
    sample_count: int,
    metrics: BenchmarkMetrics,
) -> None:
    """并发采样网关内部 ``InvokeNodeUnary`` 反向控制调用延迟。

    Args:
        internal_addrs: ``GatewayInternalService`` 地址列表。
        gateway_secret: 内部鉴权共享密钥请求头值。
        node_uuids: 目标节点 UUID 列表。
        sample_count: 采样的 RPC 调用总次数。
        metrics: 共享压测指标聚合对象。
    """
    if not internal_addrs or not gateway_secret or not node_uuids or sample_count <= 0:
        return
    channels: list[grpclib.client.Channel] = []
    stubs: list[gateway_control_grpc.GatewayInternalServiceStub] = []
    try:
        for addr in internal_addrs:
            host, port = parse_host_port(addr, 9443)
            ch = grpclib.client.Channel(host, port)
            channels.append(ch)
            stubs.append(gateway_control_grpc.GatewayInternalServiceStub(ch))

        req_payload = node_control_pb2.PushInitConfigRequest(
            init_config=lifecycle_pb2.NodeInitConfig(heartbeat_time=30, upload_data_interval=2)
        ).SerializeToString()

        sem = asyncio.Semaphore(32)

        async def _one(i: int) -> None:
            """在信号量限制下执行一次反向一元 RPC 探测并记录延迟。

            Args:
                i: 采样请求序号。
            """
            async with sem:
                stub = stubs[i % len(stubs)]
                target_uuid = random.choice(node_uuids)
                req = gateway_control_pb2.InvokeNodeUnaryRequest(
                    node_uuid=target_uuid,
                    full_method="/tenon.node.v1.NodeLifecycleControlService/PushInitConfig",
                    request_protobuf=req_payload,
                    timeout_ms=5000,
                    actor_user_id="1",
                    trace_id=f"bench-{i}",
                )
                t0 = time.perf_counter()
                try:
                    resp = await stub.InvokeNodeUnary(
                        req,
                        metadata={"x-tenon-gateway-secret": gateway_secret},
                    )
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    if resp.ok:
                        metrics.reverse_unary_latencies_ms.append(elapsed_ms)
                    else:
                        metrics.reverse_unary_errors += 1
                except Exception as exc:
                    metrics.reverse_unary_errors += 1
                    if len(metrics.errors) < 25:
                        metrics.errors.append(f"InvokeNodeUnary({target_uuid}): {exc}")

        await asyncio.gather(*(_one(i) for i in range(sample_count)))
    finally:
        for ch in channels:
            ch.close()


async def probe_terminal_ws_session(
    http_session: aiohttp.ClientSession,
    panel_url: str,
    headers: dict[str, str],
    ws_base_override: str,
    node_uuid: str,
    echo_count: int,
    metrics: BenchmarkMetrics,
) -> None:
    """申请终端票据并建立 WebSocket 会话，测量按键回显往返延迟。

    Args:
        http_session: 异步 HTTP 客户端会话。
        panel_url: Panel HTTP 基础地址。
        headers: 包含管理员 Bearer JWT 的请求头字典。
        ws_base_override: 可选的 WebSocket 基址覆盖值。
        node_uuid: 目标节点 UUID。
        echo_count: 单会话执行的回显探测次数。
        metrics: 共享压测指标聚合对象。
    """
    base = panel_url.rstrip("/")
    try:
        async with http_session.post(
            f"{base}/api/nodes/{node_uuid}/ws-ticket",
            headers=headers,
            json={"kind": "terminal", "username": "root", "cols": 80, "rows": 24},
        ) as resp:
            payload = await resp.json()
            if resp.status >= 400 or not payload.get("data", {}).get("ws_url"):
                raise RuntimeError(f"ws-ticket failed ({resp.status}): {payload}")
            raw_ws_url = str(payload["data"]["ws_url"])

        if raw_ws_url.startswith(("ws://", "wss://")):
            ws_url = raw_ws_url
        else:
            ws_base = ws_base_override.rstrip("/") if ws_base_override else (
                base.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
            )
            ws_url = f"{ws_base}{raw_ws_url if raw_ws_url.startswith('/') else '/' + raw_ws_url}"

        async with websockets.connect(ws_url, open_timeout=15, ping_interval=20) as ws:
            await ws.send(
                json.dumps(
                    {
                        "action": "terminal:login",
                        "data": {"username": "root", "cols": 80, "rows": 24},
                    }
                )
            )
            ready = False
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                raw_msg = await asyncio.wait_for(ws.recv(), timeout=10.0)
                msg = json.loads(raw_msg)
                if msg.get("action") == "terminal:ready":
                    ready = True
                    break
                if msg.get("action") == "terminal:login_failed":
                    raise RuntimeError(f"terminal:login_failed: {msg.get('data')}")
            if not ready:
                raise TimeoutError("Timed out waiting for terminal:ready")
            metrics.terminals_ready += 1

            for idx in range(echo_count):
                token = f"PROBE_{idx}_{uuid.uuid4().hex[:8]}"
                t0 = time.perf_counter()
                await ws.send(json.dumps({"action": "terminal:input", "data": token + "\n"}))
                echoed = False
                echo_deadline = time.monotonic() + 10.0
                while time.monotonic() < echo_deadline:
                    raw_msg = await asyncio.wait_for(ws.recv(), timeout=10.0)
                    msg = json.loads(raw_msg)
                    if msg.get("action") == "terminal:output" and token in str(msg.get("data") or ""):
                        metrics.terminal_echo_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                        echoed = True
                        break
                if not echoed:
                    raise TimeoutError(f"Terminal echo timeout for {token}")

            await ws.send(json.dumps({"action": "terminal:close", "data": {}}))
    except Exception as exc:
        metrics.terminals_failed += 1
        if len(metrics.errors) < 25:
            metrics.errors.append(f"terminal({node_uuid}): {exc}")


def query_pg_xact_total(pg_dsn: str) -> int | None:
    """查询 PostgreSQL ``pg_stat_database`` 的累计提交与回滚事务总数。

    Args:
        pg_dsn: PostgreSQL 连接串；为空时跳过查询。

    Returns:
        累计事务总数，未提供 DSN 时返回 ``None``。
    """
    if not pg_dsn:
        return None
    conn = psycopg2.connect(pg_dsn)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COALESCE(SUM(xact_commit + xact_rollback), 0)::bigint FROM pg_stat_database")
            row = cur.fetchone()
            return int(row[0]) if row else 0
    finally:
        conn.close()


def collect_docker_stats(containers_csv: str) -> list[dict[str, Any]]:
    """通过 ``docker stats --no-stream`` 采集网关容器内存、CPU 与网络指标。

    Args:
        containers_csv: 逗号分隔的容器名列表；为空时自动匹配 ``node_gateway``。

    Returns:
        容器指标字典列表；采集失败或无容器时返回空列表。
    """
    names = [c.strip() for c in containers_csv.split(",") if c.strip()]
    try:
        if not names:
            ps_out = subprocess.check_output(
                ["docker", "ps", "--filter", "name=node_gateway", "--format", "{{.Names}}"],
                text=True,
                timeout=5,
            )
            names = [line.strip() for line in ps_out.splitlines() if line.strip()]
        if not names:
            return []
        stats_out = subprocess.check_output(
            [
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.CPUPerc}}\t{{.NetIO}}",
                *names,
            ],
            text=True,
            timeout=10,
        )
    except Exception:
        return []

    rows: list[dict[str, Any]] = []
    for line in stats_out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 5:
            rows.append(
                {
                    "container": parts[0],
                    "mem_usage": parts[1],
                    "mem_percent": parts[2],
                    "cpu_percent": parts[3],
                    "net_io": parts[4],
                }
            )
    return rows


async def async_main(args: argparse.Namespace) -> int:
    """编排节点准备、证书签发、连接建链、稳态采样及报告输出流程。

    Args:
        args: 解析后的命令行参数命名空间。

    Returns:
        全部节点与终端会话无失败时返回 ``0``，否则返回 ``1``。

    Raises:
        RuntimeError: 未提供节点清单且缺少认证凭据时抛出。
    """
    metrics = BenchmarkMetrics(
        started_at=datetime.now(timezone.utc).isoformat(),
        nodes_requested=args.nodes,
        terminals_requested=args.terminals,
    )
    gateway_addrs = [item.strip() for item in args.gateway_addrs.split(",") if item.strip()]
    internal_addrs = [item.strip() for item in args.gateway_internal_addrs.split(",") if item.strip()]
    gateway_secret = args.gateway_secret or os.environ.get("TENON_GATEWAY_INTERNAL_SECRET", "")

    temp_dir: Path | None = None
    if args.pki_dir:
        pki_dir = Path(args.pki_dir)
        pki_dir.mkdir(parents=True, exist_ok=True)
    else:
        temp_dir = Path(tempfile.mkdtemp(prefix="tenon_gw_bench_"))
        pki_dir = temp_dir

    try:
        timeout = aiohttp.ClientTimeout(total=60)
        async with aiohttp.ClientSession(timeout=timeout) as http_session:
            token = args.panel_token
            if not token and args.admin_username and args.admin_password:
                token = await authenticate_panel(
                    http_session, args.panel_url, args.admin_username, args.admin_password
                )
            auth_headers = {"Authorization": f"Bearer {token}"} if token else {}

            default_ca_pem = ""
            if args.ca_cert:
                default_ca_pem = Path(args.ca_cert).read_text(encoding="utf-8")
                (pki_dir / "ca.crt").write_text(default_ca_pem, encoding="utf-8")
            elif not (pki_dir / "ca.crt").exists():
                default_ca_pem = await fetch_panel_ca(http_session, args.panel_url)
                (pki_dir / "ca.crt").write_text(default_ca_pem, encoding="utf-8")

            node_specs: list[VirtualNodeSpec] = []
            if args.nodes_manifest:
                raw_manifest = json.loads(Path(args.nodes_manifest).read_text(encoding="utf-8"))
                for item in raw_manifest[: args.nodes]:
                    node_specs.append(
                        VirtualNodeSpec(
                            node_uuid=str(item["node_uuid"]),
                            node_name=str(item.get("node_name") or item["node_uuid"]),
                            bootstrap_token=str(item.get("bootstrap_token") or ""),
                            node_token=str(item.get("node_token") or ""),
                            ca_pem=str(item.get("ca_pem") or ""),
                            cert_pem=str(item.get("cert_pem") or ""),
                            key_pem=str(item.get("key_pem") or ""),
                            gateway_endpoint=str(item.get("gateway_endpoint") or ""),
                        )
                    )
            else:
                if not auth_headers:
                    raise RuntimeError(
                        "Provide --nodes-manifest or (--panel-token / --admin-username + --admin-password)"
                    )
                prov_sem = asyncio.Semaphore(args.concurrency)

                async def _provision(idx: int) -> VirtualNodeSpec:
                    """在并发信号量控制下创建并初始化单个虚拟节点。

                    Args:
                        idx: 虚拟节点序号。

                    Returns:
                        创建好的虚拟节点规格。
                    """
                    async with prov_sem:
                        return await ensure_virtual_node(http_session, args.panel_url, auth_headers, idx)

                node_specs = await asyncio.gather(*(_provision(i) for i in range(args.nodes)))

            enroll_sem = asyncio.Semaphore(args.concurrency)

            async def _enroll(spec: VirtualNodeSpec) -> None:
                """在并发信号量控制下为单个虚拟节点签发 mTLS 证书。

                Args:
                    spec: 目标虚拟节点规格。
                """
                async with enroll_sem:
                    await enroll_virtual_node(
                        http_session, args.panel_url, spec, default_ca_pem, pki_dir
                    )
                    metrics.nodes_enrolled += 1

            await asyncio.gather(*(_enroll(s) for s in node_specs))

            stop_event = asyncio.Event()
            node_tasks: list[asyncio.Task[Any]] = []
            ready_events: list[asyncio.Event] = []
            ramp_sem = asyncio.Semaphore(args.concurrency)

            async def _launch_node(idx: int, spec: VirtualNodeSpec, ev: asyncio.Event) -> None:
                """在并发限流下启动单个虚拟节点的长期压测协程。

                Args:
                    idx: 虚拟节点索引，用于轮询网关端点。
                    spec: 虚拟节点规格。
                    ev: 建连完成或失败后置位的就绪事件。
                """
                async with ramp_sem:
                    gw_addr = gateway_addrs[idx % len(gateway_addrs)]
                    await run_virtual_node(
                        spec,
                        gw_addr,
                        pki_dir,
                        telemetry_interval=args.telemetry_interval,
                        stop_event=stop_event,
                        ready_event=ev,
                        metrics=metrics,
                        check_hostname=not args.insecure_skip_verify,
                        insecure_skip_verify=args.insecure_skip_verify,
                        server_hostname=args.server_hostname,
                    )

            for idx, spec in enumerate(node_specs):
                ev = asyncio.Event()
                ready_events.append(ev)
                node_tasks.append(asyncio.create_task(_launch_node(idx, spec, ev)))

            await asyncio.gather(*(asyncio.wait_for(ev.wait(), timeout=60.0) for ev in ready_events))

            # 连接与初始同步稳定后采样 PostgreSQL 稳态事务数。
            await asyncio.sleep(min(2.0, max(0.2, args.duration / 10.0)))
            pg_start_ts = time.monotonic()
            metrics.pg_xact_before = query_pg_xact_total(args.pg_dsn)

            connected_uuids = [s.node_uuid for s in node_specs]
            rpc_task = asyncio.create_task(
                probe_reverse_unary_rpcs(
                    internal_addrs,
                    gateway_secret,
                    connected_uuids,
                    args.rpc_samples,
                    metrics,
                )
            )
            term_targets = connected_uuids[: min(args.terminals, len(connected_uuids))]
            term_tasks = [
                asyncio.create_task(
                    probe_terminal_ws_session(
                        http_session,
                        args.panel_url,
                        auth_headers,
                        args.ws_base_url,
                        nid,
                        args.terminal_echoes,
                        metrics,
                    )
                )
                for nid in term_targets
            ]

            await asyncio.sleep(args.duration)
            await asyncio.gather(rpc_task, *term_tasks, return_exceptions=True)

            metrics.pg_xact_after = query_pg_xact_total(args.pg_dsn)
            pg_elapsed = max(0.001, time.monotonic() - pg_start_ts)
            if metrics.pg_xact_before is not None and metrics.pg_xact_after is not None:
                metrics.pg_steady_tps = round(
                    max(0, metrics.pg_xact_after - metrics.pg_xact_before) / pg_elapsed, 3
                )
            metrics.docker_stats = collect_docker_stats(args.gateway_containers)

            stop_event.set()
            await asyncio.gather(*node_tasks, return_exceptions=True)
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)

    metrics.finished_at = datetime.now(timezone.utc).isoformat()
    report = {
        "started_at": metrics.started_at,
        "finished_at": metrics.finished_at,
        "nodes": {
            "requested": metrics.nodes_requested,
            "enrolled": metrics.nodes_enrolled,
            "connected": metrics.nodes_connected,
            "failed": metrics.nodes_failed,
        },
        "telemetry": {
            "batches_sent": metrics.telemetry_batches_sent,
            "samples_sent": metrics.telemetry_samples_sent,
            "stream_errors": metrics.telemetry_stream_errors,
            "interval_seconds": args.telemetry_interval,
        },
        "rpc_latency": {
            "heartbeat_unary": summarize_latencies(metrics.heartbeat_latencies_ms),
            "reverse_invoke_unary": summarize_latencies(metrics.reverse_unary_latencies_ms),
            "reverse_unary_errors": metrics.reverse_unary_errors,
        },
        "terminal_ws": {
            "requested": metrics.terminals_requested,
            "ready": metrics.terminals_ready,
            "failed": metrics.terminals_failed,
            "echo_latency": summarize_latencies(metrics.terminal_echo_latencies_ms),
        },
        "postgresql": {
            "xact_before": metrics.pg_xact_before,
            "xact_after": metrics.pg_xact_after,
            "steady_state_tps": metrics.pg_steady_tps,
        },
        "gateway_containers": metrics.docker_stats,
        "sample_errors": metrics.errors,
    }

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print("=== Tenon Gateway Scale Benchmark Report ===")
        print(json.dumps(report, indent=2, ensure_ascii=False))

    return 0 if metrics.nodes_failed == 0 and metrics.terminals_failed == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    """构建规模压测驱动器的命令行参数解析器。

    Returns:
        配置完成的 ``ArgumentParser`` 实例。
    """
    parser = argparse.ArgumentParser(
        description="2,000-node mTLS gRPC + WebSocket scale benchmark driver for Tenon Go Gateway",
    )
    parser.add_argument("--nodes", type=int, default=2000, help="Concurrent virtual mTLS nodes (default: 2000)")
    parser.add_argument("--terminals", type=int, default=100, help="Concurrent terminal WS streams (default: 100)")
    parser.add_argument("--duration", type=float, default=30.0, help="Steady-state duration in seconds (default: 30)")
    parser.add_argument("--telemetry-interval", type=float, default=2.0, help="TelemetryBatch interval seconds (default: 2.0)")
    parser.add_argument("--panel-url", default="http://127.0.0.1:8000", help="Panel HTTP base URL")
    parser.add_argument("--gateway-addrs", default="127.0.0.1:8443", help="Comma-separated Go gateway mTLS host:port endpoints")
    parser.add_argument("--gateway-internal-addrs", default="", help="Comma-separated GatewayInternalService host:port endpoints (e.g. 127.0.0.1:9443)")
    parser.add_argument("--gateway-secret", default="", help="x-tenon-gateway-secret header value (or TENON_GATEWAY_INTERNAL_SECRET env)")
    parser.add_argument("--ws-base-url", default="", help="Optional WS base URL override (e.g. ws://127.0.0.1:8090)")
    parser.add_argument("--panel-token", default="", help="Pre-authenticated Panel Bearer JWT")
    parser.add_argument("--admin-username", default="", help="Panel admin username for automatic login")
    parser.add_argument("--admin-password", default="", help="Panel admin password for automatic login")
    parser.add_argument("--nodes-manifest", default="", help="Optional JSON manifest file of pre-created nodes")
    parser.add_argument("--pki-dir", default="", help="Optional directory to cache virtual node mTLS certificates")
    parser.add_argument("--ca-cert", default="", help="Optional Node CA PEM file path (defaults to GET /api/auth/node/ca)")
    parser.add_argument("--server-hostname", default="", help="Optional TLS SNI / hostname override for gateway cert validation")
    parser.add_argument("--insecure-skip-verify", action="store_true", help="Disable gateway server cert verification in local self-signed tests")
    parser.add_argument("--pg-dsn", default="", help="Optional PostgreSQL DSN to verify 0 steady-state telemetry write TPS")
    parser.add_argument("--gateway-containers", default="", help="Comma-separated Docker container names for memory stats")
    parser.add_argument("--rpc-samples", type=int, default=200, help="Reverse InvokeNodeUnary RPC sample count (default: 200)")
    parser.add_argument("--terminal-echoes", type=int, default=10, help="Echo probes per terminal WS session (default: 10)")
    parser.add_argument("--concurrency", type=int, default=200, help="Max concurrent enrollments/handshakes (default: 200)")
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    return parser


def main() -> int:
    """解析命令行参数并运行异步压测主流程。

    Returns:
        进程退出码（``KeyboardInterrupt`` 时返回 ``130``）。
    """
    parser = build_parser()
    args = parser.parse_args()
    try:
        return asyncio.run(async_main(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
