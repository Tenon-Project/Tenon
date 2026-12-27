"""节点进程列表与按进程 GPU 采样配置 RPC 客户端。"""
from __future__ import annotations

import uuid as _uuid
from typing import TypedDict

from src.apps.core.realtime.gateway_client import GatewayRpcError, map_grpc_status_code
from src.apps.node_manager.rpc.registry import DomainRpcBase
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.node.v1 import process_pb2

SVC = "/tenon.node.v1.ProcessService"


class ProcessSnapshotRow(TypedDict):
    """单条进程快照的最小字段集。"""

    pid: int
    name: str
    username: str
    status: str
    cpu_percent: float
    memory_usage: float
    swap_usage: int


_PER_PROC_MODE_MAP = {
    "enable": process_pb2.PER_PROC_GPU_MODE_ENABLE,
    "disable": process_pb2.PER_PROC_GPU_MODE_DISABLE,
    "configure": process_pb2.PER_PROC_GPU_MODE_CONFIGURE,
}


class ProcessRpcClient(DomainRpcBase):
    """强类型进程与按进程 GPU 采样 RPC 客户端。"""

    SVC = SVC

    def get_process_snapshot(
        self,
        node_uuid: str,
        *,
        interval_seconds: int = 0,
        actor_user_id: int | str | None = None,
        timeout_ms: int = 8000,
    ) -> list[ProcessSnapshotRow]:
        """拉取进程快照。

        ``interval_seconds=0`` 表示单次快照：节点发送一帧后结束流，面板
        轮询不再依赖客户端取消来停止节点侧循环；大于 0 时保持流式推送。

        Args:
            node_uuid: 目标节点 UUID。
            interval_seconds: 推送间隔秒数，``0`` 为单次快照。
            actor_user_id: 审计归属的用户主键。
            timeout_ms: 网关侧 RPC 超时毫秒数。

        Returns:
            按节点采集顺序排列的进程快照行。

        Raises:
            GatewayRpcError: 节点以非零 gRPC 状态拒绝请求（如 safe flag 关闭时
                的 PERMISSION_DENIED）时抛出，调用方据此向前端呈现明确错误，
                而非把拒绝静默成空列表。
        """
        req = process_pb2.StreamProcessListRequest(
            request_id=str(_uuid.uuid4()),
            interval_seconds=max(0, int(interval_seconds)),
        )
        chunks = self._client.invoke_server_stream_sync(
            node_uuid,
            f"{SVC}/StreamProcessList",
            req,
            response_cls=process_pb2.ProcessListSnapshot,
            actor_user_id=actor_user_id,
            timeout_ms=timeout_ms,
            max_frames=1,
        )
        if not chunks:
            return []
        first = chunks[0]
        # 节点侧拦截器（如 safe flag 闸门）以带错误码的尾帧表达拒绝，
        # 此时 payload 为空、message 为 None；必须按 grpc_code 显式抛出，
        # 否则会被误判为空快照。
        if first.grpc_code not in (0, None):
            raise GatewayRpcError(
                map_grpc_status_code(first.grpc_code, first.error_message),
                first.error_message or f"节点 RPC 调用失败 (grpc_code={first.grpc_code})",
                node_uuid=node_uuid,
                full_method=f"{SVC}/StreamProcessList",
                grpc_code=first.grpc_code,
            )
        first = first.message
        if not isinstance(first, process_pb2.ProcessListSnapshot):
            return []
        return [
            {
                "pid": int(p.pid),
                "name": p.name,
                "username": p.username,
                "status": p.status,
                "cpu_percent": float(p.cpu_percent),
                "memory_usage": float(p.memory_usage),
                "swap_usage": int(p.swap_usage),
            }
            for p in first.process_list
        ]

    def kill_process(
        self,
        node_uuid: str,
        *,
        pid: int,
        tree_mode: bool = False,
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        """终止节点上的指定进程并返回确认。

        Args:
            node_uuid: 目标节点 UUID。
            pid: 要终止的进程 PID。
            tree_mode: 是否连同进程树一并终止。
            actor_user_id: 审计归属的用户主键。

        Returns:
            节点返回的确认消息。
        """
        req = process_pb2.KillProcessRequest(pid=int(pid), tree_mode=bool(tree_mode))
        return self._unary_sync(
            node_uuid, f"{SVC}/KillProcess", req, common_pb2.Ack,
            actor_user_id=actor_user_id,
        )

    def configure_per_proc_gpu(
        self,
        node_uuid: str,
        *,
        mode: str,
        enabled: bool,
        sample_interval_seconds: int,
        batch_seconds: int,
        max_samples_per_batch: int,
        actor_user_id: int | str | None = None,
    ) -> process_pb2.ConfigurePerProcGpuResponse:
        """配置节点的按进程 GPU 采样模式与参数。

        Args:
            node_uuid: 目标节点 UUID。
            mode: 采样模式（enable/disable/configure，未识别时回落 configure）。
            enabled: 是否启用按进程采样。
            sample_interval_seconds: 采样间隔秒数。
            batch_seconds: 批处理窗口秒数。
            max_samples_per_batch: 单批最大采样数。
            actor_user_id: 审计归属的用户主键。

        Returns:
            节点返回的配置响应消息。
        """
        mode_enum = _PER_PROC_MODE_MAP.get(
            str(mode or "").strip().lower(),
            process_pb2.PER_PROC_GPU_MODE_CONFIGURE,
        )
        req = process_pb2.ConfigurePerProcGpuRequest(
            node_uuid=str(node_uuid),
            mode=mode_enum,
            enabled=bool(enabled),
            sample_interval_seconds=int(sample_interval_seconds),
            batch_seconds=int(batch_seconds),
            max_samples_per_batch=int(max_samples_per_batch),
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/ConfigurePerProcGpu", req,
            process_pb2.ConfigurePerProcGpuResponse,
            actor_user_id=actor_user_id,
        )


default_process_rpc = ProcessRpcClient()
