"""节点诊断、系统日志、资产清点、GPU 健康与配置漂移探针 RPC 客户端。"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from typing import Any

from src.apps.core.realtime.gateway_client import GatewayStreamChunk
from src.apps.node_manager.rpc.registry import (
    DomainRpcBase,
    json_fallback_from_obj,
    json_fallback_to_obj,
    msg_to_dict,
)
from src.gen.tenon_proto.tenon.node.v1 import diagnostics_pb2

SVC = "/tenon.node.v1.DiagnosticsService"


class DiagnosticsRpcClient(DomainRpcBase):
    """强类型诊断、日志、清点、GPU 健康与漂移探针 RPC 客户端。"""

    SVC = SVC

    def network_diagnose(
        self,
        node_uuid: str,
        *,
        request_id: str,
        kind: str,
        target: str,
        port: int = 0,
        timeout_seconds: int = 10,
        panel_time_unix_ms: int | None = None,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """向节点下发网络诊断（dns/http/https/route/mtu/ntp/time 等）。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            kind: 诊断类型。
            target: 诊断目标（域名/地址或 panel）。
            port: 目标端口，部分类型不需要。
            timeout_seconds: 节点侧诊断超时秒数。
            panel_time_unix_ms: 面板时钟毫秒值（time 类型用），None 表示不下发。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含请求标识、成功标记、结果字典与错误码的结果。
        """
        req = diagnostics_pb2.NetworkDiagnoseRequest(
            request_id=str(request_id),
            kind=str(kind),
            target=str(target),
            port=int(port or 0),
            timeout_seconds=int(timeout_seconds or 10),
            panel_time_unix_ms=int(panel_time_unix_ms or 0),
            has_panel_time_unix_ms=panel_time_unix_ms is not None,
        )
        resp: diagnostics_pb2.NetworkDiagnoseResponse = self._unary_sync(
            node_uuid, f"{SVC}/NetworkDiagnose", req,
            diagnostics_pb2.NetworkDiagnoseResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "result": json_fallback_to_obj(resp.result, default={}),
            "error_code": resp.error_code,
            "error": resp.error,
        }

    def collect_diagnostic(
        self,
        node_uuid: str,
        *,
        request_id: str,
        template: str,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """请求节点按模板采集诊断数据。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            template: 诊断模板名（如 network/disk）。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含请求标识、成功标记、本地路径与大小的结果。
        """
        req = diagnostics_pb2.CollectDiagnosticRequest(
            request_id=str(request_id),
            template=str(template),
        )
        resp: diagnostics_pb2.CollectDiagnosticResponse = self._unary_sync(
            node_uuid, f"{SVC}/CollectDiagnostic", req,
            diagnostics_pb2.CollectDiagnosticResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "local_path": resp.local_path,
            "size_bytes": int(resp.size_bytes),
            "error_code": resp.error_code,
            "error": resp.error,
        }

    def query_system_logs(
        self,
        node_uuid: str,
        *,
        request_id: str,
        source: str,
        since_minutes: int,
        limit: int,
        service_id: str = "",
        contains: str = "",
        severity: str = "",
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """请求节点查询系统日志。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            source: 日志来源（agent/system/kernel）。
            since_minutes: 回溯分钟数。
            limit: 返回条数上限。
            service_id: 可选的服务过滤标识。
            contains: 可选的内容过滤子串。
            severity: 可选的严重级别过滤。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含请求标识、成功标记、结果字典与错误码的结果。
        """
        req = diagnostics_pb2.QuerySystemLogsRequest(
            request_id=str(request_id),
            source=str(source),
            since_minutes=int(since_minutes),
            limit=int(limit),
            service_id=str(service_id or ""),
            contains=str(contains or ""),
            severity=str(severity or ""),
        )
        resp: diagnostics_pb2.QuerySystemLogsResponse = self._unary_sync(
            node_uuid, f"{SVC}/QuerySystemLogs", req,
            diagnostics_pb2.QuerySystemLogsResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "result": json_fallback_to_obj(resp.result, default={}),
            "error_code": resp.error_code,
            "error": resp.error,
        }

    async def follow_system_logs_stream(
        self,
        node_uuid: str,
        *,
        request_id: str,
        source: str,
        service_id: str = "",
        contains: str = "",
        max_seconds: int = 300,
        actor_user_id: int | str | None = None,
    ) -> AsyncIterator[GatewayStreamChunk]:
        """跟随节点系统日志流，逐帧产出日志条目。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            source: 日志来源。
            service_id: 可选的服务过滤标识。
            contains: 可选的内容过滤子串。
            max_seconds: 跟随最长秒数。
            actor_user_id: 发起操作的用户标识。

        Yields:
            网关流式帧 ``GatewayStreamChunk``。
        """
        req = diagnostics_pb2.FollowSystemLogsRequest(
            request_id=str(request_id),
            source=str(source),
            service_id=str(service_id or ""),
            contains=str(contains or ""),
            max_seconds=int(max_seconds),
        )
        async for chunk in self._client.invoke_server_stream(
            node_uuid,
            f"{SVC}/FollowSystemLogs",
            req,
            response_cls=diagnostics_pb2.SystemLogFollowFrame,
            actor_user_id=actor_user_id,
            timeout_ms=max(5000, int(max_seconds) * 1000 + 5000),
        ):
            yield chunk

    def collect_inventory(
        self,
        node_uuid: str,
        *,
        request_id: str,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """请求节点采集硬件与系统资产清单。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含请求标识、成功标记、清单结果字典与错误码的结果。
        """
        req = diagnostics_pb2.CollectInventoryRequest(request_id=str(request_id))
        resp: diagnostics_pb2.CollectInventoryResponse = self._unary_sync(
            node_uuid, f"{SVC}/CollectInventory", req,
            diagnostics_pb2.CollectInventoryResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "result": json_fallback_to_obj(resp.result, default={}),
            "error_code": resp.error_code,
            "error": resp.error,
        }

    def collect_package_inventory(
        self,
        node_uuid: str,
        *,
        request_id: str,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """请求节点采集软件包资产清单。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含请求标识、成功标记、软件包清单字典与错误码的结果。
        """
        req = diagnostics_pb2.CollectPackageInventoryRequest(request_id=str(request_id))
        resp: diagnostics_pb2.CollectPackageInventoryResponse = self._unary_sync(
            node_uuid, f"{SVC}/CollectPackageInventory", req,
            diagnostics_pb2.CollectPackageInventoryResponse, actor_user_id=actor_user_id,
        )
        result_dict: dict[str, Any] = {}
        if resp.HasField("result"):
            r = resp.result
            result_dict = {
                "platform": str(r.platform or ""),
                "package_manager": str(r.package_manager or ""),
                "agent_version": str(r.agent_version or ""),
                "reboot_required": bool(r.reboot_required),
                "truncated": bool(r.truncated),
                "packages": [
                    {
                        "name": str(pkg.name or ""),
                        "version": str(pkg.version or ""),
                        "source": str(pkg.source or ""),
                    }
                    for pkg in r.packages
                ],
            }
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "result": result_dict,
            "error_code": resp.error_code,
            "error": resp.error,
        }

    def collect_gpu_health(
        self,
        node_uuid: str,
        *,
        request_id: str,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """请求节点采集 GPU 健康状态。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含请求标识、成功标记、健康结果字典与错误码的结果。
        """
        req = diagnostics_pb2.CollectGpuHealthRequest(request_id=str(request_id))
        resp: diagnostics_pb2.CollectGpuHealthResponse = self._unary_sync(
            node_uuid, f"{SVC}/CollectGpuHealth", req,
            diagnostics_pb2.CollectGpuHealthResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "result": json_fallback_to_obj(resp.result, default={}),
            "error_code": resp.error_code,
            "error": resp.error,
        }

    def collect_mig_inventory(
        self,
        node_uuid: str,
        *,
        request_id: str = "",
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """请求节点采集 MIG 切分清单。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识，空时自动生成。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含请求标识、成功标记、清单字典与错误信息的结果。
        """
        req = diagnostics_pb2.CollectMigInventoryRequest(request_id=str(request_id or _uuid.uuid4()))
        resp: diagnostics_pb2.CollectMigInventoryResponse = self._unary_sync(
            node_uuid, f"{SVC}/CollectMigInventory", req,
            diagnostics_pb2.CollectMigInventoryResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "inventory": msg_to_dict(resp.inventory) if resp.HasField("inventory") else {},
            "error": resp.error,
        }

    def collect_drift_probe(
        self,
        node_uuid: str,
        *,
        run_uuid: str,
        request_id: str,
        probes: Sequence[Mapping[str, Any]],
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """请求节点执行配置漂移探针并回传结果。

        Args:
            node_uuid: 目标节点 UUID。
            run_uuid: 漂移检测运行标识。
            request_id: 本次请求标识。
            probes: 探针规格列表（uuid、type、config）。
            actor_user_id: 发起操作的用户标识。

        Returns:
            含运行标识、请求标识、探针结果列表与时间戳的结果。
        """
        req = diagnostics_pb2.CollectDriftProbeRequest(
            run_uuid=str(run_uuid),
            request_id=str(request_id),
            probes=[
                diagnostics_pb2.DriftProbeSpec(
                    uuid=str(p.get("uuid") or ""),
                    type=str(p.get("type") or ""),
                    config=json_fallback_from_obj(p.get("config") or {}),
                )
                for p in probes
            ],
        )
        resp: diagnostics_pb2.CollectDriftProbeResponse = self._unary_sync(
            node_uuid, f"{SVC}/CollectDriftProbe", req,
            diagnostics_pb2.CollectDriftProbeResponse, actor_user_id=actor_user_id,
        )
        return {
            "run_uuid": resp.run_uuid,
            "request_id": resp.request_id,
            "results": [msg_to_dict(r) for r in resp.results],
            "timestamp": float(resp.timestamp),
        }


default_diagnostics_rpc = DiagnosticsRpcClient()
