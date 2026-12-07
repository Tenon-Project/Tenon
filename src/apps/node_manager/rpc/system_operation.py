"""节点系统操作（电源管理、系统维护、软件包缓存清理）RPC 客户端。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from src.apps.node_manager.rpc.registry import DomainRpcBase, str_list, str_map
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.node.v1 import system_operation_pb2

SVC = "/tenon.node.v1.SystemOperationService"


class SystemOperationRpcClient(DomainRpcBase):
    """强类型系统操作 RPC 客户端。"""

    SVC = SVC

    def execute_power_operation(
        self,
        node_uuid: str,
        *,
        request_id: str,
        operation: str,
        actor_user_id: int | str | None = None,
    ) -> system_operation_pb2.PowerOperationResponse:
        req = system_operation_pb2.PowerOperationRequest(
            request_id=str(request_id),
            operation=str(operation),
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/ExecutePowerOperation", req,
            system_operation_pb2.PowerOperationResponse,
            actor_user_id=actor_user_id,
        )

    def execute_maintenance(
        self,
        node_uuid: str,
        *,
        request_id: str,
        operation: str,
        packages: Sequence[str] = (),
        update_ids: Sequence[str] = (),
        query: str = "",
        package_kind: str = "",
        timeout_seconds: int = 14400,
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        req = system_operation_pb2.ExecuteMaintenanceRequest(
            request_id=str(request_id),
            operation=str(operation),
            packages=str_list(packages),
            update_ids=str_list(update_ids),
            query=str(query or ""),
            package_kind=str(package_kind or ""),
            timeout_seconds=int(timeout_seconds or 14400),
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/ExecuteMaintenance", req, common_pb2.Ack,
            actor_user_id=actor_user_id,
        )

    def cancel_maintenance(
        self,
        node_uuid: str,
        *,
        request_id: str,
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        req = system_operation_pb2.CancelMaintenanceRequest(request_id=str(request_id))
        return self._unary_sync(
            node_uuid, f"{SVC}/CancelMaintenance", req, common_pb2.Ack,
            actor_user_id=actor_user_id, bypass_backpressure=True,
        )

    def preview_maintenance_execute(
        self,
        node_uuid: str,
        *,
        request_id: str,
        preview_id: str,
        snapshot_sha256: str,
        targets: Sequence[Mapping[str, Any]],
        actor_user_id: int | str | None = None,
    ) -> system_operation_pb2.PreviewMaintenanceExecuteResponse:
        proto_targets = [
            system_operation_pb2.MaintenancePreviewTarget(
                resource_type=str(t.get("resource_type") or ""),
                resource_id=str(t.get("resource_id") or ""),
                labels=str_map(t.get("labels")),
            )
            for t in targets
        ]
        req = system_operation_pb2.PreviewMaintenanceExecuteRequest(
            request_id=str(request_id),
            preview_id=str(preview_id),
            snapshot_sha256=str(snapshot_sha256),
            targets=proto_targets,
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/PreviewMaintenanceExecute", req,
            system_operation_pb2.PreviewMaintenanceExecuteResponse,
            actor_user_id=actor_user_id,
        )

    def preview_package_cache(
        self,
        node_uuid: str,
        *,
        request_id: str,
        actor_user_id: int | str | None = None,
    ) -> system_operation_pb2.PreviewPackageCacheResponse:
        req = system_operation_pb2.PreviewPackageCacheRequest(request_id=str(request_id))
        return self._unary_sync(
            node_uuid, f"{SVC}/PreviewPackageCache", req,
            system_operation_pb2.PreviewPackageCacheResponse,
            actor_user_id=actor_user_id,
        )

    def execute_package_cache(
        self,
        node_uuid: str,
        *,
        request_id: str,
        preview_id: str,
        snapshot_sha256: str,
        package_manager: str,
        actor_user_id: int | str | None = None,
    ) -> system_operation_pb2.ExecutePackageCacheResponse:
        req = system_operation_pb2.ExecutePackageCacheRequest(
            request_id=str(request_id),
            preview_id=str(preview_id),
            snapshot_sha256=str(snapshot_sha256),
            package_manager=str(package_manager),
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/ExecutePackageCache", req,
            system_operation_pb2.ExecutePackageCacheResponse,
            actor_user_id=actor_user_id,
        )


default_system_operation_rpc = SystemOperationRpcClient()
