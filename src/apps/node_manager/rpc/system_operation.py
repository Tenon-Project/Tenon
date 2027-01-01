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

    def managed_repo(self,node_uuid:str,operation:str, *, actor_user_id, request_id="",revision=0,bundle=None,snapshot_id=""):
        """向受控 RPC 发送结构化源配置；不会把配置或凭证写入操作日志。"""
        if operation=="apply":
            message=system_operation_pb2.ApplyManagedRepoRequest(request_id=request_id,revision=revision,sources=bundle)
            method="ApplyManagedRepo"
        elif operation=="restore":
            message=system_operation_pb2.RestoreManagedRepoRequest(request_id=request_id,snapshot_id=snapshot_id)
            method="RestoreManagedRepo"
        elif operation=="status":
            message=system_operation_pb2.GetManagedRepoStateRequest()
            method="GetManagedRepoState"
        else:raise ValueError("未知的受管源操作")
        return self._unary_sync(node_uuid,f"{SVC}/{method}",message,system_operation_pb2.ManagedRepoState,actor_user_id=actor_user_id)

    def execute_power_operation(
        self,
        node_uuid: str,
        *,
        request_id: str,
        operation: str,
        actor_user_id: int | str | None = None,
    ) -> system_operation_pb2.PowerOperationResponse:
        """向节点下发电源操作。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            operation: 电源操作名。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点返回的电源操作响应。
        """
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
        ephemeral_repo=None,
    ) -> common_pb2.Ack:
        """向节点下发系统维护操作（如软件包更新）。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            operation: 维护操作名。
            packages: 可选的目标软件包列表。
            update_ids: 可选的更新标识列表。
            query: 可选的软件包查询串。
            package_kind: 可选的软件包类型过滤。
            timeout_seconds: 节点侧维护超时秒数，默认 14400。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点返回的确认 ``Ack``。
        """
        req = system_operation_pb2.ExecuteMaintenanceRequest(
            request_id=str(request_id),
            operation=str(operation),
            packages=str_list(packages),
            update_ids=str_list(update_ids),
            query=str(query or ""),
            package_kind=str(package_kind or ""),
            timeout_seconds=int(timeout_seconds or 14400),
            **({"ephemeral_repo":ephemeral_repo} if ephemeral_repo is not None else {}),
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
        """取消节点上正在执行的系统维护操作（绕过背压）。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点返回的确认 ``Ack``。
        """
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
        """请求节点预览系统维护执行效果。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            preview_id: 预览标识。
            snapshot_sha256: 快照哈希。
            targets: 预览目标列表（resource_type、resource_id、labels）。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点返回的维护执行预览响应。
        """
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
        """请求节点预览软件包缓存占用。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点返回的软件包缓存预览响应。
        """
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
        """请求节点执行软件包缓存清理。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 本次请求标识。
            preview_id: 预览标识。
            snapshot_sha256: 快照哈希。
            package_manager: 包管理器名。
            actor_user_id: 发起操作的用户标识。

        Returns:
            节点返回的缓存清理执行响应。
        """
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
