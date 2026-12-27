"""节点存储治理与凭据下发 RPC 客户端。"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import Mapping, Sequence
from typing import Any

from src.apps.node_manager.rpc.registry import (
    DomainRpcBase,
    json_fallback_from_obj,
    json_fallback_to_obj,
    msg_to_dict,
    str_list,
)
from src.gen.tenon_proto.tenon.node.v1 import storage_pb2

SVC = "/tenon.node.v1.StorageService"


class StorageRpcClient(DomainRpcBase):
    """强类型存储治理 RPC 客户端。"""

    SVC = SVC

    @staticmethod
    def _storage_response_dict(resp: storage_pb2.StorageOperationResponse) -> dict[str, Any]:
        """把存储操作 protobuf 响应转换为统一结果字典。

        Args:
            resp: 节点返回的存储操作响应消息。

        Returns:
            统一结果字典，含请求号、成功标记、前后快照、错误信息与耗时。
        """
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "operation": resp.operation,
            "platform": resp.platform,
            "tier": resp.tier,
            "before": json_fallback_to_obj(resp.before, default={}),
            "after": json_fallback_to_obj(resp.after, default={}),
            "data": json_fallback_to_obj(resp.data, default={}),
            "error_code": resp.error_code,
            "message": resp.message,
            "raw_error_summary": resp.raw_error_summary,
            "error": resp.error,
            "duration_ms": int(resp.duration_ms),
        }

    def collect_inventory(
        self,
        node_uuid: str,
        *,
        request_id: str,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """向节点下发存储清单采集请求并同步等待结果。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 请求号，用于节点侧幂等去重。
            actor_user_id: 发起人用户 ID。

        Returns:
            统一存储操作结果字典。
        """
        req = storage_pb2.CollectStorageInventoryRequest(request_id=str(request_id))
        resp = self._unary_sync(
            node_uuid, f"{SVC}/CollectStorageInventory", req,
            storage_pb2.StorageOperationResponse, actor_user_id=actor_user_id,
        )
        return self._storage_response_dict(resp)

    def execute_operation(
        self,
        node_uuid: str,
        *,
        request_id: str,
        operation: str,
        tier: str,
        payload: Mapping[str, Any] | None = None,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """向节点下发存储治理操作并同步等待结果。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 请求号，用于节点侧幂等去重。
            operation: 闭集操作名。
            tier: 操作风险档。
            payload: 操作参数载荷。
            actor_user_id: 发起人用户 ID。

        Returns:
            统一存储操作结果字典。
        """
        req = storage_pb2.ExecuteStorageOperationRequest(
            request_id=str(request_id),
            operation=str(operation),
            tier=str(tier),
            raw_payload=json_fallback_from_obj(dict(payload or {})),
        )
        resp = self._unary_sync(
            node_uuid, f"{SVC}/ExecuteStorageOperation", req,
            storage_pb2.StorageOperationResponse, actor_user_id=actor_user_id,
        )
        return self._storage_response_dict(resp)

    def set_storage_config(
        self,
        node_uuid: str,
        *,
        request_id: str,
        data_root: str,
        migrate_existing: bool,
        expected_scopes: Sequence[str] = (),
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """向节点下发数据根目录变更并同步等待结果。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 请求号，用于节点侧幂等去重。
            data_root: 目标数据根目录。
            migrate_existing: 是否迁移既有数据。
            expected_scopes: 期望覆盖的作用域集合。
            actor_user_id: 发起人用户 ID。

        Returns:
            配置变更结果字典，含是否变更、生效根与迁移标记。
        """
        req = storage_pb2.SetStorageConfigRequest(
            request_id=str(request_id),
            data_root=str(data_root),
            migrate_existing=bool(migrate_existing),
            expected_scopes=str_list(expected_scopes),
        )
        resp: storage_pb2.SetStorageConfigResponse = self._unary_sync(
            node_uuid, f"{SVC}/SetStorageConfig", req,
            storage_pb2.SetStorageConfigResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "changed": bool(resp.changed),
            "root": resp.root,
            "migrated": bool(resp.migrated),
            "data": json_fallback_to_obj(resp.data, default={}),
            "error_code": resp.error_code,
            "message": resp.message,
            "error": resp.error,
        }

    def query_config_receipt(
        self,
        node_uuid: str,
        *,
        request_id: str = "",
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """查询节点上的数据根配置回执（对账用）。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 指定回执的请求号；留空时生成随机请求号。
            actor_user_id: 发起人用户 ID。

        Returns:
            回执查询结果字典，receipts 为回执列表。
        """
        req = storage_pb2.QueryStorageConfigReceiptRequest(request_id=str(request_id or _uuid.uuid4()))
        resp: storage_pb2.QueryStorageConfigReceiptResponse = self._unary_sync(
            node_uuid, f"{SVC}/QueryStorageConfigReceipt", req,
            storage_pb2.QueryStorageConfigReceiptResponse, actor_user_id=actor_user_id,
        )
        receipts = []
        for r in resp.receipts:
            d = msg_to_dict(r)
            d["extra"] = json_fallback_to_obj(r.extra, default={})
            receipts.append(d)
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "receipts": receipts,
            "error_code": resp.error_code,
            "message": resp.message,
            "error": resp.error,
        }

    def put_credential(
        self,
        node_uuid: str,
        *,
        request_id: str,
        kind: str,
        username: str,
        password: str,
        domain: str = "",
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """把网络存储凭据下发到节点加密存储。

        Args:
            node_uuid: 目标节点 UUID。
            request_id: 请求号，用于节点侧幂等去重。
            kind: 凭据类型。
            username: 用户名。
            password: 凭据密码。
            domain: 域名，可选。
            actor_user_id: 发起人用户 ID。

        Returns:
            凭据写入结果字典，含节点返回的凭据引用 ID。
        """
        req = storage_pb2.PutStorageCredentialRequest(
            request_id=str(request_id),
            kind=str(kind),
            username=str(username),
            password=str(password),
            domain=str(domain or ""),
        )
        resp: storage_pb2.PutStorageCredentialResponse = self._unary_sync(
            node_uuid, f"{SVC}/PutStorageCredential", req,
            storage_pb2.PutStorageCredentialResponse, actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "credential_ref": resp.credential_ref,
            "error_code": resp.error_code,
            "message": resp.message,
            "error": resp.error,
        }


default_storage_rpc = StorageRpcClient()
