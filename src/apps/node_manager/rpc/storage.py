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
