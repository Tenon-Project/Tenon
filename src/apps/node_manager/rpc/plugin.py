"""节点插件 bundle 同步、卸载与远程动作调用 RPC 客户端。"""
from __future__ import annotations

import json
import uuid as _uuid
from collections.abc import Mapping
from typing import Any

from src.apps.node_manager.rpc.registry import (
    DomainRpcBase,
    int_or_zero,
    json_fallback_from_obj,
    json_fallback_to_obj,
    msg_to_dict,
)
from src.gen.tenon_proto.tenon.node.v1 import plugin_pb2

SVC = "/tenon.node.v1.PluginService"


class PluginRpcClient(DomainRpcBase):
    """强类型节点插件同步/卸载/调用 RPC 客户端。"""

    SVC = SVC

    def sync_bundle(self, node_uuid: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        req = plugin_pb2.PluginSyncBundleRequest(
            plugin_id=str(payload.get("plugin_id") or ""),
            version=str(payload.get("version") or ""),
            bundle_url=str(payload.get("bundle_url") or ""),
            sha256=str(payload.get("sha256") or ""),
            size_bytes=int_or_zero(payload.get("size_bytes")),
            archive_format=str(payload.get("archive_format") or "tar.gz"),
            sync_request_id=str(payload.get("sync_request_id") or _uuid.uuid4()),
            signature_schema=str(payload.get("signature_schema") or ""),
            signature_scheme=str(payload.get("signature_scheme") or ""),
            signing_key_id=str(payload.get("signing_key_id") or ""),
            bundle_signature=str(payload.get("bundle_signature") or ""),
            signature_issued_at=int_or_zero(payload.get("signature_issued_at")),
            signature_expires_at=int_or_zero(payload.get("signature_expires_at")),
        )
        resp: plugin_pb2.PluginSyncBundleResponse = self._unary_sync(
            node_uuid, f"{SVC}/SyncBundle", req, plugin_pb2.PluginSyncBundleResponse,
        )
        return msg_to_dict(resp)

    def uninstall_bundle(
        self,
        node_uuid: str,
        *,
        plugin_id: str,
        remove_files: bool = True,
        remove_venv: bool = True,
        uninstall_request_id: str = "",
    ) -> dict[str, Any]:
        req = plugin_pb2.PluginUninstallBundleRequest(
            plugin_id=str(plugin_id),
            remove_files=bool(remove_files),
            remove_venv=bool(remove_venv),
            uninstall_request_id=str(uninstall_request_id or _uuid.uuid4()),
        )
        resp: plugin_pb2.PluginUninstallBundleResponse = self._unary_sync(
            node_uuid, f"{SVC}/UninstallBundle", req, plugin_pb2.PluginUninstallBundleResponse,
        )
        return msg_to_dict(resp)

    def invoke(
        self,
        node_uuid: str,
        *,
        plugin_id: str,
        action: str,
        request_id: str = "",
        payload: Mapping[str, Any] | None = None,
        timeout_seconds: int = 30,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        payload_dict = dict(payload or {})
        req = plugin_pb2.PluginInvokeRequest(
            plugin_id=str(plugin_id),
            action=str(action),
            request_id=str(request_id or _uuid.uuid4()),
            payload_json=json.dumps(payload_dict, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8"),
            payload=json_fallback_from_obj(payload_dict),
            timeout_seconds=int(timeout_seconds or 30),
        )
        resp: plugin_pb2.PluginInvokeResponse = self._unary_sync(
            node_uuid, f"{SVC}/Invoke", req, plugin_pb2.PluginInvokeResponse,
            actor_user_id=actor_user_id,
            timeout_ms=max(5000, int(timeout_seconds or 30) * 1000),
        )
        result_data: Any = {}
        if resp.result_json:
            try:
                result_data = json.loads(resp.result_json.decode("utf-8"))
            except Exception:
                result_data = json_fallback_to_obj(resp.result, default={})
        elif resp.HasField("result"):
            result_data = json_fallback_to_obj(resp.result, default={})
        return {
            "plugin_id": resp.plugin_id,
            "action": resp.action,
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "result": result_data,
            "error": resp.error,
        }


default_plugin_rpc = PluginRpcClient()
