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
        """向节点下发插件 bundle 同步，携带校验和与 Ed25519 签名信息。

        Args:
            node_uuid: 目标节点 UUID。
            payload: bundle 同步参数（plugin_id、version、bundle_url、
                sha256、签名与时间窗等）。

        Returns:
            同步结果字典。
        """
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
        """向节点下发插件 bundle 卸载。

        Args:
            node_uuid: 目标节点 UUID。
            plugin_id: 插件 ID。
            remove_files: 是否删除插件文件。
            remove_venv: 是否删除插件虚拟环境。
            uninstall_request_id: 卸载请求 ID；留空时生成随机值。

        Returns:
            卸载结果字典。
        """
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
        output_batch_gateway: str | None = None,
    ) -> dict[str, Any]:
        """在节点上同步调用插件 action 并等待结果。

        Args:
            node_uuid: 目标节点 UUID。
            plugin_id: 插件 ID。
            action: 要调用的 action 名称。
            request_id: 请求 ID；留空时生成随机值。
            payload: 调用载荷。
            timeout_seconds: 调用超时秒数。
            actor_user_id: 发起人用户 ID。

        Returns:
            调用结果字典，含成功标记、结果数据与错误信息。
        """
        payload_dict = dict(payload or {})
        req = plugin_pb2.PluginInvokeRequest(
            plugin_id=str(plugin_id),
            action=str(action),
            request_id=str(request_id or _uuid.uuid4()),
            payload_json=json.dumps(payload_dict, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8"),
            payload=json_fallback_from_obj(payload_dict),
            timeout_seconds=int(timeout_seconds or 30),
        )
        if output_batch_gateway is not None:
            from src.apps.node_manager.rpc.registry import ensure_unary_ok
            if type(payload_dict.get("output_batch_protocol")) is not int or payload_dict["output_batch_protocol"] != 1:
                raise ValueError("output batch guard requires negotiated protocol")
            gap_protocol = payload_dict.get("output_gap_protocol",0)
            if type(gap_protocol) is not int or gap_protocol not in (0,1):
                raise ValueError("invalid output gap guard protocol")
            epoch = payload_dict.get("output_gap_conn_epoch")
            if epoch is not None:
                import re
                from src.apps.core.business_logs.execution_binding import BINDING
                if (not gap_protocol or not BINDING or action != f"plugin:{BINDING.process_runner}:probe" or type(epoch) is not str
                        or re.fullmatch(r"[0-9]{1,16}-[0-9]{1,20}-[0-9a-f]{8}",epoch) is None):
                    raise ValueError("invalid output gap probe guard")
            guard = "32" if gap_protocol else "31"
            if epoch is not None:
                guard += ":" + epoch
            result = self._client.invoke_unary_sync(
                node_uuid, f"{SVC}/Invoke", req,
                response_cls=plugin_pb2.PluginInvokeResponse,
                actor_user_id=actor_user_id,
                timeout_ms=max(5000, int(timeout_seconds or 30) * 1000),
                gateway_addr=output_batch_gateway,
                extra_metadata={"!tenon-internal-output-batch-min-version": guard},
            )
            resp = ensure_unary_ok(result, node_uuid=node_uuid, full_method=f"{SVC}/Invoke")
        else:
            if set(payload_dict) & {"output_batch_protocol","output_gap_protocol","output_gap_conn_epoch"}:
                raise ValueError("output batch protocol requires guarded gateway")
            resp = self._unary_sync(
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
