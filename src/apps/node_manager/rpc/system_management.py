"""节点系统服务、防火墙与受管系统用户管理 RPC 客户端（基于冻结注册表）。"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.rpc.registry import (
    DomainRpcBase,
    OperationRegistry,
    int_or_zero,
    json_fallback_to_obj,
    msg_to_dict,
    str_list,
)
from src.gen.tenon_proto.tenon.node.v1 import system_management_pb2

SVC = "/tenon.node.v1.SystemManagementService"
_USER_MUTATION_REGISTRY = OperationRegistry("node_system_user_mutations")


@_USER_MUTATION_REGISTRY.register("create", permission="node.system_user.manage", write=True)
def _apply_user_create(req: system_management_pb2.ManageSystemUserRequest, spec: Mapping[str, Any]) -> dict[str, Any]:
    """按变更规格向请求填充用户创建 spec。"""
    req.create.CopyFrom(system_management_pb2.UserCreateSpec(
        username=str(spec.get("username") or ""),
        shell=str(spec.get("shell") or ""),
        extra_groups=str_list(spec.get("extra_groups")),
        tags=str_list(spec.get("tags")),
        create_home=bool(spec.get("create_home", True)),
        note=str(spec.get("note") or ""),
    ))
    return {}


@_USER_MUTATION_REGISTRY.register("update", permission="node.system_user.manage", write=True)
def _apply_user_update(req: system_management_pb2.ManageSystemUserRequest, spec: Mapping[str, Any]) -> dict[str, Any]:
    """按变更规格向请求填充用户更新 spec（仅写入显式出现的字段）。"""
    req.update.CopyFrom(system_management_pb2.UserUpdateSpec(
        username=str(spec.get("username") or ""),
        shell=str(spec.get("shell") or ""),
        has_shell="shell" in spec,
        extra_groups=str_list(spec.get("extra_groups")),
        has_extra_groups="extra_groups" in spec,
        locked=bool(spec.get("locked", False)),
        has_locked="locked" in spec,
        note=str(spec.get("note") or ""),
        has_note="note" in spec,
    ))
    return {}


@_USER_MUTATION_REGISTRY.register("delete", permission="node.system_user.manage", write=True)
def _apply_user_delete(req: system_management_pb2.ManageSystemUserRequest, spec: Mapping[str, Any]) -> dict[str, Any]:
    """按变更规格向请求填充用户删除 spec。"""
    req.delete.CopyFrom(system_management_pb2.UserDeleteSpec(
        username=str(spec.get("username") or ""),
        remove_home=bool(spec.get("remove_home", False)),
    ))
    return {}


@_USER_MUTATION_REGISTRY.register("cleanup", permission="node.system_user.manage", write=True)
def _apply_user_cleanup(req: system_management_pb2.ManageSystemUserRequest, spec: Mapping[str, Any]) -> dict[str, Any]:
    """按变更规格向请求填充用户批量清理 spec。"""
    req.cleanup.CopyFrom(system_management_pb2.UserCleanupSpec(
        usernames=str_list(spec.get("usernames")),
        force=bool(spec.get("force", False)),
    ))
    return {}


USER_MUTATION_OPERATIONS = _USER_MUTATION_REGISTRY.freeze()


class SystemManagementRpcClient(DomainRpcBase):
    """强类型系统服务/防火墙/受管用户管理 RPC 客户端。"""

    SVC = SVC

    def probe_capabilities(self, node_uuid: str, *, refresh: bool = True) -> dict[str, Any]:
        """探测节点的系统管理能力并以 dict 返回。

        Args:
            node_uuid: 目标节点 UUID。
            refresh: 是否强制刷新能力探测结果。

        Returns:
            能力探测响应的 dict 形式。
        """
        req = system_management_pb2.ProbeCapabilitiesRequest(refresh=bool(refresh))
        resp: system_management_pb2.ProbeCapabilitiesResponse = self._unary_sync(
            node_uuid, f"{SVC}/ProbeCapabilities", req,
            system_management_pb2.ProbeCapabilitiesResponse,
        )
        return msg_to_dict(resp)

    def apply_management_operation(
        self,
        node_uuid: str,
        payload: Mapping[str, Any],
        *,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """向节点下发系统管理操作（服务、防火墙等）并返回结果 dict。

        Args:
            node_uuid: 目标节点 UUID。
            payload: 操作载荷（含 domain、operation、rule 等字段）。
            actor_user_id: 审计归属的用户主键。

        Returns:
            包含操作结果、变更前后状态与回滚信息的 dict。
        """
        rule_raw = payload.get("rule")
        rule_msg = None
        if isinstance(rule_raw, Mapping) and rule_raw:
            rule_msg = system_management_pb2.FirewallRuleDraft(
                name=str(rule_raw.get("name") or ""),
                direction=str(rule_raw.get("direction") or ""),
                action=str(rule_raw.get("action") or ""),
                protocol=str(rule_raw.get("protocol") or ""),
                source_addresses=str_list(rule_raw.get("source_addresses")),
                destination_addresses=str_list(rule_raw.get("destination_addresses")),
                source_ports=str_list(rule_raw.get("source_ports")),
                destination_ports=str_list(rule_raw.get("destination_ports")),
                interfaces=str_list(rule_raw.get("interfaces")),
                address_family=str(rule_raw.get("address_family") or ""),
                priority=int_or_zero(rule_raw.get("priority")),
                has_priority=rule_raw.get("priority") is not None,
                persistent=bool(rule_raw.get("persistent", False)),
                description=str(rule_raw.get("description") or ""),
            )
        req = system_management_pb2.ManagementOperationRequest(
            request_id=str(payload.get("request_id") or ""),
            domain=str(payload.get("domain") or ""),
            operation=str(payload.get("operation") or ""),
            resource_id=str(payload.get("resource_id") or ""),
            service_ids=str_list(payload.get("service_ids")),
            rule=rule_msg,
            confirm_token=str(payload.get("confirm_token") or ""),
            preview_operation=str(payload.get("preview_operation") or ""),
            risk_approved=bool(payload.get("risk_approved", False)),
        )
        resp: system_management_pb2.ManagementOperationResponse = self._unary_sync(
            node_uuid, f"{SVC}/ApplyManagementOperation", req,
            system_management_pb2.ManagementOperationResponse,
            actor_user_id=actor_user_id,
        )
        out: dict[str, Any] = {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "operation": resp.operation,
            "platform": resp.platform,
            "backend": resp.backend,
            "before": json_fallback_to_obj(resp.before, default={}),
            "after": json_fallback_to_obj(resp.after, default={}),
            "changes": json_fallback_to_obj(resp.changes, default={}),
            "error_code": resp.error_code,
            "message": resp.message,
            "raw_error_summary": resp.raw_error_summary,
            "rollback_performed": bool(resp.rollback_performed),
            "duration_ms": int(resp.duration_ms),
        }
        if resp.has_rollback_ok:
            out["rollback_ok"] = bool(resp.rollback_ok)
        return out

    def query_system_users(
        self,
        node_uuid: str,
        payload: Mapping[str, Any],
        *,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """查询节点受管系统用户并返回分页结果 dict。

        Args:
            node_uuid: 目标节点 UUID。
            payload: 查询载荷（含 source、tags、statuses、分页等字段）。
            actor_user_id: 审计归属的用户主键。

        Returns:
            包含用户列表、分页信息与配额的 dict。
        """
        req = system_management_pb2.QuerySystemUsersRequest(
            request_id=str(payload.get("request_id") or ""),
            source=str(payload.get("source") or ""),
            tags=str_list(payload.get("tags")),
            statuses=str_list(payload.get("statuses")),
            include_usage=bool(payload.get("include_usage", False)),
            page=int_or_zero(payload.get("page") or 1),
            page_size=int_or_zero(payload.get("pageSize") or 50),
        )
        resp: system_management_pb2.QuerySystemUsersResponse = self._unary_sync(
            node_uuid, f"{SVC}/QuerySystemUsers", req,
            system_management_pb2.QuerySystemUsersResponse,
            actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "users": [msg_to_dict(u) for u in resp.users],
            "total": int(resp.total),
            "page": int(resp.page),
            "page_size": int(resp.page_size),
            "quota_mode": resp.quota_mode,
            "usage_scanned_at": resp.usage_scanned_at if resp.has_usage_scanned_at else None,
            "error_code": resp.error_code,
            "message": resp.message,
        }

    def manage_system_user(
        self,
        node_uuid: str,
        payload: Mapping[str, Any],
        *,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """对节点受管系统用户执行变更操作（创建/更新/删除/清理）。

        Args:
            node_uuid: 目标节点 UUID。
            payload: 变更载荷（含 operation 及对应操作字段）。
            actor_user_id: 审计归属的用户主键。

        Returns:
            包含操作结果、目标与明细的 dict。

        Raises:
            GatewayRpcError: operation 不在冻结注册表中时抛出
                （错误码 ``SYSTEM_USER_OP_UNSUPPORTED``）。
        """
        op = str(payload.get("operation") or "").strip().lower()
        mutator_spec = USER_MUTATION_OPERATIONS.get(op)
        if mutator_spec is None:
            raise GatewayRpcError(
                "SYSTEM_USER_OP_UNSUPPORTED",
                f"不支持的系统用户变更操作: {op}",
            )
        spec_payload = payload.get(op) if isinstance(payload.get(op), Mapping) else {}
        req = system_management_pb2.ManageSystemUserRequest(
            request_id=str(payload.get("request_id") or ""),
            operation=op,
        )
        mutator_spec.handler(req, spec_payload)

        resp: system_management_pb2.ManageSystemUserResponse = self._unary_sync(
            node_uuid, f"{SVC}/ManageSystemUser", req,
            system_management_pb2.ManageSystemUserResponse,
            actor_user_id=actor_user_id,
        )
        return {
            "request_id": resp.request_id,
            "ok": bool(resp.ok),
            "operation": resp.operation,
            "target": resp.target,
            "detail": json_fallback_to_obj(resp.detail, default={}),
            "results": [json_fallback_to_obj(r, default={}) for r in resp.results],
            "error_code": resp.error_code,
            "message": resp.message,
            "duration_ms": int(resp.duration_ms),
        }


default_system_management_rpc = SystemManagementRpcClient()
