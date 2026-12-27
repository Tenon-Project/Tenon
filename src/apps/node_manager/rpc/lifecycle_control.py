"""节点生命周期控制（init_config 下发、Agent 升级、断开连接、远程桌面）RPC 客户端。"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from src.apps.node_manager.rpc.registry import DomainRpcBase, int_or_zero, msg_to_dict
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.gateway.v1 import lifecycle_pb2
from src.gen.tenon_proto.tenon.node.v1 import node_control_pb2

SVC = "/tenon.node.v1.NodeLifecycleControlService"


class LifecycleControlRpcClient(DomainRpcBase):
    """强类型节点生命周期控制 RPC 客户端。"""

    SVC = SVC

    def push_init_config(self, node_uuid: str, init_config: Mapping[str, Any]) -> common_pb2.Ack:
        """向节点下发初始化配置（心跳、上报间隔、定时任务与命令策略）。"""
        policy_raw = init_config.get("command_policy") or {}
        tasks = [
            common_pb2.ScheduledTaskSpec(
                uuid=str(t.get("uuid") or ""),
                name=str(t.get("name") or ""),
                type=str(t.get("type") or ""),
                exec_path=str(t.get("exec_path") or ""),
                shell=str(t.get("shell") or ""),
                time=int_or_zero(t.get("time")),
                week=[int(w) for w in (t.get("week") or [])],
                exec_count=int_or_zero(t.get("exec_count")),
                count=int_or_zero(t.get("count")),
            )
            for t in (init_config.get("tasks") or [])
            if isinstance(t, Mapping)
        ]
        req = node_control_pb2.PushInitConfigRequest(
            init_config=lifecycle_pb2.NodeInitConfig(
                heartbeat_time=int_or_zero(init_config.get("heartbeat_time") or 3000),
                upload_data_interval=int_or_zero(init_config.get("upload_data_interval") or 3),
                tasks=tasks,
                command_policy=common_pb2.CommandPolicy(
                    disable_command_list=str(policy_raw.get("disable_command_list") or ""),
                    warn_command_list=str(policy_raw.get("warn_command_list") or ""),
                    strict=bool(policy_raw.get("strict", False)),
                ),
            )
        )
        return self._unary_sync(node_uuid, f"{SVC}/PushInitConfig", req, common_pb2.Ack)

    def trigger_agent_upgrade(
        self,
        node_uuid: str,
        payload: Mapping[str, Any],
        *,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """触发节点 Agent 升级；离线升级按需签发 pip 会话令牌。"""
        req = node_control_pb2.TriggerAgentUpgradeRequest(
            request_id=str(payload.get("request_id") or ""),
            version=str(payload.get("version") or ""),
            install_dir=str(payload.get("install_dir") or ""),
            venv_dir=str(payload.get("venv_dir") or ""),
            service_name=str(payload.get("service_name") or ""),
            source_url=str(payload.get("source_url") or ""),
            source_sha256=str(payload.get("source_sha256") or ""),
            requirements_url=str(payload.get("requirements_url") or ""),
            requirements_sha256=str(payload.get("requirements_sha256") or ""),
            wheelhouse_url=str(payload.get("wheelhouse_url") or ""),
            wheelhouse_sha256=str(payload.get("wheelhouse_sha256") or ""),
        )
        from src.apps.package_proxy.models import SourceGroup
        from src.apps.package_proxy.services import sessions

        if not req.wheelhouse_url:
            from src.apps.node_manager.models import Node
            if "pip_proxy_v1" not in Node.objects.only("capabilities").get(pk=node_uuid).capabilities:
                return {"status": "failed", "error": "当前节点版本需要离线依赖包升级"}
            group = SourceGroup.objects.get(is_default=True, enabled=True)
            req.pip_session_token = sessions.issue_session(sessions.SessionSpec(
                task_id=f"upgrade:{req.request_id}", actor_id=f"node:{node_uuid}",
                node_id=node_uuid, group_id=group.group_id,
            )).token
        try:
            resp: node_control_pb2.TriggerAgentUpgradeResponse = self._unary_sync(
                node_uuid, f"{SVC}/TriggerAgentUpgrade", req,
                node_control_pb2.TriggerAgentUpgradeResponse, actor_user_id=actor_user_id,
            )
            if resp.status != "started" and req.pip_session_token:
                sessions.revoke_session(f"upgrade:{req.request_id}")
        except Exception:
            if req.pip_session_token:
                sessions.revoke_session(f"upgrade:{req.request_id}")
            raise
        return msg_to_dict(resp)

    def disconnect_node(self, node_uuid: str, *, reason: str = "panel_disconnect") -> common_pb2.Ack:
        """请求节点主动断开与面板的控制连接。"""
        req = node_control_pb2.DisconnectNodeControlRequest(reason=str(reason or "panel_disconnect"))
        return self._unary_sync(
            node_uuid, f"{SVC}/DisconnectNode", req, common_pb2.Ack,
            bypass_backpressure=True,
        )

    def prepare_remote_desktop(
        self,
        node_uuid: str,
        *,
        session_id: str,
        token: str,
        protocol: str,
        target_host: str,
        target_port: int,
        node_relay_url: str,
        verify_url: str,
        ttl: int,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """通知节点为远程桌面会话准备转发与校验。"""
        req = node_control_pb2.PrepareRemoteDesktopRequest(
            session_id=str(session_id),
            token=str(token),
            protocol=str(protocol),
            target_host=str(target_host),
            target_port=int(target_port),
            node_relay_url=str(node_relay_url),
            verify_url=str(verify_url),
            ttl=int(ttl),
        )
        resp: node_control_pb2.PrepareRemoteDesktopResponse = self._unary_sync(
            node_uuid, f"{SVC}/PrepareRemoteDesktop", req,
            node_control_pb2.PrepareRemoteDesktopResponse, actor_user_id=actor_user_id,
        )
        return msg_to_dict(resp)

    def close_remote_desktop(
        self,
        node_uuid: str,
        *,
        session_id: str,
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        """通知节点关闭指定远程桌面会话。"""
        req = node_control_pb2.CloseRemoteDesktopRequest(session_id=str(session_id))
        return self._unary_sync(
            node_uuid, f"{SVC}/CloseRemoteDesktop", req, common_pb2.Ack,
            actor_user_id=actor_user_id, bypass_backpressure=True,
        )


default_lifecycle_control_rpc = LifecycleControlRpcClient()
