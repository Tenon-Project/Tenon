"""Shell 集群动作提供者 — 将 shell.run 动作接入集群动作插件系统。"""
from __future__ import annotations

from typing import Any

from src.apps.core.contracts.cluster_actions import ActionParam, ClusterActionProvider, ClusterActionSpec
from src.apps.group.manager.models import Node_Group
from src.apps.user_manager.models import User
from src.util.logger import Log
from src.util.permissions import PERM_COMMAND_EXECUTE


class ShellActionProvider(ClusterActionProvider):
    """Shell 命令集群动作提供者。

    注册 ``shell.run`` 动作，并复用 ``ExecuteService`` 完成命令创建与分发，
    以保证禁用命令检查、执行策略校验、审批门控、任务队列、审计与领域事件
    等安全门控与 REST API 路径完全一致。

    包含 IDOR 防护：校验 ``group_id`` 与 ``node_uuids`` 的绑定关系。
    """

    @property
    def provider_id(self) -> str:
        """返回该提供者的唯一标识。"""
        return "shell"

    def get_actions(self) -> tuple[ClusterActionSpec, ...]:
        """返回该提供者声明的集群动作规格。"""
        return (
            ClusterActionSpec(
                action_id="shell.run",
                label="执行 Shell 命令",
                description="在集群节点上执行 Shell 命令",
                params=(
                    ActionParam(
                        name="shell",
                        type="str",
                        required=True,
                        description="要执行的 Shell 命令",
                        shell_safe=False,
                    ),
                    ActionParam(
                        name="base_path",
                        type="str",
                        required=False,
                        default="",
                        description="执行目录",
                    ),
                    ActionParam(
                        name="strategy",
                        type="str",
                        required=False,
                        default="",
                        description="执行策略 JSON（batch_size, canary_count 等）",
                    ),
                ),
                icon="mdi-console",
                risk_level="high",
                required_permission=PERM_COMMAND_EXECUTE,
                provider_id="shell",
            ),
        )

    def execute(
        self,
        action_id: str,
        group_id: int,
        node_uuids: list[str],
        params: dict[str, Any],
        user_id: int,
    ) -> dict[str, Any]:
        """执行 shell.run 动作 — 复用 ExecuteService 的安全门控。

        安全门控包括：禁用命令检查、执行策略校验、审批门控、任务队列、审计
        与领域事件发布。命令实际分发由 worker 异步执行。

        IDOR 防护：校验 ``group_id`` 与 ``node_uuids`` 的绑定关系，并将
        请求节点子集写入任务，分収 worker 据此收敛执行范围，避免整组回退
        执行而越权扩大目标面。

        Args:
            action_id: 动作 ID（应为 ``shell.run``）。
            group_id: 目标节点组 ID。
            node_uuids: 目标节点 UUID 列表（必须属于目标节点组）。
            params: 动作参数，包含 ``shell``、``base_path``、``strategy``。
            user_id: 发起用户 ID。

        Returns:
            执行结果字典，至少包含 ``success`` 与 ``task_uuid`` 字段。
        """
        import json as _json

        user = User.objects.filter(id=user_id).first()
        if not user:
            return {"success": False, "message": "用户不存在"}

        group = Node_Group.objects.filter(id=group_id).first()
        if not group:
            return {"success": False, "message": "节点组不存在"}

        shell = str(params.get("shell", "") or "")
        if not shell:
            return {"success": False, "message": "shell 参数不能为空"}

        base_path = str(params.get("base_path", "") or "")

        strategy_raw = params.get("strategy", "")
        strategy: dict[str, Any] = {}
        if strategy_raw:
            try:
                strategy = (
                    _json.loads(strategy_raw)
                    if isinstance(strategy_raw, str)
                    else strategy_raw
                )
            except (ValueError, TypeError):
                strategy = {}

        requested_node_uuids = [str(u) for u in node_uuids if u]

        # 复用 ExecuteService 的安全门控（禁用命令、策略校验、审批、审计、事件）
        # IDOR 防护由 ExecuteService 校验：requested_node_uuids 必须属于目标组
        from src.apps.group.commandExecution.services.execute_service import ExecuteService

        try:
            task = ExecuteService.create_command_task_for_user(
                user=user,
                group_id=group.id,
                shell=shell,
                base_path=base_path,
                strategy=strategy,
                source="cluster_action",
                requested_node_uuids=requested_node_uuids or None,
                guard_async=True,
            )
        except ValueError as exc:
            return {"success": False, "message": str(exc)}
        except PermissionError as exc:
            msg = str(exc) or "当前无权限操作该节点组"
            return {"success": False, "message": msg}

        Log.info(
            f"[ShellActionProvider] 用户 {user_id} 在集群 {group_id} 执行 "
            f"shell.run，任务 {task.uuid}"
        )
        return {
            "success": True,
            "task_uuid": str(task.uuid),
            "message": "命令已提交，正在异步分发",
        }
