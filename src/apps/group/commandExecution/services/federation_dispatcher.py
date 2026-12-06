"""FederationDispatcher — 跨集群联邦命令分发引擎。

按联邦成员顺序依次执行集群命令，每个成员组创建独立的 ClusterExecute 任务，
委托 CommandDispatcher 执行。支持中止策略（on_failure / continue）。
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

from asgiref.sync import sync_to_async

from src.apps.core.audit.actions import write_registered_audit
from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.commandExecution.services.dispatcher import CommandDispatcher
from src.apps.group.manager.models import ClusterFederation, FederationMember, Node_Group
from src.apps.group.manager.services.group_resolver import GroupResolver
from src.util.logger import Log


def _trigger_hook(hook_name: str, payload: dict) -> dict | None:
    """触发审批 hook，审批模块不可用时静默跳过。"""
    try:
        from src.apps.core.approval.hooks import trigger_approval_hook
        return trigger_approval_hook(hook_name, payload)
    except Exception:
        return None


@dataclass
class FederationMemberResult:
    """单个联邦成员执行结果"""
    group_id: int
    group_name: str
    role: str
    order: int
    task_uuid: str = ""
    phase: str = "pending"
    total_nodes: int = 0
    succeeded: int = 0
    failed: int = 0
    skipped: int = 0
    abort_reason: str = ""
    duration_ms: int = 0


@dataclass
class FederationResult:
    """联邦整体执行结果"""
    federation_uuid: str
    phase: str = "completed"
    total_groups: int = 0
    completed_groups: int = 0
    aborted_group: str = ""
    abort_reason: str = ""
    duration_ms: int = 0
    members: list[FederationMemberResult] = field(default_factory=list)


def _should_abort_after_member(policy: str, member: FederationMemberResult) -> bool:
    """失败/中止终态本身就是中止信号，不能依赖失败节点计数。

    调度器、节点解析或持久化异常可能在生成逐节点结果前发生，此时
    ``failed`` 合理地仍为 0，但 ``on_failure`` 仍必须停止后续成员。
    """
    return policy == "on_failure" and member.phase in {"failed", "aborted"}


class FederationDispatcher:
    """跨集群联邦命令分发器。

    使用方式:
        dispatcher = FederationDispatcher(federation, shell, base_path, strategy)
        result = await dispatcher.execute(user)
    """

    def __init__(
        self,
        federation: ClusterFederation,
        shell: str,
        base_path: str = "",
        strategy: dict | None = None,
        execution_id: str = "",
    ):
        self._federation = federation
        self._shell = shell
        self._base_path = base_path
        # 策略字段先过校验再落库使用，非法值在派发前就拒绝
        from src.apps.group.commandExecution.services.execute_service import validate_strategy
        self._strategy = validate_strategy(strategy or {})
        self._abort_policy = federation.abort_policy
        self._execution_id = str(execution_id or federation.uuid)

    async def execute(self, user, *, abort_on_failure: bool = True) -> FederationResult:
        """按成员顺序依次执行联邦命令。

        Args:
            user: 当前请求用户（必填，用于 IDOR 校验和审计）
            abort_on_failure: 是否在成员失败时中止（覆盖联邦 abort_policy）

        Returns:
            FederationResult 包含每个成员的执行详情
        """
        if user is None:
            raise ValueError("execute 必须传入 user 参数")

        # IDOR 校验：验证用户对所有成员组有访问权限
        await self._verify_user_access(user)

        # 插件 before hook — 可拦截联邦执行
        hook_result = await sync_to_async(_trigger_hook)("before_federation_execute", {
            "federation_uuid": str(self._federation.uuid),
            "user_id": user.id,
        })
        if hook_result and hook_result.get("action") == "block":
            raise PermissionError("联邦执行被插件拦截")

        # 联邦执行启动插件事件：穿过 before hook 与 IDOR 校验后广播；
        # 载荷仅联邦/用户引用字段，不含命令文本。
        try:
            from src.apps.core.events.host_publish import host_publish_plugin_event

            host_publish_plugin_event("federation.before_execute", {
                "federation_uuid": str(self._federation.uuid),
                "user_id": user.id,
            })
        except Exception as exc:
            Log.warning(f"federation.before_execute 插件事件发布失败: {exc}")

        start_time = time.monotonic()
        federation_uuid = str(self._federation.uuid)

        members = await self._get_members()
        total = len(members)

        Log.info(
            f"[FederationDispatcher] 开始执行联邦 {federation_uuid}，"
            f"共 {total} 个成员组，中止策略: {self._abort_policy}"
        )

        result = FederationResult(
            federation_uuid=federation_uuid,
            total_groups=total,
        )

        policy = self._abort_policy
        if abort_on_failure:
            policy = "on_failure"

        for member in members:
            group = member.group
            role = member.role
            order = member.order

            member_result = FederationMemberResult(
                group_id=group.id,
                group_name=group.name,
                role=role,
                order=order,
            )

            # 联邦成员开始执行时记审计
            await sync_to_async(write_registered_audit)(
                action_id="cluster_federation.member.execute",
                actor=user,
                content=(
                    f"联邦 [{self._federation.name}] 成员 [{group.name}] "
                    f"(角色: {role}, 顺序: {order}) 开始执行"
                ),
                group=group,
                payload={
                    "federation_uuid": federation_uuid,
                    "group_id": group.id,
                    "role": role,
                    "order": order,
                },
            )

            try:
                selection = await sync_to_async(GroupResolver.resolve)(
                    group, user=user
                )
                member_result.total_nodes = len(selection.nodes)

                if len(selection.nodes) == 0:
                    member_result.phase = "completed"
                    member_result.succeeded = 0
                    Log.info(
                        f"[FederationDispatcher] 成员 [{group.name}] 无节点，跳过"
                    )
                else:
                    task = await self._create_task(group, user)
                    member_result.task_uuid = str(task.uuid)
                    if task.phase in {"completed", "failed", "aborted"}:
                        member_result.phase = task.phase
                        member_result.succeeded = task.succeeded
                        member_result.failed = task.failed
                        member_result.skipped = task.skipped
                        member_result.abort_reason = task.abort_reason
                        if task.started_at and task.completed_at:
                            member_result.duration_ms = max(
                                0,
                                int((task.completed_at - task.started_at).total_seconds() * 1000),
                            )
                    else:
                        # 使用同一稳定 ClusterExecute 恢复未完成执行；节点侧继续以
                        # task UUID 作为请求身份，避免 Redis 丢失后创建重复业务任务。
                        dispatcher = CommandDispatcher(task, selection)
                        dispatch_result = await dispatcher.execute()

                        member_result.phase = dispatch_result.phase
                        member_result.succeeded = dispatch_result.succeeded
                        member_result.failed = dispatch_result.failed
                        member_result.skipped = dispatch_result.skipped
                        member_result.abort_reason = dispatch_result.abort_reason
                        member_result.duration_ms = dispatch_result.duration_ms

            except Exception as e:
                Log.error(
                    f"[FederationDispatcher] 成员 [{group.name}] 执行异常: {e}"
                )
                member_result.phase = "aborted"
                member_result.abort_reason = str(e)

            # 联邦成员执行完成时记审计
            await sync_to_async(write_registered_audit)(
                action_id="cluster_federation.member.completed",
                actor=user,
                content=(
                    f"联邦 [{self._federation.name}] 成员 [{group.name}] "
                    f"执行完成: phase={member_result.phase}, "
                    f"succeeded={member_result.succeeded}, "
                    f"failed={member_result.failed}"
                ),
                group=group,
                payload={
                    "federation_uuid": federation_uuid,
                    "group_id": group.id,
                    "phase": member_result.phase,
                    "succeeded": member_result.succeeded,
                    "failed": member_result.failed,
                },
            )

            # 插件 after hook — 通知联邦成员完成
            await sync_to_async(_trigger_hook)("on_federation_step_complete", {
                "federation_uuid": str(self._federation.uuid),
                "group_name": group.name,
                "succeeded": member_result.succeeded,
                "failed": member_result.failed,
            })

            # 联邦成员步完成事件（worker 异步内、逐语句提交，非事务直接发）
            try:
                import uuid as _uuid
                from datetime import datetime as _dt
                from src.apps.core.contracts.events import DomainEvent
                from src.apps.core.events.bus import default_event_bus
                from src.apps.group.events import ClusterEventTypes

                default_event_bus.publish(DomainEvent(
                    event_id=str(_uuid.uuid4()),
                    event_type=ClusterEventTypes.FEDERATION_STEP_COMPLETED,
                    occurred_at=_dt.now(),
                    actor=user.id,
                    payload={
                        "federation_uuid": federation_uuid,
                        "group_id": group.id,
                        "group_name": group.name,
                        "phase": member_result.phase,
                        "succeeded": member_result.succeeded,
                        "failed": member_result.failed,
                        "skipped": member_result.skipped,
                    },
                    aggregate_type="FederationExecution",
                    aggregate_id=federation_uuid,
                ))
            except Exception as exc:
                Log.warning(f"[FederationDispatcher] 发布联邦步完成事件失败: {exc}")

            # 联邦步完成插件事件：域事件桥只覆盖 cluster.federation_step_completed，
            # 插件契约名 federation.step_complete 在此直发（worker 异步内、非事务）。
            try:
                from src.apps.core.events.host_publish import host_publish_plugin_event

                host_publish_plugin_event("federation.step_complete", {
                    "federation_uuid": federation_uuid,
                    "group_id": group.id,
                    "group_name": group.name,
                    "phase": member_result.phase,
                    "succeeded": member_result.succeeded,
                    "failed": member_result.failed,
                    "skipped": member_result.skipped,
                })
            except Exception as exc:
                Log.warning(f"[FederationDispatcher] 发布联邦步完成插件事件失败: {exc}")

            result.members.append(member_result)
            result.completed_groups += 1

            if _should_abort_after_member(policy, member_result):
                result.phase = "aborted"
                result.aborted_group = group.name
                result.abort_reason = (
                    f"成员 [{group.name}] 失败，中止策略: on_failure"
                )
                Log.warning(
                    f"[FederationDispatcher] {result.abort_reason}"
                )
                break

        duration_ms = int((time.monotonic() - start_time) * 1000)
        result.duration_ms = duration_ms

        # 联邦整体完成时记审计
        await sync_to_async(write_registered_audit)(
            action_id="cluster_federation.completed",
            actor=user,
            content=(
                f"联邦 [{self._federation.name}] 执行完成: "
                f"phase={result.phase}, "
                f"completed_groups={result.completed_groups}/{result.total_groups}, "
                f"duration={duration_ms}ms"
            ),
            payload={
                "federation_uuid": federation_uuid,
                "phase": result.phase,
                "completed_groups": result.completed_groups,
                "total_groups": result.total_groups,
                "duration_ms": duration_ms,
            },
        )

        Log.info(
            f"[FederationDispatcher] 联邦 {federation_uuid} 执行完成: "
            f"phase={result.phase}, groups={result.completed_groups}/{result.total_groups}, "
            f"duration={duration_ms}ms"
        )

        return result

    async def _verify_user_access(self, user) -> None:
        """IDOR 校验：验证用户对联邦内所有成员组有访问权限。

        超级管理员或集群管理员可访问所有组；cluster.group.read 只负责
        capability gate，其他用户仍需对每个成员组有对象访问策略。
        """
        from src.apps.core.authz.service import default_authorization_service as authz

        is_super = await sync_to_async(authz.is_superuser)(user)
        can_manage_groups = await sync_to_async(authz.check_user_permission)(
            user, "cluster.group.edit"
        )

        if is_super or can_manage_groups:
            return

        # 非特权用户：校验对每个成员组的访问权限
        from src.apps.group.manager.services.group_resolver import _user_can_access_group

        members = await self._get_members()
        for member in members:
            can_access = await sync_to_async(_user_can_access_group)(
                user, member.group
            )
            if not can_access:
                raise PermissionError(
                    f"用户无权访问联邦成员组 [{member.group.name}]"
                )

    @sync_to_async
    def _get_members(self) -> list[FederationMember]:
        """获取联邦成员列表（按 order 排序）。"""
        return list(
            FederationMember.objects.filter(
                federation=self._federation
            ).select_related("group").order_by("order")
        )

    @sync_to_async
    def _create_task(self, group: Node_Group, user) -> ClusterExecute:
        """为成员组创建 ClusterExecute 任务。"""
        task_uuid = uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"tenon:federation-member:{self._execution_id}:{group.id}",
        )
        task, _ = ClusterExecute.objects.get_or_create(
            uuid=task_uuid,
            defaults={
                "group": group,
                "user": user,
                "shell": self._shell,
                "base_path": self._base_path,
                "strategy": self._strategy,
            },
        )
        return task
