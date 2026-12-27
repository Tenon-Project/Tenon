"""漂移检测服务 — 核心运行编排。"""
from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

from django.db import transaction
from django.utils import timezone

from src.apps.core.audit.actions import write_registered_audit
from src.apps.node_manager.rpc import default_diagnostics_rpc
from src.apps.group.drift.models import (
    CustomCommandSchema,
    DriftBaseline,
    DriftFinding,
    DriftProbe,
    DriftProfile,
    DriftRun,
    DriftRunNodeStatus,
)
from src.apps.group.drift.services.baseline_service import _build_probe_payload
from src.apps.group.drift.permissions import DRIFT_PROBE_NODE_PERMISSION
from src.apps.group.drift.services.comparators import is_drifted
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.node_manager.models import Node
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue
from src.apps.plugin.core.registry import PluginRegistry
from src.util.logger import Log


def _report_guard_terminal(run_uuid: str, run_status: str) -> None:
    """向受控操作模块回报漂移运行终态；仅对实际发起的审批或确认记录生效。

    Args:
        run_uuid: 漂移运行 UUID
        run_status: 运行终态字符串
    """
    try:
        from src.apps.core.guard.models import GuardConfirmation, GuardRequest
        from src.apps.core.guard.services.entry import GuardEntry

        key = f"drift-run:{run_uuid}"
        row = GuardRequest.objects.filter(
            kind_id="cluster.drift.remediate", idempotency_key=key
        ).first()
        if row is None:
            row = GuardConfirmation.objects.filter(
                kind_id="cluster.drift.remediate", idempotency_key=key
            ).first()
        if row is None:
            return
        GuardEntry().report_result(
            str(row.id),
            ok=run_status == "completed",
            detail={"run_status": run_status},
        )
    except Exception as exc:
        Log.warning(f"[DriftService] 回报 Guard 终态失败 run={run_uuid}: {exc}")


def _publish_drift_event(event_name: str, payload: dict) -> None:
    """向插件总线广播漂移检测生命周期事件（非阻断）。

    ``drift.before_run``、``drift.finding`` 与 ``drift.complete`` 经此入口发送：
    载荷仅含运行、探针与严重程度等引用字段，不含节点采集内容，发布失败仅记录日志。

    Args:
        event_name: 插件事件名称
        payload: 事件引用载荷字典
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(event_name, payload)
    except Exception as exc:
        Log.warning(f"{event_name} 插件事件发布失败: {exc}")


class DriftService:
    """漂移检测核心服务。"""

    @staticmethod
    @transaction.atomic
    def start_run(*, profile: DriftProfile, actor: User) -> DriftRun:
        """发起漂移检测运行。

        校验权限、探针配置后创建 DriftRun 并入队。

        Args:
            profile: 漂移检测配置
            actor: 操作者

        Returns:
            创建的 DriftRun

        Raises:
            PermissionError: 权限不足
            ValueError: 配置不合法
        """
        from src.apps.core.authz.resource import default_resource_authz_service

        # 漂移检测是集群级写操作：持有集群 ``drift.write`` 资源角色即可发起，
        # 不再要求调用方拥有全局权限位（否则资源角色形同虚设）。
        if not default_resource_authz_service.can_group(actor, profile.group_id, "drift.write"):
            raise PermissionError("无权发起漂移检测")

        if not profile.enabled:
            raise ValueError("该漂移检测配置已禁用")

        probes = list(profile.probes.all())
        if not probes:
            raise ValueError("该配置下无探针，无法执行检测")

        for probe in probes:
            if probe.probe_type == DriftProbe.ProbeType.CUSTOM_COMMAND:
                CustomCommandSchema.validate_command_config(probe.config)

        # 采集会向节点下发探针命令：目标节点必须同时具备执行类权限，
        # 只有节点读权限的用户不能借漂移检测下发采集动作。
        selection = group_resolver.resolve(
            group=profile.group,
            user=actor,
            required_cluster_permission="drift.write",
            required_node_permission=DRIFT_PROBE_NODE_PERMISSION,
        )
        nodes = list(selection.nodes)
        if not nodes:
            raise ValueError("目标集群无节点")

        run_uuid = uuid4()
        from src.apps.core.guard.contracts import (
            ActorKind,
            GuardActor,
            GuardIntent,
            Outcome,
            ScopeRef,
        )
        from src.apps.core.guard.services.entry import GuardEntry

        guard_result = GuardEntry().submit(
            GuardIntent(
                kind_id="cluster.drift.remediate",
                payload={
                    "run_uuid": str(run_uuid),
                    "profile_uuid": str(profile.uuid),
                    "group_id": profile.group_id,
                    "node_uuids": tuple(sorted(str(n.uuid) for n in nodes)),
                },
                scope=ScopeRef(kind="group", id=str(profile.group_id)),
            ),
            GuardActor(kind=ActorKind.USER, user_id=actor.id),
            idempotency_key=f"drift-run:{run_uuid}",
        )
        waiting_guard = guard_result.outcome is not Outcome.PASS

        run = DriftRun.objects.create(
            uuid=run_uuid,
            profile=profile,
            status=(
                DriftRun.Status.WAITING_GUARD
                if waiting_guard
                else DriftRun.Status.PENDING
            ),
            total_nodes=len(nodes),
            expected_nodes_snapshot=[str(n.uuid) for n in nodes],
            triggered_by=actor,
        )

        # 漂移运行启动插件事件：本方法在事务内且入队为外部副作用，
        # 提交后广播；载荷仅引用字段，不含探针采集配置。
        _before_payload = {
            "run_uuid": str(run.uuid),
            "profile_uuid": str(profile.uuid),
            "group_id": profile.group_id,
            "node_count": len(nodes),
        }
        if not waiting_guard:
            transaction.on_commit(
                lambda: _publish_drift_event("drift.before_run", _before_payload)
            )
            TaskQueue.enqueue(
                queue="drift",
                task_type="drift:dispatch_run",
                payload={"run_uuid": str(run.uuid), "actor_id": actor.id},
            )

        Log.info(f"[DriftService] 漂移检测运行 {run.uuid} 已创建，节点数: {len(nodes)}")

        write_registered_audit(
            action_id="drift.run.start",
            actor=actor,
            content=f"发起漂移检测: {profile.name}",
            group=profile.group,
            payload={
                "profile_uuid": str(profile.uuid),
                "run_uuid": str(run.uuid),
                "group_id": profile.group_id,
                "total_nodes": len(nodes),
            },
        )

        return run

    @staticmethod
    def dispatch_run(run_uuid: str, actor_id: int) -> None:
        """后台任务方法：创建节点状态记录并向各节点下发采集命令。

        Args:
            run_uuid: DriftRun UUID
            actor_id: 发起者 ID
        """
        try:
            run = DriftRun.objects.select_related("profile__group").get(uuid=run_uuid)
        except DriftRun.DoesNotExist:
            Log.error(f"[DriftService] 运行 {run_uuid} 不存在")
            return

        if run.status != DriftRun.Status.PENDING:
            Log.warning(f"[DriftService] 运行 {run_uuid} 状态非 pending: {run.status}")
            return

        expected_uuids = run.expected_nodes_snapshot or []
        nodes = list(Node.objects.filter(uuid__in=expected_uuids))

        # 入队到真正下发之间用户权限可能已被收回：下发前必须按真实采集权限
        # 重新复核集群与每个节点，不得沿用创建时快照直接下发。
        from src.apps.core.authz.resource import default_resource_authz_service

        actor = User.objects.filter(id=actor_id).first()
        authorization_error = ""
        if actor is None:
            authorization_error = "发起者账户已不存在"
        elif not default_resource_authz_service.can_group(actor, run.profile.group_id, "drift.write"):
            authorization_error = "发起者已无该集群的漂移检测权限"
        elif nodes:
            permitted_uuids = {
                str(node_uuid)
                for node_uuid in default_resource_authz_service.filter_nodes(
                    actor, DRIFT_PROBE_NODE_PERMISSION
                )
                .filter(uuid__in=[node.uuid for node in nodes])
                .values_list("uuid", flat=True)
            }
            nodes = [node for node in nodes if str(node.uuid) in permitted_uuids]
            if not nodes:
                authorization_error = "发起者已无任何目标节点的采集执行权限"
            else:
                dropped_count = len([uuid for uuid in expected_uuids if str(uuid) not in permitted_uuids])
                if dropped_count:
                    # 快照必须随下发范围一起收缩，否则被剔除的节点永远不会回报，
                    # 运行将永远无法收尾（只能靠超时扫描兜底）。
                    run.expected_nodes_snapshot = [
                        str(uuid) for uuid in expected_uuids if str(uuid) in permitted_uuids
                    ]
                    run.total_nodes = len(run.expected_nodes_snapshot)
                    run.save(update_fields=["expected_nodes_snapshot", "total_nodes"])
                    Log.warning(
                        f"[DriftService] 运行 {run_uuid} 有 {dropped_count} 台节点已无 "
                        f"{DRIFT_PROBE_NODE_PERMISSION} 权限，已从下发范围剔除"
                    )

        if authorization_error:
            run.status = DriftRun.Status.ABORTED
            run.completed_at = timezone.now()
            run.save(update_fields=["status", "completed_at"])
            Log.warning(f"[DriftService] 运行 {run_uuid} 下发前授权复核未通过，已中止: {authorization_error}")
            write_registered_audit(
                action_id="drift.run.dispatch_denied",
                actor=actor,
                content=f"漂移检测下发被拒绝: {authorization_error}",
                group=run.profile.group,
                payload={"run_uuid": str(run.uuid), "profile_uuid": str(run.profile_id), "reason": authorization_error},
            )
            return

        if not nodes:
            run.status = DriftRun.Status.ABORTED
            run.completed_at = timezone.now()
            run.save(update_fields=["status", "completed_at"])
            Log.warning(f"[DriftService] 运行 {run_uuid} 无可用节点，已中止")
            return

        now = timezone.now()
        expected_at = now + timedelta(minutes=5)  # 5 分钟超时
        node_statuses = []
        for node in nodes:
            node_statuses.append(DriftRunNodeStatus(
                run=run,
                node=node,
                status=DriftRunNodeStatus.NodeStatus.PENDING,
                expected_at=expected_at,
            ))
        DriftRunNodeStatus.objects.bulk_create(node_statuses, ignore_conflicts=True)

        probes = list(run.profile.probes.all())
        probe_payloads = [_build_probe_payload(probe) for probe in probes]

        run.status = DriftRun.Status.COLLECTING
        run.save(update_fields=["status"])

        for node in nodes:
            node_uuid = str(node.uuid)
            try:
                resp = default_diagnostics_rpc.collect_drift_probe(
                    node_uuid,
                    run_uuid=str(run.uuid),
                    request_id=str(run.uuid),
                    probes=probe_payloads,
                    actor_user_id=actor_id,
                )
                results = resp.get("results") or []
                if results:
                    DriftService.process_result(
                        run_uuid=str(run.uuid),
                        node_uuid=node_uuid,
                        results=results,
                        verified_node=node,
                    )
            except Exception as e:
                Log.error(f"[DriftService] 向节点 {node.uuid} 下发失败: {e}")

        Log.info(f"[DriftService] 运行 {run_uuid} 已下发到 {len(nodes)} 个节点")

        # 漂移运行开始事件：状态落库为 COLLECTING 后发布（本方法无事务，直接发）
        try:
            import uuid as _uuid
            from datetime import datetime as _dt
            from src.apps.core.contracts.events import DomainEvent
            from src.apps.core.events.bus import default_event_bus
            from src.apps.group.events import ClusterEventTypes

            default_event_bus.publish(DomainEvent(
                event_id=str(_uuid.uuid4()),
                event_type=ClusterEventTypes.DRIFT_RUN_STARTED,
                occurred_at=_dt.now(),
                actor=actor_id,
                payload={
                    "run_uuid": str(run.uuid),
                    "profile_uuid": str(run.profile_id),
                    "group_id": run.profile.group_id,
                    "node_count": len(nodes),
                },
                aggregate_type="DriftRun",
                aggregate_id=str(run.uuid),
            ))
        except Exception as exc:
            Log.warning(f"[DriftService] 发布漂移运行开始事件失败: {exc}")

    @staticmethod
    @transaction.atomic
    def process_result(
        *,
        run_uuid: str,
        node_uuid: str,
        results: list[dict],
        verified_node: Node | None = None,
    ) -> None:
        """处理节点返回的漂移检测结果。

        使用 get_or_create + select_for_update 保证幂等与并发安全。

        Args:
            run_uuid: DriftRun UUID
            node_uuid: 节点 UUID
            results: 探针结果列表，每项包含 {probe_uuid, actual_value}
            verified_node: 已验证的节点对象
        """
        try:
            run = DriftRun.objects.select_for_update().get(uuid=run_uuid)
        except DriftRun.DoesNotExist:
            Log.error(f"[DriftService] 运行 {run_uuid} 不存在")
            return

        expected_uuids = set(run.expected_nodes_snapshot or [])
        if node_uuid not in expected_uuids:
            Log.error(f"[DriftService] 节点 {node_uuid} 不在预期快照中")
            return

        if verified_node is not None and str(verified_node.uuid) != node_uuid:
            Log.error(f"[DriftService] verified_node 与 node_uuid 不匹配")
            return

        # 获取或创建节点状态记录（幂等）
        node_status, created = DriftRunNodeStatus.objects.select_for_update().get_or_create(
            run=run,
            node_id=node_uuid,
            defaults={
                "status": DriftRunNodeStatus.NodeStatus.PENDING,
            },
        )

        # 幂等：已完成的节点不重复处理
        if node_status.status in (DriftRunNodeStatus.NodeStatus.SUCCESS,):
            Log.warning(f"[DriftService] 节点 {node_uuid} 在运行 {run_uuid} 中已完成，忽略重复结果")
            return

        findings_created = 0
        for result in results:
            probe_uuid = result.get("probe_uuid")
            actual_value = result.get("actual_value", result.get("value", ""))

            try:
                probe = DriftProbe.objects.get(uuid=probe_uuid)
            except DriftProbe.DoesNotExist:
                Log.warning(f"[DriftService] 探针 {probe_uuid} 不存在，跳过")
                continue

            try:
                baseline = DriftBaseline.objects.get(probe=probe)
            except DriftBaseline.DoesNotExist:
                Log.warning(f"[DriftService] 探针 {probe_uuid} 无基线，跳过")
                continue

            drifted = is_drifted(baseline.baseline_value, actual_value, probe.comparator)
            if drifted:
                # get_or_create 保证幂等（同一运行、节点与探针组合仅有一条发现记录）
                DriftFinding.objects.get_or_create(
                    run=run,
                    node_id=node_uuid,
                    probe=probe,
                    defaults={
                        "baseline_value": baseline.baseline_value,
                        "actual_value": actual_value,
                        "severity": probe.severity,
                    },
                )
                findings_created += 1

                # 漂移发现插件事件：事务内提交后广播
                transaction.on_commit(
                    lambda r_uuid=run.uuid, n_uuid=node_uuid, p_uuid=probe.uuid, sev=probe.severity: (
                        _publish_drift_event("drift.finding", {
                            "run_uuid": r_uuid,
                            "node_uuid": n_uuid,
                            "probe_uuid": p_uuid,
                            "severity": sev,
                        })
                    )
                )

        node_status.status = DriftRunNodeStatus.NodeStatus.SUCCESS
        node_status.received_at = timezone.now()
        node_status.save(update_fields=["status", "received_at"])

        _update_run_counters(run)

        Log.info(
            f"[DriftService] 节点 {node_uuid} 结果已处理: "
            f"run={run_uuid}, findings={findings_created}"
        )

    @staticmethod
    @transaction.atomic
    def set_baseline_from_node(*, probe: DriftProbe, node: Node, actor: User):
        """创建基线采集请求，委托给 ``BaselineService``。

        Args:
            probe: 目标探针
            node: 参考节点
            actor: 操作者

        Returns:
            创建的 ``BaselineRequest`` 对象
        """
        from src.apps.group.drift.services.baseline_service import BaselineService
        return BaselineService.set_baseline_from_node(probe=probe, node=node, actor=actor)

    @staticmethod
    def dispatch_baseline_request(request_uuid: str) -> None:
        """下发基线采集请求，委托给 ``BaselineService``。

        Args:
            request_uuid: 基线请求 UUID
        """
        from src.apps.group.drift.services.baseline_service import BaselineService
        BaselineService.dispatch_baseline_request(request_uuid)

    @staticmethod
    @transaction.atomic
    def process_baseline_result(
        *,
        request_id: str,
        node_uuid: str,
        value: str,
        verified_node: Node | None = None,
    ):
        """处理基线采集结果，委托给 ``BaselineService``。

        Args:
            request_id: 基线请求 UUID
            node_uuid: 返回结果的节点 UUID
            value: 采集到的值
            verified_node: 已验证的节点对象（可选，用于二次校验）

        Returns:
            创建或更新的 ``DriftBaseline`` 对象，失败时返回 ``None``
        """
        from src.apps.group.drift.services.baseline_service import BaselineService
        return BaselineService.process_baseline_result(
            request_id=request_id,
            node_uuid=node_uuid,
            value=value,
            verified_node=verified_node,
        )


def _update_run_counters(run: DriftRun) -> None:
    """更新运行统计计数器。

    检查所有节点状态，判断是否全部完成；全部结束时更新为完成态并安排提交后回调。

    Args:
        run: 目标漂移检测运行对象
    """
    expected_uuids = set(run.expected_nodes_snapshot or [])
    total_expected = len(expected_uuids)

    statuses = DriftRunNodeStatus.objects.filter(run=run).values_list("status", flat=True)
    status_counts = {}
    for s in statuses:
        status_counts[s] = status_counts.get(s, 0) + 1

    completed = status_counts.get(DriftRunNodeStatus.NodeStatus.SUCCESS, 0)
    failed = status_counts.get(DriftRunNodeStatus.NodeStatus.FAILED, 0)
    timeout = status_counts.get(DriftRunNodeStatus.NodeStatus.TIMEOUT, 0)
    done = completed + failed + timeout

    drifted_nodes = DriftFinding.objects.filter(run=run).values("node").distinct().count()
    total_findings = DriftFinding.objects.filter(run=run).count()

    DriftRun.objects.filter(uuid=run.uuid).update(
        total_findings=total_findings,
        drifted_nodes=drifted_nodes,
    )

    if done >= total_expected:
        DriftRun.objects.filter(uuid=run.uuid).update(
            status=DriftRun.Status.COMPLETED,
            completed_at=timezone.now(),
        )
        Log.info(
            f"[DriftService] 运行 {run.uuid} 已完成: "
            f"total_nodes={total_expected}, drifted={drifted_nodes}, findings={total_findings}"
        )
        transaction.on_commit(
            lambda: _report_guard_terminal(str(run.uuid), DriftRun.Status.COMPLETED)
        )



        # 漂移完成插件事件：本方法在事务内，提交后广播
        _complete_payload = {
            "run_uuid": str(run.uuid),
            "total_findings": total_findings,
            "drifted_nodes": drifted_nodes,
            "total_nodes": total_expected,
        }
        transaction.on_commit(
            lambda: _publish_drift_event("drift.complete", _complete_payload)
        )
