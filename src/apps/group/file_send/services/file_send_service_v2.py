"""V2 集群文件分发服务 — 基于 FileBundle + NodeCommandBus 的新分发流程。"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import NAMESPACE_URL, uuid4, uuid5

from django.db import transaction
from django.utils import timezone

from src.apps.core.contracts.node_commands import NodeChannelMessage, NodeCommandResult
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.group.file_send.models import (
    DistributionNodeProgress,
    DistributionTaskV2,
    FileBundle,
)
from src.apps.group.file_send.services.bundle_manifest import (
    BundleManifestEntry,
    BundleManifestPreparationError,
    default_bundle_manifest_service,
)
from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.protocol import FILE_DEPLOY_BUNDLE
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log


def _report_guard_terminal(task_uuid: str, task_status: str) -> None:
    """文件分发终态回报 Guard；仅对实际发起的审批/确认记录生效。"""
    try:
        from src.apps.core.guard.models import GuardConfirmation, GuardRequest
        from src.apps.core.guard.services.entry import GuardEntry

        key = f"file-deploy:{task_uuid}"
        row = GuardRequest.objects.filter(
            kind_id="cluster.file.deploy", idempotency_key=key
        ).first()
        if row is None:
            row = GuardConfirmation.objects.filter(
                kind_id="cluster.file.deploy", idempotency_key=key
            ).first()
        if row is None:
            return
        GuardEntry().report_result(
            str(row.id),
            ok=task_status in {"completed", "partial"},
            detail={"task_status": task_status},
        )
    except Exception as exc:
        Log.warning(f"[FileSendV2] 回报 Guard 终态失败 task={task_uuid}: {exc}")


def _publish_file_dist_event(event_name: str, payload: dict) -> None:
    """向插件总线广播文件分发生命周期事件（非阻断）。

    file_distribution.before_deploy / file_distribution.complete 走此入口：
    载荷仅任务/集群/统计引用字段，不含文件或凭证内容，发布失败仅记日志。
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(event_name, payload)
    except Exception as exc:
        Log.warning(f"{event_name} 插件事件发布失败: {exc}")


@dataclass(frozen=True)
class RetryFailedNodesResult:
    """一次 V2 失败节点重试的持久化结果。"""

    task_uuid: str
    retried_count: int


class FileSendServiceV2:
    """V2 文件分发服务 — 单文件/目录/压缩包分发，支持进度上报与回滚。"""

    # Node DeployBundleService 的公开协议上限为 5000，Panel 不得
    # 创建一个 Node 必然拒绝的任务。
    MAX_TOTAL_FILES = 5000
    MAX_NODES_PER_TASK = 5000
    TERMINAL_PROGRESS_STATUSES = frozenset(("success", "failure", "rolled_back"))
    TERMINAL_TASK_STATUSES = frozenset(("completed", "partial", "failed"))
    INFLIGHT_PROGRESS_STATUSES = ("downloading", "deploying")

    @staticmethod
    def dispatch_worker_task_id(task_uuid: str, generation: int) -> str:
        """为同一派发代次生成稳定 Worker task id。"""

        return str(uuid5(
            NAMESPACE_URL,
            f"tenon:file-send:{task_uuid}:{int(generation)}",
        ))

    @staticmethod
    def dispatch_idempotency_key(task_uuid: str, generation: int) -> str:
        return f"file-send:{task_uuid}:{int(generation)}"

    @staticmethod
    def enqueue_dispatch(task_uuid: str, generation: int) -> str:
        """使用持久化代次稳定补投，抵御 Redis 队列丢失和重复调度。"""

        normalized_task_uuid = str(task_uuid)
        normalized_generation = int(generation)
        return TaskQueue.enqueue(
            queue="file_distribution",
            task_type="dispatch_file_bundle",
            payload={
                "task_uuid": normalized_task_uuid,
                "generation": normalized_generation,
            },
            task_id=FileSendServiceV2.dispatch_worker_task_id(
                normalized_task_uuid,
                normalized_generation,
            ),
            idempotency_key=FileSendServiceV2.dispatch_idempotency_key(
                normalized_task_uuid,
                normalized_generation,
            ),
        )

    @staticmethod
    def enqueue_dispatch_on_commit(task_uuid: str, generation: int) -> None:
        normalized_task_uuid = str(task_uuid)
        normalized_generation = int(generation)
        transaction.on_commit(
            lambda: FileSendServiceV2.enqueue_dispatch(
                normalized_task_uuid,
                normalized_generation,
            )
        )

    @staticmethod
    def create_task(
        *,
        bundle: FileBundle,
        group: Node_Group,
        receive_directory: str,
        strategy: dict | None = None,
        creator: User,
    ) -> DistributionTaskV2:
        """创建文件分发任务。

        1. 校验文件数上限
        2. 通过 GroupResolver 获取节点列表
        3. 创建任务及各节点进度记录
        4. on_commit 后入队异步分发
        """
        if bundle.file_count > FileSendServiceV2.MAX_TOTAL_FILES:
            raise ValueError(
                f"文件数 {bundle.file_count} 超过上限 {FileSendServiceV2.MAX_TOTAL_FILES}"
            )

        selection = group_resolver.resolve(group=group, user=creator)
        nodes = selection.nodes
        if len(nodes) > FileSendServiceV2.MAX_NODES_PER_TASK:
            raise ValueError(
                f"节点数 {len(nodes)} 超过上限 {FileSendServiceV2.MAX_NODES_PER_TASK}"
            )

        task_uuid = uuid4()
        node_uuids = tuple(sorted({str(node.uuid) for node in nodes}))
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
                kind_id="cluster.file.deploy",
                payload={
                    "task_uuid": str(task_uuid),
                    "group_id": group.id,
                    "bundle_id": str(bundle.uuid),
                    "node_uuids": node_uuids,
                    "receive_directory": receive_directory,
                },
                scope=ScopeRef(kind="group", id=str(group.id)),
            ),
            GuardActor(kind=ActorKind.USER, user_id=creator.id),
            idempotency_key=f"file-deploy:{task_uuid}",
        )
        waiting_guard = guard_result.outcome is not Outcome.PASS

        # Guard 提交是外部调用，必须在业务事务之外完成；业务写入再由
        # 一个独立的原子边界保护。
        with transaction.atomic():
            task = DistributionTaskV2.objects.create(
                uuid=task_uuid,
                group=group,
                bundle=bundle,
                receive_directory=receive_directory,
                strategy=strategy or {},
                status="waiting_guard" if waiting_guard else "pending",
                dispatch_enqueued_at=None if waiting_guard else timezone.now(),
                creator=creator,
            )

            progress_objs = [
                DistributionNodeProgress(
                    task=task,
                    node=node,
                    status="pending",
                    total_files=bundle.file_count,
                )
                for node in nodes
            ]
            DistributionNodeProgress.objects.bulk_create(progress_objs)

            Log.info(
                f"[FileSendV2] 创建分发任务 {task.uuid}, "
                f"集群={group.name}, 节点数={len(nodes)}, 文件数={bundle.file_count}"
            )

            if not waiting_guard:
                FileSendServiceV2.enqueue_dispatch_on_commit(
                    str(task.uuid),
                    task.dispatch_generation,
                )

            # 文件分发前插件事件：任务落库后、提交时广播（载荷仅引用字段，
            # 不含文件内容凭证）。
            _before_payload = {
                "task_uuid": str(task.uuid),
                "group_id": group.id,
                "bundle_name": bundle.name,
                "node_count": len(nodes),
                "file_count": bundle.file_count,
            }
            transaction.on_commit(
                lambda: _publish_file_dist_event("file_distribution.before_deploy", _before_payload)
            )

        return task

    @staticmethod
    @transaction.atomic
    def retry_failed_nodes(
        *,
        task_uuid: str,
        expected_group_id: int,
    ) -> RetryFailedNodesResult:
        """锁定任务并将失败终态重置为待派发，提交后再进入 Worker 队列。"""

        task = (
            DistributionTaskV2.objects.select_for_update()
            .select_related("group")
            .get(uuid=task_uuid)
        )
        if task.group_id != expected_group_id:
            raise PermissionError("分发任务所属集群已变化")

        retryable_progress = list(
            DistributionNodeProgress.objects.select_for_update().filter(
                task=task,
                status__in=("failure", "rolled_back"),
            )
        )
        if not retryable_progress:
            return RetryFailedNodesResult(
                task_uuid=str(task.uuid),
                retried_count=0,
            )

        for progress in retryable_progress:
            progress.status = "pending"
            progress.downloaded_files = 0
            progress.error_message = ""
            progress.save(
                update_fields=[
                    "status",
                    "downloaded_files",
                    "error_message",
                    "updated_at",
                ]
            )

        # dispatch_task 是唯一将任务从 pending 推进到 running 的实现。
        task.status = "pending"
        task.completed_at = None
        task.dispatch_generation += 1
        task.dispatch_enqueued_at = timezone.now()
        task.dispatch_claim_token = ""
        task.dispatch_claimed_at = None
        task.save(update_fields=[
            "status",
            "completed_at",
            "dispatch_generation",
            "dispatch_enqueued_at",
            "dispatch_claim_token",
            "dispatch_claimed_at",
        ])

        normalized_task_uuid = str(task.uuid)
        FileSendServiceV2.enqueue_dispatch_on_commit(
            normalized_task_uuid,
            task.dispatch_generation,
        )
        return RetryFailedNodesResult(
            task_uuid=normalized_task_uuid,
            retried_count=len(retryable_progress),
        )

    @staticmethod
    def dispatch_task(task_uuid: str, generation: int) -> bool:
        """Worker 方法：向任务关联的所有节点发送 V2 分发命令。

        幂等保护 — 仅 pending 状态的任务可被分发，
        并发 worker 竞态通过 select_for_update 行锁防止重复下发。
        """
        if type(generation) is not int or generation < 0:
            raise ValueError("dispatch generation 必须是非负整数")
        claim_token = uuid4().hex
        with transaction.atomic():
            try:
                task = DistributionTaskV2.objects.select_for_update().select_related(
                    "bundle", "group"
                ).get(uuid=task_uuid)
            except DistributionTaskV2.DoesNotExist:
                Log.error(f"[FileSendV2] 分发任务 {task_uuid} 不存在")
                return False

            # 旧队列项可能在显式重试或恢复补投后才到达。
            # 代次必须在 task 行锁内比对，否则旧项会抢占新代次。
            if task.dispatch_generation != generation:
                Log.warning(
                    f"[FileSendV2] 分发任务 {task_uuid} 收到陈旧代次 "
                    f"{generation}，当前为 {task.dispatch_generation}，已跳过"
                )
                return False

            # 幂等保护：仅 pending 状态可被分发
            if task.status != "pending":
                Log.warning(
                    f"[FileSendV2] 分发任务 {task_uuid} 状态为 {task.status}，跳过重复分发"
                )
                return False

            task.status = "running"
            task.dispatch_claim_token = claim_token
            task.dispatch_claimed_at = timezone.now()
            task.save(update_fields=[
                "status",
                "dispatch_claim_token",
                "dispatch_claimed_at",
            ])

        bundle = task.bundle
        entries = tuple(
            BundleManifestEntry(
                rel_path=row["rel_path"],
                file_hash=row["file_hash"],
                mode=row["mode"],
            )
            for row in bundle.entries.values("rel_path", "file_hash", "mode")
        )

        progress_list = list(
            DistributionNodeProgress.objects.select_related("node")
            .filter(task=task, status="pending")
            .order_by("uuid")
        )
        online_node_ids = set(
            Node_BaseInfo.objects.filter(
                node_id__in=[progress.node_id for progress in progress_list],
                online=True,
            ).values_list("node_id", flat=True)
        )
        dispatched_count = 0
        failed_count = 0
        eligible_progresses: list[DistributionNodeProgress] = []
        claim_lost = False
        for prog in progress_list:
            node_uuid = str(prog.node.uuid)
            if prog.node_id not in online_node_ids:
                transition = FileSendServiceV2._fail_pending_progress_for_claim(
                    task_uuid=str(task.uuid),
                    claim_token=claim_token,
                    progress_uuid=str(prog.uuid),
                    error_message="节点离线，未下发文件分发任务",
                )
                if transition == "claim_lost":
                    claim_lost = True
                    break
                if transition == "failed":
                    failed_count += 1
                Log.warning(f"[FileSendV2] 跳过节点 {node_uuid}：节点离线")
                continue

            node_caps = (
                prog.node.capabilities
                if isinstance(prog.node.capabilities, list)
                else []
            )
            if FILE_DEPLOY_BUNDLE not in node_caps:
                transition = FileSendServiceV2._fail_pending_progress_for_claim(
                    task_uuid=str(task.uuid),
                    claim_token=claim_token,
                    progress_uuid=str(prog.uuid),
                    error_message="节点不支持文件分发（能力缺失）",
                )
                if transition == "claim_lost":
                    claim_lost = True
                    break
                if transition == "failed":
                    failed_count += 1
                Log.warning(
                    f"[FileSendV2] 跳过节点 {node_uuid}："
                    f"不支持 {FILE_DEPLOY_BUNDLE}"
                )
                continue

            eligible_progresses.append(prog)

        prepared_manifest = None
        if eligible_progresses and not claim_lost:
            try:
                prepared_manifest = default_bundle_manifest_service.prepare(
                    task_uuid=str(task.uuid),
                    entries=entries,
                )
            except BundleManifestPreparationError as error:
                error_code = error.code
                for progress in eligible_progresses:
                    transition = FileSendServiceV2._fail_pending_progress_for_claim(
                        task_uuid=str(task.uuid),
                        claim_token=claim_token,
                        progress_uuid=str(progress.uuid),
                        error_message=f"文件分发清单准备失败：{error_code}",
                    )
                    if transition == "claim_lost":
                        claim_lost = True
                        break
                    if transition == "failed":
                        failed_count += 1
                eligible_progresses = []
                Log.error(
                    f"[FileSendV2] 任务 {task_uuid} 清单准备失败: "
                    f"{error_code}"
                )
            except Exception as error:
                for progress in eligible_progresses:
                    transition = FileSendServiceV2._fail_pending_progress_for_claim(
                        task_uuid=str(task.uuid),
                        claim_token=claim_token,
                        progress_uuid=str(progress.uuid),
                        error_message=(
                            "文件分发清单准备失败："
                            "MANIFEST_PREPARATION_FAILED"
                        ),
                    )
                    if transition == "claim_lost":
                        claim_lost = True
                        break
                    if transition == "failed":
                        failed_count += 1
                eligible_progresses = []
                Log.error(
                    f"[FileSendV2] 任务 {task_uuid} 清单准备异常: "
                    f"{type(error).__name__}"
                )

        strategy = task.strategy if isinstance(task.strategy, dict) else {}
        backup = strategy.get("backup", True)
        rollback_on_fail = strategy.get("rollback_on_fail", False)
        backup = backup if isinstance(backup, bool) else True
        rollback_on_fail = (
            rollback_on_fail if isinstance(rollback_on_fail, bool) else False
        )

        for prog in eligible_progresses:
            if prepared_manifest is None or claim_lost:
                break
            node_uuid = str(prog.node.uuid)
            message = NodeChannelMessage(
                node_uuid=node_uuid,
                event_type="send.message",
                action=FILE_DEPLOY_BUNDLE,
                payload={
                    "task_uuid": str(task.uuid),
                    "bundle_type": bundle.bundle_type,
                    "manifest_url": prepared_manifest.manifest_url,
                    "manifest_hash": prepared_manifest.manifest_hash,
                    "target_dir": task.receive_directory,
                    "backup": backup,
                    "rollback_on_fail": rollback_on_fail,
                },
                payload_key="inline",
            )
            # 先在 task 行锁内验证派发租约并持久化 inflight，再执行
            # Channels 外部副作用。节点断线/极速回执不会被后续覆盖，
            # 被 recovery 撤销的旧 worker 也无法继续下发。
            claim_result = FileSendServiceV2._claim_progress_for_dispatch(
                task_uuid=str(task.uuid),
                claim_token=claim_token,
                progress_uuid=str(prog.uuid),
            )
            if claim_result == "claim_lost":
                claim_lost = True
                break
            if claim_result != "claimed":
                continue
            try:
                dispatch_result = default_node_command_bus.send_channel_message_sync(message)
            except Exception as error:
                transitioned = FileSendServiceV2._fail_inflight_progress(
                    task_uuid=str(task.uuid),
                    progress_uuid=str(prog.uuid),
                    error_message=(
                        f"节点命令派发失败（{type(error).__name__}）"
                    ),
                )
                if transitioned:
                    FileSendServiceV2._release_backpressure_on_commit(node_uuid)
                    failed_count += 1
                Log.error(
                    f"[FileSendV2] 节点 {node_uuid} 派发失败: "
                    f"{type(error).__name__}"
                )
                continue

            if (
                not isinstance(dispatch_result, NodeCommandResult)
                or dispatch_result.status not in ("queued", "sent")
            ):
                failure_detail = "NODE_COMMAND_DISPATCH_REJECTED"
                if isinstance(dispatch_result, NodeCommandResult):
                    failure_detail = (
                        dispatch_result.message.strip()
                        or f"NODE_COMMAND_{dispatch_result.status.upper()}"
                    )
                transitioned = FileSendServiceV2._fail_inflight_progress(
                    task_uuid=str(task.uuid),
                    progress_uuid=str(prog.uuid),
                    error_message=(
                        f"节点命令派发失败：{failure_detail[:256]}"
                    ),
                )
                # failed + backpressure 是未获取许可；timeout/畸形结果则
                # 可能已获取许可，需要显式释放，防止 5 分钟计数泄漏。
                if transitioned and (
                    not isinstance(dispatch_result, NodeCommandResult)
                    or dispatch_result.status != "failed"
                ):
                    FileSendServiceV2._release_backpressure_on_commit(node_uuid)
                if transitioned:
                    failed_count += 1
                Log.warning(
                    f"[FileSendV2] 节点 {node_uuid} 派发被拒绝: "
                    f"{failure_detail[:256]}"
                )
                continue

            # 外部发送期间可能已收到完成回执或断线补偿；只刷新观察，
            # 绝不能把终态重新覆盖成 downloading。
            prog.refresh_from_db(fields=["status", "error_message"])
            dispatched_count += 1

        # 能力缺失、离线和派发异常都是终态失败；全部失败时
        # 这里立即将任务收敛，部分成功派发则等待节点回执。
        if not FileSendServiceV2._clear_dispatch_claim(
            task_uuid=str(task.uuid),
            claim_token=claim_token,
        ):
            claim_lost = True
        FileSendServiceV2._check_task_completion(task_uuid)
        Log.info(
            f"[FileSendV2] 任务 {task_uuid} 已向 {dispatched_count} 个节点"
            f"下发 {FILE_DEPLOY_BUNDLE}（派发失败 {failed_count} 个）"
        )
        return not claim_lost

    @staticmethod
    @transaction.atomic
    def _fail_pending_progress_for_claim(
        *,
        task_uuid: str,
        claim_token: str,
        progress_uuid: str,
        error_message: str,
    ) -> str:
        """仅当前派发租约可将 pending 节点收敛为失败。"""

        task = DistributionTaskV2.objects.select_for_update().get(uuid=task_uuid)
        if (
            task.status != "running"
            or task.dispatch_claim_token != claim_token
        ):
            return "claim_lost"
        progress = DistributionNodeProgress.objects.select_for_update().get(
            task=task,
            uuid=progress_uuid,
        )
        if progress.status != "pending":
            return "already_handled"
        task.dispatch_claimed_at = timezone.now()
        task.save(update_fields=["dispatch_claimed_at"])
        FileSendServiceV2._mark_dispatch_failure(progress, error_message)
        return "failed"

    @staticmethod
    @transaction.atomic
    def _claim_progress_for_dispatch(
        *,
        task_uuid: str,
        claim_token: str,
        progress_uuid: str,
    ) -> str:
        """认领单节点派发；租约丢失后旧 worker 不得产生副作用。"""

        task = DistributionTaskV2.objects.select_for_update().get(uuid=task_uuid)
        if (
            task.status != "running"
            or task.dispatch_claim_token != claim_token
        ):
            return "claim_lost"
        progress = DistributionNodeProgress.objects.select_for_update().get(
            task=task,
            uuid=progress_uuid,
        )
        if progress.status != "pending":
            return "already_handled"
        task.dispatch_claimed_at = timezone.now()
        task.save(update_fields=["dispatch_claimed_at"])
        progress.status = "downloading"
        progress.error_message = ""
        progress.save(update_fields=["status", "error_message", "updated_at"])
        return "claimed"

    @staticmethod
    @transaction.atomic
    def _fail_inflight_progress(
        *,
        task_uuid: str,
        progress_uuid: str,
        error_message: str,
    ) -> bool:
        """仅将尚未终态的 inflight 节点转为失败。"""

        task = DistributionTaskV2.objects.select_for_update().get(uuid=task_uuid)
        progress = DistributionNodeProgress.objects.select_for_update().get(
            task=task,
            uuid=progress_uuid,
        )
        if progress.status not in FileSendServiceV2.INFLIGHT_PROGRESS_STATUSES:
            return False
        FileSendServiceV2._mark_dispatch_failure(progress, error_message)
        return True

    @staticmethod
    @transaction.atomic
    def _clear_dispatch_claim(*, task_uuid: str, claim_token: str) -> bool:
        """仅租约所有者可清理租约；新代次租约不得被旧 worker 覆盖。"""

        task = DistributionTaskV2.objects.select_for_update().get(uuid=task_uuid)
        if task.dispatch_claim_token == claim_token:
            task.dispatch_claim_token = ""
            task.dispatch_claimed_at = None
            task.save(update_fields=["dispatch_claim_token", "dispatch_claimed_at"])
            return True
        return (
            task.status in FileSendServiceV2.TERMINAL_TASK_STATUSES
            and not task.dispatch_claim_token
        )

    @staticmethod
    def _mark_dispatch_failure(
        progress: DistributionNodeProgress,
        error_message: str,
    ) -> None:
        """将单节点派发失败持久化为可重试终态。"""

        progress.status = "failure"
        progress.error_message = str(error_message)[:1024]
        progress.save(update_fields=["status", "error_message", "updated_at"])

    @staticmethod
    def _release_backpressure_on_commit(node_uuid: str) -> None:
        """在状态写入成功后释放一次该节点的命令背压许可。"""

        from src.apps.performance.enforcer import BackpressureEnforcer

        normalized_node_uuid = str(node_uuid)
        transaction.on_commit(
            lambda: BackpressureEnforcer.decrement_pending(normalized_node_uuid)
        )

    @staticmethod
    @transaction.atomic
    def mark_node_offline(*, node_uuid: str, reason: str) -> int:
        """节点断线时收敛该节点所有 V2 分发中进度。"""

        task_ids = list(
            DistributionNodeProgress.objects.filter(
                node__uuid=node_uuid,
                status__in=FileSendServiceV2.INFLIGHT_PROGRESS_STATUSES,
            ).values_list("task_id", flat=True).distinct()
        )
        if not task_ids:
            return 0

        # 锁顺序与 retry_failed_nodes 一致：先 task，后 progress。
        tasks = list(
            DistributionTaskV2.objects.select_for_update()
            .filter(uuid__in=task_ids)
            .order_by("uuid")
        )
        progresses = list(
            DistributionNodeProgress.objects.select_for_update()
            .filter(
                task_id__in=task_ids,
                node__uuid=node_uuid,
                status__in=FileSendServiceV2.INFLIGHT_PROGRESS_STATUSES,
            )
            .order_by("uuid")
        )
        safe_reason = str(reason or "").strip()[:256]
        error_message = "节点离线，文件分发中止"
        if safe_reason:
            error_message = f"{error_message}：{safe_reason}"
        for progress in progresses:
            FileSendServiceV2._mark_dispatch_failure(progress, error_message)
            FileSendServiceV2._release_backpressure_on_commit(
                str(progress.node_id)
            )

        for task in tasks:
            FileSendServiceV2._finalize_locked_task_if_complete(task)
        return len(progresses)

    @staticmethod
    @transaction.atomic
    def update_progress(
        *,
        task_uuid: str,
        node_uuid: str,
        data: dict,
        verified_node=None,
    ) -> DistributionNodeProgress:
        """更新节点分发进度（含 IDOR 校验）。

        Args:
            task_uuid: 任务 UUID
            node_uuid: 节点 UUID
            data: 进度数据，包含 status / downloaded_files / error_message 等
            verified_node: 已验证的节点对象（可选，跳过重复查询）
        """
        try:
            # 所有写路径统一先锁 task 再锁 progress，避免与重试/离线
            # 补偿并发时形成 progress -> task 的反向锁序。
            task = DistributionTaskV2.objects.select_for_update().get(uuid=task_uuid)
        except DistributionTaskV2.DoesNotExist:
            raise ValueError(f"分发任务 {task_uuid} 不存在")

        try:
            prog = DistributionNodeProgress.objects.select_for_update().get(
                task=task, node__uuid=node_uuid,
            )
        except DistributionNodeProgress.DoesNotExist:
            raise ValueError(f"节点 {node_uuid} 不在任务 {task_uuid} 的分发列表中")

        # IDOR 校验：确认节点属于该任务
        if verified_node and str(prog.node.uuid) != str(verified_node.uuid):
            raise PermissionError("节点 UUID 与任务进度记录不匹配")

        previous_status = prog.status
        new_status = data.get("status")
        if (
            prog.status in FileSendServiceV2.TERMINAL_PROGRESS_STATUSES
            and new_status
            and new_status != prog.status
        ):
            raise ValueError(
                f"分发进度已处于终态 {prog.status}，不能转为 {new_status}"
            )
        if new_status and new_status in dict(DistributionNodeProgress.STATUS_CHOICES):
            prog.status = new_status
        if "downloaded_files" in data:
            prog.downloaded_files = data["downloaded_files"]
        if "error_message" in data:
            prog.error_message = data["error_message"]
        if "backup_manifest_hash" in data:
            prog.backup_manifest_hash = data["backup_manifest_hash"]
        prog.save()

        if (
            previous_status not in FileSendServiceV2.TERMINAL_PROGRESS_STATUSES
            and prog.status in FileSendServiceV2.TERMINAL_PROGRESS_STATUSES
        ):
            FileSendServiceV2._release_backpressure_on_commit(str(node_uuid))

        # task 已由本事务锁定，可直接检查，避免再次嵌套取锁。
        FileSendServiceV2._finalize_locked_task_if_complete(task)

        return prog

    @staticmethod
    @transaction.atomic
    def _check_task_completion(task_uuid: str) -> None:
        """检查任务下所有节点进度，更新任务最终状态。"""
        task = DistributionTaskV2.objects.select_for_update().get(uuid=task_uuid)
        FileSendServiceV2._finalize_locked_task_if_complete(task)

    @staticmethod
    def _finalize_locked_task_if_complete(task: DistributionTaskV2) -> bool:
        """在已锁定 task 的事务中收敛终态。"""
        if task.status in FileSendServiceV2.TERMINAL_TASK_STATUSES:
            return False

        progress_list = list(task.node_progress.all())
        total = len(progress_list)
        if total == 0:
            task.status = "failed"
            task.completed_at = timezone.now()
            task.dispatch_claim_token = ""
            task.dispatch_claimed_at = None
            task.save(update_fields=[
                "status",
                "completed_at",
                "dispatch_claim_token",
                "dispatch_claimed_at",
            ])
            return True

        success_count = sum(1 for p in progress_list if p.status == "success")
        failure_count = sum(
            1 for p in progress_list if p.status in ("failure", "rolled_back")
        )
        terminal_count = success_count + failure_count

        if terminal_count < total:
            return False

        if success_count == total:
            task.status = "completed"
        elif failure_count == total:
            task.status = "failed"
        else:
            task.status = "partial"
        task.completed_at = timezone.now()
        task.dispatch_claim_token = ""
        task.dispatch_claimed_at = None
        task.save(update_fields=[
            "status",
            "completed_at",
            "dispatch_claim_token",
            "dispatch_claimed_at",
        ])

        task_uuid = str(task.uuid)
        task_status = task.status

        # 文件分发完成插件事件：终态收敛提交后广播（载荷含节点/文件统计）。
        _complete_payload = {
            "task_uuid": task_uuid,
            "status": task_status,
            "total_nodes": total,
            "succeeded_nodes": success_count,
            "failed_nodes": failure_count,
        }
        transaction.on_commit(
            lambda: _publish_file_dist_event("file_distribution.complete", _complete_payload)
        )
        transaction.on_commit(
            lambda: _report_guard_terminal(task_uuid, task_status)
        )

        Log.info(
            f"[FileSendV2] 任务 {task_uuid} 已结束: "
            f"status={task.status}, 成功={success_count}, 失败={failure_count}"
        )
        return True
