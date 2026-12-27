"""集群动作提交与持久执行记录衔接。"""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.core.guard.contracts import GuardDenied, GuardRequired, Outcome
from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.commandExecution.services.execute_service import ExecuteService
from src.apps.workers.task_queue import TaskQueue


class ClusterActionIdempotencyConflict(ValueError):
    """同一用户的动作幂等键已绑定到另一份规范化请求。"""


@dataclass(frozen=True)
class ClusterActionRequestBinding:
    """集群动作的规范化请求绑定，用于幂等键与请求指纹计算。"""

    actor_id: int
    action_id: str
    group_id: int
    node_uuids: tuple[str, ...]
    shell: str
    base_path: str
    strategy_json: str

    @classmethod
    def from_request(
        cls,
        *,
        actor_id: int,
        action_id: str,
        group_id: int,
        node_uuids: list[str],
        params: dict,
    ) -> "ClusterActionRequestBinding":
        """从原始请求参数构造规范化绑定。

        Args:
            actor_id: 发起用户 ID。
            action_id: 动作标识。
            group_id: 目标集群 ID。
            node_uuids: 目标节点 UUID 列表。
            params: 命令参数（shell、base_path、strategy）。

        Returns:
            节点已排序、策略已归一的绑定实例。

        Raises:
            ValueError: 目标节点 UUID 非法。
        """
        from src.apps.group.commandExecution.services.execute_service import validate_strategy

        normalized_nodes: set[str] = set()
        for item in node_uuids:
            try:
                normalized_nodes.add(str(uuid.UUID(str(item))))
            except (TypeError, ValueError, AttributeError) as exc:
                raise ValueError("目标节点 UUID 非法") from exc

        strategy_raw = params.get("strategy")
        strategy: dict = {}
        if isinstance(strategy_raw, dict):
            strategy = strategy_raw
        elif isinstance(strategy_raw, str) and strategy_raw.strip():
            try:
                parsed = json.loads(strategy_raw)
            except (TypeError, ValueError):
                parsed = {}
            if isinstance(parsed, dict):
                strategy = parsed
        normalized_strategy = validate_strategy(strategy)
        return cls(
            actor_id=int(actor_id),
            action_id=str(action_id).strip(),
            group_id=int(group_id),
            node_uuids=tuple(sorted(normalized_nodes)),
            shell=str(params.get("shell") or ""),
            base_path=str(params.get("base_path") or ""),
            strategy_json=json.dumps(
                normalized_strategy,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ),
        )

    def fingerprint(self) -> str:
        """计算规范化请求内容的 SHA-256 指纹。"""
        canonical = json.dumps(
            {
                "actor_id": self.actor_id,
                "action_id": self.action_id,
                "group_id": self.group_id,
                "node_uuids": self.node_uuids,
                "shell": self.shell,
                "base_path": self.base_path,
                "strategy": self.strategy_json,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ClusterActionSubmission:
    """集群动作提交结果：任务记录、动作标识与提交状态。"""

    task: ClusterExecute
    action_id: str
    idempotency_key: str
    status: str = "queued"


@dataclass(frozen=True)
class ClusterActionWorkerPayload:
    """集群动作执行队列任务（cluster_action.execute）的负载契约。"""

    action_id: str
    task_uuid: str

    @classmethod
    def parse(cls, payload: dict) -> "ClusterActionWorkerPayload":
        """严格解析 worker 负载。

        Args:
            payload: 队列消息原始负载。

        Returns:
            类型化负载实例。

        Raises:
            ValueError: 负载非对象、含未知字段或关键字段非法。
        """
        if not isinstance(payload, dict):
            raise ValueError("cluster_action.execute payload 必须是对象")
        unknown_fields = set(payload) - {"action_id", "task_uuid"}
        if unknown_fields:
            raise ValueError(
                "cluster_action.execute payload 包含未知字段: "
                + ", ".join(sorted(unknown_fields))
            )
        action_id = payload.get("action_id")
        if not isinstance(action_id, str) or not action_id.strip():
            raise ValueError("cluster_action.execute payload 缺少 action_id")
        raw_task_uuid = payload.get("task_uuid")
        try:
            task_uuid = str(uuid.UUID(str(raw_task_uuid)))
        except (TypeError, ValueError) as error:
            raise ValueError("cluster_action.execute task_uuid 非法") from error
        return cls(action_id=action_id.strip(), task_uuid=task_uuid)


class ClusterActionExecutionService:
    """把已验证的集群动作转换为可追踪的命令执行记录。"""

    @staticmethod
    def submit(
        *,
        action_id: str,
        group_id: int,
        node_uuids: list[str],
        params: dict,
        user,
        idempotency_key: str,
        guard_receipt: str = "",
        guard_async: bool = False,
    ) -> ClusterActionSubmission:
        """提交集群动作：幂等创建任务、经 Guard 门控后入队执行。

        Args:
            action_id: 动作标识，当前仅支持 ``shell.run``。
            group_id: 目标集群 ID。
            node_uuids: 目标节点 UUID 列表。
            params: 命令参数。
            user: 发起用户。
            idempotency_key: 幂等键；同一键复用同一任务记录。
            guard_receipt: 上层核销前获得的 Guard 回执令牌。
            guard_async: 是否走异步 Guard 提交（确认/审批挂起）。

        Returns:
            动作提交结果；等待 Guard 确认/审批时状态为 ``awaiting_guard``。

        Raises:
            ValueError: 幂等键为空、动作不支持持久执行或参数非法。
            GuardRequired: 交互式预检要求确认，调用方应返回 428。
            ClusterActionIdempotencyConflict: 幂等键已绑定到不同请求。
        """
        normalized_key = str(idempotency_key or "").strip()
        if not normalized_key:
            raise ValueError("动作提交幂等键不能为空")
        binding = ClusterActionRequestBinding.from_request(
            actor_id=user.id,
            action_id=action_id,
            group_id=group_id,
            node_uuids=node_uuids,
            params=params,
        )
        request_fingerprint = binding.fingerprint()

        execution_uuid = uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"tenon:cluster-action:{user.id}:{normalized_key}",
        )
        existing = ClusterActionExecutionService._load_existing(execution_uuid)
        if existing is not None:
            ClusterActionExecutionService._assert_matching_request(
                existing,
                request_fingerprint,
            )
            return ClusterActionSubmission(
                task=existing,
                action_id=action_id,
                idempotency_key=normalized_key,
                status=ClusterActionExecutionService._status_for_task(existing),
            )

        if action_id != "shell.run":
            raise ValueError(f"动作暂不支持持久执行: {action_id}")

        # 交互式预检必须发生在任务事务之外：确认挑战（GuardConfirmation）
        # 需要在上层返回 428 后仍然存在，不能被任务事务回滚掉。
        guard_receipt_token = str(guard_receipt or "").strip()
        if not guard_receipt_token and not guard_async:
            preflight = ExecuteService.preflight_command(
                user=user,
                payload=ExecuteService.build_command_guard_payload(
                    shell=binding.shell,
                    group_id=group_id,
                    node_uuids=list(binding.node_uuids),
                    source="cluster_action",
                ),
                source="cluster_action",
            )
            if preflight.outcome is Outcome.CONFIRM:
                raise GuardRequired(preflight)
            if preflight.outcome is Outcome.APPROVAL:
                guard_async = True
            elif preflight.receipt is not None:
                guard_receipt_token = preflight.receipt.token
            else:
                raise GuardDenied("Guard 未返回放行回执")

        try:
            with transaction.atomic():
                task = ExecuteService.create_command_task_for_user(
                    user=user,
                    group_id=group_id,
                    shell=binding.shell,
                    base_path=binding.base_path,
                    strategy=json.loads(binding.strategy_json),
                    source="cluster_action",
                    requested_node_uuids=list(binding.node_uuids),
                    task_uuid=execution_uuid,
                    action_request_fingerprint=request_fingerprint,
                    enqueue_task=False,
                    guard_receipt=guard_receipt_token,
                    guard_async=guard_async,
                )
        except IntegrityError:
            # 并发请求可能同时观察到“尚无记录”。唯一主键只允许一方创建；
            # 败方必须重新校验赢家绑定的请求，不能把任意 IntegrityError 当作复用。
            task = ClusterActionExecutionService._load_existing(execution_uuid)
            if task is None:
                raise
            ClusterActionExecutionService._assert_matching_request(
                task,
                request_fingerprint,
            )
            return ClusterActionSubmission(
                task=task,
                action_id=action_id,
                idempotency_key=normalized_key,
                status=ClusterActionExecutionService._status_for_task(task),
            )
        task_status = ClusterActionExecutionService._status_for_task(task)
        if task_status == "queued":
            task_uuid = str(task.uuid)
            transaction.on_commit(
                lambda: ClusterActionExecutionService._enqueue_action(
                    action_id=action_id,
                    task_uuid=task_uuid,
                )
            )
        return ClusterActionSubmission(
            task=task,
            action_id=action_id,
            idempotency_key=normalized_key,
            status=task_status,
        )

    @staticmethod
    def _status_for_task(task: ClusterExecute) -> str:
        """按任务阶段返回动作提交状态。"""
        return "awaiting_guard" if task.phase == "paused" else "queued"

    @staticmethod
    def _load_existing(execution_uuid: uuid.UUID) -> ClusterExecute | None:
        """按执行 UUID 加载既有任务记录，不存在返回 None。"""
        return ClusterExecute.objects.filter(uuid=execution_uuid).first()

    @staticmethod
    def _assert_matching_request(
        task: ClusterExecute,
        request_fingerprint: str,
    ) -> None:
        """校验既有任务绑定的请求指纹与当前请求一致。

        Raises:
            ClusterActionIdempotencyConflict: 指纹缺失或不一致。
        """
        stored_fingerprint = str(task.action_request_fingerprint or "")
        if not stored_fingerprint or not hmac.compare_digest(
            stored_fingerprint,
            request_fingerprint,
        ):
            raise ClusterActionIdempotencyConflict(
                "动作幂等键已绑定到不同请求"
            )

    @staticmethod
    def _enqueue_action(*, action_id: str, task_uuid: str) -> str:
        """将动作执行任务投递到 cluster_actions 队列；排队失败时把任务收敛为 failed。"""
        try:
            return TaskQueue.enqueue(
                queue="cluster_actions",
                task_type="cluster_action.execute",
                payload={
                    "action_id": action_id,
                    "task_uuid": task_uuid,
                },
                idempotency_key=f"cluster-action:{task_uuid}",
            )
        except Exception:
            ClusterExecute.objects.filter(
                uuid=task_uuid,
                phase__in=("pending", "canary", "running"),
            ).update(
                phase="failed",
                completed_at=timezone.now(),
                abort_reason="集群动作排队失败",
            )
            raise

    @staticmethod
    def run_worker(payload: ClusterActionWorkerPayload) -> dict[str, object]:
        """执行集群动作 worker 任务。

        Args:
            payload: 已解析的 worker 负载。

        Returns:
            执行结果字典；任务已不处于 pending 阶段时返回 skipped。
        """
        if payload.action_id != "shell.run":
            return {
                "success": False,
                "message": f"未找到动作: {payload.action_id}",
            }

        with transaction.atomic():
            task = (
                ClusterExecute.objects.select_for_update()
                .select_related("group", "user")
                .filter(uuid=payload.task_uuid)
                .first()
            )
            if task is None:
                return {
                    "success": False,
                    "message": f"执行记录不存在: {payload.task_uuid}",
                }
            if task.phase != "pending":
                return {
                    "success": True,
                    "skipped": True,
                    "task_uuid": str(task.uuid),
                    "phase": task.phase,
                }
            task.phase = "running"
            task.started_at = timezone.now()
            task.save(update_fields=["phase", "started_at"])

        from src.apps.group.commandExecution.utils.group_command_util import (
            executeGroupCommand_sync,
        )

        try:
            executeGroupCommand_sync(task)
        except Exception:
            ClusterExecute.objects.filter(
                uuid=task.uuid,
                phase__in=("pending", "canary", "running", "paused"),
            ).update(
                phase="failed",
                completed_at=timezone.now(),
                abort_reason="集群动作执行失败",
            )
            raise

        task.refresh_from_db(fields=["phase"])
        return {
            "success": True,
            "skipped": False,
            "task_uuid": str(task.uuid),
            "phase": task.phase,
        }
