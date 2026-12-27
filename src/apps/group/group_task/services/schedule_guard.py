"""集群定时任务计划下发的 Guard 接入。

普通（非 DAG）集群任务由 Node 自定时执行，Panel 无法在每次触发时拦截。
因此把**计划下发**作为受控操作：创建、更新、启用任务时提交
``cluster.group_task.schedule``，负责人确认（个人预设）或团队审批
（团队预设）后才推送快照；负责人失效时暂停任务并通知管理员接管。
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from django.core.cache import cache
from django.db.models import F, Q

from src.apps.core.guard.canonical import payload_hash
from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardDenied,
    GuardIntent,
    Outcome,
    ScopeRef,
)
from src.apps.core.guard.services.identity import first_super_admin_id, users_with_permission
from src.apps.core.guard.services.entry import GuardEntry
from src.util.cache_keys import CACHE_PREFIX_GROUP_TASK_OWNER_SWEEP, CACHE_TTL_GROUP_TASK_OWNER_SWEEP
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.group.group_task.models import GroupTask

SCHEDULE_KIND_ID = "cluster.group_task.schedule"
AUTOMATION_REF_PREFIX = "group_task:"
OWNER_INVALID_REASON = "owner_invalid"
SCHEDULE_NOT_APPROVED_REASON = "schedule_not_approved"
SCHEDULE_PUSH_FAILED_REASON = "schedule_push_failed"
GUARD_UNAVAILABLE_REASON = "guard_unavailable"
_OWNER_SWEEP_CURSOR_KEY = f"{CACHE_PREFIX_GROUP_TASK_OWNER_SWEEP}cursor"
_TERMINAL_REJECTED = frozenset(
    {"rejected", "cancelled", "expired", "invalidated", "errored"}
)
_TASK_LINK = "/node_manager/cluster/workspace/tasks"


class SchedulePushError(Exception):
    """计划下发失败（可诊断错误码）。"""

    def __init__(self, code: str) -> None:
        """初始化计划下发错误。"""
        self.code = str(code)
        super().__init__(self.code)


def _cycle_snapshot(task: "GroupTask") -> tuple[float | None, tuple[int, ...]]:
    """返回节点侧执行时间值与每周执行日。"""
    if task.exec_type == "cycle":
        cycle = task.group_task_cycles.order_by("-id").first()
        if cycle is None:
            return None, ()
        seconds = cycle.time.hour * 3600 + cycle.time.minute * 60
        week = tuple(
            index
            for index, enabled in enumerate(
                (
                    cycle.monday,
                    cycle.tuesday,
                    cycle.wednesday,
                    cycle.thursday,
                    cycle.friday,
                    cycle.saturday,
                    cycle.sunday,
                ),
                start=1,
            )
            if enabled
        )
        return float(seconds), week
    if task.exec_type == "interval":
        return (float(task.interval) if task.interval is not None else None), ()
    if task.exec_type == "date-time" and task.that_time is not None:
        return float(task.that_time.timestamp()), ()
    return None, ()


def schedule_snapshot(task: "GroupTask") -> dict[str, object]:
    """构造与节点下发内容一致的不可变快照字段。"""
    time_value, week = _cycle_snapshot(task)
    return {
        "task_uuid": str(task.uuid),
        "group_id": int(task.node_group_id),
        "name": task.name,
        "exec_type": task.exec_type,
        "command": task.command,
        "exec_path": task.exec_path or "",
        "interval": task.interval,
        "time": time_value,
        "exec_count": task.exec_count,
        "week": list(week),
        "skip_if_running": bool(task.skip_if_running),
        "enable": bool(task.enable),
        "schedule_version": int(task.schedule_version or 1),
        "owner_user_id": task.owner_id,
    }


def schedule_snapshot_hash(task: "GroupTask") -> str:
    """计算快照指纹（用于失效检查与执行前复核）。"""
    return payload_hash(schedule_snapshot(task))


def build_schedule_payload(
    task: "GroupTask",
    *,
    requested_by_user_id: int | None,
) -> dict[str, object]:
    """构造提交给 Guard 的完整 payload。"""
    payload = schedule_snapshot(task)
    payload["snapshot_hash"] = payload_hash(payload)
    payload["requested_by_user_id"] = requested_by_user_id
    return payload


def node_task_data(payload: Mapping[str, object]) -> dict[str, object]:
    """把快照还原为节点 ``task:add`` 载荷。"""
    week = payload.get("week")
    return {
        "name": str(payload.get("name") or ""),
        "uuid": str(payload.get("task_uuid") or ""),
        "type": str(payload.get("exec_type") or ""),
        "exec_path": str(payload.get("exec_path") or ""),
        "time": payload.get("time"),
        "exec_count": payload.get("exec_count"),
        "shell": str(payload.get("command") or ""),
        "week": list(week) if isinstance(week, (list, tuple)) else [],
    }


def _load_task(task_uuid: str) -> "GroupTask | None":
    """根据 UUID 加载集群任务。"""
    from src.apps.group.group_task.models import GroupTask

    return (
        GroupTask.objects.select_related("owner", "node_group")
        .filter(uuid=task_uuid)
        .first()
    )


def ensure_owner(task: "GroupTask") -> int | None:
    """确保任务有负责人；缺失时按存量迁移口径回落到首位超级管理员。"""
    if task.owner_id is not None:
        return int(task.owner_id)
    owner_id = first_super_admin_id()
    if owner_id is None:
        return None
    from src.apps.group.group_task.models import GroupTask

    updated = GroupTask.objects.filter(uuid=task.uuid, owner__isnull=True).update(
        owner_id=owner_id
    )
    if updated:
        task.owner_id = owner_id
    return owner_id


def owner_is_valid(task: "GroupTask") -> bool:
    """负责人存在、未禁用且仍拥有该集群的任务管理权限。"""
    owner = task.owner
    if owner is None or owner.disable:
        return False
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )

    return GroupAccessRepository.can_access_group(
        owner,
        task.node_group,
        permission_code="cluster.group.read",
    )


def _fallback_push_user(task: "GroupTask"):
    """选择一个仍可下发计划的账号（负责人 → 集群负责人 → 首位超管）。"""
    from src.apps.user_manager.models import User

    candidates = [task.owner_id, task.node_group.leader_id]
    owner_id = first_super_admin_id()
    if owner_id is not None:
        candidates.append(owner_id)
    for user_id in candidates:
        if not user_id:
            continue
        user = User.objects.filter(id=user_id, disable=False).first()
        if user is not None:
            return user
    return None


def _notify_owner_invalid(task: "GroupTask", reason: str) -> None:
    """通知任务管理员接管被暂停的计划。"""
    recipients = tuple(sorted(users_with_permission("cluster.task.manage")))
    if not recipients:
        return
    from src.apps.core.contracts.notifications import NotificationRequest
    from src.apps.message.services.notification_service import NotificationService

    try:
        NotificationService.send_notification_request(
            NotificationRequest(
                recipient_user_ids=recipients,
                category="cluster.task",
                level="warning",
                source="group_task",
                template_key="cluster.task.owner_suspended",
                link_url=_TASK_LINK,
                link_label="查看任务列表",
                variables={
                    "task_name": task.name,
                    "group_name": task.node_group.name if task.node_group else "",
                    "reason": reason,
                },
            )
        )
    except Exception as exc:  # noqa: BLE001 - 通知失败不得阻断安全暂停
        Log.warning(f"集群任务负责人失效通知发送失败 {task.uuid}: {exc}")


def suspend_task(task: "GroupTask", reason: str) -> bool:
    """把任务置为暂停（禁用并记录原因），只允许基于读取时版本生效。"""
    from src.apps.group.group_task.models import GroupTask

    updated = (
        GroupTask.objects.filter(
            uuid=task.uuid,
            schedule_version=task.schedule_version,
        )
        .exclude(enable=False, suspend_reason=reason)
        .update(
            enable=False,
            suspend_reason=reason,
            schedule_version=F("schedule_version") + 1,
        )
    )
    if not updated:
        return False
    task.enable = False
    task.suspend_reason = reason
    task.schedule_version = int(task.schedule_version or 1) + 1
    remove_schedule_best_effort(task_uuid=str(task.uuid), group_id=int(task.node_group_id))
    _notify_owner_invalid(task, reason)
    return True


def remove_schedule_best_effort(*, task_uuid: str, group_id: int) -> None:
    """尽力从节点移除旧计划；失败只记日志。"""
    from src.apps.group.manager.models import Node_Group
    from src.apps.group.group_task.utils.group_task_util import group_task_change

    if not task_uuid or not group_id:
        return
    group = Node_Group.objects.filter(id=group_id).first()
    if group is None:
        return
    from src.apps.group.group_task.models import GroupTask

    task = (
        GroupTask.objects.select_related("owner", "node_group")
        .filter(uuid=task_uuid)
        .first()
    )
    user = _fallback_push_user(task) if task is not None else None
    if user is None:
        Log.warning(f"集群任务 {task_uuid} 缺少可用下发账号，跳过计划移除")
        return
    try:
        group_task_change(
            group,
            {"action": "remove", "data": task_uuid},
            user=user,
        )
    except Exception as exc:  # noqa: BLE001 - 清理是尽力而为
        Log.warning(f"集群任务 {task_uuid} 计划移除失败: {exc}")


def push_schedule_payload(payload: Mapping[str, object]) -> int:
    """执行前复核快照并推送到节点；返回目标节点数量。"""
    task_uuid = str(payload.get("task_uuid") or "")
    group_id = payload.get("group_id")
    task = _load_task(task_uuid)
    if task is None:
        raise SchedulePushError("task_not_found")
    if not task.enable:
        raise SchedulePushError("task_disabled")
    if int(group_id or 0) != int(task.node_group_id):
        raise SchedulePushError("task_group_changed")
    if payload.get("snapshot_hash") != schedule_snapshot_hash(task):
        raise SchedulePushError("task_changed")
    if not owner_is_valid(task):
        raise SchedulePushError("owner_invalid")

    from src.apps.group.manager.models import Node_Group
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    from src.apps.group.group_task.utils.group_task_util import group_task_change
    from src.apps.user_manager.models import User

    requester_id = payload.get("requested_by_user_id")
    requester = (
        User.objects.filter(id=int(requester_id), disable=False).first()
        if requester_id
        else None
    )
    if requester is None:
        raise SchedulePushError("requester_invalid")
    group = Node_Group.objects.filter(id=int(task.node_group_id)).first()
    if group is None:
        raise SchedulePushError("group_not_found")
    if not GroupAccessRepository.can_access_group(
        requester,
        group,
        permission_code="cluster.group.read",
    ):
        raise SchedulePushError("group_access_denied")
    try:
        group_task_change(
            group,
            {"action": "add", "data": node_task_data(payload)},
            user=requester,
        )
    except PermissionError as exc:
        raise SchedulePushError("node_permission_denied") from exc
    except Exception as exc:  # noqa: BLE001 - 下发失败需转成可诊断错误
        raise SchedulePushError("push_failed") from exc
    return 1


def schedule_payload_invalidation(payload: Mapping[str, object]):
    """判断快照是否仍然对应当前任务状态。"""
    from src.apps.core.guard.contracts import InvalidationVerdict

    task = _load_task(str(payload.get("task_uuid") or ""))
    if task is None:
        return InvalidationVerdict(valid=False, reason="task_not_found")
    if not task.enable:
        return InvalidationVerdict(valid=False, reason="task_disabled")
    if int(payload.get("group_id") or 0) != int(task.node_group_id):
        return InvalidationVerdict(valid=False, reason="task_group_changed")
    if payload.get("snapshot_hash") != schedule_snapshot_hash(task):
        return InvalidationVerdict(valid=False, reason="task_changed")
    if not owner_is_valid(task):
        return InvalidationVerdict(valid=False, reason=OWNER_INVALID_REASON)
    return InvalidationVerdict(valid=True)


def handle_schedule_terminal(status: str, payload: Mapping[str, object]) -> None:
    """确认终态为拒绝/取消/过期/失败时暂停任务并清理旧计划。"""
    if status == "failed":
        remove_schedule_best_effort(
            task_uuid=str(payload.get("task_uuid") or ""),
            group_id=int(payload.get("group_id") or 0),
        )
        reason = SCHEDULE_PUSH_FAILED_REASON
    elif status in _TERMINAL_REJECTED:
        reason = SCHEDULE_NOT_APPROVED_REASON
    else:
        return
    task = _load_task(str(payload.get("task_uuid") or ""))
    if task is None:
        return
    if payload.get("snapshot_hash") != schedule_snapshot_hash(task):
        return
    suspend_task(task, reason)


def submit_schedule_change(
    task: "GroupTask",
    *,
    requested_by_user_id: int | None,
) -> dict[str, object]:
    """提交计划下发；放行时立即推送，否则返回 Guard 状态。"""
    if not task.enable:
        return {"status": "skipped", "reason": "task_disabled"}

    owner_id = ensure_owner(task)
    if owner_id is None:
        suspend_task(task, OWNER_INVALID_REASON)
        return {"status": "blocked", "reason": "owner_missing"}
    if not owner_is_valid(task):
        suspend_task(task, OWNER_INVALID_REASON)
        return {"status": "blocked", "reason": OWNER_INVALID_REASON}

    payload = build_schedule_payload(
        task,
        requested_by_user_id=requested_by_user_id,
    )
    actor = GuardActor(
        kind=ActorKind.AUTOMATION,
        user_id=None,
        automation_ref=f"{AUTOMATION_REF_PREFIX}{task.uuid}",
        owner_user_id=int(owner_id),
    )
    try:
        result = GuardEntry().submit(
            GuardIntent(
                kind_id=SCHEDULE_KIND_ID,
                payload=payload,
                scope=ScopeRef(kind="group", id=str(task.node_group_id)),
            ),
            actor,
            idempotency_key=(
                f"group-task-schedule:{task.uuid}:{int(task.schedule_version or 1)}"
            ),
        )
    except GuardDenied as exc:
        Log.warning(f"集群任务 {task.uuid} 计划下发被拒绝: {exc}")
        suspend_task(task, GUARD_UNAVAILABLE_REASON)
        return {"status": "blocked", "reason": "guard_denied"}
    except Exception as exc:  # noqa: BLE001 - Guard 不可用时安全暂停
        Log.error(f"集群任务 {task.uuid} 提交 Guard 失败: {type(exc).__name__}: {exc}")
        suspend_task(task, GUARD_UNAVAILABLE_REASON)
        return {"status": "blocked", "reason": "guard_unavailable"}

    if result.outcome is Outcome.PASS:
        try:
            push_schedule_payload(payload)
        except SchedulePushError as error:
            Log.warning(f"集群任务 {task.uuid} 计划下发失败: {error.code}")
            suspend_task(task, SCHEDULE_PUSH_FAILED_REASON)
            return {"status": "blocked", "reason": error.code}
        return {"status": "pushed", "outcome": Outcome.PASS.value}
    return {
        "status": "pending",
        "outcome": result.outcome.value,
        "guard_id": result.guard_id,
        "guard_status": result.status,
    }


def pending_schedule_guards(task_uuids: list[str]) -> dict[str, dict[str, str]]:
    """查询本页任务仍在等待确认/审批的 Guard 记录。"""
    if not task_uuids:
        return {}
    from src.apps.core.guard.models import GuardConfirmation, GuardRequest

    refs = [f"{AUTOMATION_REF_PREFIX}{uuid}" for uuid in task_uuids]
    result: dict[str, dict[str, str]] = {}
    for row in GuardConfirmation.objects.filter(
        automation_ref__in=refs,
        status__in=("challenged", "confirmed", "cooling"),
    ).order_by("created_at"):
        task_uuid = str(row.automation_ref).removeprefix(AUTOMATION_REF_PREFIX)
        result[task_uuid] = {
            "guard_id": str(row.id),
            "subsystem": "confirm",
            "status": row.status,
        }
    for row in GuardRequest.objects.filter(
        requester_automation_ref__in=refs,
        status__in=("assessing", "pending", "changes_requested", "approved", "dispatched"),
    ).order_by("created_at"):
        task_uuid = str(row.requester_automation_ref).removeprefix(
            AUTOMATION_REF_PREFIX
        )
        result.setdefault(
            task_uuid,
            {
                "guard_id": str(row.id),
                "subsystem": "approval",
                "status": row.status,
            },
        )
    return result


def sweep_task_owner_validity(
    limit: int = 200,
    *,
    cursor: str | None = None,
) -> dict[str, int]:
    """按游标巡检负责人失效并暂停任务，恢复后清除暂停原因。"""
    from src.apps.group.group_task.models import GroupTask

    page_size = max(1, int(limit))
    if cursor is None:
        cursor = str(cache.get(_OWNER_SWEEP_CURSOR_KEY) or "")
    queryset = GroupTask.objects.select_related("owner", "node_group").filter(
        Q(enable=True) | Q(suspend_reason=OWNER_INVALID_REASON)
    )
    if cursor:
        queryset = queryset.filter(uuid__gt=cursor)
    tasks = list(queryset.order_by("uuid")[:page_size])
    if len(tasks) < page_size:
        cache.delete(_OWNER_SWEEP_CURSOR_KEY)
    elif tasks:
        cache.set(
            _OWNER_SWEEP_CURSOR_KEY,
            str(tasks[-1].uuid),
            CACHE_TTL_GROUP_TASK_OWNER_SWEEP,
        )
    stats = {"suspended": 0, "restored": 0}
    for task in tasks:
        valid = owner_is_valid(task)
        if task.enable and not valid:
            if suspend_task(task, OWNER_INVALID_REASON):
                stats["suspended"] += 1
            continue
        if not task.enable and task.suspend_reason == OWNER_INVALID_REASON and valid:
            updated = GroupTask.objects.filter(
                uuid=task.uuid,
                schedule_version=task.schedule_version,
                suspend_reason=OWNER_INVALID_REASON,
            ).update(suspend_reason="", schedule_version=F("schedule_version") + 1)
            if updated:
                stats["restored"] += 1
    return stats


__all__ = [
    "AUTOMATION_REF_PREFIX",
    "GUARD_UNAVAILABLE_REASON",
    "OWNER_INVALID_REASON",
    "SCHEDULE_KIND_ID",
    "SCHEDULE_NOT_APPROVED_REASON",
    "SCHEDULE_PUSH_FAILED_REASON",
    "SchedulePushError",
    "build_schedule_payload",
    "ensure_owner",
    "handle_schedule_terminal",
    "node_task_data",
    "owner_is_valid",
    "pending_schedule_guards",
    "push_schedule_payload",
    "remove_schedule_best_effort",
    "schedule_payload_invalidation",
    "schedule_snapshot",
    "schedule_snapshot_hash",
    "submit_schedule_change",
    "suspend_task",
    "sweep_task_owner_validity",
]
