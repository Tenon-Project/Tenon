"""内置任务处理器注册。

在 ``apps.py`` 的 ``ready()`` 中导入此模块即可注册内置处理器。
"""
import os
import time

from src.apps.workers.task_queue import task_handler
from src.util.logger import Log
from src.util.shell_safety import shell_fingerprint

import src.apps.node_manager.workers.rpc_tasks  # noqa: F401 - 注册网关流式 RPC 任务处理器
import src.apps.node_manager.workers.s3_cleanup  # noqa: F401 - 注册节点删除异步 S3 清理任务
import src.apps.node_manager.workers.terminal_archive  # noqa: F401 - 注册终端录像归档任务


@task_handler("plugin.frontend.build")
def handle_plugin_frontend_build(payload: dict) -> dict[str, object]:
    """在独立 Worker 进程中隔离构建外置插件前端产物并回写构建状态。"""
    if not isinstance(payload, dict):
        raise ValueError("插件前端构建任务载荷必须是对象")
    from src.apps.plugin.services.frontend_build_tasks import execute_plugin_frontend_build_task

    return execute_plugin_frontend_build_task(payload)


@task_handler("auth.session_revocation.dispatch")
def handle_auth_session_revocation_dispatch(payload: dict) -> dict[str, object]:
    """派发排队的角色/用户会话撤销事件。

    Args:
        payload: 仅包含 ``event_id`` 键的载荷字典。

    Returns:
        ``dispatch_user_session_revocation`` 返回的派发结果字典。

    Raises:
        ValueError: ``payload`` 不是仅含 ``event_id`` 的字典时抛出。
    """
    if not isinstance(payload, dict) or set(payload) != {"event_id"}:
        raise ValueError("用户会话撤销任务载荷无效")
    from src.apps.auth.services.session_revocation_events import (
        dispatch_user_session_revocation,
    )

    return dispatch_user_session_revocation(str(payload["event_id"]))


@task_handler("runtime.reconcile")
def handle_runtime_reconcile(payload: dict) -> dict[str, object]:
    """确认过期 Runtime 已不存在后再释放租约容量。

    Args:
        payload: 空字典载荷。

    Returns:
        ``RuntimeReconcileService.run`` 返回的对账结果字典。

    Raises:
        ValueError: ``payload`` 不是空字典时抛出。
    """
    if not isinstance(payload, dict) or payload:
        raise ValueError("Runtime reconcile payload must be empty")
    from src.apps.core.runtime_control.reconcile import (
        RuntimeReconcileService,
    )

    return RuntimeReconcileService.default().run(limit=100).to_dict()


@task_handler("telemetry:ingest_per_process_gpu")
def handle_per_process_gpu_ingest(payload: dict) -> dict[str, object]:
    """将 Panel 校验后的按进程加速器采样写入 TDengine。

    ``panel:per_proc_gpu_batch`` 仅做结构校验与入队，实际时序写入在此完成。
    缺少 ``process_start_time_ns`` 的样本会被下游跳过，避免 PID 复用造成错误归属。

    Args:
        payload: 包含 ``node_uuid`` 与非空 ``samples`` 列表的载荷字典。

    Returns:
        包含 ``written`` 数量、``total`` 总数与 ``node_uuid`` 的字典。

    Raises:
        ValueError: ``payload`` 类型非法、含未知字段或缺少必需字段时抛出。
    """
    from src.apps.tdengine.query import TDengineQuery

    if not isinstance(payload, dict):
        raise ValueError("按进程加速器样本载荷必须是对象")
    unknown = set(payload) - {"node_uuid", "samples"}
    if unknown:
        raise ValueError(f"按进程加速器样本载荷包含未知字段: {', '.join(sorted(unknown))}")
    node_uuid = str(payload.get("node_uuid") or "").strip()
    if not node_uuid:
        raise ValueError("按进程加速器样本缺少 node_uuid")
    samples = payload.get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValueError("按进程加速器样本 samples 必须是非空数组")

    written = TDengineQuery.insert_accelerator_process_batch(node_uuid, samples)
    return {"written": int(written), "total": len(samples), "node_uuid": node_uuid}


@task_handler("telemetry:latest_cache")
def handle_telemetry_cache(payload: dict):
    """更新 Redis 中的最新节点遥测缓存。

    Args:
        payload: 包含 ``node_uuid`` 与遥测 ``data`` 的字典。

    Returns:
        指示缓存是否写入成功的字典。
    """
    from django.core.cache import cache
    from src.util.cache_keys import CACHE_KEY_NODE_USAGE
    node_uuid = payload.get("node_uuid")
    data = payload.get("data")
    if node_uuid and data:
        cache.set(f"{CACHE_KEY_NODE_USAGE}_{node_uuid}", data, timeout=300)
        return {"cached": True}
    return {"cached": False}


@task_handler("command.execute")
def handle_command_execute(payload: dict):
    """执行已创建的集群命令任务（含两层原子认领守卫，防重复派发）。

    ``phase != "pending"`` 一律跳过（``canary``/``running`` 已有执行单元在
    下发命令；陈旧任务由 ``command_execution.recover_stale`` 收敛；``paused``
    等待审批事件收敛；终态补投为幂等空操作）。

    ``phase == "pending"`` 时需经两层原子更新抢占后才派发：
    1. ``started_at`` 为空时条件更新写入当前时间。
    2. ``started_at`` 超过 ``PENDING_STALE_MINUTES`` 仍未推进时视为原派发器
       启动崩溃，允许再次原子重认领。

    两层均未命中表示原执行单元存活，跳过二次派发。

    Args:
        payload: 包含 ``task_uuid`` 的载荷字典。

    Returns:
        描述派发结果或跳过原因的字典。
    """
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.group.commandExecution.models import ClusterExecute
    from src.apps.group.commandExecution.services.recovery import PENDING_STALE_MINUTES
    from src.apps.group.commandExecution.utils.group_command_util import executeGroupCommand_sync

    task_uuid = payload.get("task_uuid")
    if not task_uuid:
        return {"success": False, "message": "缺少 task_uuid"}
    task = ClusterExecute.objects.select_related("group", "user").filter(uuid=task_uuid).first()
    if not task:
        return {"success": False, "message": f"任务不存在: {task_uuid}"}
    if task.phase != "pending":
        return {
            "success": True,
            "skipped": True,
            "task_uuid": str(task.uuid),
            "phase": task.phase,
            "reason": "not_pending",
        }

    claimed = int(
        ClusterExecute.objects.filter(
            uuid=task.uuid, phase="pending", started_at__isnull=True,
        ).update(started_at=timezone.now())
    )
    if not claimed:
        stale_started = timezone.now() - timedelta(minutes=max(1, int(PENDING_STALE_MINUTES)))
        reclaimed = int(
            ClusterExecute.objects.filter(
                uuid=task.uuid, phase="pending", started_at__lte=stale_started,
            ).update(started_at=timezone.now())
        )
        if not reclaimed:
            # 启动认领已存在且未超龄：原执行单元存活，跳过二次派发。
            return {
                "success": True,
                "skipped": True,
                "task_uuid": str(task.uuid),
                "phase": task.phase,
                "reason": "dispatch_in_progress",
            }
    executeGroupCommand_sync(task)
    return {"success": True, "task_uuid": str(task.uuid)}


@task_handler("cluster_action.execute")
def handle_cluster_action_execute(payload: dict):
    """推进已持久化的集群动作执行记录。

    Args:
        payload: 原始集群动作 Worker 载荷字典。

    Returns:
        ``ClusterActionExecutionService.run_worker`` 的返回值。
    """
    from src.apps.group.commandExecution.services.action_execution_service import (
        ClusterActionExecutionService,
        ClusterActionWorkerPayload,
    )

    worker_payload = ClusterActionWorkerPayload.parse(payload)
    return ClusterActionExecutionService.run_worker(worker_payload)


@task_handler("playbook.run")
def handle_playbook_run(payload: dict):
    """在 Worker 进程中推进已持久化的 Playbook 运行。

    Args:
        payload: Playbook Worker 任务载荷。

    Returns:
        ``execute_playbook_worker`` 的返回值。
    """
    from src.apps.group.playbook.tasks import execute_playbook_worker

    return execute_playbook_worker(payload)


@task_handler("node.install")
def handle_node_install(payload: dict):
    """执行节点远程安装任务。

    Args:
        payload: 节点安装器 Worker 任务载荷。

    Returns:
        ``NodeInstallerService.run_worker_task`` 的返回值。
    """
    from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService

    return NodeInstallerService.run_worker_task(payload)


@task_handler("node.repair.execute")
def handle_node_repair_execute(payload: dict):
    """执行已审批并持久化的节点 SSH 修复命令。

    Args:
        payload: 节点修复 Worker 任务载荷。

    Returns:
        ``run_repair_worker`` 的返回值。
    """
    from src.apps.node_manager.services.node_installer.plugin_service import run_repair_worker

    return run_repair_worker(payload)


@task_handler("node.vulnerability_scan")
def handle_node_vulnerability_scan(payload: dict) -> dict[str, object]:
    """在 Worker 中查询已配置的漏洞评估提供方。

    Args:
        payload: 漏洞扫描 Worker 任务载荷。

    Returns:
        ``VulnerabilityAssessmentService.run_worker_task`` 返回的结果字典。
    """
    from src.apps.node_manager.services.vulnerability_assessment import VulnerabilityAssessmentService

    return VulnerabilityAssessmentService.run_worker_task(payload)


@task_handler("plugin.devtools.run")
def handle_plugin_devtools_run(payload: dict):
    """执行插件开发者工具任务。

    Args:
        payload: 开发者工具任务 Worker 载荷。

    Returns:
        ``run_devtools_job_worker`` 的返回值。
    """
    from src.apps.plugin.services.devtools_service import run_devtools_job_worker

    return run_devtools_job_worker(payload)


@task_handler("plugin.node_bundle.sync")
def handle_plugin_node_bundle_sync(payload: dict[str, object]) -> dict[str, object]:
    """构建并分发 Panel 托管的节点插件 bundle。

    Args:
        payload: 节点插件 bundle 同步载荷字典。

    Returns:
        ``plugin_manager.perform_node_plugin_sync`` 返回的同步结果字典。
    """
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.core.node_bundle import parse_node_plugin_bundle_sync_task

    task = parse_node_plugin_bundle_sync_task(payload)
    from src.apps.node_manager.models import Node

    targets = tuple(
        str(node_uuid) for node_uuid, capabilities, flags in
        Node.objects.filter(pk__in=task.node_uuids).values_list("uuid", "capabilities", "safe_flags")
        if capabilities != ["grpc_reverse_tunnel"] or flags.get("load_plugins") is True
    )
    if not targets:
        return {"published": False, "sent_nodes": 0}
    return plugin_manager.perform_node_plugin_sync(
        plugin_id=task.plugin_id,
        node_uuids=targets,
    )


@task_handler("node.artifact_upload.verify")
def handle_node_artifact_upload_verify(payload: dict[str, object]) -> dict[str, object]:
    """校验节点直传 S3 存储的通用插件制品。

    Args:
        payload: 制品上传校验载荷字典。

    Returns:
        ``verify_artifact_upload_worker`` 返回的校验结果字典。
    """
    from src.apps.plugin.core.port_adapters import verify_artifact_upload_worker

    return verify_artifact_upload_worker(payload)


@task_handler("node.diagnostic_artifact.verify")
def handle_node_diagnostic_artifact_verify(payload: dict[str, object]) -> dict[str, object]:
    """校验节点诊断包的 staging 对象并提升为 verified 存储。

    Args:
        payload: 诊断制品校验载荷字典。

    Returns:
        ``NodeDiagnosticService.verify_uploaded_artifact_worker`` 返回的校验结果字典。
    """
    from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

    return NodeDiagnosticService.verify_uploaded_artifact_worker(payload)


@task_handler('node.accelerator_inventory.publish')
def handle_accelerator_inventory_publish(payload: dict) -> dict:
    """在 WebSocket 路径外发布节点加速器清单更新事件。

    Args:
        payload: 包含 ``node_uuid`` 与 ``accelerators`` 列表的载荷字典。

    Returns:
        描述事件是否已发布及加速器数量的字典。
    """
    from src.apps.node_manager.services.accelerator_static_order import publish_ordered_static_inventory

    return publish_ordered_static_inventory(payload)


@task_handler("node.gpu_health.evaluate_alerts")
def handle_gpu_health_evaluate_alerts(payload: dict) -> dict:
    """评估 GPU 健康快照并触发或关闭告警事件。

    Args:
        payload: 仅包含 ``snapshot_id`` 的载荷字典。

    Returns:
        告警评估结果字典。

    Raises:
        ValueError: ``payload`` 未包含非空 ``snapshot_id`` 时抛出。
    """
    if not isinstance(payload, dict) or set(payload) != {"snapshot_id"}:
        raise ValueError("GPU 告警评估载荷非法")
    snapshot_id = str(payload.get("snapshot_id") or "").strip()
    if not snapshot_id:
        raise ValueError("GPU 告警评估载荷缺少 snapshot_id")
    from src.apps.node_manager.services.gpu_health import evaluate_gpu_alerts

    return evaluate_gpu_alerts(snapshot_id)


@task_handler("node.gpu_index.collect")
def handle_node_gpu_index_collect(payload: dict) -> dict:
    """执行受控 GPU 物理索引采集。"""
    from src.apps.node_manager.plugin_services import execute_inventory_gpu_index_collection
    return execute_inventory_gpu_index_collection(payload)


@task_handler("node.gpu_health.dispatch_collection")
def handle_gpu_health_dispatch_collection(payload: dict) -> dict:
    """向符合条件的在线节点批量下发 GPU 健康采集命令。

    Args:
        payload: 可选包含范围在 1 到 1000 的整数 ``limit`` 的字典。

    Returns:
        采集调度结果摘要字典。

    Raises:
        ValueError: ``payload`` 含未知字段或 ``limit`` 越界时抛出。
    """
    if not isinstance(payload, dict) or set(payload) - {"limit"}:
        raise ValueError("GPU 健康采集调度载荷非法")
    limit = payload.get("limit", 200)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("GPU 健康采集调度 limit 非法")
    from src.apps.node_manager.services.gpu_health import dispatch_gpu_health_collection

    return dispatch_gpu_health_collection(limit=limit)


@task_handler("node.gpu_health.expire_alerts")
def handle_gpu_health_expire_alerts(payload: dict) -> dict:
    """关闭长期未再评估的 GPU 告警事件。

    Args:
        payload: 空字典载荷。

    Returns:
        过期清理结果摘要字典。

    Raises:
        ValueError: ``payload`` 不是空字典时抛出。
    """
    if not isinstance(payload, dict) or payload:
        raise ValueError("GPU 告警过期清理载荷非法")
    from src.apps.node_manager.services.gpu_health import expire_stale_gpu_alerts

    return expire_stale_gpu_alerts()


@task_handler("node.storage.dispatch_collection")
def handle_storage_dispatch_collection(payload: dict) -> dict:
    """向符合条件的在线节点批量下发磁盘信息采集命令。

    Args:
        payload: 可选包含范围在 1 到 1000 的整数 ``limit`` 的字典。

    Returns:
        采集调度结果摘要字典。

    Raises:
        ValueError: ``payload`` 含未知字段或 ``limit`` 越界时抛出。
    """
    if not isinstance(payload, dict) or set(payload) - {"limit"}:
        raise ValueError("磁盘采集调度载荷非法")
    limit = payload.get("limit", 200)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("磁盘采集调度 limit 非法")
    from src.apps.node_manager.services.storage import dispatch_storage_collection

    return dispatch_storage_collection(limit=limit)


@task_handler("node.storage.docker_builder_prune")
def handle_storage_docker_builder_prune(payload: dict) -> dict:
    """在磁盘压力超过阈值时下发 Docker 构建缓存清理。

    Args:
        payload: 可选包含范围在 1 到 1000 的整数 ``limit`` 的字典。

    Returns:
        清理调度结果摘要字典。

    Raises:
        ValueError: ``payload`` 含未知字段或 ``limit`` 越界时抛出。
    """
    if not isinstance(payload, dict) or set(payload) - {"limit"}:
        raise ValueError("构建缓存清理载荷非法")
    limit = payload.get("limit", 200)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("构建缓存清理 limit 非法")
    from src.apps.node_manager.services.storage import dispatch_docker_builder_prune

    return dispatch_docker_builder_prune(limit=limit)


@task_handler("node.storage.persist_disk_health")
def handle_storage_persist_disk_health(payload: dict) -> dict:
    """将磁盘健康样本写入 TDengine（或其降级表）。

    Args:
        payload: 包含 ``node_uuid`` 与非空 ``samples`` 列表的载荷字典。

    Returns:
        包含已写入样本数 ``written`` 的字典。

    Raises:
        ValueError: ``payload`` 含未知字段或缺少/非法必需字段时抛出。
    """
    import asyncio

    if not isinstance(payload, dict) or set(payload) - {"node_uuid", "samples"}:
        raise ValueError("磁盘健康写入载荷非法")
    node_uuid = payload.get("node_uuid")
    samples = payload.get("samples")
    if not isinstance(node_uuid, str) or not node_uuid:
        raise ValueError("磁盘健康写入缺少 node_uuid")
    if not isinstance(samples, list) or not samples:
        raise ValueError("磁盘健康写入缺少 samples")
    from src.apps.tdengine.query import TDengineQuery

    return {
        "written": asyncio.run(TDengineQuery.write_disk_health_samples(node_uuid, samples)),
    }


@task_handler("run_group_task")
def handle_run_group_task(payload: dict):
    """DAG 触发的集群任务即时执行入口。

    Args:
        payload: 包含 ``task_uuid`` 及可选 ``trigger_source`` 的载荷字典。

    Returns:
        描述执行结果、审批挂起或跳过原因的字典。
    """
    import uuid as _uuid
    from datetime import datetime as _dt

    from src.apps.core.contracts.events import DomainEvent
    from src.apps.core.events.bus import default_event_bus
    from src.apps.group.commandExecution.models import ClusterExecute
    from src.apps.group.commandExecution.utils.group_command_util import executeGroupCommand_sync
    from src.apps.group.events import ClusterEventTypes
    from src.apps.group.group_task.models import GroupTask
    from src.apps.group.group_task.services.run_protection import (
        should_skip_run,
        release_run_lock,
        consume_exec_count,
    )

    task_uuid = payload.get("task_uuid")
    if not task_uuid:
        return {"success": False, "message": "缺少 task_uuid"}
    group_task = GroupTask.objects.select_related("node_group", "node_group__leader").filter(uuid=task_uuid).first()
    if not group_task:
        return {"success": False, "message": f"任务不存在: {task_uuid}"}
    if not group_task.enable:
        return {"success": False, "message": "任务已禁用"}
    if should_skip_run(group_task):
        return {"success": False, "message": "任务正在运行中，已跳过", "skipped": True}

    try:
        # User 模型没有 is_active/is_superuser 字段：使用内置的 disable 语义
        # 与超管鉴权判定，避免 AttributeError/FieldError。
        leader = group_task.node_group.leader
        if leader is None or leader.disable:
            from src.apps.core.authz.service import AuthorizationService
            from src.apps.user_manager.models import User

            authz = AuthorizationService()
            leader = next(
                (
                    user
                    for user in User.objects.filter(disable=False).order_by("id")
                    if authz.is_superuser(user)
                ),
                None,
            )
        if leader is None:
            from src.util.logger import Log

            Log.warning(
                f"集群任务 {group_task.uuid} 缺少可用负责人与超级管理员，跳过执行"
            )
            return {"success": False, "message": "缺少可用执行账号"}

        from src.apps.core.guard.contracts import (
            ActorKind,
            GuardActor,
            GuardIntent,
            Outcome,
            ScopeRef,
        )
        from src.apps.core.guard.services.entry import GuardEntry

        execute_uuid = _uuid.uuid4()
        owner_id = int(group_task.owner_id or leader.id)
        guard_result = GuardEntry().submit(
            GuardIntent(
                kind_id="cluster.command.execute",
                payload={
                    "shell": group_task.command,
                    "group_id": group_task.node_group_id,
                    "task_uuid": str(execute_uuid),
                    "node_uuids": (),
                    "source": "group_task",
                },
                scope=ScopeRef(kind="group", id=str(group_task.node_group_id)),
            ),
            GuardActor(
                kind=ActorKind.AUTOMATION,
                user_id=None,
                automation_ref=f"group_task:{group_task.uuid}",
                owner_user_id=owner_id,
            ),
            idempotency_key=f"group-task:{group_task.uuid}:{execute_uuid}",
        )
        waiting_guard = guard_result.outcome is not Outcome.PASS
        execute = ClusterExecute.objects.create(
            uuid=execute_uuid,
            group=group_task.node_group,
            user=leader,
            base_path=group_task.exec_path,
            shell=group_task.command,
            strategy={},
            phase="paused" if waiting_guard else "pending",
        )
        # 集群任务开始执行事件（Worker 内逐语句提交）。
        default_event_bus.publish(DomainEvent(
            event_id=str(_uuid.uuid4()),
            event_type=ClusterEventTypes.GROUP_TASK_EXECUTED,
            occurred_at=_dt.now(),
            actor=leader.id,
            payload={
                "task_uuid": str(group_task.uuid),
                "group_id": group_task.node_group_id,
                # 命令明文不入插件总线载荷（plugin_bridge 会透传给所有订阅插件），
                # 仅下发指纹供关联与去重。
                "command_fingerprint": shell_fingerprint(group_task.command),
                "trigger_source": payload.get("trigger_source", "dag"),
                "execute_uuid": str(execute.uuid),
            },
            aggregate_type="GroupTask",
            aggregate_id=str(group_task.uuid),
        ))
        if waiting_guard:
            return {
                "success": True,
                "status": "awaiting_guard",
                "task_uuid": str(group_task.uuid),
                "execute_uuid": str(execute.uuid),
            }
        executeGroupCommand_sync(execute)
        execute.refresh_from_db(fields=["succeeded", "failed", "skipped", "phase"])
        success = execute.failed == 0 and execute.phase == "completed"
        # 执行后原子消耗一次执行次数配额（耗尽自动禁用）；跳过或缺账号路径不扣配额。
        consume_exec_count(str(group_task.uuid))
        default_event_bus.publish(DomainEvent(
            event_id=str(_uuid.uuid4()),
            event_type=ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED,
            occurred_at=_dt.now(),
            actor=None,
            payload={
                "task_uuid": str(group_task.uuid),
                "success": success,
                # 通知正文需要失败节点数，必须一并下发以免恒渲染为 0。
                "failed": int(execute.failed or 0),
                "succeeded": int(execute.succeeded or 0),
                "skipped": int(execute.skipped or 0),
                "trigger_source": payload.get("trigger_source", "dag"),
                "execute_uuid": str(execute.uuid),
            },
            aggregate_type="GroupTask",
            aggregate_id=str(group_task.uuid),
        ))
        # 集群任务终态分流事件：成功发 COMPLETED，否则发 FAILED。
        final_event_type = (
            ClusterEventTypes.GROUP_TASK_COMPLETED
            if success
            else ClusterEventTypes.GROUP_TASK_FAILED
        )
        default_event_bus.publish(DomainEvent(
            event_id=str(_uuid.uuid4()),
            event_type=final_event_type,
            occurred_at=_dt.now(),
            actor=None,
            payload={
                "task_uuid": str(group_task.uuid),
                "group_id": group_task.node_group_id,
                "phase": execute.phase,
                "succeeded": int(execute.succeeded or 0),
                "failed": int(execute.failed or 0),
                "skipped": int(execute.skipped or 0),
                "execute_uuid": str(execute.uuid),
            },
            aggregate_type="GroupTask",
            aggregate_id=str(group_task.uuid),
        ))
        return {
            "success": success,
            "task_uuid": str(group_task.uuid),
            "execute_uuid": str(execute.uuid),
            "succeeded": execute.succeeded,
            "failed": execute.failed,
            "skipped": execute.skipped,
        }
    finally:
        release_run_lock(str(group_task.uuid))


@task_handler("group.resolve_dynamic_group")
def handle_group_resolve_dynamic_group(payload: dict):
    """解析动态节点组规则并物化成员结果。

    Args:
        payload: 包含 ``group_id`` 的载荷字典。

    Returns:
        包含成功状态、``group_id`` 与 ``resolved_count`` 的字典。
    """
    from src.apps.group.manager.models import Node_Group
    from src.apps.group.manager.services.group_service import GroupService

    group_id = payload.get("group_id")
    if not group_id:
        return {"success": False, "message": "缺少 group_id"}

    group = Node_Group.objects.filter(id=group_id).first()
    if not group:
        return {"success": False, "message": f"节点组不存在: {group_id}"}

    resolved_count = GroupService.resolve_dynamic_group(group)
    return {
        "success": True,
        "group_id": group_id,
        "resolved_count": resolved_count,
    }


@task_handler("cluster_federation.execute")
def handle_cluster_federation_execute(payload: dict):
    """在 HTTP 线程之外异步执行集群联邦命令。

    Args:
        payload: 包含 ``federation_uuid``、``user_id``、``shell`` 及可选执行参数的字典。

    Returns:
        汇总联邦执行阶段与各成员结果的字典。
    """
    import asyncio

    from src.apps.group.commandExecution.services.federation_dispatcher import FederationDispatcher
    from src.apps.group.manager.models import ClusterFederation
    from src.apps.user_manager.models import User

    federation_uuid = payload.get("federation_uuid")
    user_id = payload.get("user_id")
    shell = payload.get("shell") or ""
    def failed(message: str) -> dict:
        """构造统一的联邦执行失败响应字典。

        Args:
            message: 失败原因字符串。

        Returns:
            描述联邦执行失败结果的字典。
        """
        return {
            "success": False,
            "federation_uuid": str(federation_uuid or ""),
            "phase": "failed",
            "total_groups": 0,
            "completed_groups": 0,
            "aborted_group": "",
            "abort_reason": message,
            "duration_ms": 0,
            "members": [],
        }

    if not federation_uuid:
        return failed("缺少 federation_uuid")
    if not user_id:
        return failed("缺少 user_id")
    if not shell:
        return failed("缺少 shell")

    federation = ClusterFederation.objects.prefetch_related("members__group").filter(uuid=federation_uuid).first()
    if not federation:
        return failed(f"联邦不存在: {federation_uuid}")

    user = User.objects.filter(id=user_id).first()
    if not user:
        return failed(f"用户不存在: {user_id}")

    dispatcher = FederationDispatcher(
        federation=federation,
        shell=shell,
        base_path=payload.get("base_path") or "",
        strategy=payload.get("strategy") or {},
        execution_id=str(payload.get("execution_id") or ""),
    )
    result = asyncio.run(
        dispatcher.execute(
            user,
            abort_on_failure=bool(payload.get("abort_on_failure", True)),
        )
    )
    return {
        "success": True,
        "federation_uuid": result.federation_uuid,
        "phase": result.phase,
        "total_groups": result.total_groups,
        "completed_groups": result.completed_groups,
        "aborted_group": result.aborted_group,
        "abort_reason": result.abort_reason,
        "duration_ms": result.duration_ms,
        "members": [
            {
                "group_id": member.group_id,
                "group_name": member.group_name,
                "role": member.role,
                "order": member.order,
                "task_uuid": member.task_uuid,
                "phase": member.phase,
                "total_nodes": member.total_nodes,
                "succeeded": member.succeeded,
                "failed": member.failed,
                "skipped": member.skipped,
                "abort_reason": member.abort_reason,
                "duration_ms": member.duration_ms,
            }
            for member in result.members
        ],
    }


@task_handler("plugin.local_service.stop")
def handle_plugin_local_service_stop(payload: dict[str, object]) -> dict[str, object]:
    """在持有插件运行时的 Worker 进程中终止本地服务子进程。

    当请求方进程（如 Django）在本进程运行态表中查不到该服务时入队此任务，
    由属主 Worker 优先通过进程内适配器停止（可同时关闭日志句柄）；
    未命中时（属主进程已重启或退出）按 ``pid`` 兜底终止子进程。

    Args:
        payload: 包含 ``plugin_id``、``service_id`` 与正整数 ``pid`` 的字典。

    Returns:
        包含 ``stopped`` 与 ``stopped_locally`` 标记的字典。

    Raises:
        ValueError: ``payload`` 键集合非法、标识为空或 ``pid`` 非法时抛出。
    """
    if not isinstance(payload, dict) or set(payload) != {"plugin_id", "service_id", "pid"}:
        raise ValueError("本地服务停止任务载荷无效")
    plugin_id = str(payload.get("plugin_id") or "").strip()
    service_id = str(payload.get("service_id") or "").strip()
    pid = payload.get("pid")
    if not plugin_id or not service_id:
        raise ValueError("本地服务停止任务缺少标识")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("本地服务停止任务 pid 非法")

    from src.apps.plugin.core.port_adapters import default_local_service_port_adapter

    adapter = default_local_service_port_adapter()
    stopped_locally = adapter.stop(plugin_id, service_id)
    if not stopped_locally:
        _kill_local_service_pid(pid)
    return {"stopped": True, "stopped_locally": stopped_locally}


def _kill_local_service_pid(pid: int) -> None:
    """按 PID 兜底终止本地服务子进程：先发 SIGTERM，超时后发 SIGKILL。

    Args:
        pid: 要终止的正整数进程 ID。
    """
    import signal

    def _alive(target_pid: int) -> bool:
        """检查目标进程 ``target_pid`` 是否仍在运行。

        Args:
            target_pid: 通过信号 0 探测的进程 ID。

        Returns:
            进程存在（或无权探测）时返回 ``True``，否则返回 ``False``。
        """
        try:
            os.kill(target_pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    if not _alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 5.0
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    if _alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        try:
            os.waitpid(pid, os.WNOHANG)
        except (ChildProcessError, OSError):
            # 非本进程子进程（属主已退出）无法 waitpid，直接忽略。
            pass


@task_handler("agent.extension.install")
def handle_agent_extension_install(payload: dict) -> dict[str, object]:
    """执行个人 Skill 或 MCP 扩展安装：有界下载、校验与落库。

    Args:
        payload: 包含整数 ``job_id`` 与 ``user_id`` 的载荷字典。

    Returns:
        描述任务被跳过、失败或安装成功的字典。

    Raises:
        ValueError: ``payload`` 非法或任务/归属用户不存在时抛出。
    """
    if not isinstance(payload, dict) or set(payload) != {"job_id", "user_id"}:
        raise ValueError("Agent 扩展安装任务载荷无效")
    job_id = payload.get("job_id")
    user_id = payload.get("user_id")
    if isinstance(job_id, bool) or not isinstance(job_id, int) or isinstance(user_id, bool) or not isinstance(user_id, int):
        raise ValueError("Agent 扩展安装任务载荷类型无效")
    from src.apps.agent import repositories as repo
    from src.apps.agent.services.extension_install_runner import InstallExecutionError, execute_install
    from src.apps.user_manager.models import User

    user = User.objects.filter(pk=user_id, disable=False).first()
    job = repo.get_job(user, job_id) if user is not None else None
    if user is None or job is None or job.scope != "extension_install":
        raise ValueError("安装任务或归属用户不存在")
    if not repo.advance_job(job.pk, "running"):
        # 任务已被取消或已结束，不执行任何副作用。
        return {"job_id": job.pk, "skipped": True}
    try:
        # 落库前复查取消状态，避免下载期间任务被取消却仍写入扩展。
        result = execute_install(user, job.payload, should_abort=lambda: not repo.job_is_running(job.pk))
    except (InstallExecutionError, ValueError) as error:
        repo.advance_job(job.pk, "failed", error_message=str(error))
        return {"job_id": job.pk, "installed": False, "error": str(error)}
    repo.advance_job(job.pk, "succeeded", result=result)
    return {"job_id": job.pk, "installed": True, "result": result}
