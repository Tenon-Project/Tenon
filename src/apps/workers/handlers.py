"""内置任务 handler 注册。

在 apps.py 的 ready() 中导入此模块即可注册 handler。
"""
import os
import time

from src.apps.workers.task_queue import task_handler
from src.util.logger import Log
from src.util.shell_safety import shell_fingerprint

import src.apps.node_manager.workers.rpc_tasks  # noqa: F401 - 注册网关流式 RPC 任务处理器
import src.apps.node_manager.workers.s3_cleanup  # noqa: F401 - 注册节点删除异步 S3 清理任务
import src.apps.node_manager.workers.terminal_archive  # noqa: F401 - 注册终端录像归档任务


@task_handler("auth.session_revocation.dispatch")
def handle_auth_session_revocation_dispatch(payload: dict) -> dict[str, object]:
    if not isinstance(payload, dict) or set(payload) != {"event_id"}:
        raise ValueError("用户会话撤销任务载荷无效")
    from src.apps.auth.services.session_revocation_events import (
        dispatch_user_session_revocation,
    )

    return dispatch_user_session_revocation(str(payload["event_id"]))


@task_handler("runtime.reconcile")
def handle_runtime_reconcile(payload: dict) -> dict[str, object]:
    """Worker 内确认过期 Runtime 已不存在，再释放 Lease 容量。"""
    if not isinstance(payload, dict) or payload:
        raise ValueError("Runtime reconcile payload must be empty")
    from src.apps.core.runtime_control.reconcile import (
        RuntimeReconcileService,
    )

    return RuntimeReconcileService.default().run(limit=100).to_dict()


@task_handler("telemetry:ingest_per_process_gpu")
def handle_per_process_gpu_ingest(payload: dict) -> dict[str, object]:
    """把 Panel 校验过的按进程加速器采样写入 TDengine。

    ``panel:per_proc_gpu_batch`` 只做结构校验与入队；真正的时序写入在这里
    完成。样本若缺少 ``process_start_time_ns`` 会被下游跳过，避免 PID 复用
    造成错误归属。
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
    """更新 Redis 中的最新 telemetry 缓存"""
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
    """执行已创建的集群命令任务（含两层原子引用守卫，防重复派发）。

    ``phase != pending`` 一律跳过（canary/running 已有执行单元在向节点
    下发命令，重派会让同一命令双跑；该执行单元若已死亡，由独立调度任务
    ``command_execution.recover_stale`` 按阈值收敛为 failed；paused 是
    审批门控拦截后等待审批恢复/拒绝收敛的暂停态，由审批事件收敛；
    终态补投幂等空操作）。

    ``phase = pending`` 时经两层原子 claim 才派发：
    1. ``started_at`` 未写 → 条件 update 抢占（``started_at__isnull=True``
       → 写 now）；多 worker/补投并发下只有一笔能抢到；
    2. 已被抢占但 ``started_at`` 超过 ``PENDING_STALE_MINUTES`` 仍未推进
       → dispatcher 在进入即保存 ``started_at`` 的起点窗口死亡（crash），
       存活 dispatcher 不会在 pending 停留超过该阈值——再次原子重 claim
       （同一行两次原子 update 只在值推进时成功一次），恢复补投由此生效。
    未命中任一层 → 原执行单元存活，跳过二次派发。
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
            # 启动引用已存在且未超龄：原执行单元存活，跳过二次派发。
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
    """推进提交阶段已经持久化的集群动作执行记录。"""
    from src.apps.group.commandExecution.services.action_execution_service import (
        ClusterActionExecutionService,
        ClusterActionWorkerPayload,
    )

    worker_payload = ClusterActionWorkerPayload.parse(payload)
    return ClusterActionExecutionService.run_worker(worker_payload)


@task_handler("playbook.run")
def handle_playbook_run(payload: dict):
    """在独立 Worker 中推进已持久化的 Playbook 运行。"""
    from src.apps.group.playbook.tasks import execute_playbook_worker

    return execute_playbook_worker(payload)


@task_handler("node.install")
def handle_node_install(payload: dict):
    """执行节点远程安装任务。"""
    from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService

    return NodeInstallerService.run_worker_task(payload)


@task_handler("node.repair.execute")
def handle_node_repair_execute(payload: dict):
    """在 Worker 中执行已审批、已持久化的节点 SSH 修复命令。"""
    from src.apps.node_manager.services.node_installer.plugin_service import run_repair_worker

    return run_repair_worker(payload)


@task_handler("node.vulnerability_scan")
def handle_node_vulnerability_scan(payload: dict) -> dict[str, object]:
    """在 Worker 中查询已配置的通用漏洞 Provider。"""
    from src.apps.node_manager.services.vulnerability_assessment import VulnerabilityAssessmentService

    return VulnerabilityAssessmentService.run_worker_task(payload)


@task_handler("plugin.devtools.run")
def handle_plugin_devtools_run(payload: dict):
    """执行插件开发者工具任务。"""
    from src.apps.plugin.services.devtools_service import run_devtools_job_worker

    return run_devtools_job_worker(payload)


@task_handler("plugin.node_bundle.sync")
def handle_plugin_node_bundle_sync(payload: dict[str, object]) -> dict[str, object]:
    """构建并分发 Panel 托管的节点插件 bundle。"""
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.core.node_bundle import parse_node_plugin_bundle_sync_task

    task = parse_node_plugin_bundle_sync_task(payload)
    return plugin_manager.perform_node_plugin_sync(
        plugin_id=task.plugin_id,
        node_uuids=task.node_uuids,
    )


@task_handler("node.artifact_upload.verify")
def handle_node_artifact_upload_verify(payload: dict[str, object]) -> dict[str, object]:
    """独立校验 Node 直传 S3 存储的通用插件制品。"""
    from src.apps.plugin.core.port_adapters import verify_artifact_upload_worker

    return verify_artifact_upload_worker(payload)


@task_handler("node.diagnostic_artifact.verify")
def handle_node_diagnostic_artifact_verify(payload: dict[str, object]) -> dict[str, object]:
    """独立验证节点诊断包的 staging 对象并提升为 verified 对象。"""
    from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

    return NodeDiagnosticService.verify_uploaded_artifact_worker(payload)


@task_handler('node.accelerator_inventory.publish')
def handle_accelerator_inventory_publish(payload: dict) -> dict:
    """从 Worker 发布节点通用加速器清单事件，避免 WebSocket 路径内执行业务写入。"""
    node_uuid = str(payload.get('node_uuid') or '').strip()
    accelerators = payload.get('accelerators')
    if not node_uuid or not isinstance(accelerators, list):
        return {'published': False, 'message': '节点加速器清单载荷非法'}
    from src.apps.plugin.core.event_bus import EventBus

    EventBus().publish_sync(
        'node.accelerator_inventory.updated',
        {'node_uuid': node_uuid, 'accelerators': accelerators},
    )
    return {'published': True, 'node_uuid': node_uuid, 'accelerator_count': len(accelerators)}


@task_handler("node.gpu_health.evaluate_alerts")
def handle_gpu_health_evaluate_alerts(payload: dict) -> dict:
    """评估 GPU 健康快照并触发或关闭告警事件。"""
    if not isinstance(payload, dict) or set(payload) != {"snapshot_id"}:
        raise ValueError("GPU 告警评估载荷非法")
    snapshot_id = str(payload.get("snapshot_id") or "").strip()
    if not snapshot_id:
        raise ValueError("GPU 告警评估载荷缺少 snapshot_id")
    from src.apps.node_manager.services.gpu_health import evaluate_gpu_alerts

    return evaluate_gpu_alerts(snapshot_id)


@task_handler("node.gpu_health.dispatch_collection")
def handle_gpu_health_dispatch_collection(payload: dict) -> dict:
    """为在线且协议达标节点批量下发 GPU 健康采集。"""
    if not isinstance(payload, dict) or set(payload) - {"limit"}:
        raise ValueError("GPU 健康采集调度载荷非法")
    limit = payload.get("limit", 200)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("GPU 健康采集调度 limit 非法")
    from src.apps.node_manager.services.gpu_health import dispatch_gpu_health_collection

    return dispatch_gpu_health_collection(limit=limit)


@task_handler("node.gpu_health.expire_alerts")
def handle_gpu_health_expire_alerts(payload: dict) -> dict:
    """关闭长期未再评估的 GPU 告警事件。"""
    if not isinstance(payload, dict) or payload:
        raise ValueError("GPU 告警过期清理载荷非法")
    from src.apps.node_manager.services.gpu_health import expire_stale_gpu_alerts

    return expire_stale_gpu_alerts()


@task_handler("node.storage.dispatch_collection")
def handle_storage_dispatch_collection(payload: dict) -> dict:
    """为在线且协议达标节点批量下发磁盘信息采集。"""
    if not isinstance(payload, dict) or set(payload) - {"limit"}:
        raise ValueError("磁盘采集调度载荷非法")
    limit = payload.get("limit", 200)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("磁盘采集调度 limit 非法")
    from src.apps.node_manager.services.storage import dispatch_storage_collection

    return dispatch_storage_collection(limit=limit)


@task_handler("node.storage.docker_builder_prune")
def handle_storage_docker_builder_prune(payload: dict) -> dict:
    """在磁盘压力达到阈值时下发构建缓存清理。"""
    if not isinstance(payload, dict) or set(payload) - {"limit"}:
        raise ValueError("构建缓存清理载荷非法")
    limit = payload.get("limit", 200)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("构建缓存清理 limit 非法")
    from src.apps.node_manager.services.storage import dispatch_docker_builder_prune

    return dispatch_docker_builder_prune(limit=limit)


@task_handler("node.storage.persist_disk_health")
def handle_storage_persist_disk_health(payload: dict) -> dict:
    """把磁盘健康样本写入时序库（或降级表），供温度与寿命趋势查询。"""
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
    """DAG 触发的集群任务即时执行入口。"""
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
        # 该模型没有 is_active/is_superuser 字段：用内置的 disable 语义与
        # 超管权限判定，否则这里必然 AttributeError/FieldError 使任务恒失败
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
        # 集群任务开始执行事件（worker 内逐语句提交，发布无事务约束）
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
        # 执行后原子消耗一次执行次数配额：限次任务的"最多跑 N 次"语义
        # 由此闭环（耗尽自动禁用）；跳过/缺账号路径不在此处，不扣配额。
        consume_exec_count(str(group_task.uuid))
        default_event_bus.publish(DomainEvent(
            event_id=str(_uuid.uuid4()),
            event_type=ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED,
            occurred_at=_dt.now(),
            actor=None,
            payload={
                "task_uuid": str(group_task.uuid),
                "success": success,
                # 通知正文需要失败节点数，生产者必须一并下发，否则恒渲染 0
                "failed": int(execute.failed or 0),
                "succeeded": int(execute.succeeded or 0),
                "skipped": int(execute.skipped or 0),
                "trigger_source": payload.get("trigger_source", "dag"),
                "execute_uuid": str(execute.uuid),
            },
            aggregate_type="GroupTask",
            aggregate_id=str(group_task.uuid),
        ))
        # 集群任务终态分流事件：完成发 COMPLETED，否则发 FAILED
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
    """解析动态节点组规则并物化结果。"""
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
    """异步执行集群联邦命令，避免 HTTP 请求线程长时间阻塞。"""
    import asyncio

    from src.apps.group.commandExecution.services.federation_dispatcher import FederationDispatcher
    from src.apps.group.manager.models import ClusterFederation
    from src.apps.user_manager.models import User

    federation_uuid = payload.get("federation_uuid")
    user_id = payload.get("user_id")
    shell = payload.get("shell") or ""
    def failed(message: str) -> dict:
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
    """跨进程终止插件本地服务子进程（请求方进程未持有该服务运行时）。

    请求方（如 django）的 ``stop()`` 查不到本进程运行态时入队此任务，由
    持有子进程的 worker 执行：优先经进程内运行态表终止（可同时关闭日志
    句柄）；未命中时（属主进程已重启/多副本）按注册 pid 兜底清理孤儿
    子进程，防止 stop 请求后服务泄漏。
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
    """按 pid 兜底终止本地服务子进程：先优雅终止，超时后强制杀死。"""
    import signal

    def _alive(target_pid: int) -> bool:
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
            # 非本进程子进程（属主已退出）无法 waitpid，跳过即可。
            pass


@task_handler("agent.extension.install")
def handle_agent_extension_install(payload: dict) -> dict[str, object]:
    """执行个人 Skill/MCP 安装：有界下载、声明校验与单事务落库。"""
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
        # 已被取消或已结束：不执行任何副作用。
        return {"job_id": job.pk, "skipped": True}
    try:
        # 落库前复查取消状态：下载耗时期间用户可能已取消，绝不能
        # 出现「任务已取消但扩展实际落库」的竞态。
        result = execute_install(user, job.payload, should_abort=lambda: not repo.job_is_running(job.pk))
    except (InstallExecutionError, ValueError) as error:
        repo.advance_job(job.pk, "failed", error_message=str(error))
        return {"job_id": job.pk, "installed": False, "error": str(error)}
    repo.advance_job(job.pk, "succeeded", result=result)
    return {"job_id": job.pk, "installed": True, "result": result}
