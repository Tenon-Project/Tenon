"""节点管理模块的周期任务定义：告警趋势、在线状态对账与各类操作的过期清理。"""
import time

from django.core.cache import cache
from django.utils import timezone
from apscheduler.schedulers.background import BackgroundScheduler

from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.utils.nodeUtil import get_node_warning_count
from src.apps.node_manager.utils.node_cache import get_node_gateway_route
from src.util.cache_keys import (
    CACHE_KEY_NODE_ALARM_TREND_LOCK,
    CACHE_KEY_NODE_SWEEP_LOCK,
    CACHE_PREFIX_ALARM_TREND,
)
from src.util.logger import Log


def _current_minute() -> int:
    """返回当前分钟级时间戳，用于锁与缓存键的分桶。"""
    return int(time.time() // 60)


def enqueue_gpu_health_collection() -> str | None:
    """按配置周期投递 GPU 健康采集；返回入队任务号，跳过时返回 ``None``。

    调度线程只做入队，实际下发与数据库读取在 Worker 中完成，避免调度进程
    承担节点通信与 ORM 开销。
    """
    from src.apps.node_manager.services.gpu_health import gpu_alert_settings
    from src.apps.workers.task_queue import TaskQueue

    settings = gpu_alert_settings()
    if not settings["enable"] or int(settings["collect_interval_minutes"]) <= 0:
        return None
    interval_seconds = max(60, int(settings["collect_interval_minutes"]) * 60)
    bucket = int(time.time()) // interval_seconds
    try:
        return TaskQueue.enqueue(
            queue="default",
            task_type="node.gpu_health.dispatch_collection",
            payload={"limit": 200},
            idempotency_key=f"gpu-health-dispatch:{bucket}",
        )
    except Exception as exc:
        Log.warning(f"GPU 健康采集调度入队失败: {type(exc).__name__}: {exc}")
        return None


def enqueue_gpu_alert_expiry() -> str | None:
    """投递 GPU 告警过期清理任务；入队失败时返回 ``None``。"""
    from src.apps.workers.task_queue import TaskQueue

    bucket = int(time.time()) // 300
    try:
        return TaskQueue.enqueue(
            queue="default",
            task_type="node.gpu_health.expire_alerts",
            payload={},
            idempotency_key=f"gpu-health-expire:{bucket}",
        )
    except Exception as exc:
        Log.warning(f"GPU 告警过期清理入队失败: {type(exc).__name__}: {exc}")
        return None


def enqueue_storage_inventory_collection() -> str | None:
    """按配置周期投递磁盘信息采集；跳过时返回 ``None``。"""
    from src.apps.node_manager.services.storage_settings import storage_settings
    from src.apps.workers.task_queue import TaskQueue

    settings = storage_settings()
    if not settings["enable_read"] or int(settings["health_collect_interval_minutes"]) <= 0:
        return None
    interval_seconds = max(60, int(settings["health_collect_interval_minutes"]) * 60)
    bucket = int(time.time()) // interval_seconds
    try:
        return TaskQueue.enqueue(
            queue="default",
            task_type="node.storage.dispatch_collection",
            payload={"limit": 200},
            idempotency_key=f"storage-dispatch:{bucket}",
        )
    except Exception as exc:
        Log.warning(f"磁盘信息采集调度入队失败: {type(exc).__name__}: {exc}")
        return None


def enqueue_docker_builder_prune() -> str | None:
    """按磁盘压力投递构建缓存清理；开关关闭时跳过。"""
    from src.apps.node_manager.services.storage_settings import storage_settings
    from src.apps.workers.task_queue import TaskQueue

    settings = storage_settings()
    if not settings["docker_prune_enabled"]:
        return None
    bucket = int(time.time()) // 1800
    try:
        return TaskQueue.enqueue(
            queue="default",
            task_type="node.storage.docker_builder_prune",
            payload={"limit": 200},
            idempotency_key=f"storage-docker-prune:{bucket}",
        )
    except Exception as exc:
        Log.warning(f"构建缓存清理调度入队失败: {type(exc).__name__}: {exc}")
        return None


class tasks:
    """节点管理周期任务集合：由 APScheduler 注册并驱动。"""

    def __init__(self, scheduler: BackgroundScheduler | None = None):
        """记录待使用的调度器实例（可缺省，后续惰性创建）。"""
        self.__scheduler = scheduler

    def start(self):
        """注册周期任务并启动调度器。"""
        scheduler = self.__get_scheduler()
        scheduler.add_job(
            self.__handle_alarm_trends,
            id='handle_alarm_trends',
            replace_existing=True,
            trigger='interval',
            seconds=60,
        )
        scheduler.add_job(
            self.sweep_stale_online_nodes,
            id='sweep_stale_online_nodes',
            replace_existing=True,
            trigger='interval',
            seconds=60,
        )

        if not scheduler.running:
            scheduler.start()
        Log.success("Node Manager: Scheduler ready")

    def __get_scheduler(self) -> BackgroundScheduler:
        """获取调度器实例，缺省时惰性创建 BackgroundScheduler。"""
        if self.__scheduler is None:
            self.__scheduler = BackgroundScheduler()
        return self.__scheduler

    def handle_alarm_trends(self):
        """对外可调用入口：处理告警趋势。"""
        return self.__handle_alarm_trends()

    def __handle_alarm_trends(self):
        """处理告警趋势"""
        current_minute = _current_minute()
        if not cache.add(f"{CACHE_KEY_NODE_ALARM_TREND_LOCK}:{current_minute}", "1", timeout=70):
            return -1
        key = f"{CACHE_PREFIX_ALARM_TREND}{current_minute}"
        warning_count = get_node_warning_count()
        cache.set(key, warning_count, timeout=3600)
        return warning_count

    def sweep_stale_online_nodes(self) -> int:
        """以网关路由为准双向对账节点在线状态。

        - 路由缺失/过期且 online=True → 置离线（原有清扫行为）；
        - 路由存在且 online=False → 自愈置回在线：节点在长任务（如分钟级
          venv prepare）中心跳长时间停滞会使路由 TTL 过期、被置离线；心跳
          在同一条隧道上恢复后网关只重写路由、不产生新的连接事件，DB 状态
          将永久停留在离线（节点实际可用但调度入口判其离线）。本分支以
          网关路由为事实来源消除该状态漂移。

        返回本轮状态迁移总数（离线迁移 + 自愈迁移）；锁已被其他实例持有时
        返回 -1。
        """
        if not cache.add(CACHE_KEY_NODE_SWEEP_LOCK, "1", timeout=120):
            return -1
        transitioned = 0
        try:
            transitioned += self._sweep_offline_by_missing_route()
            transitioned += self._self_heal_online_by_live_route()
            return transitioned
        finally:
            cache.delete(CACHE_KEY_NODE_SWEEP_LOCK)

    def _sweep_offline_by_missing_route(self) -> int:
        """将网关在线路由缓存已过期的节点从 online=True 清扫为离线。"""
        transitioned = 0
        online_infos = Node_BaseInfo.objects.select_related("node").filter(online=True)
        for base_info in online_infos:
            node_uuid = str(base_info.node_id)
            if get_node_gateway_route(node_uuid):
                continue
            Node_BaseInfo.objects.filter(pk=base_info.pk, online=True).update(online=False)
            transitioned += 1
            try:
                from src.apps.dashboard.event_stream import notify_node_count_changed
                notify_node_count_changed()
            except Exception as exc:
                Log.warning(f"推送仪表盘节点计数变更失败: {exc}")
            from src.apps.node_manager.services.system_operations import NodeSystemOperationService
            NodeSystemOperationService.mark_node_offline(node_uuid)
            try:
                from src.apps.plugin.core.event_bus import EventBus
                EventBus().publish_sync(
                    "node.offline",
                    {"uuid": node_uuid, "name": base_info.node.name},
                )
            except Exception as exc:
                Log.warning(f"发布节点离线事件失败 node_uuid={node_uuid}: {exc}")
        return transitioned

    def _self_heal_online_by_live_route(self) -> int:
        """网关路由存在但 online=False 的节点自愈回在线，并恢复在线副作用。"""
        from src.apps.node_manager.models import Node_Event
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService
        from src.apps.node_manager.workers.gateway_terminal_handlers import _publish_plugin_event

        transitioned = 0
        offline_infos = Node_BaseInfo.objects.select_related("node").filter(online=False)
        for base_info in offline_infos:
            node_uuid = str(base_info.node_id)
            if not get_node_gateway_route(node_uuid):
                continue
            if not Node_BaseInfo.objects.filter(pk=base_info.pk, online=False).update(online=True):
                continue
            transitioned += 1
            Log.info(f"[NodeSweep] 节点 {node_uuid} 网关路由恢复，在线状态自愈为在线")
            try:
                Node_Event.objects.create(
                    node=base_info.node,
                    type="节点在线状态已恢复",
                    description="网关路由对账：长任务心跳中断后恢复",
                    end_time=timezone.now(),
                )
            except Exception as exc:
                Log.warning(f"写入节点在线自愈事件失败 node_uuid={node_uuid}: {exc}")
            try:
                from src.apps.dashboard.event_stream import notify_node_count_changed
                notify_node_count_changed()
            except Exception as exc:
                Log.warning(f"推送仪表盘节点计数变更失败: {exc}")
            try:
                NodeSystemOperationService.mark_node_online(node_uuid)
            except Exception as exc:
                Log.warning(f"标记系统维护操作在线失败 node={node_uuid}: {exc}")
            try:
                from src.apps.node_manager.utils.node_cache import (
                    sync_node_alarm_rule_cache,
                    sync_node_init_config_cache,
                )
                sync_node_alarm_rule_cache(node_uuid)
                sync_node_init_config_cache(node_uuid)
            except Exception as exc:
                Log.warning(f"[NodeSweep] 刷新节点告警规则/初始化配置缓存失败 node={node_uuid}: {exc}")
            try:
                from src.apps.screen.utils import screenUtil
                screenUtil.node_go_online({
                    "uuid": node_uuid,
                    "ip": "0.0.0.0",
                    "name": base_info.node.name,
                    "baseInfo": base_info,
                })
            except Exception as exc:
                Log.warning(f"[NodeSweep] screenUtil.node_go_online 异常 node={node_uuid}: {exc}")
            _publish_plugin_event("node.online", {"uuid": node_uuid, "name": base_info.node.name})
            try:
                from src.apps.plugin.core.manager import plugin_manager
                if base_info.node.capabilities != ["grpc_reverse_tunnel"] or base_info.node.safe_flags.get("load_plugins") is True:
                    plugin_manager.sync_enabled_node_plugins_for_node(node_uuid)
                plugin_manager.sync_disabled_plugins_for_node(node_uuid)
            except Exception as exc:
                Log.warning(f"[NodeSweep] 同步节点插件状态失败 node={node_uuid}: {exc}")
        return transitioned

    def expire_system_operations(self) -> int:
        """过期回收超时的系统操作，返回处理条数。"""
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService
        return NodeSystemOperationService.expire_overdue()

    def expire_system_management_operations(self) -> int:
        """过期回收超时的系统管理操作，返回处理条数。"""
        from src.apps.node_manager.services.system_management import NodeSystemManagementService
        return NodeSystemManagementService.expire_overdue()

    def recover_pending_system_operations(self) -> int:
        """恢复待处理的系统操作，返回处理条数。"""
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService
        return NodeSystemOperationService.recover_pending()

    def retry_system_operation_reservation_releases(self) -> int:
        """重试系统操作的预留释放，返回处理条数。"""
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService
        return NodeSystemOperationService.retry_reservation_releases()

    def expire_agent_upgrades(self) -> int:
        """过期回收超时的 Agent 升级，返回处理条数。"""
        from src.apps.node_manager.services.agent_upgrade import AgentUpgradeService
        return AgentUpgradeService.expire_overdue()

    def expire_diagnostic_artifacts(self) -> int:
        """过期清理诊断制品，返回处理条数。"""
        from src.apps.node_manager.services.diagnostics import NodeDiagnosticService
        return NodeDiagnosticService.expire_due()

    def expire_stalled_network_diagnostics(self) -> int:
        """过期回收停滞的网络诊断，返回处理条数。"""
        from src.apps.node_manager.services.network_diagnostics import NodeNetworkDiagnosticService
        return NodeNetworkDiagnosticService.expire_stalled()

    def expire_system_log_exports(self) -> int:
        """过期清理系统日志导出，返回处理条数。"""
        from src.apps.node_manager.services.system_logs import NodeSystemLogService
        return NodeSystemLogService.expire_due()

    def expire_system_log_follows(self) -> int:
        """过期清理系统日志跟踪，返回处理条数。"""
        from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService
        return NodeSystemLogFollowService.expire_due()

    def expire_maintenance_windows(self) -> int:
        """过期清理维护窗口并清理已禁用插件的租约，返回处理条数。"""
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
        from src.apps.node_manager.services.plugin_maintenance import cleanup_disabled_plugin_leases
        return NodeMaintenanceModeService.expire_due() + cleanup_disabled_plugin_leases()

    def advance_maintenance_drains(self) -> int:
        """推进维护模式 draining 状态，返回处理条数。"""
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
        return NodeMaintenanceModeService.advance_draining()

    def expire_maintenance_previews(self) -> int:
        """过期清理维护预览，返回处理条数。"""
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService
        return MaintenancePreviewService.expire_due()

    def cleanup_stale_import_uploads(self) -> int:
        """有界清理过期的节点列表上传块与合并预览文件。"""
        from src.apps.node_manager.services.import_upload_cleanup import (
            cleanup_stale_node_import_uploads,
        )

        return cleanup_stale_node_import_uploads().deleted

    def expire_storage_operations(self) -> int:
        """把超时的磁盘操作标记为失败，释放单节点互斥锁。"""
        from src.apps.node_manager.services.storage import NodeStorageOperation

        now = timezone.now()
        return NodeStorageOperation.objects.filter(
            status__in=NodeStorageOperation.ACTIVE_STATUSES,
            deadline_at__lt=now,
        ).update(
            status=NodeStorageOperation.Status.TIMEOUT,
            error_code="OPERATION_TIMEOUT",
            error_message="操作超时未收到节点回执",
            completed_at=now,
        )

    def expire_storage_data_root_changes(self) -> int:
        """把超时未回执的数据根迁移标记为失败。"""
        from src.apps.node_manager.services.storage import expire_data_root_changes

        return expire_data_root_changes()

    def expire_system_user_operations(self) -> int:
        """把超时未回执的系统用户操作标记为超时。

        超时后节点仍可能回执；``handle_result`` 会拒绝推进已终态记录，
        因此这里可以安全地先置超时。
        """
        from src.apps.node_manager.services.system_users import SystemUserService

        return SystemUserService.expire_overdue()

    def expire_storage_health_samples(self) -> int:
        """按设置的天数清理磁盘健康采样，避免趋势表无限增长。"""
        from datetime import timedelta

        from src.apps.node_manager.models import NodeStorageHealth
        from src.apps.node_manager.services.storage_settings import storage_settings

        settings = storage_settings()
        cutoff = timezone.now() - timedelta(days=int(settings["health_retention_days"]))
        deleted, _ = NodeStorageHealth.objects.filter(collected_at__lt=cutoff).delete()
        return deleted
