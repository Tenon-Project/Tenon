"""节点域对插件公开的、最终用户范围受控的系统服务。"""

from __future__ import annotations

import re
import hashlib
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from django.core.cache import cache
from src.util.cache_keys import (
    CACHE_PREFIX_NODE_GPU_INDEX_RESULT, CACHE_PREFIX_NODE_GPU_INDEX_PENDING, CACHE_PREFIX_NODE_GPU_INDEX_SLOT,
    CACHE_TTL_NODE_GPU_INDEX_RESULT, CACHE_TTL_NODE_GPU_INDEX_PENDING, CACHE_TTL_NODE_GPU_INDEX_SLOT,
)

from src.apps.node_manager.utils.nodeUtil import _reported_cpu_model, aggregate_disk_storage_bytes
from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationSpec,
    SystemServiceSpec,
)
from src.plugin_sdk.errors import PluginNotFoundError, PluginPermissionError, PluginConflictError, PluginUnavailableError
from src.plugin_sdk.system.nodes import (
    NodeCountRequest,
    NodeCountResponse,
    NodeDetail,
    NodeAcceleratorInventoryRequest,
    NodeAcceleratorInventoryResponse,
    NodeGpuIndex,
    NodeGpuIndexCollectResult,
    NodeGpuIndexRequest,
    NodeGpuIndexSnapshot,
    NodeDetailRequest,
    NodeEvent,
    NodeEventsRequest,
    NodeEventsResponse,
    NodeListRequest,
    NodeListResponse,
    NodeSummary,
    NodeNetworkInterface,
    NodeProcess,
    NodeRuntimeRequest,
    NodeRuntimeSnapshot,
    NodePerformancePoint,
    NodePerformanceRequest,
    NodePerformanceResponse,
)
from src.plugin_sdk.system.node_install import (
    RepairCommandRequest,
    RepairCommandResult,
    RepairContext,
    RepairContextRequest,
    RepairSession,
    RepairSessionRequest,
)
from src.plugin_sdk.system.node_maintenance import (
    NodeDiagnosticJob,
    NodeDiagnosticReadRequest,
    NodeDiagnosticStartRequest,
    NodeMaintenanceCancelRequest,
    NodeMaintenanceOperation,
    NodeMaintenanceOperationRequest,
    NodeMaintenanceMode,
    NodeMaintenanceModeEnterRequest,
    BackgroundMaintenanceRequest,
    NodeMaintenanceModeExitRequest,
    NodeMaintenanceModeRequest,
    NodeMaintenancePreview,
    NodeMaintenancePreviewReadRequest,
    NodeMaintenancePreviewRequest,
    NodeMaintenancePreflight,
    NodeMaintenancePreflightRequest,
    NodeMaintenanceProfile,
    NodeMaintenanceProfileRequest,
    NodeMaintenanceStartRequest,
    NodeNetworkDiagnostic,
    NodeNetworkDiagnosticReadRequest,
    NodeNetworkDiagnosticStartRequest,
)
from src.plugin_sdk.system.node_system_management import (
    NodeSystemManagementCapabilities, NodeSystemManagementCapabilitiesRequest,
    NodeSystemManagementOperation, NodeSystemManagementOperationRequest,
    NodeSystemManagementStartRequest,
)
from src.plugin_sdk.system.node_system_operations import (
    NodeSystemOperation,
    NodeSystemOperationRequest,
    NodeSystemOperationStartRequest,
)
from src.apps.node_manager.services.node_installer.plugin_service import (
    attach_repair_session,
    execute_repair_command,
    read_repair_context,
)


def _actor(identity: PluginInvocationIdentity):
    """从插件调用身份解析最终用户对象。

    Args:
        identity: 插件调用身份。

    Returns:
        可用的最终用户对象。

    Raises:
        PluginPermissionError: 缺少最终用户身份，或最终用户不存在/已被禁用。
    """
    if identity.final_user_id is None:
        raise PluginPermissionError("系统服务调用缺少最终用户身份")
    from src.apps.user_manager.models import User

    try:
        return User.objects.get(id=identity.final_user_id, disable=False)
    except User.DoesNotExist as exc:
        raise PluginPermissionError("最终用户不可用") from exc


def _visible_nodes(actor):
    """返回最终用户可见的节点查询集；超级用户返回全部节点。

    Args:
        actor: 最终用户对象。

    Returns:
        按访问策略过滤后的节点查询集。
    """
    from src.apps.core.authz.service import default_authorization_service
    from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository
    from src.apps.node_manager.models import Node

    queryset = Node.objects.all()
    if default_authorization_service.is_superuser(actor):
        return queryset
    return GroupAccessRepository.filter_visible_nodes(actor, queryset)


def _group_ids(node) -> tuple[str, ...]:
    """返回节点所属集群 ID 的排序元组。

    Args:
        node: 节点对象。

    Returns:
        按字符串排序后的集群 ID 元组。
    """
    return tuple(sorted(str(membership.group_id) for membership in node.group_memberships.all()))


def _base_info_or_none(node):
    """读取节点基础信息，不存在时返回 None。

    Args:
        node: 节点对象。

    Returns:
        节点基础信息对象或 None。
    """
    from src.apps.node_manager.models import Node_BaseInfo

    try:
        return node.node_baseinfo
    except Node_BaseInfo.DoesNotExist:
        return None


def _summary(node) -> NodeSummary:
    """由节点与基础信息构建插件侧节点摘要 DTO。

    Args:
        node: 节点对象。

    Returns:
        节点摘要对象。
    """
    base_info = _base_info_or_none(node)
    online = bool(base_info is not None and base_info.online)
    architecture = (str(base_info.architecture or "") if base_info else "") or str(node.inventory_cpu_architecture or "")
    total = base_info.storage_total_bytes if base_info else 0
    free = base_info.storage_free_bytes if base_info else 0
    if base_info and not total:
        total, free = aggregate_disk_storage_bytes(base_info.disk_list.all())
    return NodeSummary(
        storage_total_bytes=total,
        storage_free_bytes=free,
        node_id=str(node.uuid),
        name=str(node.name),
        status="online" if online else "offline",
        group_ids=_group_ids(node),
        cpu_model=_reported_cpu_model(base_info.cpu_model if base_info else "", architecture) or _reported_cpu_model(node.inventory_cpu_model, architecture),
        cpu_count=int(base_info.processor_count or base_info.core_count or 0) if base_info else 0,
        memory_bytes=int(base_info.memory_total or 0) if base_info else 0,
        architecture=architecture,
        os_family=str(base_info.system or "") if base_info else "",
    )


def _with_inventory_cpu_model(queryset):
    """为节点查询集附加最近一次清单快照中的 CPU 型号注解。

    Args:
        queryset: 节点查询集。

    Returns:
        带 ``inventory_cpu_model`` 注解的查询集。
    """
    from django.db.models import OuterRef, Subquery
    from django.db.models.fields.json import KeyTextTransform

    from src.apps.node_manager.models import NodeInventorySnapshot

    latest_model = (
        NodeInventorySnapshot.objects.filter(node_id=OuterRef("pk"), is_current=True)
        .order_by("-collected_at")
        .annotate(cpu_model=KeyTextTransform("model", "inventory__cpu"))
        .values("cpu_model")[:1]
    )
    latest_architecture = (
        NodeInventorySnapshot.objects.filter(node_id=OuterRef("pk"), is_current=True)
        .order_by("-collected_at")
        .annotate(cpu_architecture=KeyTextTransform("architecture", "inventory"))
        .values("cpu_architecture")[:1]
    )
    return queryset.annotate(
        inventory_cpu_model=Subquery(latest_model),
        inventory_cpu_architecture=Subquery(latest_architecture),
    )


def list_visible_nodes(
    identity: PluginInvocationIdentity,
    request: NodeListRequest,
) -> NodeListResponse:
    """分页列出最终用户可见的节点。

    Args:
        identity: 插件调用身份。
        request: 节点列表请求（分页与在线过滤参数）。

    Returns:
        节点摘要分页响应。

    Raises:
        PluginPermissionError: 缺少最终用户身份或用户不可用。
        ValueError: 分页参数超出允许范围。
    """
    actor = _actor(identity)
    page, page_size = int(request.page), int(request.page_size)
    if page < 1 or not 1 <= page_size <= 500:
        raise ValueError("节点分页范围无效")
    queryset = _visible_nodes(actor).select_related("node_baseinfo").prefetch_related("group_memberships")
    if request.online_only:
        queryset = queryset.filter(node_baseinfo__online=True)
    total = queryset.count()
    offset = (page - 1) * page_size
    return NodeListResponse(
        nodes=tuple(_summary(node) for node in _with_inventory_cpu_model(queryset).prefetch_related("node_baseinfo__disk_list").order_by("uuid")[offset: offset + page_size]),
        total=total,
    )


def count_nodes(
    identity: PluginInvocationIdentity,
    request: NodeCountRequest,
) -> NodeCountResponse:
    """返回节点聚合数量。

    训练调度等插件需要判断「集群当前是否有可调度节点」，这个判断与
    节点组的按人访问策略无关；用 ``visible.list`` 会让未被授予任何节点组
    访问策略的普通用户在提交表单上看到零容量。这里只返回数量，不返回
    任何节点身份，因此不构成越权读取节点目录。
    """
    from src.apps.node_manager.models import Node_BaseInfo

    queryset = Node_BaseInfo.objects.all()
    if request.node_ids:
        scoped = {
            str(node_id).strip() for node_id in request.node_ids if str(node_id).strip()
        }
        if not scoped:
            raise ValueError("node_ids 不能只包含空白节点标识")
        # ``Node_BaseInfo`` 通过外键指向节点，按节点 UUID 收窄范围。
        queryset = queryset.filter(node__uuid__in=scoped)
    return NodeCountResponse(
        total=queryset.count(),
        online=queryset.filter(online=True).count(),
    )


def list_online_inventory_nodes(
    identity: PluginInvocationIdentity,
    request: NodeListRequest,
) -> NodeListResponse:
    """分页列出在线节点，仅供后台服务身份（worker/scheduler）调用。

    Args:
        identity: 插件调用身份，必须为无最终用户的后台服务身份。
        request: 节点列表请求，``online_only`` 必须为 True。

    Returns:
        在线节点摘要分页响应。

    Raises:
        PluginPermissionError: 调用身份不是后台服务身份。
        ValueError: 分页参数或在线过滤要求不满足。
    """
    if identity.final_user_id is not None or identity.source not in {"worker", "scheduler"}:
        raise PluginPermissionError("在线库存节点目录仅允许后台服务身份调用")
    page, page_size = int(request.page), int(request.page_size)
    if page < 1 or not 1 <= page_size <= 500 or request.online_only is not True:
        raise ValueError("在线库存节点分页范围无效")
    from src.apps.node_manager.models import Node

    queryset = (
        Node.objects.filter(node_baseinfo__online=True)
        .select_related("node_baseinfo")
        .prefetch_related("group_memberships")
        .order_by("uuid")
    )
    total = queryset.count()
    offset = (page - 1) * page_size
    return NodeListResponse(
        nodes=tuple(_summary(node) for node in _with_inventory_cpu_model(queryset).prefetch_related("node_baseinfo__disk_list")[offset: offset + page_size]),
        total=total,
    )


_NVIDIA_GPU_UUID = re.compile(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_GPU_INDEX_MAX_AGE = timedelta(seconds=300)
_GPU_INDEX_MAX_FUTURE = timedelta(seconds=5)
_GPU_INDEX_MAX_DEVICES = 128


def _gpu_index_route_identity(route, *, now):
    """校验网关活跃连接及连接代，不依赖陈旧在线标记。"""
    if not isinstance(route, dict) or not route.get("internal_grpc_addr"):
        return None
    gateway_id, epoch, owner = route.get("gateway_id"), route.get("conn_epoch"), route.get("owner_token")
    if any(type(value) is not str or not value for value in (gateway_id, epoch, owner)):
        return None
    try:
        connected = datetime.fromtimestamp(int(route["connected_at"]) / 1000, tz=timezone.utc)
        heartbeat = datetime.fromtimestamp(int(route["last_heartbeat_ms"]) / 1000, tz=timezone.utc)
    except (KeyError, TypeError, ValueError, OSError, OverflowError):
        return None
    if (heartbeat < connected or heartbeat > now + _GPU_INDEX_MAX_FUTURE
            or now - heartbeat > timedelta(seconds=90)):
        return None
    return gateway_id, epoch, connected, owner


def _gpu_index_rows(rows, *, health=False):
    """拒绝矛盾索引、异常类型及 MIG/非 NVIDIA 记录，不猜测缺失索引。"""
    if type(rows) is not list or len(rows) > _GPU_INDEX_MAX_DEVICES:
        return ()
    seen_ids, seen_indices = set(), set()
    devices = []
    for row in rows:
        if type(row) is not dict:
            return ()
        if not health and (row.get("type") != "GPU" or row.get("vendor") != "NVIDIA"):
            continue
        accelerator_id = row.get("gpu_uuid" if health else "id")
        index = row.get("gpu_index" if health else "index")
        if type(accelerator_id) is not str or not _NVIDIA_GPU_UUID.fullmatch(accelerator_id):
            # 不把未知 UUID、索引别名或 MIG 切片当作整卡。
            continue
        if type(index) is not int or not 0 <= index <= 65_535:
            return ()
        canonical_id = accelerator_id.lower()
        if canonical_id in seen_ids or index in seen_indices:
            return ()
        seen_ids.add(canonical_id)
        seen_indices.add(index)
        devices.append(NodeGpuIndex(accelerator_id=accelerator_id, index=index))
    return tuple(sorted(devices, key=lambda device: device.index))


_GPU_INDEX_COLLECT_OP = "inventory.gpu_indices.collect"
_GPU_INDEX_COLLECT_APPROVAL = "system:nodes:inventory.gpu_indices.collect"
_GPU_INDEX_COLLECT_SLOTS = 4
_GPU_INDEX_QUEUE_MAX_AGE = timedelta(seconds=10)


def _gpu_index_context(node_id):
    """读取当前节点启动、连接代与安全开关。"""
    from src.apps.node_manager.models import Node_BaseInfo
    from src.apps.node_manager.utils.node_cache import get_node_gateway_route
    base = Node_BaseInfo.objects.filter(node_id=node_id, online=True).values(
        "boot_time", "node__protocol_version", "node__capabilities", "node__safe_flags",
    ).first()
    if not base or not base["boot_time"] or base["boot_time"].tzinfo is None:
        return None
    capabilities, flags = base["node__capabilities"], base["node__safe_flags"]
    if (base["node__protocol_version"] < 26 or type(capabilities) is not list
            or not {"gpu_health_collect", "node:gpu_health_collect"}.intersection(capabilities)
            or type(flags) is not dict or flags.get("gpu_health_collect") is not True):
        return None
    now = datetime.now(timezone.utc)
    route = _gpu_index_route_identity(get_node_gateway_route(node_id), now=now)
    if route is None:
        return None
    return base["boot_time"], route, now


def _gpu_index_context_fingerprint(context):
    boot, route, _ = context
    # owner_token is used only for generation equality, never returned or logged.
    return hashlib.sha256(json.dumps((boot.isoformat(), route[0], route[1], route[2].isoformat(), route[3]),
                                     separators=(",", ":")).encode()).hexdigest()


def _read_gpu_index_direct(node_id, context):
    boot, route, now = context
    saved = cache.get(CACHE_PREFIX_NODE_GPU_INDEX_RESULT + node_id)
    if type(saved) is not dict or saved.get("fingerprint") != _gpu_index_context_fingerprint(context):
        return None
    try:
        observed = datetime.fromisoformat(saved["observed_at"])
        request_id = str(UUID(saved["request_id"]))
    except (KeyError, TypeError, ValueError):
        return None
    if (observed.tzinfo is None or request_id != saved["request_id"]
            or not max(boot, route[2], now - timedelta(seconds=CACHE_TTL_NODE_GPU_INDEX_RESULT))
            <= observed <= now + _GPU_INDEX_MAX_FUTURE):
        return None
    devices = _gpu_index_rows(saved.get("devices"), health=True)
    if not devices:
        return None
    end = _gpu_index_context(node_id)
    if end is None or _gpu_index_context_fingerprint(end) != _gpu_index_context_fingerprint(context):
        return None
    return NodeGpuIndexSnapshot(node_id=node_id, observed_at=observed.isoformat(), devices=devices)


def _gpu_index_redis():
    from src.util.redis_client import get_redis_client
    return get_redis_client(write=True)


def _gpu_index_lease_owned(key, token):
    value = _gpu_index_redis().get(key)
    if isinstance(value, bytes):
        value = value.decode("ascii")
    return value == token


def _gpu_index_take_lease(key, token, ttl):
    return bool(_gpu_index_redis().set(key, token, nx=True, ex=ttl))


def _gpu_index_release_lease(key, token):
    """仅释放本请求拥有的租约；Redis异常时由原TTL回收。"""
    try:
        _gpu_index_redis().eval(
            "if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) end return 0",
            1, key, token,
        )
    except Exception:
        pass


def collect_inventory_gpu_indices(identity: PluginInvocationIdentity, request: NodeGpuIndexRequest) -> NodeGpuIndexCollectResult:
    """在精确授权下投递后台固定 GPU 健康采集，不等待节点执行。"""
    if identity.final_user_id is not None or identity.source not in {"worker", "scheduler"}:
        raise PluginPermissionError("GPU 索引采集仅允许后台服务身份调用")
    if type(request.node_id) is not str:
        raise ValueError("节点 UUID 无效")
    node_id = str(UUID(request.node_id))
    context = _gpu_index_context(node_id)
    if context is None:
        raise PluginUnavailableError("节点离线或未开启受控 GPU 健康采集", retry_after=60)
    if _read_gpu_index_direct(node_id, context) is not None:
        raise PluginConflictError("当前节点 GPU 索引已就绪", retry_after=1)
    request_id = str(uuid4())
    fingerprint = _gpu_index_context_fingerprint(context)
    pending_key = CACHE_PREFIX_NODE_GPU_INDEX_PENDING + node_id
    cooldown_key = CACHE_PREFIX_NODE_GPU_INDEX_PENDING + "cooldown:" + node_id
    if _gpu_index_lease_owned(cooldown_key, fingerprint):
        raise PluginUnavailableError("节点 GPU 索引采集失败，等待下一轮重试", retry_after=30)
    if not _gpu_index_take_lease(pending_key, request_id, CACHE_TTL_NODE_GPU_INDEX_PENDING):
        raise PluginConflictError("正在采集可信 GPU 索引", retry_after=5)
    slot = next((i for i in range(_GPU_INDEX_COLLECT_SLOTS)
                 if _gpu_index_take_lease(CACHE_PREFIX_NODE_GPU_INDEX_SLOT + str(i), request_id,
                                          CACHE_TTL_NODE_GPU_INDEX_SLOT)), None)
    if slot is None:
        _gpu_index_release_lease(pending_key, request_id)
        raise PluginUnavailableError("GPU 索引采集繁忙，等待下一轮", retry_after=2)
    from src.apps.workers.task_queue import TaskQueue
    try:
        TaskQueue.enqueue(
            queue="command_dispatch", task_type="node.gpu_index.collect",
            payload={"node_id":node_id,"request_id":request_id,"fingerprint":fingerprint,
                     "queued_at":datetime.now(timezone.utc).isoformat(),"slot":slot,"plugin_id":identity.caller_plugin_id},
            idempotency_key=f"gpu-index:{request_id}", coalesce_key=f"gpu-index:{node_id}",
        )
    except Exception:
        _gpu_index_release_lease(CACHE_PREFIX_NODE_GPU_INDEX_SLOT + str(slot), request_id)
        _gpu_index_release_lease(pending_key, request_id)
        raise
    return NodeGpuIndexCollectResult(node_id=node_id, request_id=request_id)


def _gpu_index_collect_authorized(plugin_id):
    """后台出队时复查仍宣告且已经批准该独立操作。"""
    from src.apps.plugin.models import Plugin
    row = Plugin.objects.filter(name=plugin_id, status="enabled", validation_status="valid").values(
        "manifest", "approved_permissions",
    ).first()
    if row is None or _GPU_INDEX_COLLECT_APPROVAL not in (row["approved_permissions"] or ()):
        return False
    manifest = row["manifest"]
    if type(manifest) is not dict or type(manifest.get("api_version")) is not int or manifest["api_version"] != 2:
        return False
    services = manifest.get("system_services")
    if type(services) is not dict or type(services.get("nodes")) is not list:
        return False
    return any(type(operation) is dict and operation.get("operation") == _GPU_INDEX_COLLECT_OP
               for operation in services["nodes"])


def execute_inventory_gpu_index_collection(payload: dict) -> dict:
    """执行由受授权宿主入口认领的固定 typed GPU 采集并绑定当前连接。"""
    if type(payload) is not dict or set(payload) != {"node_id","request_id","fingerprint","queued_at","slot","plugin_id"}:
        raise ValueError("GPU 索引采集工作载荷无效")
    node_id, request_id = str(UUID(payload["node_id"])), str(UUID(payload["request_id"]))
    fingerprint, slot, plugin_id = payload["fingerprint"], payload["slot"], payload["plugin_id"]
    if (node_id != payload["node_id"] or request_id != payload["request_id"] or type(slot) is not int
            or not 0 <= slot < _GPU_INDEX_COLLECT_SLOTS or type(fingerprint) is not str
            or not re.fullmatch("[0-9a-f]{64}",fingerprint)
            or type(plugin_id) is not str or not plugin_id or len(plugin_id)>100):
        raise ValueError("GPU 索引采集工作载荷无效")
    pending_key, slot_key = CACHE_PREFIX_NODE_GPU_INDEX_PENDING+node_id, CACHE_PREFIX_NODE_GPU_INDEX_SLOT+str(slot)

    def lease_owned():
        return _gpu_index_lease_owned(pending_key, request_id) and _gpu_index_lease_owned(slot_key, request_id)

    if not lease_owned():
        return {"status":"denied"}
    if not _gpu_index_take_lease(CACHE_PREFIX_NODE_GPU_INDEX_PENDING + "running:" + request_id, request_id,
                                CACHE_TTL_NODE_GPU_INDEX_PENDING):
        return {"status":"duplicate"}
    rpc_attempted = succeeded = False
    try:
        queued_at = datetime.fromisoformat(payload["queued_at"])
        now = datetime.now(timezone.utc)
        if queued_at.tzinfo is None or not now-_GPU_INDEX_QUEUE_MAX_AGE <= queued_at <= now:
            return {"status":"expired"}
        if not _gpu_index_collect_authorized(plugin_id):
            return {"status":"denied"}
        context = _gpu_index_context(node_id)
        if context is None or _gpu_index_context_fingerprint(context) != fingerprint:
            return {"status":"stale"}
        # Queue age <=10s, typed RPC timeout=30s; leave a safety margin before lease expiry.
        from src.apps.node_manager.rpc.diagnostics import default_diagnostics_rpc
        from src.apps.node_manager.services.gpu_health import _normalize_report
        from src.apps.core.realtime.gateway_client import GatewayRpcError
        rpc_attempted = True
        try:
            response = default_diagnostics_rpc.collect_gpu_health(node_id, request_id=request_id)
        except GatewayRpcError:
            return {"status":"rpc_unavailable"}
        if type(response) is not dict or response.get("request_id") != request_id or response.get("ok") is not True:
            return {"status":"invalid_response"}
        raw = response.get("result")
        if type(raw) is not dict or raw.get("supported") is not True or raw.get("source") != "nvidia-smi":
            return {"status":"invalid_response"}
        raw_devices = _gpu_index_rows(raw.get("devices"), health=True)
        report, _reason = _normalize_report(raw)
        if not raw_devices or report is None or _gpu_index_rows(report.get("devices"), health=True) != raw_devices:
            return {"status":"invalid_response"}
        observed = datetime.now(timezone.utc)
        after = _gpu_index_context(node_id)
        if (after is None or _gpu_index_context_fingerprint(after) != fingerprint
                or not lease_owned() or not _gpu_index_collect_authorized(plugin_id)):
            return {"status":"stale"}
        cache.set(CACHE_PREFIX_NODE_GPU_INDEX_RESULT + node_id, {
            "fingerprint":fingerprint, "observed_at":observed.isoformat(), "request_id":request_id,
            "devices":[{"gpu_uuid":item.accelerator_id,"gpu_index":item.index} for item in raw_devices],
        }, timeout=CACHE_TTL_NODE_GPU_INDEX_RESULT)
        succeeded = True
        return {"status":"ready","devices":len(raw_devices)}
    finally:
        if rpc_attempted and not succeeded:
            try:
                if lease_owned():
                    _gpu_index_redis().set(CACHE_PREFIX_NODE_GPU_INDEX_PENDING+"cooldown:"+node_id, fingerprint, ex=30)
            except Exception:
                pass
        _gpu_index_release_lease(slot_key, request_id)
        _gpu_index_release_lease(pending_key, request_id)


def read_inventory_accelerators(identity: PluginInvocationIdentity, request: NodeAcceleratorInventoryRequest) -> NodeAcceleratorInventoryResponse:
    """仅获准后台任务读取限定节点的实时加速器增量观测。"""
    if identity.final_user_id is not None or identity.source not in {"worker", "scheduler"}:
        raise PluginPermissionError("实时加速器清单仅允许后台服务身份调用")
    from src.apps.node_manager.services.accelerator_realtime import read_realtime_accelerators
    return read_realtime_accelerators(request.node_ids)


def read_inventory_gpu_indices(
    identity: PluginInvocationIdentity, request: NodeGpuIndexRequest,
) -> NodeGpuIndexSnapshot:
    """仅后台获准调用可读取指定在线节点当前连接内的新鲜物理索引。"""
    if identity.final_user_id is not None or identity.source not in {"worker", "scheduler"}:
        raise PluginPermissionError("GPU 索引清单仅允许后台服务身份调用")
    if type(request.node_id) is not str:
        raise ValueError("节点 UUID 无效")
    node_id = str(UUID(request.node_id))
    from src.apps.node_manager.models import NodeGpuHealthSnapshot
    from src.apps.node_manager.utils.node_cache import get_node_usage

    empty = NodeGpuIndexSnapshot(node_id=node_id, observed_at="", devices=())
    context = _gpu_index_context(node_id)
    if context is None:
        return empty
    boot, start, now = context
    earliest = max(boot, start[2], now - _GPU_INDEX_MAX_AGE)
    direct = _read_gpu_index_direct(node_id, context)
    if direct is not None:
        return direct

    def fresh(ts):
        return ts is not None and earliest <= ts <= now + _GPU_INDEX_MAX_FUTURE

    usage = get_node_usage(node_id)
    observed = None
    if type(usage) is dict:
        raw_timestamp = usage.get("timestamp")
        try:
            if type(raw_timestamp) is str and len(raw_timestamp) <= 64:
                observed = datetime.fromisoformat(raw_timestamp.replace("Z", "+00:00"))
                if observed.tzinfo is None:
                    observed = None
        except ValueError:
            pass
    health = NodeGpuHealthSnapshot.objects.filter(
        node_id=node_id, is_current=True, collected_at__gte=earliest,
        collected_at__lte=now + _GPU_INDEX_MAX_FUTURE,
    ).order_by("-collected_at").values("collected_at", "report").first()
    if health is None:
        return empty
    health_observed = health["collected_at"]
    report = health["report"]
    if (not fresh(health_observed) or type(report) is not dict
            or report.get("supported") is not True or report.get("source") != "nvidia-smi"):
        return empty
    devices = _gpu_index_rows(report.get("devices"), health=True)
    if fresh(observed):
        # 现有网关快照只有接收时刻，无连接代标签。必须与本连接内
        # 的独立受控 GPU 健康采集结果一致，不单独信任遥测长流。
        if _gpu_index_rows(usage.get("accelerators")) != devices:
            return empty
        observed = min(observed, health_observed)
    else:
        observed = health_observed

    end = _gpu_index_context(node_id)
    if not devices or end is None or _gpu_index_context_fingerprint(end) != _gpu_index_context_fingerprint(context):
        return empty
    return NodeGpuIndexSnapshot(node_id=node_id, observed_at=observed.isoformat(), devices=devices)


def read_node_detail(identity: PluginInvocationIdentity, request: NodeDetailRequest) -> NodeDetail:
    """读取单个节点的详情与当前资源使用率。

    Args:
        identity: 插件调用身份。
        request: 节点详情请求。

    Returns:
        节点详情对象。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用。
    """
    actor = _actor(identity)
    node = (
        _visible_nodes(actor)
        .filter(uuid=request.node_id)
        .select_related("node_baseinfo")
        .prefetch_related("group_memberships")
        .first()
    )
    if node is None:
        raise PluginNotFoundError("节点不存在或不在当前用户范围内")
    base_info = _base_info_or_none(node)
    from src.apps.node_manager.utils.node_cache import get_node_usage

    raw_usage = get_node_usage(str(node.uuid))
    usage = raw_usage if isinstance(raw_usage, dict) else {}

    def percentage(name: str) -> float:
        """读取指定资源的使用率并钳制到 0-100 区间。"""
        value = usage.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return 0.0
        return max(0.0, min(float(value), 100.0))

    return NodeDetail(
        node_id=str(node.uuid),
        name=str(node.name),
        status="online" if bool(base_info is not None and base_info.online) else "offline",
        hostname=str(base_info.hostname or "") if base_info is not None else "",
        group_ids=_group_ids(node),
        os_family=str(base_info.system or "") if base_info is not None else "",
        cpu_usage=percentage("cpu"),
        memory_usage=percentage("memory"),
        disk_usage=percentage("disk"),
        last_heartbeat="",
    )


def read_node_events(identity: PluginInvocationIdentity, request: NodeEventsRequest) -> NodeEventsResponse:
    """读取节点最近发生的事件列表。

    Args:
        identity: 插件调用身份。
        request: 节点事件请求（节点 ID 与数量上限）。

    Returns:
        节点事件响应。

    Raises:
        ValueError: 事件数量超出 1-500 范围。
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用。
    """
    actor = _actor(identity)
    limit = int(request.limit)
    if not 1 <= limit <= 500:
        raise ValueError("节点事件数量超出范围")
    node = _visible_nodes(actor).filter(uuid=request.node_id).first()
    if node is None:
        raise PluginNotFoundError("节点不存在或不在当前用户范围内")
    from src.apps.node_manager.models import Node_Event

    events = Node_Event.objects.filter(node=node).order_by("-start_time")[:limit]
    return NodeEventsResponse(
        events=tuple(
            NodeEvent(
                event_id=str(event.id),
                event_type=str(event.type),
                occurred_at=event.start_time.isoformat(),
                summary=str(event.description or ""),
            )
            for event in events
        )
    )


def read_node_runtime(identity: PluginInvocationIdentity, request: NodeRuntimeRequest) -> NodeRuntimeSnapshot:
    """读取节点运行时快照：资源使用率、网络接口与进程列表。

    Args:
        identity: 插件调用身份。
        request: 运行时请求（节点 ID 与进程数量上限）。

    Returns:
        节点运行时快照对象。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        ValueError: 进程数量范围无效。
        PluginPermissionError: 最终用户身份不可用。
    """
    actor = _actor(identity)
    node = _visible_nodes(actor).filter(uuid=request.node_id).first()
    if node is None:
        raise PluginNotFoundError("节点不存在或不在当前用户范围内")
    if isinstance(request.process_limit, bool) or not 1 <= int(request.process_limit) <= 200:
        raise ValueError("进程数量范围无效")
    from src.apps.node_manager.utils.node_cache import get_node_usage

    raw_usage = get_node_usage(str(node.uuid))
    usage = raw_usage if isinstance(raw_usage, dict) else {}

    def percentage(value: object) -> float:
        """将任意遥测数值钳制为 0-100 的浮点使用率。"""
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return 0.0
        return max(0.0, min(float(value), 100.0))

    raw_network = usage.get("network", usage.get("network_usage", ()))
    network_rows: list[NodeNetworkInterface] = []
    if isinstance(raw_network, dict):
        raw_network = [
            {"name": name, **values}
            for name, values in raw_network.items()
            if isinstance(name, str) and isinstance(values, dict)
        ]
    if isinstance(raw_network, list):
        for item in raw_network[:128]:
            if not isinstance(item, dict):
                continue
            name = item.get("name", item.get("port_name"))
            sent = item.get("bytes_sent", 0)
            received = item.get("bytes_received", item.get("bytes_recv", 0))
            if (
                type(name) is not str or not name or len(name) > 128
                or isinstance(sent, bool) or not isinstance(sent, int) or sent < 0
                or isinstance(received, bool) or not isinstance(received, int) or received < 0
            ):
                continue
            network_rows.append(NodeNetworkInterface(name, sent, received))

    raw_processes = cache.get(f"node_{node.uuid}_process_list")
    process_values = raw_processes.get("process_list", ()) if isinstance(raw_processes, dict) else ()
    processes: list[NodeProcess] = []
    if isinstance(process_values, list):
        for item in process_values:
            if len(processes) >= int(request.process_limit):
                break
            if not isinstance(item, dict):
                continue
            pid = item.get("pid")
            name = item.get("name")
            cpu = item.get("cpu", item.get("cpu_percent", 0))
            memory = item.get("memory", item.get("memory_percent", 0))
            status = item.get("status", "")
            if (
                isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0
                or type(name) is not str or not name or len(name) > 256
                or type(status) is not str or len(status) > 64
            ):
                continue
            processes.append(NodeProcess(
                pid=pid,
                name=name,
                cpu=percentage(cpu),
                memory=percentage(memory),
                status=status,
            ))
    return NodeRuntimeSnapshot(
        node_id=str(node.uuid),
        cpu_usage=percentage(usage.get("cpu", usage.get("cpu_usage", 0))),
        memory_usage=percentage(usage.get("memory", usage.get("memory_usage", 0))),
        disk_usage=percentage(usage.get("disk", usage.get("disk_usage", 0))),
        network=tuple(network_rows),
        processes=tuple(processes),
    )


def read_node_performance(
    identity: PluginInvocationIdentity,
    request: NodePerformanceRequest,
) -> NodePerformanceResponse:
    """从 TDengine 读取节点指定指标的历史性能数据。

    Args:
        identity: 插件调用身份。
        request: 性能历史请求（节点 ID、指标、时间范围）。

    Returns:
        节点性能历史响应。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        ValueError: 指标无效、时间范围无效或缺少时区。
        PluginPermissionError: 最终用户身份不可用。
    """
    from datetime import datetime, timezone

    actor = _actor(identity)
    node = (
        _visible_nodes(actor)
        .select_related("node_baseinfo")
        .filter(uuid=request.node_id)
        .first()
    )
    if node is None:
        raise PluginNotFoundError("节点不存在或不在当前用户范围内")
    metric = str(request.metric).strip().lower()
    if metric not in {"cpu", "memory", "disk", "network"}:
        raise ValueError("节点历史性能指标无效")
    try:
        start = datetime.fromisoformat(str(request.start_time).replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(request.end_time).replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("节点历史性能时间范围无效") from exc
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("节点历史性能时间必须包含时区")
    start = start.astimezone(timezone.utc)
    end = end.astimezone(timezone.utc)
    if start >= end or (end - start).total_seconds() > 7 * 24 * 60 * 60:
        raise ValueError("节点历史性能时间范围无效")

    from asgiref.sync import async_to_sync
    from src.apps.tdengine.query import TDengineQuery

    base_info = _base_info_or_none(node)
    memory_total = int(base_info.memory_total or 0) if base_info is not None else 0
    device = "disk_io" if metric == "disk" else metric
    rows = async_to_sync(TDengineQuery.query_performance_record)(
        str(node.uuid),
        start.isoformat(),
        end.isoformat(),
        device,
        int(base_info.processor_count or 0) if base_info is not None else 0,
        memory_total,
    )
    points: list[NodePerformancePoint] = []
    for row in rows[:10000]:
        if not isinstance(row, dict):
            continue
        cpu_usage = float(row.get("cpu_usage") or 0)
        memory_used = int(row.get("memory_used") or 0)
        disk_read = int(row.get("disk_io_read_bytes") or 0)
        disk_write = int(row.get("disk_io_write_bytes") or 0)
        network_rows: list[NodeNetworkInterface] = []
        for item in row.get("network_usage", ()):
            if not isinstance(item, dict):
                continue
            network_rows.append(NodeNetworkInterface(
                name=str(item.get("name") or ""),
                bytes_sent=max(0, int(item.get("bytes_sent") or 0)),
                bytes_received=max(0, int(item.get("bytes_recv") or 0)),
            ))
        if metric == "cpu":
            value = cpu_usage
        elif metric == "memory":
            value = (memory_used * 100.0 / memory_total) if memory_total > 0 else 0.0
        elif metric == "disk":
            value = float(max(0, disk_read) + max(0, disk_write))
        else:
            value = float(sum(item.bytes_sent + item.bytes_received for item in network_rows))
        points.append(NodePerformancePoint(
            timestamp=str(row.get("timestamp") or ""),
            value=max(0.0, value),
            cpu_usage=max(0.0, min(cpu_usage, 100.0)),
            memory_used=max(0, memory_used),
            memory_total=max(0, memory_total),
            disk_io_read_bytes=max(0, disk_read),
            disk_io_write_bytes=max(0, disk_write),
            network=tuple(network_rows[:128]),
        ))
    return NodePerformanceResponse(node_id=str(node.uuid), metric=metric, points=tuple(points))


def _maintenance_node(identity: PluginInvocationIdentity, node_id: str):
    """在最终用户可见范围内定位维护目标节点。

    Args:
        identity: 插件调用身份。
        node_id: 目标节点 ID。

    Returns:
        最终用户对象与节点对象的二元组。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用。
    """
    actor = _actor(identity)
    node = _visible_nodes(actor).select_related("node_baseinfo").filter(uuid=str(node_id)).first()
    if node is None:
        raise PluginNotFoundError("节点不存在或不在当前用户范围内")
    return actor, node


def _check_maintenance_permission(actor, operation: str) -> None:
    """按维护操作的风险等级校验最终用户所需权限。

    Args:
        actor: 最终用户对象。
        operation: 维护操作名称。

    Raises:
        PluginPermissionError: 最终用户不具备该操作对应的查看、执行或管理权限。
    """
    from src.apps.core.authz.service import default_authorization_service
    from src.util.permissions import (
        PERM_EXECUTE_NODE_SYSTEM_MAINTENANCE,
        PERM_MANAGE_NODE_SYSTEM_MAINTENANCE,
        PERM_VIEW_NODE_SYSTEM_MAINTENANCE,
    )

    read_operations = {
        "check_system_updates", "check_package_updates", "list_installed_packages", "search_packages",
        "get_package_info", "get_reboot_required",
    }
    high_risk_operations = {
        "remove_packages", "autoremove_packages", "install_system_updates",
        "upgrade_all_packages", "repair_package_manager", "release_upgrade",
    }
    permission = PERM_VIEW_NODE_SYSTEM_MAINTENANCE
    if operation not in read_operations:
        permission = PERM_EXECUTE_NODE_SYSTEM_MAINTENANCE
    if operation in high_risk_operations:
        permission = PERM_MANAGE_NODE_SYSTEM_MAINTENANCE
    if not default_authorization_service.check_user_permission(actor, permission):
        raise PluginPermissionError("最终用户没有节点系统维护权限")


def _maintenance_request(operation: str, packages: tuple[str, ...], update_ids: tuple[str, ...], query: str, package_kind: str, idempotency_key: str = ""):
    """构造并经服务层校验维护命令对象。

    Args:
        operation: 维护操作名称。
        packages: 软件包列表。
        update_ids: 更新标识列表。
        query: 搜索关键词。
        package_kind: 软件包类型（formula/cask）。
        idempotency_key: 幂等键。

    Returns:
        校验通过的维护命令对象。
    """
    from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

    return NodeMaintenanceService.validate_request({
        "operation": str(operation), "packages": list(packages), "update_ids": list(update_ids), "query": str(query),
        "package_kind": str(package_kind), "idempotency_key": str(idempotency_key),
    })


def read_node_maintenance_profile(identity: PluginInvocationIdentity, request: NodeMaintenanceProfileRequest) -> NodeMaintenanceProfile:
    """读取节点系统资料（操作系统、包管理器、更新能力等）。

    Args:
        identity: 插件调用身份。
        request: 系统资料读取请求。

    Returns:
        节点系统资料对象；节点未上报时返回 unrecognized 占位资料。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    _check_maintenance_permission(actor, "check_system_updates")
    from src.apps.node_manager.models import NodeSystemProfile
    from src.apps.node_manager.services.system_maintenance import _profile_data

    profile = NodeSystemProfile.objects.filter(node=node).first()
    if profile is None:
        return NodeMaintenanceProfile(
            node_id=str(node.uuid), support_state="unrecognized", os_family="", product_name="",
            version="", architecture="", package_manager="", capabilities=(), reboot_required=False,
            windows_update_api_supported=False, windows_update_service_state="", windows_update_policy_state="",
            windows_update_wsus_managed=False,
            message="节点尚未上报系统资料",
        )
    data = _profile_data(profile)
    return NodeMaintenanceProfile(
        node_id=str(node.uuid), support_state=str(data["support_state"]), os_family=str(data["os_family"]),
        product_name=str(data["product_name"]), version=str(data["version"]), architecture=str(data["architecture"]),
        package_manager=str(data["package_manager"]), capabilities=tuple(str(item) for item in data["capabilities"]),
        reboot_required=bool(data["reboot_required"]),
        windows_update_api_supported=bool(data["windows_update_api_supported"]),
        windows_update_service_state=str(data["windows_update_service_state"]),
        windows_update_policy_state=str(data["windows_update_policy_state"]),
        windows_update_wsus_managed=bool(data["windows_update_wsus_managed"]),
    )


def preflight_node_maintenance(identity: PluginInvocationIdentity, request: NodeMaintenancePreflightRequest) -> NodeMaintenancePreflight:
    """对维护操作执行提交前预检（风险等级、阻断项与确认/审批要求）。

    Args:
        identity: 插件调用身份。
        request: 维护预检请求。

    Returns:
        维护预检结果对象。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无对应维护权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    command = _maintenance_request(request.operation, request.packages, request.update_ids, request.query, request.package_kind)
    _check_maintenance_permission(actor, command.operation)
    from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

    data = NodeMaintenanceService.preflight(node, command)
    return NodeMaintenancePreflight(
        ok=bool(data["ok"]), risk_level=str(data["risk_level"]),
        blockers=tuple(dict(item) for item in data["blockers"]),
        requires_confirmation=bool(data["requires_confirmation"]),
        requires_approval=bool(data["requires_approval"]), agent_risk=str(data["agent_risk"]),
    )


def _maintenance_operation_payload(operation) -> NodeMaintenanceOperation:
    """将维护操作模型转换为插件侧 DTO。

    Args:
        operation: 维护操作模型对象。

    Returns:
        维护操作插件 DTO。
    """
    return NodeMaintenanceOperation(
        operation_id=str(operation.operation_id), node_id=str(operation.node_id), operation=str(operation.operation),
        status=str(operation.status), risk_level=str(operation.risk_level),
        requires_confirmation=operation.status == "waiting_confirmation",
        requires_approval=operation.status == "waiting_approval", reboot_required=bool(operation.reboot_required),
        error_code=str(operation.error_code or ""), error_message=str(operation.error_message or ""),
        approval_request_id=str(operation.approval_request_id or ""),
        progress=dict(operation.progress or {}), result=dict(operation.result or {}),
    )


def start_node_maintenance(identity: PluginInvocationIdentity, request: NodeMaintenanceStartRequest) -> NodeMaintenanceOperation:
    """创建并启动一次节点维护操作。

    Args:
        identity: 插件调用身份。
        request: 维护启动请求。

    Returns:
        维护操作对象。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无对应维护权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    command = _maintenance_request(request.operation, request.packages, request.update_ids, request.query, request.package_kind, request.idempotency_key)
    _check_maintenance_permission(actor, command.operation)
    from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

    operation, _confirmation_token = NodeMaintenanceService.create(node=node, actor=actor, command=command)
    # 二次确认令牌只能通过最终用户的 Panel 会话取得，插件和 Agent 永不接收它。
    return _maintenance_operation_payload(operation)


def read_node_maintenance_operation(identity: PluginInvocationIdentity, request: NodeMaintenanceOperationRequest) -> NodeMaintenanceOperation:
    """读取单个维护操作的状态与结果。

    Args:
        identity: 插件调用身份。
        request: 维护操作读取请求。

    Returns:
        维护操作对象。

    Raises:
        PluginNotFoundError: 维护任务不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    _check_maintenance_permission(actor, "check_system_updates")
    from src.apps.node_manager.models import NodeMaintenanceOperation as OperationModel

    operation = OperationModel.objects.filter(operation_id=request.operation_id, node=node).first()
    if operation is None:
        raise PluginNotFoundError("节点维护任务不存在或不在当前用户范围内")
    return _maintenance_operation_payload(operation)


def cancel_node_maintenance(identity: PluginInvocationIdentity, request: NodeMaintenanceCancelRequest) -> NodeMaintenanceOperation:
    """取消一个进行中的维护操作。

    Args:
        identity: 插件调用身份。
        request: 维护取消请求。

    Returns:
        取消后的维护操作对象。

    Raises:
        PluginNotFoundError: 维护任务不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无执行权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    _check_maintenance_permission(actor, "install_packages")
    from src.apps.node_manager.models import NodeMaintenanceOperation as OperationModel
    from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

    # 先以已验证的节点范围定位，禁止借 operation_id 取消其他可见/不可见节点的任务。
    if not OperationModel.objects.filter(operation_id=request.operation_id, node=node).exists():
        raise PluginNotFoundError("节点维护任务不存在或不在当前用户范围内")
    operation = NodeMaintenanceService.cancel(request.operation_id, actor, node=node)
    return _maintenance_operation_payload(operation)


def _check_node_permission(actor, permission: str, message: str) -> None:
    """校验最终用户是否持有指定权限码。

    Args:
        actor: 最终用户对象。
        permission: 权限码。
        message: 校验失败时的错误消息。

    Raises:
        PluginPermissionError: 最终用户未持有该权限。
    """
    from src.apps.core.authz.service import default_authorization_service

    if not default_authorization_service.check_user_permission(actor, permission):
        raise PluginPermissionError(message)


def _mode_payload(item, *, node_id: str) -> NodeMaintenanceMode:
    """将维护窗口模型转换为插件侧 DTO；窗口不存在时返回 none 状态占位对象。

    Args:
        item: 维护窗口模型对象或 None。
        node_id: 节点 ID（关键字参数）。

    Returns:
        维护模式对象。
    """
    if item is None:
        return NodeMaintenanceMode(window_id="", node_id=node_id, status="none")
    return NodeMaintenanceMode(
        window_id=str(item.window_id), node_id=str(item.node_id), status=str(item.status), reason=str(item.reason),
        task_strategy=str(item.task_strategy), drain_status=str(item.drain_status),
        expires_at=item.expires_at.isoformat() if item.expires_at else "",
        approval_request_id=str(item.approval_request_id or ""),
    )


def read_node_maintenance_mode(identity: PluginInvocationIdentity, request: NodeMaintenanceModeRequest) -> NodeMaintenanceMode:
    """读取节点当前维护模式状态（活跃、已过期或钩子失败阻断）。

    Args:
        identity: 插件调用身份。
        request: 维护模式读取请求。

    Returns:
        维护模式对象；无窗口时状态为 none。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_VIEW_NODE_SYSTEM_MAINTENANCE
    from src.apps.node_manager.models import NodeMaintenanceWindow
    from src.apps.node_manager.services.maintenance_mode import HOOK_FAILURE_BLOCKING_CODES

    _check_node_permission(actor, PERM_VIEW_NODE_SYSTEM_MAINTENANCE, "最终用户没有查看维护模式权限")
    from django.db.models import Q

    item = NodeMaintenanceWindow.objects.filter(node=node).filter(
        Q(status__in=(*NodeMaintenanceWindow.ACTIVE_STATUSES, NodeMaintenanceWindow.Status.EXPIRED))
        | Q(status=NodeMaintenanceWindow.Status.FAILED, error_code__in=HOOK_FAILURE_BLOCKING_CODES),
    ).order_by("-requested_at").first()
    return _mode_payload(item, node_id=str(node.uuid))


def background_node_maintenance(identity: PluginInvocationIdentity, request: BackgroundMaintenanceRequest) -> NodeMaintenanceMode:
    """处理后台维护租约的进入与退出，仅允许独立 worker 身份调用。

    Args:
        identity: 插件调用身份，必须为无最终用户的 worker 身份。
        request: 后台维护请求（进入/退出、原因、时长与幂等键）。

    Returns:
        维护模式对象。

    Raises:
        PluginPermissionError: 调用身份不是独立 worker。
        PluginNotFoundError: 节点不存在或后台维护租约不存在。
        PluginConflictError: 节点已有维护窗口，或幂等键绑定的参数已变化。
    """
    if identity.source != "worker" or identity.final_user_id is not None:
        raise PluginPermissionError("后台维护仅允许独立 worker 身份")
    import hashlib
    from datetime import timedelta
    from django.db import transaction
    from django.utils import timezone
    from src.apps.node_manager.models import Node, NodeMaintenanceWindow
    from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

    from src.apps.node_manager.services.plugin_maintenance import owner_prefix
    key = owner_prefix(identity.caller_plugin_id) + hashlib.sha256(request.idempotency_key.encode()).hexdigest()[:48]
    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=request.node_id).first()
        if node is None:
            raise PluginNotFoundError("节点不存在")
        item = NodeMaintenanceWindow.objects.filter(node=node, idempotency_key=key, requested_by=None).first()
        if item is None:
            if request.operation != "enter":
                raise PluginNotFoundError("后台维护租约不存在")
            if NodeMaintenanceWindow.objects.filter(node=node, status__in=NodeMaintenanceWindow.ACTIVE_STATUSES).exists():
                raise PluginConflictError("节点已有维护窗口")
            item = NodeMaintenanceWindow.objects.create(node=node, idempotency_key=key, reason=request.reason, task_strategy="drain", status="prechecking", expires_at=timezone.now() + timedelta(minutes=request.duration_minutes))
            transaction.on_commit(lambda: NodeMaintenanceModeService.process_approved(str(item.window_id)))
        elif request.operation == "enter" and (item.reason != request.reason or round((item.expires_at - item.requested_at).total_seconds() / 60) != request.duration_minutes):
            raise PluginConflictError("维护幂等键绑定的参数已变化")
        if request.operation == "exit":
            if item.status == NodeMaintenanceWindow.Status.EXITING:
                transaction.on_commit(lambda: NodeMaintenanceModeService.process_exit(str(item.window_id)))
            elif item.status != NodeMaintenanceWindow.Status.COMPLETED:
                item.status = NodeMaintenanceWindow.Status.EXITING
                item.save(update_fields=["status"])
                transaction.on_commit(lambda: NodeMaintenanceModeService.process_exit(str(item.window_id)))
    item.refresh_from_db()
    return _mode_payload(item, node_id=str(node.uuid))


def enter_node_maintenance_mode(identity: PluginInvocationIdentity, request: NodeMaintenanceModeEnterRequest) -> NodeMaintenanceMode:
    """以最终用户身份进入节点维护模式。

    Args:
        identity: 插件调用身份。
        request: 进入维护模式请求。

    Returns:
        维护模式对象。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无管理维护模式权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from datetime import timedelta
    from django.utils import timezone
    from src.util.permissions import PERM_MANAGE_NODE_SYSTEM_MAINTENANCE
    from src.apps.node_manager.services.maintenance_mode import MaintenanceModeRequest, NodeMaintenanceModeService

    _check_node_permission(actor, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE, "最终用户没有管理维护模式权限")
    item = NodeMaintenanceModeService.enter(MaintenanceModeRequest(
        node_uuid=str(node.uuid), reason=request.reason, idempotency_key=request.idempotency_key,
        task_strategy=request.task_strategy, expires_at=timezone.now() + timedelta(minutes=request.duration_minutes),
    ), actor=actor)
    return _mode_payload(item, node_id=str(node.uuid))


def exit_node_maintenance_mode(identity: PluginInvocationIdentity, request: NodeMaintenanceModeExitRequest) -> NodeMaintenanceMode:
    """退出指定窗口对应的节点维护模式。

    Args:
        identity: 插件调用身份。
        request: 退出维护模式请求。

    Returns:
        维护模式对象。

    Raises:
        PluginNotFoundError: 节点、维护窗口不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无管理维护模式权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_MANAGE_NODE_SYSTEM_MAINTENANCE
    from src.apps.node_manager.models import NodeMaintenanceWindow
    from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

    _check_node_permission(actor, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE, "最终用户没有管理维护模式权限")
    item = NodeMaintenanceWindow.objects.filter(window_id=request.window_id, node=node).first()
    if item is None:
        raise PluginNotFoundError("维护窗口不存在或不在当前用户范围内")
    return _mode_payload(NodeMaintenanceModeService.exit(str(item.window_id)), node_id=str(node.uuid))


def _diagnostic_payload(job) -> NodeDiagnosticJob:
    """将诊断任务模型转换为插件侧 DTO。

    Args:
        job: 诊断任务模型对象。

    Returns:
        诊断任务插件 DTO。
    """
    try:
        artifact = job.artifact
    except AttributeError:
        artifact = None
    return NodeDiagnosticJob(
        job_id=str(job.job_id), node_id=str(job.node_id), template=str(job.template), status=str(job.status),
        artifact_id=str(artifact.artifact_id) if artifact else "", size_bytes=int(artifact.size_bytes) if artifact else 0,
        error_code=str(job.error_code or ""), error_message=str(job.error_message or ""),
    )


def start_node_diagnostic(identity: PluginInvocationIdentity, request: NodeDiagnosticStartRequest) -> NodeDiagnosticJob:
    """按模板启动一次节点诊断包采集。

    Args:
        identity: 插件调用身份。
        request: 诊断启动请求（节点 ID、模板与幂等键）。

    Returns:
        诊断任务对象。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无采集诊断包权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_EXECUTE_NODE_DIAGNOSTICS
    from src.apps.node_manager.services.diagnostics import DiagnosticJobRequest, NodeDiagnosticService

    _check_node_permission(actor, PERM_EXECUTE_NODE_DIAGNOSTICS, "最终用户没有采集节点诊断包权限")
    return _diagnostic_payload(NodeDiagnosticService.create(
        DiagnosticJobRequest(str(node.uuid), request.template, request.idempotency_key), actor=actor,
    ))


def read_node_diagnostic(identity: PluginInvocationIdentity, request: NodeDiagnosticReadRequest) -> NodeDiagnosticJob:
    """读取单个诊断任务的状态与制品信息。

    Args:
        identity: 插件调用身份。
        request: 诊断读取请求。

    Returns:
        诊断任务对象。

    Raises:
        PluginNotFoundError: 诊断任务不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_VIEW_NODE_DIAGNOSTICS
    from src.apps.node_manager.models import NodeDiagnosticJob as JobModel

    _check_node_permission(actor, PERM_VIEW_NODE_DIAGNOSTICS, "最终用户没有查看节点诊断包权限")
    job = JobModel.objects.select_related("artifact").filter(job_id=request.job_id, node=node).first()
    if job is None:
        raise PluginNotFoundError("节点诊断任务不存在或不在当前用户范围内")
    return _diagnostic_payload(job)


def _network_diagnostic_payload(run) -> NodeNetworkDiagnostic:
    """将网络诊断运行模型转换为插件侧 DTO。

    Args:
        run: 网络诊断运行模型对象。

    Returns:
        网络诊断插件 DTO。
    """
    return NodeNetworkDiagnostic(
        run_id=str(run.run_id), node_id=str(run.node_id), kind=str(run.kind), target=str(run.target),
        port=int(run.port), status=str(run.status), result=dict(run.result or {}),
        error_code=str(run.error_code or ""), error_message=str(run.error_message or ""),
    )


def start_node_network_diagnostic(identity: PluginInvocationIdentity, request: NodeNetworkDiagnosticStartRequest) -> NodeNetworkDiagnostic:
    """启动一次节点网络诊断（时间诊断的目标固定为面板）。

    Args:
        identity: 插件调用身份。
        request: 网络诊断启动请求。

    Returns:
        网络诊断对象。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无执行网络诊断权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_EXECUTE_NODE_DIAGNOSTICS
    from src.apps.node_manager.services.network_diagnostics import NetworkDiagnosticRequest, NodeNetworkDiagnosticService

    _check_node_permission(actor, PERM_EXECUTE_NODE_DIAGNOSTICS, "最终用户没有执行网络诊断权限")
    return _network_diagnostic_payload(NodeNetworkDiagnosticService.create(NetworkDiagnosticRequest(
        node_uuid=str(node.uuid), kind=request.kind, target="panel" if request.kind == "time" else request.target,
        port=request.port, timeout_seconds=request.timeout_seconds, idempotency_key=request.idempotency_key,
    ), actor=actor))


def read_node_network_diagnostic(identity: PluginInvocationIdentity, request: NodeNetworkDiagnosticReadRequest) -> NodeNetworkDiagnostic:
    """读取单次网络诊断的状态与结果。

    Args:
        identity: 插件调用身份。
        request: 网络诊断读取请求。

    Returns:
        网络诊断对象。

    Raises:
        PluginNotFoundError: 诊断任务不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_VIEW_NODE_DIAGNOSTICS
    from src.apps.node_manager.models import NetworkDiagnosticRun

    _check_node_permission(actor, PERM_VIEW_NODE_DIAGNOSTICS, "最终用户没有查看网络诊断权限")
    run = NetworkDiagnosticRun.objects.filter(run_id=request.run_id, node=node).first()
    if run is None:
        raise PluginNotFoundError("节点网络诊断任务不存在或不在当前用户范围内")
    return _network_diagnostic_payload(run)


def _preview_payload(preview) -> NodeMaintenancePreview:
    """将维护预览模型转换为插件侧 DTO。

    Args:
        preview: 维护预览模型对象。

    Returns:
        维护预览插件 DTO。
    """
    snapshot = preview.snapshot if isinstance(preview.snapshot, dict) else {}
    return NodeMaintenancePreview(
        preview_id=str(preview.preview_id), node_id=str(preview.node_id),
        kind="docker" if preview.kind == "docker_space" else "package_cache", status=str(preview.status),
        estimated_reclaimable_bytes=int(snapshot.get("estimated_reclaimable_bytes") or 0),
        selectable_item_count=preview.items.filter(selectable=True, protected=False).count(),
        protected_item_count=preview.items.filter(protected=True).count(),
        expires_at=preview.expires_at.isoformat() if preview.expires_at else "", error_message=str(preview.error_message or ""),
    )


def request_node_maintenance_preview(identity: PluginInvocationIdentity, request: NodeMaintenancePreviewRequest) -> NodeMaintenancePreview:
    """创建 Docker 空间或软件包缓存的维护预览。

    Args:
        identity: 插件调用身份。
        request: 维护预览请求（类型与幂等键）。

    Returns:
        维护预览对象。

    Raises:
        ValueError: 维护预览类型非法。
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无创建维护预览权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_MANAGE_NODE_SYSTEM_MAINTENANCE
    from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

    _check_node_permission(actor, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE, "最终用户没有创建维护预览权限")
    if request.kind == "docker":
        preview = MaintenancePreviewService.request_docker_preview(
            node_uuid=str(node.uuid), actor=actor, idempotency_key=request.idempotency_key,
        )
    elif request.kind == "package_cache":
        preview = MaintenancePreviewService.request_package_cache_preview(
            node_uuid=str(node.uuid), actor=actor, idempotency_key=request.idempotency_key,
        )
    else:
        raise ValueError("维护预览类型非法")
    return _preview_payload(preview)


def read_node_maintenance_preview(identity: PluginInvocationIdentity, request: NodeMaintenancePreviewReadRequest) -> NodeMaintenancePreview:
    """读取单个维护预览的状态与可回收估算。

    Args:
        identity: 插件调用身份。
        request: 维护预览读取请求。

    Returns:
        维护预览对象。

    Raises:
        PluginNotFoundError: 维护预览不存在、类型不匹配或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.util.permissions import PERM_VIEW_NODE_SYSTEM_MAINTENANCE
    from src.apps.node_manager.models import NodeMaintenancePreview as PreviewModel

    _check_node_permission(actor, PERM_VIEW_NODE_SYSTEM_MAINTENANCE, "最终用户没有查看维护预览权限")
    expected_kind = "docker_space" if request.kind == "docker" else "package_cache" if request.kind == "package_cache" else ""
    preview = PreviewModel.objects.prefetch_related("items").filter(
        preview_id=request.preview_id, node=node, kind=expected_kind,
    ).first()
    if preview is None:
        raise PluginNotFoundError("维护预览不存在或不在当前用户范围内")
    return _preview_payload(preview)


def _is_routine_visible_node_list(identity, request, response):
    """节点目录仅包含已授权可见的常规展示信息。"""
    return (
        identity.final_user_id is not None
        and type(request) is NodeListRequest and type(response) is NodeListResponse
    )


def _is_routine_online_inventory(identity, request, response):
    """受授权的后台资源目录刷新不产生业务审计。"""
    return (
        identity.final_user_id is None and identity.source in {"worker", "scheduler"}
        and type(request) is NodeListRequest and request.online_only is True
        and type(response) is NodeListResponse
    )


def _is_routine_inventory_accelerators(identity, request, response):
    return (identity.final_user_id is None and identity.source in {"worker", "scheduler"}
            and type(request) is NodeAcceleratorInventoryRequest and type(response) is NodeAcceleratorInventoryResponse)


def _is_routine_inventory_gpu_indices(identity, request, response):
    return (
        identity.final_user_id is None and identity.source in {"worker", "scheduler"}
        and type(request) is NodeGpuIndexRequest and type(response) is NodeGpuIndexSnapshot
    )


def _is_routine_node_detail(identity, request, response):
    return (
        identity.final_user_id is not None
        and type(request) is NodeDetailRequest and type(response) is NodeDetail
    )


def _is_routine_node_performance(identity, request, response):
    return (
        identity.final_user_id is not None
        and type(request) is NodePerformanceRequest and type(response) is NodePerformanceResponse
    )


NODES_PLUGIN_SERVICE = SystemServiceSpec(
    name="nodes",
    operations=(
        SystemOperationSpec(
            name="visible.list",
            request_type=NodeListRequest,
            response_type=NodeListResponse,
            handler=list_visible_nodes,
            is_routine_read=_is_routine_visible_node_list,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="count.read",
            request_type=NodeCountRequest,
            response_type=NodeCountResponse,
            handler=count_nodes,
            effect="read",
            audit="none",
            max_calls=60,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="inventory.online.list",
            request_type=NodeListRequest,
            response_type=NodeListResponse,
            handler=list_online_inventory_nodes,
            is_routine_read=_is_routine_online_inventory,
            effect="read",
            audit="sensitive_read",
            max_calls=20,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="inventory.accelerators.read",
            request_type=NodeAcceleratorInventoryRequest,
            response_type=NodeAcceleratorInventoryResponse,
            handler=read_inventory_accelerators,
            is_routine_read=_is_routine_inventory_accelerators,
            effect="read",
            audit="sensitive_read",
            max_calls=24,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="inventory.gpu_indices.collect",
            request_type=NodeGpuIndexRequest,
            response_type=NodeGpuIndexCollectResult,
            handler=collect_inventory_gpu_indices,
            effect="write",
            audit="write",
            max_calls=600,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="inventory.gpu_indices.read",
            request_type=NodeGpuIndexRequest,
            response_type=NodeGpuIndexSnapshot,
            handler=read_inventory_gpu_indices,
            is_routine_read=_is_routine_inventory_gpu_indices,
            effect="read",
            audit="sensitive_read",
            max_calls=1200,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="detail.read",
            request_type=NodeDetailRequest,
            response_type=NodeDetail,
            handler=read_node_detail,
            is_routine_read=_is_routine_node_detail,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="events.read",
            request_type=NodeEventsRequest,
            response_type=NodeEventsResponse,
            handler=read_node_events,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="runtime.read",
            request_type=NodeRuntimeRequest,
            response_type=NodeRuntimeSnapshot,
            handler=read_node_runtime,
            effect="read",
            audit="sensitive_read",
            max_calls=30,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="performance.read",
            request_type=NodePerformanceRequest,
            response_type=NodePerformanceResponse,
            handler=read_node_performance,
            is_routine_read=_is_routine_node_performance,
            effect="read",
            audit="sensitive_read",
            max_calls=20,
            window_seconds=60,
        ),
    ),
)


NODE_INSTALL_PLUGIN_SERVICE = SystemServiceSpec(
    name="node_install",
    operations=(
        SystemOperationSpec(
            name="repair_context.read",
            request_type=RepairContextRequest,
            response_type=RepairContext,
            handler=read_repair_context,
            effect="read",
            audit="sensitive_read",
            max_calls=20,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="repair_command.execute",
            request_type=RepairCommandRequest,
            response_type=RepairCommandResult,
            handler=execute_repair_command,
            effect="write",
            audit="write",
            max_calls=10,
            window_seconds=60,
            requires_delegation=True,
        ),
        SystemOperationSpec(
            name="repair_session.attach",
            request_type=RepairSessionRequest,
            response_type=RepairSession,
            handler=attach_repair_session,
            effect="write",
            audit="write",
            max_calls=10,
            window_seconds=60,
            requires_delegation=True,
        ),
    ),
)


NODE_MAINTENANCE_PLUGIN_SERVICE = SystemServiceSpec(
    name="node_maintenance",
    operations=(
        SystemOperationSpec("profile.read", NodeMaintenanceProfileRequest, NodeMaintenanceProfile, read_node_maintenance_profile, "read", "sensitive_read", 30, 60),
        SystemOperationSpec("preflight.read", NodeMaintenancePreflightRequest, NodeMaintenancePreflight, preflight_node_maintenance, "read", "sensitive_read", 20, 60),
        SystemOperationSpec("operation.start", NodeMaintenanceStartRequest, NodeMaintenanceOperation, start_node_maintenance, "write", "write", 10, 60),
        SystemOperationSpec("operation.read", NodeMaintenanceOperationRequest, NodeMaintenanceOperation, read_node_maintenance_operation, "read", "sensitive_read", 30, 60),
        SystemOperationSpec("operation.cancel", NodeMaintenanceCancelRequest, NodeMaintenanceOperation, cancel_node_maintenance, "write", "write", 10, 60),
        SystemOperationSpec("mode.read", NodeMaintenanceModeRequest, NodeMaintenanceMode, read_node_maintenance_mode, "read", "sensitive_read", 30, 60),
        SystemOperationSpec("mode.background", BackgroundMaintenanceRequest, NodeMaintenanceMode, background_node_maintenance, "write", "write", 60, 60),
        SystemOperationSpec("mode.enter", NodeMaintenanceModeEnterRequest, NodeMaintenanceMode, enter_node_maintenance_mode, "write", "write", 10, 60),
        SystemOperationSpec("mode.exit", NodeMaintenanceModeExitRequest, NodeMaintenanceMode, exit_node_maintenance_mode, "write", "write", 10, 60),
        SystemOperationSpec("diagnostic.start", NodeDiagnosticStartRequest, NodeDiagnosticJob, start_node_diagnostic, "write", "write", 10, 60),
        SystemOperationSpec("diagnostic.read", NodeDiagnosticReadRequest, NodeDiagnosticJob, read_node_diagnostic, "read", "sensitive_read", 30, 60),
        SystemOperationSpec("network_diagnostic.start", NodeNetworkDiagnosticStartRequest, NodeNetworkDiagnostic, start_node_network_diagnostic, "write", "write", 10, 60),
        SystemOperationSpec("network_diagnostic.read", NodeNetworkDiagnosticReadRequest, NodeNetworkDiagnostic, read_node_network_diagnostic, "read", "sensitive_read", 30, 60),
        SystemOperationSpec("preview.request", NodeMaintenancePreviewRequest, NodeMaintenancePreview, request_node_maintenance_preview, "write", "write", 10, 60),
        SystemOperationSpec("preview.read", NodeMaintenancePreviewReadRequest, NodeMaintenancePreview, read_node_maintenance_preview, "read", "sensitive_read", 30, 60),
    ),
)


def _system_operation_request(request: NodeSystemOperationStartRequest) -> None:
    """校验节点系统操作请求的操作类型、幂等键长度与原因长度。

    Args:
        request: 系统操作启动请求。

    Raises:
        ValueError: 操作类型不支持、幂等键长度无效或原因过长。
    """
    if request.operation not in {"reboot", "shutdown"}:
        raise ValueError("不支持的节点系统操作")
    if not 8 <= len(request.idempotency_key) <= 96:
        raise ValueError("节点系统操作幂等键长度无效")
    if len(request.reason) > 512:
        raise ValueError("节点系统操作原因过长")


def _check_system_operation_permission(actor, operation: str) -> None:
    """按操作类型校验最终用户的节点重启/关机权限。

    Args:
        actor: 最终用户对象。
        operation: 操作名称（reboot 或 shutdown）。

    Raises:
        PluginPermissionError: 最终用户没有对应的系统操作权限。
    """
    from src.apps.core.authz.service import default_authorization_service
    from src.util.permissions import PERM_REBOOT_NODE, PERM_SHUTDOWN_NODE

    permission = PERM_REBOOT_NODE if operation == "reboot" else PERM_SHUTDOWN_NODE
    if not default_authorization_service.check_user_permission(actor, permission):
        raise PluginPermissionError("最终用户没有节点系统操作权限")


def _system_operation_payload(operation) -> NodeSystemOperation:
    """将系统操作模型经字典转换后构建为插件侧 DTO。

    Args:
        operation: 系统操作模型对象。

    Returns:
        系统操作插件 DTO。
    """
    from src.apps.node_manager.services.system_operations import operation_to_dict

    payload = operation_to_dict(operation)
    return NodeSystemOperation(
        operation_id=str(payload["operation_id"]),
        node_id=str(payload["node_uuid"]),
        operation=str(payload["operation"]),
        status=str(payload["status"]),
        source=str(payload["source"]),
        force=bool(payload["force"]),
        error_code=str(payload["error_code"] or ""),
        error_message=str(payload["error_message"] or ""),
    )


def start_node_system_operation(identity: PluginInvocationIdentity, request: NodeSystemOperationStartRequest) -> NodeSystemOperation:
    """以 Agent 来源提交一次节点系统操作（重启或关机）。

    Args:
        identity: 插件调用身份。
        request: 系统操作启动请求。

    Returns:
        系统操作对象。

    Raises:
        ValueError: 请求参数校验失败。
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无系统操作权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    _system_operation_request(request)
    _check_system_operation_permission(actor, request.operation)
    from src.apps.node_manager.services.system_operations import NodeSystemOperationService, SubmitSystemOperation

    operation = NodeSystemOperationService.submit(
        SubmitSystemOperation(
            node_uuid=str(node.uuid), operation=request.operation,
            idempotency_key=request.idempotency_key, reason=request.reason, source="agent",
        ),
        actor=actor,
    )
    return _system_operation_payload(operation)


def read_node_system_operation(identity: PluginInvocationIdentity, request: NodeSystemOperationRequest) -> NodeSystemOperation:
    """读取单个系统操作的状态。

    Args:
        identity: 插件调用身份。
        request: 系统操作读取请求。

    Returns:
        系统操作对象。

    Raises:
        PluginNotFoundError: 系统操作不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无对应系统操作权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.apps.node_manager.models import NodeSystemOperation as OperationModel

    operation = OperationModel.objects.select_related("node").filter(
        operation_id=request.operation_id, node=node,
    ).first()
    if operation is None:
        raise PluginNotFoundError("节点系统操作不存在或不在当前用户范围内")
    _check_system_operation_permission(actor, str(operation.operation))
    return _system_operation_payload(operation)


NODE_SYSTEM_OPERATIONS_PLUGIN_SERVICE = SystemServiceSpec(
    name="node_system_operations",
    operations=(
        SystemOperationSpec("operation.start", NodeSystemOperationStartRequest, NodeSystemOperation, start_node_system_operation, "write", "write", 10, 60),
        SystemOperationSpec("operation.read", NodeSystemOperationRequest, NodeSystemOperation, read_node_system_operation, "read", "sensitive_read", 30, 60),
    ),
)


def _system_management_operation(item) -> NodeSystemManagementOperation:
    """将系统管理操作模型转换为插件侧 DTO。

    Args:
        item: 系统管理操作模型对象。

    Returns:
        系统管理操作插件 DTO。
    """
    return NodeSystemManagementOperation(
        operation_id=str(item.operation_id), node_id=str(item.node_id), domain=str(item.domain),
        operation=str(item.operation), status=str(item.status), risk_connection=bool(item.risk_connection),
        resource_id=str(item.resource_id or ""), preview=dict(item.preview) if isinstance(item.preview, dict) else {}, result=dict(item.result) if isinstance(item.result, dict) else {},
        error_code=str(item.error_code or ""), error_message=str(item.error_message or ""),
        approval_request_id=str(item.approval_request_id or ""),
    )


def read_node_system_management_capabilities(identity: PluginInvocationIdentity, request: NodeSystemManagementCapabilitiesRequest) -> NodeSystemManagementCapabilities:
    """读取节点系统管理（服务/防火墙）能力与受限原因。

    Args:
        identity: 插件调用身份。
        request: 能力读取请求。

    Returns:
        系统管理能力对象；节点未上报或开关关闭时附带对应原因。

    Raises:
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.apps.core.authz.service import default_authorization_service
    from src.util.permissions import PERM_VIEW_NODE_FIREWALL, PERM_VIEW_NODE_SERVICE_MANAGEMENT
    if not (default_authorization_service.check_user_permission(actor, PERM_VIEW_NODE_SERVICE_MANAGEMENT) or default_authorization_service.check_user_permission(actor, PERM_VIEW_NODE_FIREWALL)):
        raise PluginPermissionError("最终用户没有查看节点系统管理能力的权限")
    from src.apps.node_manager.models import NodeSystemManagementProfile
    profile = NodeSystemManagementProfile.objects.filter(node=node).first()
    if profile is None:
        return NodeSystemManagementCapabilities(str(node.uuid), "unknown", "", "", (), (), ("capability_not_reported",))
    service_enabled = bool((node.safe_flags or {}).get("system_service_management", False))
    firewall_enabled = bool((node.safe_flags or {}).get("system_firewall_management", False))
    reasons = list(profile.reasons)
    if not service_enabled:
        reasons.append("system_service_management_disabled")
    if not firewall_enabled:
        reasons.append("system_firewall_management_disabled")
    return NodeSystemManagementCapabilities(str(node.uuid), str(profile.platform), str(profile.service_backend) if service_enabled else "", str(profile.firewall_backend) if firewall_enabled else "", tuple(str(v) for v in profile.service_operations) if service_enabled else (), tuple(str(v) for v in profile.firewall_capabilities) if firewall_enabled else (), tuple(str(v) for v in dict.fromkeys(reasons)))


def start_node_system_management(identity: PluginInvocationIdentity, request: NodeSystemManagementStartRequest) -> NodeSystemManagementOperation:
    """创建一次节点系统管理操作（服务管理或防火墙管理）。

    Args:
        identity: 插件调用身份。
        request: 系统管理操作启动请求。

    Returns:
        系统管理操作对象。

    Raises:
        ValueError: 防火墙规则不是对象。
        PluginNotFoundError: 节点不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无系统管理权限。
        ValidationError: 请求未通过序列化器字段校验。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.apps.core.authz.service import default_authorization_service
    from src.util.permissions import PERM_MANAGE_NODE_FIREWALL, PERM_MANAGE_NODE_SERVICE, PERM_VIEW_NODE_FIREWALL, PERM_VIEW_NODE_SERVICE_MANAGEMENT
    write = request.operation not in {"list", "detail", "status", "preview", "logs"}
    permission = (PERM_MANAGE_NODE_SERVICE if write else PERM_VIEW_NODE_SERVICE_MANAGEMENT) if request.domain == "service" else (PERM_MANAGE_NODE_FIREWALL if write else PERM_VIEW_NODE_FIREWALL)
    if not default_authorization_service.check_user_permission(actor, permission):
        raise PluginPermissionError("最终用户没有节点系统管理权限")
    if request.rule is not None and not isinstance(request.rule, dict):
        raise ValueError("防火墙规则必须是对象")
    from src.apps.node_manager.serializers import NodeSystemManagementRequestSerializer
    payload = {"domain": str(request.domain), "operation": str(request.operation), "resource_id": str(request.resource_id), "service_ids": list(request.service_ids), "rule": request.rule, "preview_operation": str(request.preview_operation), "idempotency_key": str(request.idempotency_key)}
    serializer = NodeSystemManagementRequestSerializer(data=payload)
    serializer.is_valid(raise_exception=True)
    values = serializer.validated_data
    from src.apps.node_manager.services.system_management import ManagementRequest, NodeSystemManagementService
    command = ManagementRequest(values["domain"], values["operation"], values.get("resource_id", ""), tuple(values.get("service_ids", [])), values.get("rule"), values.get("preview_operation", "create"), values["idempotency_key"])
    return _system_management_operation(NodeSystemManagementService.create(node=node, actor=actor, request=command))


def read_node_system_management_operation(identity: PluginInvocationIdentity, request: NodeSystemManagementOperationRequest) -> NodeSystemManagementOperation:
    """读取单个系统管理操作的状态与结果。

    Args:
        identity: 插件调用身份。
        request: 系统管理操作读取请求。

    Returns:
        系统管理操作对象。

    Raises:
        PluginNotFoundError: 系统管理任务不存在或不在当前用户范围内。
        PluginPermissionError: 最终用户身份不可用或无对应查看权限。
    """
    actor, node = _maintenance_node(identity, request.node_id)
    from src.apps.node_manager.models import NodeSystemManagementOperation as Model
    item = Model.objects.filter(node=node, operation_id=request.operation_id).first()
    if item is None:
        raise PluginNotFoundError("节点系统管理任务不存在或不在当前用户范围内")
    from src.apps.core.authz.service import default_authorization_service
    from src.util.permissions import PERM_VIEW_NODE_FIREWALL, PERM_VIEW_NODE_SERVICE_MANAGEMENT
    permission = PERM_VIEW_NODE_SERVICE_MANAGEMENT if item.domain == "service" else PERM_VIEW_NODE_FIREWALL
    if not default_authorization_service.check_user_permission(actor, permission):
        raise PluginPermissionError("最终用户没有查看该节点系统管理任务的权限")
    return _system_management_operation(item)


NODE_SYSTEM_MANAGEMENT_PLUGIN_SERVICE = SystemServiceSpec(
    name="node_system_management",
    operations=(
        SystemOperationSpec("capabilities.read", NodeSystemManagementCapabilitiesRequest, NodeSystemManagementCapabilities, read_node_system_management_capabilities, "read", "sensitive_read", 30, 60),
        SystemOperationSpec("operation.start", NodeSystemManagementStartRequest, NodeSystemManagementOperation, start_node_system_management, "write", "write", 10, 60),
        SystemOperationSpec("operation.read", NodeSystemManagementOperationRequest, NodeSystemManagementOperation, read_node_system_management_operation, "read", "sensitive_read", 30, 60),
    ),
)
