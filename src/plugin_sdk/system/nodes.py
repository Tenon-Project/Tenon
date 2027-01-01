"""节点域的固定插件系统服务客户端。"""

from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


@dataclass(frozen=True)
class NodeListRequest:
    """分页读取可见节点列表的请求。"""

    page: int = 1
    page_size: int = 100
    online_only: bool = False


@dataclass(frozen=True)
class NodeSummary:
    """节点摘要：基础标识、硬件概览与归属集群。"""

    node_id: str
    name: str
    status: str
    group_ids: tuple[str, ...] = ()
    cpu_model: str = ""
    cpu_count: int = 0
    memory_bytes: int = 0
    architecture: str = ""
    os_family: str = ""
    storage_total_bytes: int = 0
    storage_free_bytes: int = 0


@dataclass(frozen=True)
class NodeListResponse:
    """节点列表响应：当页节点与总数。"""

    nodes: tuple[NodeSummary, ...]
    total: int


@dataclass(frozen=True)
class NodeCountRequest:
    """聚合节点计数请求。

    ``node_ids`` 为空表示统计全集群；非空时只统计给定节点内的在线数量，
    用于把项目资源池的成员换算成可用容量。两种用法都只返回数量。
    """

    node_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class NodeCountResponse:
    """节点计数快照，只包含聚合数量。"""

    total: int
    online: int


@dataclass(frozen=True)
class NodeAcceleratorInventoryRequest:
    """读取明确指定的在线节点实时加速器观测。"""

    node_ids: tuple[str, ...]


@dataclass(frozen=True)
class NodeAcceleratorObservation:
    """当前连接的设备观测；reported_index 仅为上报值，不能单独授权派发。"""

    accelerator_id: str
    identity_kind: str
    kind: str
    vendor: str
    model: str | None
    reported_index: int | None
    total_memory_bytes: int | None


@dataclass(frozen=True)
class NodeAcceleratorInventorySnapshot:
    """实时增量观测或未知；不代表完整硬件盘点。"""

    node_id: str
    status: str
    observed_at: str
    devices: tuple[NodeAcceleratorObservation, ...]


@dataclass(frozen=True)
class NodeAcceleratorInventoryResponse:
    """与请求节点逐项对应的批量观测。"""

    nodes: tuple[NodeAcceleratorInventorySnapshot, ...]


@dataclass(frozen=True)
class NodeGpuIndexRequest:
    """读取指定在线节点 NVIDIA 整卡的物理索引。"""

    node_id: str


@dataclass(frozen=True)
class NodeGpuIndex:
    """稳定 UUID 与同节点物理 GPU index。"""

    accelerator_id: str
    index: int


@dataclass(frozen=True)
class NodeGpuIndexCollectResult:
    """已入队的受控索引采集请求。"""

    node_id: str
    request_id: str


@dataclass(frozen=True)
class NodeGpuIndexSnapshot:
    """已校验的新鲜整卡索引快照；不可用时 devices 为空。"""

    node_id: str
    observed_at: str
    devices: tuple[NodeGpuIndex, ...]


@dataclass(frozen=True)
class NodeDetailRequest:
    """读取单个节点详情的请求。"""

    node_id: str


@dataclass(frozen=True)
class NodeDetail:
    """节点详情：资源使用率、归属集群与最近心跳。"""

    node_id: str
    name: str
    status: str
    hostname: str = ""
    group_ids: tuple[str, ...] = ()
    os_family: str = ""
    cpu_usage: float = 0.0
    memory_usage: float = 0.0
    disk_usage: float = 0.0
    last_heartbeat: str = ""


@dataclass(frozen=True)
class NodeEventsRequest:
    """读取节点事件的请求，限制返回条数。"""

    node_id: str
    limit: int = 100


@dataclass(frozen=True)
class NodeEvent:
    """单条节点事件：类型、发生时间与摘要。"""

    event_id: str
    event_type: str
    occurred_at: str
    summary: str


@dataclass(frozen=True)
class NodeEventsResponse:
    """节点事件响应：事件列表。"""

    events: tuple[NodeEvent, ...]


@dataclass(frozen=True)
class NodeRuntimeRequest:
    """读取节点运行快照的请求，限制进程条数。"""

    node_id: str
    process_limit: int = 100


@dataclass(frozen=True)
class NodeNetworkInterface:
    """单块网卡的网络统计：收发字节数。"""

    name: str
    bytes_sent: int
    bytes_received: int


@dataclass(frozen=True)
class NodeProcess:
    """单个进程的运行时指标：CPU、内存与状态。"""

    pid: int
    name: str
    cpu: float
    memory: float
    status: str = ""


@dataclass(frozen=True)
class NodeRuntimeSnapshot:
    """节点运行快照：资源使用率、网卡统计与进程列表。"""

    node_id: str
    cpu_usage: float
    memory_usage: float
    disk_usage: float
    network: tuple[NodeNetworkInterface, ...]
    processes: tuple[NodeProcess, ...]


@dataclass(frozen=True)
class NodePerformanceRequest:
    """读取节点历史性能数据的请求：指标与时间范围。"""

    node_id: str
    metric: str
    start_time: str
    end_time: str


@dataclass(frozen=True)
class NodePerformancePoint:
    """单个性能采样点：时间戳、指标值与细分资源用量。"""

    timestamp: str
    value: float
    cpu_usage: float = 0.0
    memory_used: int = 0
    memory_total: int = 0
    disk_io_read_bytes: int = 0
    disk_io_write_bytes: int = 0
    network: tuple[NodeNetworkInterface, ...] = ()


@dataclass(frozen=True)
class NodePerformanceResponse:
    """节点历史性能数据响应：指标名与采样点列表。"""

    node_id: str
    metric: str
    points: tuple[NodePerformancePoint, ...]


def _node_summary(value: dict) -> NodeSummary:
    """把宿主返回的原始映射归一化为 ``NodeSummary``。"""
    return NodeSummary(
        node_id=str(value["node_id"]),
        name=str(value["name"]),
        status=str(value["status"]),
        group_ids=tuple(str(item) for item in value.get("group_ids", ())),
        storage_total_bytes=int(value.get("storage_total_bytes") or 0),
        storage_free_bytes=int(value.get("storage_free_bytes") or 0),
        cpu_model=str(value.get("cpu_model") or ""),
        cpu_count=int(value.get("cpu_count") or 0),
        memory_bytes=int(value.get("memory_bytes") or 0),
        architecture=str(value.get("architecture") or ""),
        os_family=str(value.get("os_family") or ""),
    )


class NodesClient(FixedSystemClient):
    """仅暴露节点域声明过的可见性受控查询。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        """保存宿主注入的系统服务网关。"""
        super().__init__(gateway)

    def list_visible(
        self, *, page: int = 1, page_size: int = 100, online_only: bool = False
    ) -> NodeListResponse:
        """分页读取当前用户可见的节点列表。

        Args:
            page: 页码，从 1 开始。
            page_size: 每页条数。
            online_only: 为真时只返回在线节点。

        Returns:
            节点列表响应。

        Raises:
            TypeError: 宿主返回的列表不符合契约时抛出。
        """
        raw = self._dispatch(
            "nodes", "visible.list",
            NodeListRequest(
                page=int(page),
                page_size=int(page_size),
                online_only=bool(online_only),
            ),
        )
        if isinstance(raw, NodeListResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点列表不符合契约")
        return NodeListResponse(
            nodes=tuple(_node_summary(item) for item in raw.get("nodes", ())),
            total=int(raw.get("total", 0)),
        )

    def list_inventory_online(
        self, *, page: int = 1, page_size: int = 100
    ) -> NodeListResponse:
        """分页读取库存中在线的节点列表。

        Args:
            page: 页码，从 1 开始。
            page_size: 每页条数。

        Returns:
            在线节点列表响应。

        Raises:
            TypeError: 宿主返回的列表不符合契约时抛出。
        """
        raw = self._dispatch(
            "nodes",
            "inventory.online.list",
            NodeListRequest(page=int(page), page_size=int(page_size), online_only=True),
        )
        if isinstance(raw, NodeListResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的在线库存节点列表不符合契约")
        return NodeListResponse(
            nodes=tuple(_node_summary(item) for item in raw.get("nodes", ())),
            total=int(raw.get("total", 0)),
        )

    def read_inventory_accelerators(self, *, node_ids: tuple[str, ...]) -> NodeAcceleratorInventoryResponse:
        """读取受授权的限定批次实时加速器观测。"""
        raw = self._dispatch("nodes", "inventory.accelerators.read", NodeAcceleratorInventoryRequest(node_ids=node_ids))
        if isinstance(raw, NodeAcceleratorInventoryResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主加速器观测返回不符合契约")
        return NodeAcceleratorInventoryResponse(nodes=tuple(
            NodeAcceleratorInventorySnapshot(
                node_id=item["node_id"], status=item["status"], observed_at=item["observed_at"],
                devices=tuple(NodeAcceleratorObservation(**device) for device in item["devices"]),
            ) for item in raw["nodes"]
        ))

    def get_inventory_gpu_indices(self, *, node_id: str) -> NodeGpuIndexSnapshot:
        """读取受授权的后台节点整卡索引快照。"""
        raw = self._dispatch("nodes", "inventory.gpu_indices.read", NodeGpuIndexRequest(node_id=str(node_id)))
        if isinstance(raw, NodeGpuIndexSnapshot):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的 GPU 索引不符合契约")
        return NodeGpuIndexSnapshot(
            node_id=raw["node_id"], observed_at=raw["observed_at"],
            devices=tuple(NodeGpuIndex(accelerator_id=item["accelerator_id"], index=item["index"])
                          for item in raw["devices"]),
        )

    def collect_inventory_gpu_indices(self, *, node_id: str) -> NodeGpuIndexCollectResult:
        """投递具有独立授权的后台 GPU 物理索引采集。"""
        raw = self._dispatch("nodes", "inventory.gpu_indices.collect", NodeGpuIndexRequest(node_id=str(node_id)))
        if isinstance(raw, NodeGpuIndexCollectResult):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的 GPU 索引采集结果不符合契约")
        return NodeGpuIndexCollectResult(node_id=raw["node_id"], request_id=raw["request_id"])

    def count(self, *, node_ids: tuple[str, ...] = ()) -> NodeCountResponse:
        """读取聚合节点计数；给定 ``node_ids`` 时只统计这些节点。"""
        raw = self._dispatch(
            "nodes",
            "count.read",
            NodeCountRequest(node_ids=tuple(str(item) for item in node_ids)),
        )
        if isinstance(raw, NodeCountResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点计数不符合契约")
        return NodeCountResponse(
            total=int(raw.get("total", 0)),
            online=int(raw.get("online", 0)),
        )

    def get_detail(self, *, node_id: str) -> NodeDetail:
        """读取单个节点的详情。

        Args:
            node_id: 节点 ID。

        Returns:
            节点详情对象。

        Raises:
            TypeError: 宿主返回的详情不符合契约时抛出。
        """
        raw = self._dispatch("nodes", "detail.read", NodeDetailRequest(node_id=str(node_id)))
        if isinstance(raw, NodeDetail):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点详情不符合契约")
        return NodeDetail(
            node_id=str(raw["node_id"]),
            name=str(raw["name"]),
            status=str(raw["status"]),
            hostname=str(raw.get("hostname") or ""),
            group_ids=tuple(str(item) for item in raw.get("group_ids", ())),
            os_family=str(raw.get("os_family") or ""),
            cpu_usage=float(raw.get("cpu_usage") or 0),
            memory_usage=float(raw.get("memory_usage") or 0),
            disk_usage=float(raw.get("disk_usage") or 0),
            last_heartbeat=str(raw.get("last_heartbeat") or ""),
        )

    def get_events(self, *, node_id: str, limit: int = 100) -> NodeEventsResponse:
        """读取节点事件列表。

        Args:
            node_id: 节点 ID。
            limit: 返回条数上限。

        Returns:
            节点事件响应。

        Raises:
            TypeError: 宿主返回的事件不符合契约时抛出。
        """
        raw = self._dispatch(
            "nodes", "events.read", NodeEventsRequest(node_id=str(node_id), limit=int(limit))
        )
        if isinstance(raw, NodeEventsResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点事件不符合契约")
        return NodeEventsResponse(
            events=tuple(
                NodeEvent(
                    event_id=str(item["event_id"]),
                    event_type=str(item["event_type"]),
                    occurred_at=str(item["occurred_at"]),
                    summary=str(item["summary"]),
                )
                for item in raw.get("events", ())
            )
        )

    def get_runtime(self, *, node_id: str, process_limit: int = 100) -> NodeRuntimeSnapshot:
        """读取节点的实时运行快照。

        Args:
            node_id: 节点 ID。
            process_limit: 进程条数上限。

        Returns:
            节点运行快照对象。

        Raises:
            TypeError: 宿主返回的快照不符合契约时抛出。
        """
        raw = self._dispatch(
            "nodes", "runtime.read",
            NodeRuntimeRequest(node_id=str(node_id), process_limit=int(process_limit)),
        )
        if isinstance(raw, NodeRuntimeSnapshot):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点运行快照不符合契约")
        return NodeRuntimeSnapshot(
            node_id=str(raw["node_id"]),
            cpu_usage=float(raw.get("cpu_usage") or 0),
            memory_usage=float(raw.get("memory_usage") or 0),
            disk_usage=float(raw.get("disk_usage") or 0),
            network=tuple(NodeNetworkInterface(
                name=str(item["name"]), bytes_sent=int(item.get("bytes_sent") or 0),
                bytes_received=int(item.get("bytes_received") or 0),
            ) for item in raw.get("network", ())),
            processes=tuple(NodeProcess(
                pid=int(item["pid"]), name=str(item["name"]), cpu=float(item.get("cpu") or 0),
                memory=float(item.get("memory") or 0), status=str(item.get("status") or ""),
            ) for item in raw.get("processes", ())),
        )

    def get_performance(
        self,
        *,
        node_id: str,
        metric: str,
        start_time: str,
        end_time: str,
    ) -> NodePerformanceResponse:
        """读取节点指定指标的历史性能数据。

        Args:
            node_id: 节点 ID。
            metric: 性能指标名。
            start_time: 起始时间。
            end_time: 结束时间。

        Returns:
            节点历史性能数据响应。

        Raises:
            TypeError: 宿主返回的性能数据不符合契约时抛出。
        """
        raw = self._dispatch(
            "nodes",
            "performance.read",
            NodePerformanceRequest(
                node_id=str(node_id),
                metric=str(metric),
                start_time=str(start_time),
                end_time=str(end_time),
            ),
        )
        if isinstance(raw, NodePerformanceResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点历史性能数据不符合契约")
        return NodePerformanceResponse(
            node_id=str(raw["node_id"]),
            metric=str(raw["metric"]),
            points=tuple(
                NodePerformancePoint(
                    timestamp=str(item["timestamp"]),
                    value=float(item.get("value") or 0),
                    cpu_usage=float(item.get("cpu_usage") or 0),
                    memory_used=int(item.get("memory_used") or 0),
                    memory_total=int(item.get("memory_total") or 0),
                    disk_io_read_bytes=int(item.get("disk_io_read_bytes") or 0),
                    disk_io_write_bytes=int(item.get("disk_io_write_bytes") or 0),
                    network=tuple(
                        NodeNetworkInterface(
                            name=str(network["name"]),
                            bytes_sent=int(network.get("bytes_sent") or 0),
                            bytes_received=int(network.get("bytes_received") or 0),
                        )
                        for network in item.get("network", ())
                    ),
                )
                for item in raw.get("points", ())
            ),
        )


__all__ = [
    "NodeAcceleratorInventoryRequest",
    "NodeAcceleratorInventoryResponse",
    "NodeAcceleratorInventorySnapshot",
    "NodeAcceleratorObservation",
    "NodeGpuIndex",
    "NodeGpuIndexCollectResult",
    "NodeGpuIndexRequest",
    "NodeGpuIndexSnapshot",
    "NodeDetail",
    "NodeDetailRequest",
    "NodeEvent",
    "NodeEventsRequest",
    "NodeEventsResponse",
    "NodeListRequest",
    "NodeListResponse",
    "NodeNetworkInterface",
    "NodeProcess",
    "NodePerformancePoint",
    "NodePerformanceRequest",
    "NodePerformanceResponse",
    "NodeRuntimeRequest",
    "NodeRuntimeSnapshot",
    "NodeSummary",
    "NodesClient",
]
