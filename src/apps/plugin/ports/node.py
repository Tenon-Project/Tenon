"""节点信息访问接口（NodePort）。"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, List, Optional


@dataclass
class NodeSummary:
    """节点摘要信息：供列表展示的最小字段集。"""

    uuid: str
    name: str
    ip: str
    online: bool
    group_name: str = ""
    protocol_version: int = 1
    capabilities: tuple[str, ...] = ()
    safe_flags: dict[str, bool] = field(default_factory=dict)


@dataclass
class NodeDetail:
    """节点详细信息：在摘要基础上补充操作系统与硬件规格。"""

    uuid: str
    name: str
    ip: str
    online: bool
    os: str = ""
    cpu_count: int = 0
    memory_total: int = 0
    protocol_version: int = 1
    capabilities: tuple[str, ...] = ()
    safe_flags: dict[str, bool] = field(default_factory=dict)


@dataclass
class NodeUsage:
    """节点实时使用率快照：CPU、内存、swap、磁盘 IO 与网络统计。"""

    cpu_usage: float = 0.0
    memory_used: int = 0
    memory_total: int = 0
    swap_used: int = 0
    swap_total: int = 0
    disk_io_read: int = 0
    disk_io_write: int = 0
    network_io: list = None


class NodePort(Protocol):
    """节点信息访问接口"""

    def list(self) -> List[NodeSummary]:
        """获取所有节点摘要列表"""
        ...

    def get(self, uuid: str) -> Optional[NodeDetail]:
        """获取节点详细信息"""
        ...

    def get_usage(self, uuid: str) -> Optional[NodeUsage]:
        """获取节点实时使用率（从 Redis 缓存）"""
        ...

    def send_action(self, uuid: str, action: str, data: dict) -> bool:
        """向节点发送 WebSocket 动作"""
        ...
