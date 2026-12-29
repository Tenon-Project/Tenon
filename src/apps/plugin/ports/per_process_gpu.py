"""PerProcessGpuPort — 按进程 GPU 归属的控制与查询接口。

允许插件在节点上开启/关闭/配置按进程 GPU 采样，并通过 TelemetryPort 查询结果。
宿主端口负责 panel→node 派发、期望配置缓存以及 IDOR/审计/权限检查。
查询路径复用 TelemetryPort，使用 ``super_table='st_node_accelerator_process'``。

标签复合键 ``(node_uuid, accelerator_id, pid, container_id, process_start_time_ns)``
用于防止 PID 复用造成的别名混淆。所有未携带 ``process_start_time_ns``
的采样 MUST 在入站阶段拒绝。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from src.apps.plugin.ports.command import ActorContext


class PerProcessGpuAccessDenied(PermissionError):
    """插件缺少节点访问权限，或尝试对不属于自己的节点发起 IDOR 访问。"""


@dataclass(frozen=True)
class PerProcessGpuEnableSpec:
    """开启按进程 GPU 采样的规格：节点、采样间隔、批周期与单批上限。"""

    node_uuid: str
    sample_interval_seconds: int = 5
    batch_seconds: int = 30
    max_samples_per_batch: int = 60

    def __post_init__(self):
        """校验节点 UUID 非空且采样参数在硬上限范围内。"""
        if not isinstance(self.node_uuid, str) or not self.node_uuid.strip():
            raise ValueError("PerProcessGpuEnableSpec.node_uuid required")
        if not isinstance(self.sample_interval_seconds, int) or isinstance(self.sample_interval_seconds, bool):
            raise ValueError("sample_interval_seconds must be int")
        if not 1 <= self.sample_interval_seconds <= 300:
            raise ValueError("sample_interval_seconds must be in [1, 300]")
        if not isinstance(self.batch_seconds, int) or isinstance(self.batch_seconds, bool):
            raise ValueError("batch_seconds must be int")
        if not 1 <= self.batch_seconds <= 600:
            raise ValueError("batch_seconds must be in [1, 600]")
        if not isinstance(self.max_samples_per_batch, int) or isinstance(self.max_samples_per_batch, bool):
            raise ValueError("max_samples_per_batch must be int")
        if not 1 <= self.max_samples_per_batch <= 10000:
            raise ValueError("max_samples_per_batch must be in [1, 10000]")


@dataclass(frozen=True)
class PerProcessGpuConfig:
    """按进程 GPU 采样的期望配置：开关、采样参数与归属信息。"""

    enabled: bool
    sample_interval_seconds: int
    batch_seconds: int
    max_samples_per_batch: int = 60
    disabled_reason: str = ""
    owner_plugin_id: str = ""

    def __post_init__(self):
        """校验字段类型与取值范围，上限与开启规格保持一致。"""
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if not isinstance(self.sample_interval_seconds, int) or isinstance(self.sample_interval_seconds, bool):
            raise ValueError("sample_interval_seconds must be int")
        if not isinstance(self.batch_seconds, int) or isinstance(self.batch_seconds, bool):
            raise ValueError("batch_seconds must be int")
        if not isinstance(self.max_samples_per_batch, int) or isinstance(self.max_samples_per_batch, bool):
            raise ValueError("max_samples_per_batch must be int")
        # 与 PerProcessGpuEnableSpec 保持一致的硬上限：插件不得通过 configure
        # 提高采样频率、批大小或单批样本数。
        if not 1 <= self.sample_interval_seconds <= 300:
            raise ValueError("sample_interval_seconds must be in [1, 300]")
        if not 1 <= self.batch_seconds <= 600:
            raise ValueError("batch_seconds must be in [1, 600]")
        if not 1 <= self.max_samples_per_batch <= 10000:
            raise ValueError("max_samples_per_batch must be in [1, 10000]")
        if not isinstance(self.disabled_reason, str):
            raise ValueError("disabled_reason must be str")
        if not isinstance(self.owner_plugin_id, str) or len(self.owner_plugin_id) > 100:
            raise ValueError("owner_plugin_id must be a short string")


@dataclass(frozen=True)
class PerProcessGpuSample:
    """单条按进程 GPU 采样：时间戳、进程身份与利用率指标。"""

    ts: int
    node_uuid: str
    accelerator_id: str
    pid: int
    container_id: str
    process_start_time_ns: int
    gpu_mem_used_bytes: int
    sm_util_pct: float
    enc_util_pct: float
    dec_util_pct: float
    job_id_hint: str = ""

    def __post_init__(self):
        """校验采样字段类型与取值；process_start_time_ns 必须为正以防 PID 复用。"""
        if not isinstance(self.ts, int) or isinstance(self.ts, bool):
            raise ValueError("PerProcessGpuSample.ts must be int")
        if not isinstance(self.pid, int) or isinstance(self.pid, bool):
            raise ValueError("PerProcessGpuSample.pid must be int")
        if not isinstance(self.process_start_time_ns, int) or isinstance(self.process_start_time_ns, bool):
            raise ValueError("PerProcessGpuSample.process_start_time_ns must be int")
        if not isinstance(self.gpu_mem_used_bytes, int) or isinstance(self.gpu_mem_used_bytes, bool):
            raise ValueError("PerProcessGpuSample.gpu_mem_used_bytes must be int")
        if self.pid <= 0:
            raise ValueError("pid must be > 0")
        if self.process_start_time_ns <= 0:
            raise ValueError("process_start_time_ns must be > 0 (PID-reuse defense)")
        if not isinstance(self.node_uuid, str) or not self.node_uuid.strip():
            raise ValueError("node_uuid required")
        if not isinstance(self.accelerator_id, str) or not self.accelerator_id.strip():
            raise ValueError("accelerator_id required")
        if not isinstance(self.container_id, str) or not self.container_id.strip():
            raise ValueError("container_id required (use 'host' for venv processes)")
        if not isinstance(self.sm_util_pct, (int, float)) or isinstance(self.sm_util_pct, bool):
            raise ValueError("PerProcessGpuSample.sm_util_pct must be number")
        if not isinstance(self.enc_util_pct, (int, float)) or isinstance(self.enc_util_pct, bool):
            raise ValueError("PerProcessGpuSample.enc_util_pct must be number")
        if not isinstance(self.dec_util_pct, (int, float)) or isinstance(self.dec_util_pct, bool):
            raise ValueError("PerProcessGpuSample.dec_util_pct must be number")


class PerProcessGpuPort(Protocol):
    """按进程 GPU 采样的启用、停用与节点配置能力端口。"""

    def enable(self, actor_context: ActorContext, spec: PerProcessGpuEnableSpec) -> None:
        """按规格在目标节点启用按进程 GPU 采样。"""
        ...
    def disable(
        self,
        actor_context: ActorContext,
        node_uuid: str,
        *,
        owner_plugin_id: str = "",
        allow_anonymous: bool = False,
    ) -> None:
        """停用目标节点的按进程 GPU 采样（可按属主插件校验）。"""
        ...
    def configure(self, actor_context: ActorContext, node_uuid: str, config: PerProcessGpuConfig) -> None:
        """改写目标节点的按进程 GPU 采样期望配置。"""
        ...
    def get_node_config(self, actor_context: ActorContext, node_uuid: str) -> PerProcessGpuConfig | None:
        """读取目标节点当前的按进程 GPU 采样配置，未配置时返回 None。"""
        ...


__all__ = [
    "PerProcessGpuPort",
    "PerProcessGpuEnableSpec",
    "PerProcessGpuConfig",
    "PerProcessGpuSample",
    "PerProcessGpuAccessDenied",
]
