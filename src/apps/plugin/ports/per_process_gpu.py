"""PerProcessGpuPort — per-process GPU attribution control & query.

Allows plugins to enable/disable/configure per-process GPU sampling on a node
and query results through TelemetryPort. The host port owns the panel→node
dispatch, the cache of desired config, and the IDOR/audit/permission checks.
Query path reuses TelemetryPort with ``super_table='st_node_accelerator_process'``.

Tag composite ``(node_uuid, accelerator_id, pid, container_id, process_start_time_ns)``
prevents PID-reuse aliasing. All samples received without
``process_start_time_ns`` MUST be rejected at ingest.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from src.apps.plugin.ports.command import ActorContext


class PerProcessGpuAccessDenied(PermissionError):
    """Plugin lacks node access or attempted IDOR on a node it does not own."""


@dataclass(frozen=True)
class PerProcessGpuEnableSpec:
    node_uuid: str
    sample_interval_seconds: int = 5
    batch_seconds: int = 30
    max_samples_per_batch: int = 60

    def __post_init__(self):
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
    enabled: bool
    sample_interval_seconds: int
    batch_seconds: int
    max_samples_per_batch: int = 60
    disabled_reason: str = ""
    owner_plugin_id: str = ""

    def __post_init__(self):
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
    def enable(self, actor_context: ActorContext, spec: PerProcessGpuEnableSpec) -> None: ...
    def disable(
        self,
        actor_context: ActorContext,
        node_uuid: str,
        *,
        owner_plugin_id: str = "",
        allow_anonymous: bool = False,
    ) -> None: ...
    def configure(self, actor_context: ActorContext, node_uuid: str, config: PerProcessGpuConfig) -> None: ...
    def get_node_config(self, actor_context: ActorContext, node_uuid: str) -> PerProcessGpuConfig | None: ...


__all__ = [
    "PerProcessGpuPort",
    "PerProcessGpuEnableSpec",
    "PerProcessGpuConfig",
    "PerProcessGpuSample",
    "PerProcessGpuAccessDenied",
]
