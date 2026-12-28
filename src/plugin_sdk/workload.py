"""插件工作负载 Runner 的公开契约。

该模块只描述可复用的工作负载执行、GPU 分配与运行状态，不包含任何具体
业务插件领域名称。领域插件必须通过 Plugin API 和事件使用该契约。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from re import fullmatch
from typing import Mapping, Optional, Protocol, runtime_checkable


RUNNER_KIND_DOCKER = "docker"
RUNNER_KIND_VENV = "venv"
RUNNER_KIND_RAY = "ray"
RUNNER_KIND_KUBEFLOW = "kubeflow"

ALLOWED_RUNNER_KINDS: frozenset[str] = frozenset({
    RUNNER_KIND_DOCKER,
    RUNNER_KIND_VENV,
    RUNNER_KIND_RAY,
    RUNNER_KIND_KUBEFLOW,
})

ALLOWED_RUNNER_FEATURES: frozenset[str] = frozenset({
    "gang",
    "mig",
    "mig_dynamic",
    "gpu_pinning",
})

ALLOWED_EXEC_STATES: frozenset[str] = frozenset({
    "preparing",
    "running",
    "completed",
    "failed",
    "killed",
})

ALLOWED_SIGNALS: frozenset[str] = frozenset({"TERM", "KILL", "PAUSE", "RESUME"})
ALLOWED_SERVICE_ENDPOINT_PROTOCOLS: frozenset[str] = frozenset({"http", "tcp"})

RUNNER_EXEC_STATE_CHANGED = "runner.exec.state_changed"
RUNNER_EXEC_HEARTBEAT = "runner.exec.heartbeat"
RUNNER_EXEC_ARTIFACT_READY = "runner.exec.artifact_ready"
RUNNER_EXEC_LOG_CHUNK = "runner.exec.log_chunk"

RUNNER_EVENT_NAMES: frozenset[str] = frozenset({
    RUNNER_EXEC_STATE_CHANGED,
    RUNNER_EXEC_HEARTBEAT,
    RUNNER_EXEC_ARTIFACT_READY,
    RUNNER_EXEC_LOG_CHUNK,
})


def _dispatch_receipt_identity(
    value: object,
    *,
    field_name: str,
    maximum: int,
) -> str:
    """校验回执标识字段为精确字符串，且满足非空、长度与字符集合约束。"""
    if type(value) is not str:
        raise TypeError(f"RunnerDispatchReceipt.{field_name} 必须是精确字符串")
    if not value or value != value.strip() or len(value) > maximum:
        raise ValueError(f"RunnerDispatchReceipt.{field_name} 无效")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"RunnerDispatchReceipt.{field_name} 必须是有效 UTF-8"
        ) from exc
    if any(
        character.isspace()
        or ord(character) < 32
        or ord(character) == 127
        for character in value
    ):
        raise ValueError(f"RunnerDispatchReceipt.{field_name} 包含非法字符")
    return value


@dataclass(frozen=True)
class RunnerDispatchReceipt:
    """Runner 对一个幂等调度请求返回的中性冻结回执。"""

    dispatch_id: str
    job_id: str
    runner_kind: str
    runner_plugin_id: str
    exec_handle_id: str
    node_uuid: str
    resource_id: str

    def __post_init__(self) -> None:
        """校验回执各标识字段的类型、长度与格式。"""
        if type(self) is not RunnerDispatchReceipt:
            raise TypeError("RunnerDispatchReceipt 不允许子类")
        dispatch_id = _dispatch_receipt_identity(
            self.dispatch_id,
            field_name="dispatch_id",
            maximum=64,
        )
        if fullmatch(r"[0-9a-f]{64}", dispatch_id) is None:
            raise ValueError("RunnerDispatchReceipt.dispatch_id 必须是 64 位小写 SHA-256")
        _dispatch_receipt_identity(
            self.job_id,
            field_name="job_id",
            maximum=64,
        )
        runner_kind = _dispatch_receipt_identity(
            self.runner_kind,
            field_name="runner_kind",
            maximum=32,
        )
        if runner_kind not in ALLOWED_RUNNER_KINDS:
            raise ValueError("RunnerDispatchReceipt.runner_kind 无效")
        _dispatch_receipt_identity(
            self.runner_plugin_id,
            field_name="runner_plugin_id",
            maximum=128,
        )
        _dispatch_receipt_identity(
            self.exec_handle_id,
            field_name="exec_handle_id",
            maximum=128,
        )
        _dispatch_receipt_identity(
            self.node_uuid,
            field_name="node_uuid",
            maximum=64,
        )
        _dispatch_receipt_identity(
            self.resource_id,
            field_name="resource_id",
            maximum=200,
        )

    def to_payload(self) -> dict[str, str]:
        """重新验证后返回一个不共享可变状态的新字典。"""

        if type(self) is not RunnerDispatchReceipt:
            raise TypeError("receipt 必须是精确 RunnerDispatchReceipt")
        rebuilt = RunnerDispatchReceipt(
            dispatch_id=self.dispatch_id,
            job_id=self.job_id,
            runner_kind=self.runner_kind,
            runner_plugin_id=self.runner_plugin_id,
            exec_handle_id=self.exec_handle_id,
            node_uuid=self.node_uuid,
            resource_id=self.resource_id,
        )
        if rebuilt != self:
            raise ValueError("RunnerDispatchReceipt 字段被篡改")
        return {
            "dispatch_id": rebuilt.dispatch_id,
            "job_id": rebuilt.job_id,
            "runner_kind": rebuilt.runner_kind,
            "runner_plugin_id": rebuilt.runner_plugin_id,
            "exec_handle_id": rebuilt.exec_handle_id,
            "node_uuid": rebuilt.node_uuid,
            "resource_id": rebuilt.resource_id,
        }


@dataclass(frozen=True)
class RunnerCapability:
    """Runner 能力声明：运行器类型与启用的特性集合。"""

    kind: str
    features: frozenset

    def __post_init__(self):
        """校验运行器类型与特性元素的合法性。"""
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError("RunnerCapability.kind 必填")
        if self.kind not in ALLOWED_RUNNER_KINDS:
            raise ValueError(f"RunnerCapability.kind 非法: {self.kind!r}; 允许 {sorted(ALLOWED_RUNNER_KINDS)}")
        if not isinstance(self.features, frozenset):
            raise ValueError("RunnerCapability.features 必须是 frozenset")
        for feat in self.features:
            if not isinstance(feat, str):
                raise ValueError("RunnerCapability.features 元素必须是 str")
            if feat not in ALLOWED_RUNNER_FEATURES:
                raise ValueError(f"RunnerCapability.features 非法元素: {feat!r}; 允许 {sorted(ALLOWED_RUNNER_FEATURES)}")


@dataclass(frozen=True)
class RendezvousSpec:
    """分布式训练的集合点（rendezvous）配置。"""

    master_addr: str
    master_port: int
    world_size: int
    rank: int
    node_rank: int
    rdzv_secret: str
    gang_id: str = ""

    def __post_init__(self):
        """校验主节点地址、端口、世界规模、秩与密钥字段。"""
        if not isinstance(self.master_addr, str) or not self.master_addr.strip():
            raise ValueError("RendezvousSpec.master_addr 必填")
        if isinstance(self.master_port, bool) or not isinstance(self.master_port, int):
            raise ValueError("RendezvousSpec.master_port 必须是 int")
        if not (1 <= self.master_port <= 65535):
            raise ValueError("RendezvousSpec.master_port 必须在 1..65535")
        if isinstance(self.world_size, bool) or not isinstance(self.world_size, int):
            raise ValueError("RendezvousSpec.world_size 必须是 int")
        if self.world_size < 1:
            raise ValueError("RendezvousSpec.world_size 必须 >= 1")
        if isinstance(self.rank, bool) or not isinstance(self.rank, int):
            raise ValueError("RendezvousSpec.rank 必须是 int")
        if self.rank < 0 or self.rank >= self.world_size:
            raise ValueError("RendezvousSpec.rank 必须满足 0 <= rank < world_size")
        if isinstance(self.node_rank, bool) or not isinstance(self.node_rank, int):
            raise ValueError("RendezvousSpec.node_rank 必须是 int")
        if self.node_rank < 0:
            raise ValueError("RendezvousSpec.node_rank 必须 >= 0")
        if not isinstance(self.rdzv_secret, str) or not self.rdzv_secret.strip():
            raise ValueError("RendezvousSpec.rdzv_secret 必填")

    def __str__(self) -> str:
        """返回脱敏后的字符串表示（隐藏 rdzv 密钥）。"""
        return (
            f"<RendezvousSpec master={self.master_addr}:{self.master_port} "
            f"rank={self.rank}/{self.world_size} node_rank={self.node_rank} "
            f"secret=[REDACTED]>"
        )

    def __repr__(self) -> str:
        """与 ``__str__`` 一致的调试表示。"""
        return self.__str__()


@dataclass(frozen=True)
class NodeGpuAssignment:
    """单节点的 GPU 分配结果。"""

    node_uuid: str
    gpu_indices: tuple
    rendezvous: Optional[RendezvousSpec] = None

    def __post_init__(self):
        """校验节点 UUID、GPU 索引与集合点配置。"""
        if not isinstance(self.node_uuid, str) or not self.node_uuid.strip():
            raise ValueError("NodeGpuAssignment.node_uuid 必填")
        if not isinstance(self.gpu_indices, tuple):
            raise ValueError("NodeGpuAssignment.gpu_indices 必须是 tuple")
        for idx in self.gpu_indices:
            if isinstance(idx, bool) or not isinstance(idx, int):
                raise ValueError("NodeGpuAssignment.gpu_indices 元素必须是 int")
            if idx < 0:
                raise ValueError("NodeGpuAssignment.gpu_indices 元素必须 >= 0")
        if self.rendezvous is not None and not isinstance(self.rendezvous, RendezvousSpec):
            raise ValueError("NodeGpuAssignment.rendezvous 必须是 RendezvousSpec 或 None")


@dataclass(frozen=True)
class GpuAllocationForRunner:
    """交付给 Runner 的整体 GPU 分配。"""

    job_id: str
    assignments: tuple

    def __post_init__(self):
        """校验作业 ID 与非空分配列表。"""
        if not isinstance(self.job_id, str) or not self.job_id.strip():
            raise ValueError("GpuAllocationForRunner.job_id 必填")
        if not isinstance(self.assignments, tuple):
            raise ValueError("GpuAllocationForRunner.assignments 必须是 tuple")
        if not self.assignments:
            raise ValueError("GpuAllocationForRunner.assignments 不能为空")
        for item in self.assignments:
            if not isinstance(item, NodeGpuAssignment):
                raise ValueError("GpuAllocationForRunner.assignments 元素必须是 NodeGpuAssignment")


@dataclass(frozen=True)
class ServiceEndpointForRunner:
    """工作负载需要由 Runner 暴露的服务端口。"""

    name: str
    protocol: str
    container_port: int
    base_path: str = "/"

    def __post_init__(self) -> None:
        """校验服务名称、协议、端口和路径。"""
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("ServiceEndpointForRunner.name 必填")
        if self.protocol not in ALLOWED_SERVICE_ENDPOINT_PROTOCOLS:
            raise ValueError(
                "ServiceEndpointForRunner.protocol 必须是 "
                f"{sorted(ALLOWED_SERVICE_ENDPOINT_PROTOCOLS)}"
            )
        if isinstance(self.container_port, bool) or not isinstance(self.container_port, int):
            raise ValueError("ServiceEndpointForRunner.container_port 必须是 int")
        if self.container_port < 1 or self.container_port > 65535:
            raise ValueError("ServiceEndpointForRunner.container_port 必须在 1 到 65535 之间")
        if not isinstance(self.base_path, str) or not self.base_path.startswith("/"):
            raise ValueError("ServiceEndpointForRunner.base_path 必须是绝对 URL 路径")
        if "\x00" in self.base_path or ".." in self.base_path.split("/"):
            raise ValueError("ServiceEndpointForRunner.base_path 非法")


@dataclass(frozen=True)
class SecretEnvBindingForRunner:
    """把内部 Secret 引用绑定到运行时环境变量名。"""

    env_name: str
    secret_ref: str

    def __post_init__(self) -> None:
        """校验环境变量名和 Secret 引用。"""
        if not isinstance(self.env_name, str) or not self.env_name.strip():
            raise ValueError("SecretEnvBindingForRunner.env_name 必填")
        if not self.env_name.replace('_', '').isalnum() or self.env_name[0].isdigit():
            raise ValueError("SecretEnvBindingForRunner.env_name 非法")
        if not isinstance(self.secret_ref, str) or not self.secret_ref.strip():
            raise ValueError("SecretEnvBindingForRunner.secret_ref 必填")


@dataclass(frozen=True)
class JobSpecForRunner:
    """Runner 启动作业所需的冻结契约。"""

    job_id: str
    project_id: str
    env_preset_version_spec: Mapping
    entrypoint: str
    args: tuple
    env_vars: tuple
    working_dir: str
    timeout_seconds: int
    repro_bundle: Mapping
    dataset_version_refs: tuple
    secret_refs: tuple = ()
    secret_bindings: tuple = ()
    code_repo_ref: Mapping[str, str] = field(default_factory=dict)
    service_endpoints: tuple = ()
    #: 任务提交人。Runner 用它派生节点侧的持久用户身份（同一用户跨任务复用
    #: pip/HF 缓存）；``0`` 表示旧调度器或系统任务，Runner 必须回退到按任务
    #: 隔离的行为，不得凭空创建平台用户。
    submitted_by_user_id: int = 0

    def __post_init__(self) -> None:
        """校验作业字段和嵌套服务端口契约。"""
        if not isinstance(self.job_id, str) or not self.job_id.strip():
            raise ValueError("JobSpecForRunner.job_id 必填")
        if not isinstance(self.project_id, str) or not self.project_id.strip():
            raise ValueError("JobSpecForRunner.project_id 必填")
        if not isinstance(self.env_preset_version_spec, Mapping):
            raise ValueError("JobSpecForRunner.env_preset_version_spec 必须是 mapping")
        if not isinstance(self.entrypoint, str) or not self.entrypoint.strip():
            raise ValueError("JobSpecForRunner.entrypoint 必填")
        if not isinstance(self.args, tuple):
            raise ValueError("JobSpecForRunner.args 必须是 tuple")
        for arg in self.args:
            if not isinstance(arg, str):
                raise ValueError("JobSpecForRunner.args 元素必须是 str")
        if not isinstance(self.env_vars, tuple):
            raise ValueError("JobSpecForRunner.env_vars 必须是 tuple")
        for kv in self.env_vars:
            if not isinstance(kv, tuple) or len(kv) != 2:
                raise ValueError("JobSpecForRunner.env_vars 元素必须是 (key, value) 二元组")
            key, value = kv
            if not isinstance(key, str) or not key.strip():
                raise ValueError("JobSpecForRunner.env_vars key 必须是非空 str")
            if not isinstance(value, str):
                raise ValueError("JobSpecForRunner.env_vars value 必须是 str")
        if not isinstance(self.working_dir, str) or not self.working_dir.strip():
            raise ValueError("JobSpecForRunner.working_dir 必填")
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, int):
            raise ValueError("JobSpecForRunner.timeout_seconds 必须是 int")
        if self.timeout_seconds < 0:
            raise ValueError("JobSpecForRunner.timeout_seconds 必须 >= 0")
        if not isinstance(self.repro_bundle, Mapping):
            raise ValueError("JobSpecForRunner.repro_bundle 必须是 mapping")
        if not isinstance(self.dataset_version_refs, tuple):
            raise ValueError("JobSpecForRunner.dataset_version_refs 必须是 tuple")
        for ref in self.dataset_version_refs:
            if not isinstance(ref, Mapping):
                raise ValueError("JobSpecForRunner.dataset_version_refs 元素必须是 mapping")
        if not isinstance(self.secret_refs, tuple):
            raise ValueError("JobSpecForRunner.secret_refs 必须是 tuple")
        for ref in self.secret_refs:
            if not isinstance(ref, str) or not ref.strip():
                raise ValueError("JobSpecForRunner.secret_refs 元素必须是非空 str")
        if not isinstance(self.secret_bindings, tuple):
            raise ValueError("JobSpecForRunner.secret_bindings 必须是 tuple")
        binding_names: set[str] = set()
        for binding in self.secret_bindings:
            if not isinstance(binding, SecretEnvBindingForRunner):
                raise ValueError("JobSpecForRunner.secret_bindings 元素类型非法")
            if binding.env_name in binding_names:
                raise ValueError("JobSpecForRunner.secret_bindings env_name 不能重复")
            binding_names.add(binding.env_name)
        if not isinstance(self.code_repo_ref, Mapping):
            raise ValueError("JobSpecForRunner.code_repo_ref 必须是 mapping")
        for key, value in self.code_repo_ref.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValueError("JobSpecForRunner.code_repo_ref 必须是 str 到 str 的映射")
        if not isinstance(self.service_endpoints, tuple):
            raise ValueError("JobSpecForRunner.service_endpoints 必须是 tuple")
        endpoint_names: set[str] = set()
        endpoint_ports: set[int] = set()
        for endpoint in self.service_endpoints:
            if not isinstance(endpoint, ServiceEndpointForRunner):
                raise ValueError(
                    "JobSpecForRunner.service_endpoints 元素必须是 ServiceEndpointForRunner"
                )
            if endpoint.name in endpoint_names:
                raise ValueError("JobSpecForRunner.service_endpoints name 不得重复")
            if endpoint.container_port in endpoint_ports:
                raise ValueError("JobSpecForRunner.service_endpoints container_port 不得重复")
            endpoint_names.add(endpoint.name)
            endpoint_ports.add(endpoint.container_port)
        # bool 是 int 的子类，会悄悄通过 ``>= 0`` 检查（True 变成提交人 1），
        # 因此必须先排除 bool 再判类型。
        if isinstance(self.submitted_by_user_id, bool) or not isinstance(self.submitted_by_user_id, int):
            raise ValueError("JobSpecForRunner.submitted_by_user_id 必须是 int")
        if self.submitted_by_user_id < 0:
            raise ValueError("JobSpecForRunner.submitted_by_user_id 必须 >= 0")


@dataclass(frozen=True)
class PrepHandle:
    """准备阶段句柄：标识一次已完成的资源准备。"""

    handle_id: str
    runner_kind: str

    def __post_init__(self):
        """校验句柄 ID 与运行器类型。"""
        if not isinstance(self.handle_id, str) or not self.handle_id.strip():
            raise ValueError("PrepHandle.handle_id 必填")
        if not isinstance(self.runner_kind, str) or not self.runner_kind.strip():
            raise ValueError("PrepHandle.runner_kind 必填")
        if self.runner_kind not in ALLOWED_RUNNER_KINDS:
            raise ValueError(f"PrepHandle.runner_kind 非法: {self.runner_kind!r}")


@dataclass(frozen=True)
class ExecHandle:
    """执行阶段句柄：标识一次已启动的运行及其容器。"""

    handle_id: str
    runner_kind: str
    container_ids: tuple
    started_at: int

    def __post_init__(self):
        """校验句柄 ID、运行器类型、容器列表与启动时间。"""
        if not isinstance(self.handle_id, str) or not self.handle_id.strip():
            raise ValueError("ExecHandle.handle_id 必填")
        if not isinstance(self.runner_kind, str) or not self.runner_kind.strip():
            raise ValueError("ExecHandle.runner_kind 必填")
        if self.runner_kind not in ALLOWED_RUNNER_KINDS:
            raise ValueError(f"ExecHandle.runner_kind 非法: {self.runner_kind!r}")
        if not isinstance(self.container_ids, tuple):
            raise ValueError("ExecHandle.container_ids 必须是 tuple")
        if not self.container_ids:
            raise ValueError("ExecHandle.container_ids 不能为空")
        for cid in self.container_ids:
            if not isinstance(cid, str) or not cid.strip():
                raise ValueError("ExecHandle.container_ids 元素必须是非空 str")
        if isinstance(self.started_at, bool) or not isinstance(self.started_at, int):
            raise ValueError("ExecHandle.started_at 必须是 int")
        if self.started_at < 0:
            raise ValueError("ExecHandle.started_at 必须 >= 0")


@dataclass(frozen=True)
class ProbeResult:
    """一次状态探测的结果快照。"""

    handle_id: str
    state: str
    exit_code: Optional[int]
    last_heartbeat: Optional[int]
    finished_at: Optional[int] = None

    def __post_init__(self):
        """校验句柄 ID、状态、退出码与时间字段。"""
        if not isinstance(self.handle_id, str) or not self.handle_id.strip():
            raise ValueError("ProbeResult.handle_id 必填")
        if self.state not in ALLOWED_EXEC_STATES:
            raise ValueError(f"ProbeResult.state 非法: {self.state!r}; 允许 {sorted(ALLOWED_EXEC_STATES)}")
        if self.exit_code is not None:
            if isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int):
                raise ValueError("ProbeResult.exit_code 必须是 int 或 None")
        if self.last_heartbeat is not None:
            if isinstance(self.last_heartbeat, bool) or not isinstance(self.last_heartbeat, int):
                raise ValueError("ProbeResult.last_heartbeat 必须是 int 或 None")
            if self.last_heartbeat < 0:
                raise ValueError("ProbeResult.last_heartbeat 必须 >= 0")
        if self.finished_at is not None:
            if isinstance(self.finished_at, bool) or not isinstance(self.finished_at, int):
                raise ValueError("ProbeResult.finished_at 必须是 int 或 None")
            if self.finished_at < 0:
                raise ValueError("ProbeResult.finished_at 必须 >= 0")
        if self.state in ("completed", "failed", "killed") and self.exit_code is None:
            raise ValueError(f"ProbeResult.state={self.state} 时 exit_code 必填")


@dataclass(frozen=True)
class LogChunk:
    """一段日志分块：流别、偏移量与原始字节。"""

    handle_id: str
    stream: str
    offset: int
    data: bytes

    def __post_init__(self):
        """校验句柄 ID、流别、偏移量与数据类型。"""
        if not isinstance(self.handle_id, str) or not self.handle_id.strip():
            raise ValueError("LogChunk.handle_id 必填")
        if self.stream not in ("stdout", "stderr"):
            raise ValueError(f"LogChunk.stream 非法: {self.stream!r}")
        if isinstance(self.offset, bool) or not isinstance(self.offset, int):
            raise ValueError("LogChunk.offset 必须是 int")
        if self.offset < 0:
            raise ValueError("LogChunk.offset 必须 >= 0")
        if not isinstance(self.data, (bytes, bytearray)):
            raise ValueError("LogChunk.data 必须是 bytes")


@runtime_checkable
class RunnerPort(Protocol):
    """工作负载 Runner 端口：准备、启动、控制、探测与清理。"""

    def prepare(self, job: JobSpecForRunner, allocation: GpuAllocationForRunner) -> PrepHandle:
        """按作业规格与 GPU 分配准备运行资源。"""
        ...

    def launch(self, prep_handle: PrepHandle) -> ExecHandle:
        """启动已准备好的作业并返回执行句柄。"""
        ...

    def signal(self, exec_handle: ExecHandle, signal: str) -> None:
        """向执行中的作业发送控制信号。"""
        ...

    def probe(self, exec_handle: ExecHandle) -> ProbeResult:
        """探测执行句柄的当前状态。"""
        ...

    def collect_logs(self, exec_handle: ExecHandle, since_offset: int) -> LogChunk:
        """收集自指定偏移量以来的日志分块。"""
        ...

    def cleanup(self, exec_handle: ExecHandle, retain_artifacts: bool) -> None:
        """清理执行环境，按参数决定是否保留产物。"""
        ...

    def capabilities(self) -> RunnerCapability:
        """返回该 Runner 的能力声明。"""
        ...


__all__ = [
    "RUNNER_KIND_DOCKER",
    "RUNNER_KIND_VENV",
    "RUNNER_KIND_RAY",
    "RUNNER_KIND_KUBEFLOW",
    "ALLOWED_RUNNER_KINDS",
    "ALLOWED_RUNNER_FEATURES",
    "ALLOWED_EXEC_STATES",
    "ALLOWED_SIGNALS",
    "RUNNER_EXEC_STATE_CHANGED",
    "RUNNER_EXEC_HEARTBEAT",
    "RUNNER_EXEC_ARTIFACT_READY",
    "RUNNER_EXEC_LOG_CHUNK",
    "RUNNER_EVENT_NAMES",
    "RunnerCapability",
    "RendezvousSpec",
    "NodeGpuAssignment",
    "GpuAllocationForRunner",
    "JobSpecForRunner",
    "SecretEnvBindingForRunner",
    "ServiceEndpointForRunner",
    "RunnerDispatchReceipt",
    "PrepHandle",
    "ExecHandle",
    "ProbeResult",
    "LogChunk",
    "RunnerPort",
]
