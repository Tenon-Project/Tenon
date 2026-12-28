"""受控节点系统维护的固定插件系统服务客户端。

该客户端只表达结构化维护意图；它不接受 Shell、PowerShell、sudo 密码或
任意命令文本。高风险操作仍由节点管理服务保持确认和审批状态机。
"""

from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


@dataclass(frozen=True)
class NodeMaintenanceProfileRequest:
    """读取节点维护资料的请求。"""

    node_id: str


@dataclass(frozen=True)
class NodeMaintenanceProfile:
    """节点维护资料：系统家族、包管理器与可用维护能力。"""

    node_id: str
    support_state: str
    os_family: str
    product_name: str
    version: str
    architecture: str
    package_manager: str
    capabilities: tuple[str, ...]
    reboot_required: bool
    windows_update_api_supported: bool = False
    windows_update_service_state: str = ""
    windows_update_policy_state: str = ""
    windows_update_wsus_managed: bool = False
    message: str = ""


@dataclass(frozen=True)
class NodeMaintenancePreflightRequest:
    """维护预检请求：携带目标操作与候选包/更新项。"""

    node_id: str
    operation: str
    packages: tuple[str, ...] = ()
    update_ids: tuple[str, ...] = ()
    query: str = ""
    package_kind: str = "formula"


@dataclass(frozen=True)
class NodeMaintenancePreflight:
    """维护预检结果：风险等级、阻断项与确认/审批要求。"""

    ok: bool
    risk_level: str
    blockers: tuple[dict[str, str], ...]
    requires_confirmation: bool
    requires_approval: bool
    agent_risk: str


@dataclass(frozen=True)
class NodeMaintenanceStartRequest:
    """启动维护操作的请求，携带幂等键防重复启动。"""

    node_id: str
    operation: str
    idempotency_key: str
    packages: tuple[str, ...] = ()
    update_ids: tuple[str, ...] = ()
    query: str = ""
    package_kind: str = "formula"


@dataclass(frozen=True)
class NodeMaintenanceOperationRequest:
    """读取单个维护操作的请求。"""

    node_id: str
    operation_id: str


@dataclass(frozen=True)
class NodeMaintenanceCancelRequest:
    """取消维护操作的请求。"""

    node_id: str
    operation_id: str


@dataclass(frozen=True)
class NodeMaintenanceOperation:
    """维护操作状态：进度、结果与确认/审批标记。"""

    operation_id: str
    node_id: str
    operation: str
    status: str
    risk_level: str
    requires_confirmation: bool
    requires_approval: bool
    reboot_required: bool
    error_code: str = ""
    error_message: str = ""
    approval_request_id: str = ""
    progress: dict[str, object] | None = None
    result: dict[str, object] | None = None


@dataclass(frozen=True)
class NodeMaintenanceModeRequest:
    """读取节点维护模式的请求。"""

    node_id: str


@dataclass(frozen=True)
class BackgroundMaintenanceRequest:
    """后台维护请求：进入/查询/退出维护模式并排空工作负载。"""

    node_id: str
    idempotency_key: str
    operation: str = "enter"
    reason: str = "后台工作负载排空"
    duration_minutes: int = 30

    def __post_init__(self):
        """校验节点、幂等键、操作枚举与维护时长的合法性。"""
        if type(self.node_id) is not str or not 1 <= len(self.node_id) <= 64 or any(ord(c) <= 32 for c in self.node_id):
            raise ValueError("node_id 非法")
        if type(self.idempotency_key) is not str or not 1 <= len(self.idempotency_key) <= 128:
            raise ValueError("idempotency_key 非法")
        if self.operation not in {"enter", "status", "exit"} or type(self.reason) is not str or not 1 <= len(self.reason) <= 512:
            raise ValueError("维护请求非法")
        if type(self.duration_minutes) is not int or not 1 <= self.duration_minutes <= 120:
            raise ValueError("维护时长非法")


@dataclass(frozen=True)
class NodeMaintenanceModeEnterRequest:
    """进入维护模式的请求，携带任务策略与幂等键。"""

    node_id: str
    reason: str
    duration_minutes: int
    task_strategy: str
    idempotency_key: str


@dataclass(frozen=True)
class NodeMaintenanceModeExitRequest:
    """退出维护模式的请求，携带维护窗口 ID。"""

    node_id: str
    window_id: str


@dataclass(frozen=True)
class NodeMaintenanceMode:
    """维护模式状态：窗口、排空状态与过期时间。"""

    window_id: str
    node_id: str
    status: str
    reason: str = ""
    task_strategy: str = ""
    drain_status: str = ""
    expires_at: str = ""
    approval_request_id: str = ""


@dataclass(frozen=True)
class NodeDiagnosticStartRequest:
    """启动节点诊断任务的请求，按模板采集并携带幂等键。"""

    node_id: str
    template: str
    idempotency_key: str


@dataclass(frozen=True)
class NodeDiagnosticReadRequest:
    """读取节点诊断任务的请求。"""

    node_id: str
    job_id: str


@dataclass(frozen=True)
class NodeDiagnosticJob:
    """节点诊断任务：状态与产物信息。"""

    job_id: str
    node_id: str
    template: str
    status: str
    artifact_id: str = ""
    size_bytes: int = 0
    error_code: str = ""
    error_message: str = ""


@dataclass(frozen=True)
class NodeNetworkDiagnosticStartRequest:
    """启动网络诊断的请求：类型、目标、端口与超时。"""

    node_id: str
    kind: str
    target: str
    port: int
    timeout_seconds: int
    idempotency_key: str


@dataclass(frozen=True)
class NodeNetworkDiagnosticReadRequest:
    """读取网络诊断结果的请求。"""

    node_id: str
    run_id: str


@dataclass(frozen=True)
class NodeNetworkDiagnostic:
    """网络诊断结果：连通性检测的状态与结果数据。"""

    run_id: str
    node_id: str
    kind: str
    target: str
    port: int
    status: str
    result: dict[str, object]
    error_code: str = ""
    error_message: str = ""


@dataclass(frozen=True)
class NodeMaintenancePreviewRequest:
    """请求维护预览的请求，携带幂等键。"""

    node_id: str
    kind: str
    idempotency_key: str


@dataclass(frozen=True)
class NodeMaintenancePreviewReadRequest:
    """读取维护预览结果的请求。"""

    node_id: str
    preview_id: str
    kind: str


@dataclass(frozen=True)
class NodeMaintenancePreview:
    """维护预览：可回收空间、可选与受保护项统计。"""

    preview_id: str
    node_id: str
    kind: str
    status: str
    estimated_reclaimable_bytes: int = 0
    selectable_item_count: int = 0
    protected_item_count: int = 0
    expires_at: str = ""
    error_message: str = ""


def _operation(raw: object) -> NodeMaintenanceOperation:
    """把宿主返回的原始结果归一化为 ``NodeMaintenanceOperation``。

    Args:
        raw: 网关返回的维护任务对象或映射。

    Returns:
        归一化后的维护操作对象。

    Raises:
        TypeError: 返回结果不是任务对象或映射时抛出。
    """
    if isinstance(raw, NodeMaintenanceOperation):
        return raw
    if not isinstance(raw, dict):
        raise TypeError("宿主返回的节点维护任务不符合契约")
    status = str(raw.get("status") or "")
    return NodeMaintenanceOperation(
        operation_id=str(raw["operation_id"]),
        node_id=str(raw["node_uuid"]),
        operation=str(raw["operation"]),
        status=status,
        risk_level=str(raw.get("risk_level") or ""),
        requires_confirmation=status == "waiting_confirmation",
        requires_approval=status == "waiting_approval",
        reboot_required=bool(raw.get("reboot_required")),
        error_code=str(raw.get("error_code") or ""),
        error_message=str(raw.get("error_message") or ""),
        progress=dict(raw.get("progress") or {}),
        result=dict(raw.get("result") or {}),
        approval_request_id=str(raw.get("approval_request_id") or ""),
    )


class NodeMaintenanceClient(FixedSystemClient):
    """调用节点管理服务，宿主始终以最终用户身份重新鉴权。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        """保存宿主注入的系统服务网关。"""
        super().__init__(gateway)

    def get_profile(self, *, node_id: str) -> NodeMaintenanceProfile:
        """读取节点维护资料。

        Args:
            node_id: 节点 ID。

        Returns:
            节点维护资料对象。

        Raises:
            TypeError: 宿主返回的资料不符合契约时抛出。
        """
        raw = self._dispatch("node_maintenance", "profile.read", NodeMaintenanceProfileRequest(node_id=str(node_id)))
        if isinstance(raw, NodeMaintenanceProfile):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点维护资料不符合契约")
        return NodeMaintenanceProfile(
            node_id=str(raw["node_id"]), support_state=str(raw["support_state"]),
            os_family=str(raw.get("os_family") or ""), product_name=str(raw.get("product_name") or ""),
            version=str(raw.get("version") or ""), architecture=str(raw.get("architecture") or ""),
            package_manager=str(raw.get("package_manager") or ""),
            capabilities=tuple(str(item) for item in raw.get("capabilities", ())),
            reboot_required=bool(raw.get("reboot_required")),
            windows_update_api_supported=bool(raw.get("windows_update_api_supported")),
            windows_update_service_state=str(raw.get("windows_update_service_state") or ""),
            windows_update_policy_state=str(raw.get("windows_update_policy_state") or ""),
            windows_update_wsus_managed=bool(raw.get("windows_update_wsus_managed")),
            message=str(raw.get("message") or ""),
        )

    def preflight(self, *, node_id: str, operation: str, packages: tuple[str, ...] = (), update_ids: tuple[str, ...] = (), query: str = "", package_kind: str = "formula") -> NodeMaintenancePreflight:
        """对维护操作做预检，评估风险与阻断项。

        Args:
            node_id: 节点 ID。
            operation: 维护操作类型。
            packages: 候选包列表。
            update_ids: 候选更新项列表。
            query: 包查询关键字。
            package_kind: 包类型，默认 ``formula``。

        Returns:
            预检结果对象。

        Raises:
            TypeError: 宿主返回的预检结果不符合契约时抛出。
        """
        raw = self._dispatch(
            "node_maintenance", "preflight.read",
            NodeMaintenancePreflightRequest(str(node_id), str(operation), tuple(str(item) for item in packages), tuple(str(item) for item in update_ids), str(query), str(package_kind)),
        )
        if isinstance(raw, NodeMaintenancePreflight):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的节点维护预检不符合契约")
        return NodeMaintenancePreflight(
            ok=bool(raw.get("ok")), risk_level=str(raw.get("risk_level") or ""),
            blockers=tuple(dict(item) for item in raw.get("blockers", ()) if isinstance(item, dict)),
            requires_confirmation=bool(raw.get("requires_confirmation")),
            requires_approval=bool(raw.get("requires_approval")), agent_risk=str(raw.get("agent_risk") or ""),
        )

    def start(self, *, node_id: str, operation: str, idempotency_key: str, packages: tuple[str, ...] = (), update_ids: tuple[str, ...] = (), query: str = "", package_kind: str = "formula") -> NodeMaintenanceOperation:
        """启动一次维护操作。

        Args:
            node_id: 节点 ID。
            operation: 维护操作类型。
            idempotency_key: 幂等键，防止重复启动。
            packages: 候选包列表。
            update_ids: 候选更新项列表。
            query: 包查询关键字。
            package_kind: 包类型，默认 ``formula``。

        Returns:
            已启动的维护操作对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _operation(self._dispatch(
            "node_maintenance", "operation.start",
            NodeMaintenanceStartRequest(str(node_id), str(operation), str(idempotency_key), tuple(str(item) for item in packages), tuple(str(item) for item in update_ids), str(query), str(package_kind)),
        ))

    def get_operation(self, *, node_id: str, operation_id: str) -> NodeMaintenanceOperation:
        """读取单个维护操作的当前状态。

        Args:
            node_id: 节点 ID。
            operation_id: 维护操作 ID。

        Returns:
            维护操作对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _operation(self._dispatch(
            "node_maintenance", "operation.read", NodeMaintenanceOperationRequest(str(node_id), str(operation_id)),
        ))

    def cancel(self, *, node_id: str, operation_id: str) -> NodeMaintenanceOperation:
        """取消一个维护操作。

        Args:
            node_id: 节点 ID。
            operation_id: 维护操作 ID。

        Returns:
            取消后的维护操作对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _operation(self._dispatch(
            "node_maintenance", "operation.cancel", NodeMaintenanceCancelRequest(str(node_id), str(operation_id)),
        ))

    def get_mode(self, *, node_id: str) -> NodeMaintenanceMode:
        """读取节点当前的维护模式状态。

        Args:
            node_id: 节点 ID。

        Returns:
            维护模式对象。

        Raises:
            TypeError: 宿主返回的模式不符合契约时抛出。
        """
        raw = self._dispatch("node_maintenance", "mode.read", NodeMaintenanceModeRequest(str(node_id)))
        return _mode(raw)

    def background(self, request: BackgroundMaintenanceRequest) -> NodeMaintenanceMode:
        """执行后台维护排空（进入/查询/退出）。

        Args:
            request: 后台维护请求对象。

        Returns:
            维护模式对象。

        Raises:
            TypeError: 宿主返回的模式不符合契约时抛出。
        """
        return _mode(self._dispatch("node_maintenance", "mode.background", request))

    def enter_mode(self, *, node_id: str, reason: str, duration_minutes: int, task_strategy: str, idempotency_key: str) -> NodeMaintenanceMode:
        """让节点进入维护模式。

        Args:
            node_id: 节点 ID。
            reason: 进入维护模式的原因。
            duration_minutes: 维护时长（分钟）。
            task_strategy: 后台任务处理策略。
            idempotency_key: 幂等键，防止重复进入。

        Returns:
            维护模式对象。

        Raises:
            TypeError: 宿主返回的模式不符合契约时抛出。
        """
        return _mode(self._dispatch(
            "node_maintenance", "mode.enter",
            NodeMaintenanceModeEnterRequest(str(node_id), str(reason), int(duration_minutes), str(task_strategy), str(idempotency_key)),
        ))

    def exit_mode(self, *, node_id: str, window_id: str) -> NodeMaintenanceMode:
        """退出维护模式。

        Args:
            node_id: 节点 ID。
            window_id: 维护窗口 ID。

        Returns:
            维护模式对象。

        Raises:
            TypeError: 宿主返回的模式不符合契约时抛出。
        """
        return _mode(self._dispatch(
            "node_maintenance", "mode.exit", NodeMaintenanceModeExitRequest(str(node_id), str(window_id)),
        ))

    def start_diagnostic(self, *, node_id: str, template: str, idempotency_key: str) -> NodeDiagnosticJob:
        """按模板启动一次节点诊断采集。

        Args:
            node_id: 节点 ID。
            template: 诊断模板名。
            idempotency_key: 幂等键，防止重复启动。

        Returns:
            诊断任务对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _diagnostic(self._dispatch(
            "node_maintenance", "diagnostic.start", NodeDiagnosticStartRequest(str(node_id), str(template), str(idempotency_key)),
        ))

    def get_diagnostic(self, *, node_id: str, job_id: str) -> NodeDiagnosticJob:
        """读取节点诊断任务的状态与产物。

        Args:
            node_id: 节点 ID。
            job_id: 诊断任务 ID。

        Returns:
            诊断任务对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _diagnostic(self._dispatch(
            "node_maintenance", "diagnostic.read", NodeDiagnosticReadRequest(str(node_id), str(job_id)),
        ))

    def start_network_diagnostic(self, *, node_id: str, kind: str, target: str, port: int, timeout_seconds: int, idempotency_key: str) -> NodeNetworkDiagnostic:
        """启动一次网络连通性诊断。

        Args:
            node_id: 节点 ID。
            kind: 诊断类型。
            target: 诊断目标地址。
            port: 目标端口。
            timeout_seconds: 超时秒数。
            idempotency_key: 幂等键，防止重复启动。

        Returns:
            网络诊断对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _network_diagnostic(self._dispatch(
            "node_maintenance", "network_diagnostic.start",
            NodeNetworkDiagnosticStartRequest(str(node_id), str(kind), str(target), int(port), int(timeout_seconds), str(idempotency_key)),
        ))

    def get_network_diagnostic(self, *, node_id: str, run_id: str) -> NodeNetworkDiagnostic:
        """读取网络诊断的结果。

        Args:
            node_id: 节点 ID。
            run_id: 网络诊断运行 ID。

        Returns:
            网络诊断对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _network_diagnostic(self._dispatch(
            "node_maintenance", "network_diagnostic.read", NodeNetworkDiagnosticReadRequest(str(node_id), str(run_id)),
        ))

    def request_preview(self, *, node_id: str, kind: str, idempotency_key: str) -> NodeMaintenancePreview:
        """请求一次维护预览（如可回收空间评估）。

        Args:
            node_id: 节点 ID。
            kind: 预览类型。
            idempotency_key: 幂等键，防止重复请求。

        Returns:
            维护预览对象。

        Raises:
            TypeError: 宿主返回的预览不符合契约时抛出。
        """
        return _preview(self._dispatch(
            "node_maintenance", "preview.request", NodeMaintenancePreviewRequest(str(node_id), str(kind), str(idempotency_key)),
        ))

    def get_preview(self, *, node_id: str, preview_id: str, kind: str) -> NodeMaintenancePreview:
        """读取维护预览的结果。

        Args:
            node_id: 节点 ID。
            preview_id: 预览 ID。
            kind: 预览类型。

        Returns:
            维护预览对象。

        Raises:
            TypeError: 宿主返回的预览不符合契约时抛出。
        """
        return _preview(self._dispatch(
            "node_maintenance", "preview.read", NodeMaintenancePreviewReadRequest(str(node_id), str(preview_id), str(kind)),
        ))


def _mode(raw: object) -> NodeMaintenanceMode:
    """把宿主返回的原始结果归一化为 ``NodeMaintenanceMode``。

    Args:
        raw: 网关返回的维护模式对象或映射。

    Returns:
        归一化后的维护模式对象。

    Raises:
        TypeError: 返回结果不是模式对象或映射时抛出。
    """
    if isinstance(raw, NodeMaintenanceMode):
        return raw
    if not isinstance(raw, dict):
        raise TypeError("宿主返回的节点维护模式不符合契约")
    return NodeMaintenanceMode(
        window_id=str(raw.get("window_id") or ""), node_id=str(raw["node_id"]), status=str(raw["status"]),
        reason=str(raw.get("reason") or ""), task_strategy=str(raw.get("task_strategy") or ""),
        drain_status=str(raw.get("drain_status") or ""), expires_at=str(raw.get("expires_at") or ""),
        approval_request_id=str(raw.get("approval_request_id") or ""),
    )


def _diagnostic(raw: object) -> NodeDiagnosticJob:
    """把宿主返回的原始结果归一化为 ``NodeDiagnosticJob``。

    Args:
        raw: 网关返回的诊断任务对象或映射。

    Returns:
        归一化后的诊断任务对象。

    Raises:
        TypeError: 返回结果不是任务对象或映射时抛出。
    """
    if isinstance(raw, NodeDiagnosticJob):
        return raw
    if not isinstance(raw, dict):
        raise TypeError("宿主返回的节点诊断任务不符合契约")
    return NodeDiagnosticJob(
        job_id=str(raw["job_id"]), node_id=str(raw["node_id"]), template=str(raw["template"]), status=str(raw["status"]),
        artifact_id=str(raw.get("artifact_id") or ""), size_bytes=int(raw.get("size_bytes") or 0),
        error_code=str(raw.get("error_code") or ""), error_message=str(raw.get("error_message") or ""),
    )


def _network_diagnostic(raw: object) -> NodeNetworkDiagnostic:
    """把宿主返回的原始结果归一化为 ``NodeNetworkDiagnostic``。

    Args:
        raw: 网关返回的网络诊断对象或映射。

    Returns:
        归一化后的网络诊断对象。

    Raises:
        TypeError: 返回结果不是对象、映射或 result 非映射时抛出。
    """
    if isinstance(raw, NodeNetworkDiagnostic):
        return raw
    if not isinstance(raw, dict) or not isinstance(raw.get("result", {}), dict):
        raise TypeError("宿主返回的节点网络诊断任务不符合契约")
    return NodeNetworkDiagnostic(
        run_id=str(raw["run_id"]), node_id=str(raw["node_id"]), kind=str(raw["kind"]), target=str(raw["target"]),
        port=int(raw["port"]), status=str(raw["status"]), result=dict(raw.get("result") or {}),
        error_code=str(raw.get("error_code") or ""), error_message=str(raw.get("error_message") or ""),
    )


def _preview(raw: object) -> NodeMaintenancePreview:
    """把宿主返回的原始结果归一化为 ``NodeMaintenancePreview``。

    Args:
        raw: 网关返回的维护预览对象或映射。

    Returns:
        归一化后的维护预览对象。

    Raises:
        TypeError: 返回结果不是预览对象或映射时抛出。
    """
    if isinstance(raw, NodeMaintenancePreview):
        return raw
    if not isinstance(raw, dict):
        raise TypeError("宿主返回的节点维护预览不符合契约")
    return NodeMaintenancePreview(
        preview_id=str(raw["preview_id"]), node_id=str(raw["node_id"]), kind=str(raw["kind"]), status=str(raw["status"]),
        estimated_reclaimable_bytes=int(raw.get("estimated_reclaimable_bytes") or 0),
        selectable_item_count=int(raw.get("selectable_item_count") or 0),
        protected_item_count=int(raw.get("protected_item_count") or 0),
        expires_at=str(raw.get("expires_at") or ""), error_message=str(raw.get("error_message") or ""),
    )


__all__ = [
    "NodeDiagnosticJob", "NodeDiagnosticReadRequest", "NodeDiagnosticStartRequest",
    "NodeMaintenanceCancelRequest", "NodeMaintenanceClient", "NodeMaintenanceMode", "NodeMaintenanceModeEnterRequest", "NodeMaintenanceModeExitRequest", "NodeMaintenanceModeRequest", "NodeMaintenanceOperation",
    "NodeMaintenanceOperationRequest", "NodeMaintenancePreflight", "NodeMaintenancePreflightRequest",
    "NodeMaintenancePreview", "NodeMaintenancePreviewReadRequest", "NodeMaintenancePreviewRequest", "NodeMaintenanceProfile", "NodeMaintenanceProfileRequest", "NodeMaintenanceStartRequest", "NodeNetworkDiagnostic", "NodeNetworkDiagnosticReadRequest", "NodeNetworkDiagnosticStartRequest",
]
