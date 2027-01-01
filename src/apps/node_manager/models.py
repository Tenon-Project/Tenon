"""节点管理应用的数据模型：节点台账、受控操作、维护编排、资产快照、存储与 mTLS 证书等。"""

import hashlib
import json
import uuid

from django.db import models

from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.entity.alarm_setting import NETWORK_RATE_UNIT_CHOICES, NETWORK_RATE_UNIT_DEFAULT
from src.apps.user_manager.models import User


def generate_install_task_id() -> str:
    """生成节点安装任务的唯一 ID。

    Returns:
        32 位 UUID4 十六进制字符串。
    """
    return uuid.uuid4().hex


class Node(models.Model):
    """节点列表"""

    class DeleteState(models.TextChoices):
        """节点删除编排状态。"""

        NONE = "none", "正常"
        UNINSTALLING = "uninstalling", "卸载删除中"
        UNINSTALL_FAILED = "uninstall_failed", "卸载失败"

    uuid = models.UUIDField("节点UUID", primary_key=True, unique=True, default=uuid.uuid4, editable=False)
    name = models.CharField("节点名称", max_length=100, unique=True, null=False)
    token_hash = models.CharField("节点Token Hash值", max_length=256, unique=True, null=False)
    token_salt = models.CharField("节点Token盐值", max_length=256, unique=True, null=False)
    token_ciphertext = models.TextField("节点Token密文", null=True)
    description = models.CharField("节点简介", max_length=100, null=True)
    tags = models.ManyToManyField('Node_Tag', related_name='tags')
    group = models.ForeignKey(Node_Group, on_delete=models.SET_NULL, null=True, blank=True)
    auth_restrictions_enable = models.BooleanField("使能登录限制", default=False)
    auth_restrictions_method = models.IntegerField("认证限制方法", null=True)
    auth_restrictions_value = models.CharField("登录限制值", max_length=256, null=True)
    creator = models.ForeignKey(User, on_delete=models.CASCADE, null=True)
    create_time = models.DateTimeField("节点创建时间", auto_now_add=True, null=True)
    protocol_version = models.IntegerField("协议版本", default=1)
    capabilities = models.JSONField("节点能力列表", default=list, blank=True)
    safe_flags = models.JSONField("节点安全设置", default=dict, blank=True)
    tls_client_cert_sha256 = models.CharField(
        "节点 mTLS 客户端证书 SHA-256 指纹",
        max_length=64,
        blank=True,
        default="",
    )
    delete_state = models.CharField(
        "删除编排状态",
        max_length=24,
        choices=DeleteState.choices,
        default=DeleteState.NONE,
    )
    delete_task_id = models.CharField("删除关联卸载任务 ID", max_length=64, blank=True, default="")
    delete_requested_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="requested_node_deletions",
    )
    delete_requested_at = models.DateTimeField("删除请求时间", null=True, blank=True)

    class Meta:
        db_table = 'node_list'
        db_table_comment = '节点列表'


class Node_BaseInfo(models.Model):
    """节点信息"""
    node = models.OneToOneField(Node, on_delete=models.CASCADE, null=False)
    node_version = models.CharField("节点版本", max_length=256, null=True)
    system = models.CharField("节点操作系统类型", max_length=100, unique=False, null=True)
    system_release = models.CharField("节点操作系统版本", max_length=100, unique=False, null=True)
    system_build_version = models.CharField("节点操作系统编译版本", max_length=255, unique=False, null=True)
    memory_total = models.BigIntegerField("节点内存总量", null=True)
    cpu_model = models.CharField("处理器型号", max_length=160, blank=True, default="")
    storage_total_bytes = models.BigIntegerField("节点存储总量(字节)", default=0)
    storage_free_bytes = models.BigIntegerField("节点存储可用量(字节)", default=0)
    swap_total = models.BigIntegerField("节点交换空间总量", null=True)
    architecture = models.CharField("处理器架构", max_length=50, null=True)
    core_count = models.IntegerField("处理器核心数", null=True)
    processor_count = models.IntegerField("处理器线程数", null=True)
    hostname = models.CharField("节点主机名", max_length=255, unique=False, null=True)
    boot_time = models.DateTimeField("节点系统运行时间", null=True)
    disk_list = models.ManyToManyField("Node_DiskPartition", related_name='disk_list')
    online = models.BooleanField("节点在线状态", default=False, null=False)

    class Meta:
        db_table = 'node_base_info'
        db_table_comment = '节点基础信息'


class NodeSystemOperation(models.Model):
    """节点受控系统操作的持久化状态机。

    仅表示 Panel 已批准的预定义操作，绝不保存或下发任意 shell 命令。
    """

    class Operation(models.TextChoices):
        """受控系统操作类型。"""

        REBOOT = "reboot", "重启操作系统"
        SHUTDOWN = "shutdown", "关闭操作系统"

    class Status(models.TextChoices):
        """受控系统操作状态。"""

        PENDING = "pending", "等待下发"
        SENT = "sent", "已下发"
        ACCEPTED = "accepted", "节点已接受"
        EXECUTING = "executing", "正在执行"
        SUCCEEDED = "succeeded", "执行成功"
        FAILED = "failed", "执行失败"
        TIMEOUT = "timeout", "执行超时"
        CANCELLED = "cancelled", "已取消"

    ACTIVE_STATUSES = (Status.PENDING, Status.SENT, Status.ACCEPTED, Status.EXECUTING)

    operation_id = models.UUIDField("操作 ID", primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="system_operations")
    operation = models.CharField("操作类型", max_length=16, choices=Operation.choices)
    status = models.CharField("操作状态", max_length=16, choices=Status.choices, default=Status.PENDING)
    idempotency_key = models.CharField("幂等键", max_length=96)
    reason = models.CharField("操作原因", max_length=512, blank=True, default="")
    force = models.BooleanField("是否强制操作", default=False)
    source = models.CharField("操作来源", max_length=32, default="api")
    affected_task_count = models.PositiveIntegerField("受影响运行任务数", default=0)
    dispatch_ready = models.BooleanField("插件工作负载保留完成", default=False)
    reservation_release_pending = models.BooleanField("插件工作负载保留待释放", default=False)
    reservation_released_at = models.DateTimeField("插件工作负载保留释放时间", null=True, blank=True)
    reservation_release_error = models.CharField("插件工作负载保留释放错误", max_length=1024, blank=True, default="")
    reservation_participants = models.JSONField("插件工作负载保留参与者", default=list)
    reservation_plan = models.JSONField("插件工作负载保留计划", default=list)
    reservation_released_participants = models.JSONField("插件工作负载已释放参与者", default=list)
    reservation_release_claimed_plugin = models.CharField("插件工作负载释放认领插件", max_length=128, blank=True, default="")
    reservation_release_claimed_at = models.DateTimeField("插件工作负载释放认领时间", null=True, blank=True)
    reservation_release_claim_token = models.CharField("插件工作负载释放认领令牌", max_length=32, blank=True, default="")
    requested_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="node_system_operations")
    submitted_at = models.DateTimeField("提交时间", auto_now_add=True)
    sent_at = models.DateTimeField("下发时间", null=True, blank=True)
    accepted_at = models.DateTimeField("接受时间", null=True, blank=True)
    offline_observed_at = models.DateTimeField("离线确认时间", null=True, blank=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)
    deadline_at = models.DateTimeField("超时截止时间")
    error_code = models.CharField("错误码", max_length=64, blank=True, default="")
    error_message = models.CharField("错误信息", max_length=1024, blank=True, default="")

    class Meta:
        db_table = "node_system_operations"
        db_table_comment = "节点受控系统操作"
        indexes = [
            models.Index(fields=["node", "status"], name="node_sys_op_node_status_idx"),
            models.Index(fields=["deadline_at"], name="node_sys_op_deadline_idx"),
        ]
        constraints = [
            models.UniqueConstraint(fields=["node", "requested_by", "idempotency_key"], name="uniq_node_sys_op_idempotency"),
            models.UniqueConstraint(fields=["node"], condition=models.Q(status__in=["pending", "sent", "accepted", "executing"]), name="uniq_active_node_sys_op"),
        ]


class NodeAgentUpgradeOperation(models.Model):
    """受控 Agent 自升级的持久化记录，不依赖易失缓存判断结果。"""
    class Status(models.TextChoices):
        """Agent 自升级操作状态。"""

        PENDING = "pending", "等待下发"
        SENT = "sent", "已下发"
        RUNNING = "running", "升级中"
        SUCCEEDED = "succeeded", "成功"
        FAILED = "failed", "失败"
        TIMEOUT = "timeout", "超时"

    ACTIVE_STATUSES = (Status.PENDING, Status.SENT, Status.RUNNING)

    operation_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="agent_upgrade_operations")
    request_id = models.UUIDField(unique=True)
    idempotency_key = models.CharField(max_length=96)
    target_version = models.CharField(max_length=64, blank=True, default="")
    payload = models.JSONField(default=dict)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    result = models.JSONField(default=dict, blank=True)
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="agent_upgrade_operations")
    deadline_at = models.DateTimeField()
    sent_at = models.DateTimeField(null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_agent_upgrade_operations"
        constraints = [
            models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_agent_upgrade_idempotency"),
            models.UniqueConstraint(fields=("node",), condition=models.Q(status__in=["pending", "sent", "running"]), name="uniq_active_node_agent_upgrade"),
        ]
        indexes = [models.Index(fields=("status", "deadline_at"), name="node_agent_upgrade_idx")]


class NodeSystemProfile(models.Model):
    """节点上报的系统识别与受控维护能力快照。"""

    node = models.OneToOneField(Node, on_delete=models.CASCADE, related_name="system_profile")
    os_family = models.CharField(max_length=32, default="unknown")
    product_name = models.CharField(max_length=256, default="")
    version = models.CharField(max_length=256, default="")
    build_version = models.CharField(max_length=256, default="")
    architecture = models.CharField(max_length=64, default="")
    system_role = models.CharField(max_length=32, default="")
    linux_id = models.CharField(max_length=64, default="")
    id_like = models.JSONField(default=list, blank=True)
    version_id = models.CharField(max_length=64, default="")
    version_codename = models.CharField(max_length=128, default="")
    pretty_name = models.CharField(max_length=256, default="")
    init_system = models.CharField(max_length=32, default="")
    package_manager = models.CharField(max_length=32, default="")
    openwrt_target = models.CharField(max_length=96,default="")
    openwrt_arch = models.CharField(max_length=48,default="")
    kernel_vermagic = models.CharField(max_length=128,default="")
    execution_identity = models.CharField(max_length=256, default="")
    elevated = models.BooleanField(default=False)
    supports_sudo = models.BooleanField(default=False)
    capabilities = models.JSONField(default=list, blank=True)
    support_state = models.CharField(max_length=32, default="unrecognized")
    reboot_required = models.BooleanField(default=False)
    windows_update_api_supported = models.BooleanField(default=False)
    windows_update_service_state = models.CharField(max_length=32, default="")
    windows_update_policy_state = models.CharField(max_length=32, default="")
    windows_update_wsus_managed = models.BooleanField(default=False)
    detected_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "node_system_profiles"
        db_table_comment = "节点系统资料和维护能力"


class NodeMaintenanceOperation(models.Model):
    """受控系统更新与软件包维护任务，不保存原始命令。"""

    class Status(models.TextChoices):
        """维护操作状态。"""

        PENDING = "pending", "等待下发"
        PRECHECKING = "prechecking", "正在预检"
        WAITING_CONFIRMATION = "waiting_confirmation", "等待确认"
        WAITING_APPROVAL = "waiting_approval", "等待审批"
        RUNNING = "running", "正在执行"
        SUCCEEDED = "succeeded", "执行成功"
        PARTIALLY_SUCCEEDED = "partially_succeeded", "部分成功"
        REBOOT_REQUIRED = "reboot_required", "需要重启"
        FAILED = "failed", "执行失败"
        CANCELLED = "cancelled", "已取消"

    ACTIVE_STATUSES = (Status.PENDING, Status.PRECHECKING, Status.WAITING_CONFIRMATION, Status.WAITING_APPROVAL, Status.RUNNING)
    MUTATING_OPERATIONS = {
        "install_system_updates", "install_packages", "remove_packages", "upgrade_packages",
        "upgrade_all_packages", "clean_package_cache", "refresh_package_metadata", "autoremove_packages",
        "repair_package_manager", "release_upgrade",
    }

    operation_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="maintenance_operations")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_maintenance_operations")
    operation = models.CharField(max_length=48)
    packages = models.JSONField(default=list, blank=True)
    update_ids = models.JSONField(default=list, blank=True)
    query = models.CharField(max_length=128, default="", blank=True)
    package_kind = models.CharField(max_length=16, default="formula")
    mutates_package_state = models.BooleanField(default=False)
    idempotency_key = models.CharField(max_length=96)
    risk_level = models.CharField(max_length=16)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING)
    profile_snapshot = models.JSONField(default=dict, blank=True)
    preflight = models.JSONField(default=dict, blank=True)
    progress = models.JSONField(default=dict, blank=True)
    result = models.JSONField(default=dict, blank=True)
    confirmation_hash = models.CharField(max_length=128, default="", blank=True)
    confirmation_expires_at = models.DateTimeField(null=True, blank=True)
    confirmation_used_at = models.DateTimeField(null=True, blank=True)
    approval_request_id = models.UUIDField(null=True, blank=True)
    submitted_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    deadline_at = models.DateTimeField(null=True, blank=True)
    error_code = models.CharField(max_length=64, default="", blank=True)
    error_message = models.CharField(max_length=1024, default="", blank=True)
    reboot_required = models.BooleanField(default=False)

    class Meta:
        db_table = "node_maintenance_operations"
        indexes = [models.Index(fields=["node", "status"], name="node_maint_node_status_idx")]
        constraints = [
            models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_maint_idempotency"),
            models.UniqueConstraint(condition=models.Q(mutates_package_state=True, status__in=["pending", "prechecking", "waiting_confirmation", "waiting_approval", "running"]), fields=("node",), name="uniq_active_node_maintenance"),
        ]


class NodeMaintenanceLog(models.Model):
    """节点维护操作的日志条目，按 ``sequence`` 有序存储。"""

    operation = models.ForeignKey(NodeMaintenanceOperation, on_delete=models.CASCADE, related_name="logs")
    sequence = models.PositiveIntegerField()
    stream = models.CharField(max_length=16)
    content = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_maintenance_logs"
        constraints = [models.UniqueConstraint(fields=("operation", "sequence"), name="uniq_node_maint_log_sequence")]


class NodeMaintenanceWindow(models.Model):
    """节点维护模式的持久化状态机，不将维护节点伪装为离线节点。"""

    class Status(models.TextChoices):
        """维护窗口状态。"""

        REQUESTED = "requested", "已请求"
        PRECHECKING = "prechecking", "正在预检"
        WAITING_APPROVAL = "waiting_approval", "等待审批"
        DRAINING = "draining", "正在排空"
        ACTIVE = "active", "维护中"
        EXITING = "exiting", "正在退出"
        COMPLETED = "completed", "已完成"
        FAILED = "failed", "失败"
        EXPIRED = "expired", "已过期"
        CANCELLED = "cancelled", "已取消"

    ACTIVE_STATUSES = (
        Status.REQUESTED, Status.PRECHECKING, Status.WAITING_APPROVAL,
        Status.DRAINING, Status.ACTIVE, Status.EXITING,
    )
    TASK_STRATEGIES = (
        ("block_only", "仅阻止新任务"), ("wait", "等待现有任务"),
        ("drain", "请求排空"), ("pause", "超时后等待人工处理"),
    )

    window_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="maintenance_windows")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_maintenance_windows")
    cluster_run = models.ForeignKey("ClusterMaintenanceRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="maintenance_windows")
    idempotency_key = models.CharField(max_length=96)
    reason = models.CharField(max_length=512)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.REQUESTED)
    task_strategy = models.CharField(max_length=16, choices=TASK_STRATEGIES, default="block_only")
    block_new_tasks = models.BooleanField(default=True)
    approval_request_id = models.UUIDField(null=True, blank=True)
    drain_status = models.CharField(max_length=32, default="not_requested")
    requested_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()
    completed_at = models.DateTimeField(null=True, blank=True)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=1024, blank=True, default="")

    class Meta:
        db_table = "node_maintenance_windows"
        indexes = [models.Index(fields=["node", "status"], name="node_maint_window_status_idx")]
        constraints = [
            models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_maint_window_idem"),
            models.UniqueConstraint(
                fields=("node",),
                condition=models.Q(status__in=["requested", "prechecking", "waiting_approval", "draining", "active", "exiting"]),
                name="uniq_active_node_maint_window",
            ),
        ]


class MaintenanceHookRun(models.Model):
    """维护生命周期 Hook 的独立审计事实，不保存插件内部状态。"""

    class Status(models.TextChoices):
        """维护 Hook 运行状态。"""

        RUNNING = "running", "运行中"
        SUCCEEDED = "succeeded", "成功"
        FAILED = "failed", "失败"

    hook_run_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    window = models.ForeignKey(NodeMaintenanceWindow, on_delete=models.CASCADE, related_name="hook_runs")
    plugin_id = models.CharField(max_length=96)
    hook_name = models.CharField(max_length=64)
    attempt = models.PositiveSmallIntegerField(default=1)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.RUNNING)
    request_summary = models.JSONField(default=dict, blank=True)
    result_summary = models.JSONField(default=dict, blank=True)
    error_message = models.CharField(max_length=1024, blank=True, default="")
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_maintenance_hook_runs"
        indexes = [models.Index(fields=["window", "hook_name", "status"], name="node_maint_hook_run_idx")]
        constraints = [
            models.UniqueConstraint(
                fields=("window", "plugin_id", "hook_name", "attempt"),
                name="uniq_node_maintenance_hook_attempt",
            ),
        ]


class NodeMaintenancePreview(models.Model):
    """维护执行前的不可变资源快照，不能复用短期 Docker 响应缓存。"""

    class Status(models.TextChoices):
        """维护预览状态。"""

        REQUESTED = "requested", "正在采集"
        READY = "ready", "可执行"
        WAITING_APPROVAL = "waiting_approval", "等待审批"
        EXECUTING = "executing", "正在执行"
        FAILED = "failed", "采集失败"
        EXPIRED = "expired", "已过期"
        CANCELLED = "cancelled", "已取消"
        EXECUTED = "executed", "已执行"

    preview_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="maintenance_previews")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="maintenance_previews")
    request_id = models.UUIDField(unique=True)
    idempotency_key = models.CharField(max_length=96, blank=True, default="")
    kind = models.CharField(max_length=32, default="docker_space")
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.REQUESTED)
    snapshot = models.JSONField(default=dict, blank=True)
    snapshot_sha256 = models.CharField(max_length=64, blank=True, default="")
    execution_request_id = models.UUIDField(null=True, blank=True, unique=True)
    execution_idempotency_key = models.CharField(max_length=96, blank=True, default="")
    approval_request_id = models.UUIDField(null=True, blank=True)
    selected_resource_ids = models.JSONField(default=list, blank=True)
    execution_result = models.JSONField(default=dict, blank=True)
    executed_at = models.DateTimeField(null=True, blank=True)
    cancellation_idempotency_key = models.CharField(max_length=96, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    error_message = models.CharField(max_length=1024, blank=True, default="")

    class Meta:
        db_table = "node_maintenance_previews"
        indexes = [models.Index(fields=["node", "status"], name="node_maint_preview_status_idx")]
        constraints = [
            models.UniqueConstraint(
                fields=("node", "requested_by", "kind", "idempotency_key"),
                condition=~models.Q(idempotency_key=""),
                name="uniq_node_maint_preview_idem",
            ),
        ]


class MaintenancePreviewItem(models.Model):
    """预览时固定的资源集合；执行不得从此集合外扩展删除目标。"""

    preview = models.ForeignKey(NodeMaintenancePreview, on_delete=models.CASCADE, related_name="items")
    resource_type = models.CharField(max_length=32)
    resource_id = models.CharField(max_length=256)
    size_bytes = models.BigIntegerField(default=0)
    reclaimable_bytes = models.BigIntegerField(default=0)
    labels = models.JSONField(default=dict, blank=True)
    resource_snapshot = models.JSONField(default=dict, blank=True)
    protected = models.BooleanField(default=False)
    protection_reason = models.CharField(max_length=64, blank=True, default="")
    selectable = models.BooleanField(default=True)

    class Meta:
        db_table = "node_maintenance_preview_items"
        constraints = [models.UniqueConstraint(fields=("preview", "resource_type", "resource_id"), name="uniq_maint_preview_item")]


class MaintenanceProtectionRule(models.Model):
    """全局或节点级资源保护策略；选择器只能表达结构化标识与标签。"""

    scope = models.CharField(max_length=16, choices=(("global", "全局"), ("node", "节点")), default="global")
    node = models.ForeignKey(Node, null=True, blank=True, on_delete=models.CASCADE, related_name="maintenance_protection_rules")
    resource_type = models.CharField(max_length=32)
    selector = models.JSONField(default=dict)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_maintenance_protection_rules"
        constraints = [models.CheckConstraint(condition=models.Q(scope="global", node__isnull=True) | models.Q(scope="node", node__isnull=False), name="maint_protection_scope_node")]


class NetworkDiagnosticRun(models.Model):
    """节点网络诊断运行记录。"""

    class Status(models.TextChoices):
        """网络诊断运行状态。"""

        PENDING = "pending", "等待下发"
        SENT = "sent", "已下发"
        SUCCEEDED = "succeeded", "成功"
        FAILED = "failed", "失败"

    run_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="network_diagnostic_runs")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="network_diagnostic_runs")
    request_id = models.UUIDField(unique=True)
    idempotency_key = models.CharField(max_length=96)
    kind = models.CharField(max_length=16)
    target = models.CharField(max_length=253)
    port = models.PositiveIntegerField(default=0)
    timeout_seconds = models.PositiveSmallIntegerField(default=5)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    result = models.JSONField(default=dict, blank=True)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    execution_deadline_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_network_diagnostic_runs"
        indexes = [models.Index(fields=["node", "status"], name="node_network_diag_status_idx")]
        constraints = [
            models.UniqueConstraint(
                fields=("node", "requested_by", "idempotency_key"),
                name="uniq_node_network_diag_idem",
            ),
        ]


class NodeDiagnosticJob(models.Model):
    """节点诊断信息采集任务。"""

    class Status(models.TextChoices):
        """诊断采集任务状态。"""

        PENDING = "pending", "等待采集"
        COLLECTING = "collecting", "正在采集"
        UPLOADING = "uploading", "正在上传"
        VERIFYING = "verifying", "正在校验"
        SUCCEEDED = "succeeded", "成功"
        FAILED = "failed", "失败"
        EXPIRED = "expired", "已过期"

    job_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="diagnostic_jobs")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_diagnostic_jobs")
    request_id = models.UUIDField(unique=True)
    upload_request_id = models.UUIDField(null=True, blank=True, unique=True)
    idempotency_key = models.CharField(max_length=96)
    template = models.CharField(max_length=32)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    redaction_version = models.CharField(max_length=32, default="v1")
    failures = models.JSONField(default=list, blank=True)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    execution_deadline_at = models.DateTimeField(null=True, blank=True)
    upload_authorization_expires_at = models.DateTimeField(null=True, blank=True)
    cleanup_object_key = models.CharField(max_length=512, blank=True, default="")
    cleanup_not_before_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()
    deleted_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_diagnostic_jobs"
        constraints = [models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_diag_job_idem")]


class DiagnosticArtifact(models.Model):
    """诊断任务的日志压缩包制品：对象存储键、大小与校验和。"""

    artifact_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    job = models.OneToOneField(NodeDiagnosticJob, on_delete=models.CASCADE, related_name="artifact")
    object_key = models.CharField(max_length=512, unique=True)
    content_type = models.CharField(max_length=128, default="application/gzip")
    size_bytes = models.BigIntegerField(default=0)
    checksum_sha256 = models.CharField(max_length=64, blank=True, default="")
    download_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_diagnostic_artifacts"


class NodeLogExport(models.Model):
    """节点日志导出任务。"""

    class Status(models.TextChoices):
        """日志导出任务状态。"""

        PENDING = "pending", "等待下发"
        RUNNING = "running", "正在查询"
        SUCCEEDED = "succeeded", "成功"
        FAILED = "failed", "失败"
        EXPIRED = "expired", "已过期"

    export_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="log_exports")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_log_exports")
    request_id = models.UUIDField(unique=True)
    idempotency_key = models.CharField(max_length=96)
    source = models.CharField(max_length=16)
    service_id = models.CharField(max_length=128, blank=True, default="")
    contains = models.CharField(max_length=128, blank=True, default="")
    severity = models.CharField(max_length=16, blank=True, default="")
    since_minutes = models.PositiveIntegerField(default=60)
    limit = models.PositiveIntegerField(default=200)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    result = models.JSONField(default=dict, blank=True)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()

    class Meta:
        db_table = "node_log_exports"
        constraints = [models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_log_export_idem")]


class NodeLogFollowSession(models.Model):
    """短生命周期的系统日志跟随会话；日志正文只经会话 SSE 转发。"""

    class Status(models.TextChoices):
        """日志跟随会话状态。"""

        REQUESTED = "requested", "等待下发"
        RUNNING = "running", "跟随中"
        STOPPING = "stopping", "停止中"
        STOPPED = "stopped", "已停止"
        COMPLETED = "completed", "已完成"
        FAILED = "failed", "失败"
        EXPIRED = "expired", "已过期"

    follow_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="log_follow_sessions")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_log_follow_sessions")
    request_id = models.UUIDField(unique=True)
    idempotency_key = models.CharField(max_length=96)
    source = models.CharField(max_length=16)
    service_id = models.CharField(max_length=128, blank=True, default="")
    contains = models.CharField(max_length=128, blank=True, default="")
    max_seconds = models.PositiveIntegerField(default=300)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.REQUESTED)
    entry_count = models.PositiveIntegerField(default=0)
    output_bytes = models.PositiveIntegerField(default=0)
    last_sequence = models.PositiveIntegerField(default=0)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()

    class Meta:
        db_table = "node_log_follow_sessions"
        constraints = [models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_log_follow_idem")]
        indexes = [models.Index(fields=("node", "status"), name="node_log_follow_status_idx")]


class NodeInventorySnapshot(models.Model):
    """节点资产清单快照；``is_current`` 标记当前生效的一份。"""

    snapshot_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="inventory_snapshots")
    request_id = models.UUIDField(unique=True)
    content_sha256 = models.CharField(max_length=64)
    inventory = models.JSONField(default=dict)
    collected_at = models.DateTimeField(auto_now_add=True)
    is_current = models.BooleanField(default=True)
    class Meta:
        db_table = "node_inventory_snapshots"
        indexes = [models.Index(fields=["node", "is_current"], name="node_inventory_current_idx")]


class NodeInventoryChange(models.Model):
    """资产清单快照之间的字段差异记录。"""

    change_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="inventory_changes")
    snapshot = models.ForeignKey(NodeInventorySnapshot, on_delete=models.CASCADE, related_name="changes")
    field = models.CharField(max_length=128)
    before = models.JSONField(default=dict)
    after = models.JSONField(default=dict)
    severity = models.CharField(max_length=16, default="info")
    maintenance_context = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    class Meta:
        db_table = "node_inventory_changes"


class NodeGpuHealthSnapshot(models.Model):
    """一次 GPU 健康采集的结构化结果。

    与 ``NodeInventorySnapshot`` 分开存放：健康数据采样频率更高、体积更大，
    且需要独立的保留策略，混进资产清单会让清单历史迅速膨胀。
    """

    snapshot_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="gpu_health_snapshots")
    # 唯一性限定在节点内：节点是半可信边界，全局唯一会让一个节点重放他人
    # 请求号即可阻止另一个节点的快照落库。
    request_id = models.UUIDField()
    content_sha256 = models.CharField(max_length=64)
    report = models.JSONField(default=dict)
    collected_at = models.DateTimeField(auto_now_add=True)
    is_current = models.BooleanField(default=True)

    class Meta:
        db_table = "node_gpu_health_snapshots"
        db_table_comment = "节点 GPU 健康采集快照"
        constraints = [
            models.UniqueConstraint(fields=["node", "request_id"], name="uniq_node_gpu_health_request"),
        ]
        indexes = [models.Index(fields=["node", "is_current"], name="gpu_health_current_idx")]


class NodeAlarmState(models.Model):
    """节点阈值告警（CPU/内存/网络/磁盘）状态的数据库镜像。

    评估热路径（每轮遥测）仍在连接内存的 dict 上进行，本表是它的写穿镜像，
    只在状态变化时更新：节点重连、Worker 重启或面板重启后据此恢复进行中的
    告警——事件链接、已通知标记、异常开始时间与冷却基准都不丢。字段与内存
    dict 一一对应，见 ``telemetry.load_alarm_setting`` 与
    ``telemetry.persist_alarm_status_changes``。
    """

    state_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="alarm_states")
    # cpu / memory / network:send / network:recv / disk:<设备名>
    channel = models.CharField("告警通道", max_length=300)
    alerted = models.BooleanField("已发送通知", default=False)
    event = models.ForeignKey(
        "Node_Event", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="node_alarm_states",
    )
    event_start_at = models.DateTimeField("本次异常开始时间", null=True, blank=True)
    event_end_at = models.DateTimeField("最近恢复时间", null=True, blank=True)
    last_phase_value = models.CharField("最近阶段值", max_length=64, blank=True, default="")

    class Meta:
        db_table = "node_alarm_states"
        db_table_comment = "节点阈值告警状态镜像"
        constraints = [
            models.UniqueConstraint(fields=["node", "channel"], name="uniq_node_alarm_channel"),
        ]


class NodeGpuAlertState(models.Model):
    """按节点与加速器维度的 GPU 告警状态机。

    状态必须落库而不是放在连接内存里：节点重连、Worker 重启和调度进程切换
    都会重建连接级状态，若告警去抖与冷却随之丢失，就会重复通知或让事件
    永远无法关闭。
    """

    class Level(models.TextChoices):
        """GPU 告警级别。"""

        OK = "ok", "正常"
        WARNING = "warning", "警告"
        CRITICAL = "critical", "严重"

    state_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="gpu_alert_states")
    accelerator_id = models.CharField("加速器标识", max_length=128)
    level = models.CharField(max_length=16, choices=Level.choices, default=Level.OK)
    reasons = models.JSONField("原因码列表", default=list, blank=True)
    fingerprint = models.CharField("状态指纹", max_length=64, blank=True, default="")
    event = models.ForeignKey(
        "Node_Event", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="gpu_alert_states",
    )
    first_seen_at = models.DateTimeField("首次异常时间", null=True, blank=True)
    # unknown 表示"读不到"，需要独立计时：持续上报但恒为 unknown 的设备
    # （不支持 ECC 的消费级卡）若不单独计时，事件会永久滞留。
    unknown_since = models.DateTimeField("进入无法判断时间", null=True, blank=True)
    last_notified_at = models.DateTimeField("最近通知时间", null=True, blank=True)
    notified_level = models.CharField("最近通知级别", max_length=16, blank=True, default="")
    last_evaluated_at = models.DateTimeField("最近评估时间", auto_now=True)

    class Meta:
        db_table = "node_gpu_alert_states"
        db_table_comment = "节点 GPU 告警状态机"
        constraints = [
            models.UniqueConstraint(fields=["node", "accelerator_id"], name="uniq_node_gpu_alert_device"),
        ]
        indexes = [models.Index(fields=["level"], name="gpu_alert_level_idx")]


class NodePackageSnapshot(models.Model):
    """跨平台 OS 软件包清单快照；包条目为受限结构化 JSON，内容哈希用于去重。"""
    snapshot_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="package_snapshots")
    request_id = models.UUIDField(unique=True)
    platform = models.CharField(max_length=32)
    package_manager = models.CharField(max_length=32)
    agent_version = models.CharField(max_length=64, blank=True, default="")
    content_sha256 = models.CharField(max_length=64)
    packages = models.JSONField(default=list)
    truncated = models.BooleanField(default=False)
    reboot_required = models.BooleanField(default=False)
    collected_at = models.DateTimeField(auto_now_add=True)
    is_current = models.BooleanField(default=True)

    class Meta:
        db_table = "node_package_snapshots"
        indexes = [models.Index(fields=("node", "is_current"), name="node_package_current_idx")]


class NodePackageChange(models.Model):
    """软件包快照的确定性差异事件，避免仅保存不可解释的全量 JSON。"""

    class ChangeKind(models.TextChoices):
        """软件包差异类型。"""

        ADDED = "added", "新增"
        REMOVED = "removed", "移除"
        VERSION_CHANGED = "version_changed", "版本变化"

    change_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="package_changes")
    snapshot = models.ForeignKey(NodePackageSnapshot, on_delete=models.CASCADE, related_name="changes")
    kind = models.CharField(max_length=16, choices=ChangeKind.choices)
    package_name = models.CharField(max_length=256)
    source = models.CharField(max_length=32)
    before_version = models.CharField(max_length=256, blank=True, default="")
    after_version = models.CharField(max_length=256, blank=True, default="")
    maintenance_context = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_package_changes"
        constraints = [models.UniqueConstraint(fields=("snapshot", "package_name", "source"), name="uniq_node_package_change_snapshot_package")]
        indexes = [models.Index(fields=("node", "created_at"), name="node_package_change_time_idx")]


class PatchBaseline(models.Model):
    """由管理员维护的 OS 包版本基线；只允许结构化包规则。"""

    baseline_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=128, unique=True)
    description = models.CharField(max_length=512, blank=True, default="")
    platform = models.CharField(max_length=32, blank=True, default="")
    package_manager = models.CharField(max_length=32, blank=True, default="")
    required_packages = models.JSONField(default=list)
    # 与最低版本规则分开保存，避免把已知存在安全问题的版本误判为满足基线。
    prohibited_packages = models.JSONField(default=list, blank=True)
    target_group_ids = models.JSONField(default=list, blank=True)
    required_tags = models.JSONField(default=list, blank=True)
    minimum_kernel_version = models.CharField(max_length=256, blank=True, default="")
    minimum_agent_version = models.CharField(max_length=64, blank=True, default="")
    os_support_ends_at = models.DateField(null=True, blank=True)
    maintenance_grace_until = models.DateTimeField(null=True, blank=True)
    enabled = models.BooleanField(default=True)
    created_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="created_patch_baselines")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "node_patch_baselines"


class NodePatchAssessment(models.Model):
    """节点软件包清单对补丁基线的符合性评估。"""

    class Status(models.TextChoices):
        """基线符合性评估状态。"""

        COMPLIANT = "compliant", "符合"
        NONCOMPLIANT = "noncompliant", "不符合"
        UNKNOWN = "unknown", "覆盖率不足"

    assessment_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="patch_assessments")
    baseline = models.ForeignKey(PatchBaseline, on_delete=models.CASCADE, related_name="assessments")
    package_snapshot = models.ForeignKey(NodePackageSnapshot, on_delete=models.CASCADE, related_name="patch_assessments")
    status = models.CharField(max_length=16, choices=Status.choices)
    summary = models.JSONField(default=dict)
    findings = models.JSONField(default=list)
    content_sha256 = models.CharField(max_length=64)
    assessed_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_patch_assessments")
    assessed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_patch_assessments"
        constraints = [models.UniqueConstraint(fields=("baseline", "package_snapshot"), name="uniq_patch_assessment_baseline_snapshot")]
        indexes = [models.Index(fields=("node", "assessed_at"), name="node_patch_assessed_idx")]


class NodeSbomArtifact(models.Model):
    """由受限 OS 包清单派生的确定性 SBOM，不复用诊断制品存储。"""

    class Format(models.TextChoices):
        """SBOM 文档格式。"""

        SPDX_JSON = "spdx-json", "SPDX 2.3 JSON"
        CYCLONEDX_JSON = "cyclonedx-json", "CycloneDX 1.5 JSON"

    artifact_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="sbom_artifacts")
    package_snapshot = models.ForeignKey(NodePackageSnapshot, on_delete=models.CASCADE, related_name="sbom_artifacts")
    generated_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="generated_node_sboms")
    format = models.CharField(max_length=32, choices=Format.choices)
    content_sha256 = models.CharField(max_length=64)
    document = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_sbom_artifacts"
        constraints = [models.UniqueConstraint(fields=("package_snapshot", "format"), name="uniq_node_sbom_snapshot_format")]
        indexes = [models.Index(fields=("node", "created_at"), name="node_sbom_created_idx")]


class VulnerabilitySource(models.Model):
    """通用漏洞 Provider 的受控配置，不保存明文凭据。"""

    source_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    provider_id = models.CharField(max_length=64, unique=True)
    configuration = models.JSONField(default=dict)
    enabled = models.BooleanField(default=True)
    config_version = models.PositiveIntegerField(default=1)
    created_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="created_vulnerability_sources")
    updated_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="updated_vulnerability_sources")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "node_vulnerability_sources"


class VulnerabilityScan(models.Model):
    """基于 SBOM 与漏洞数据源的漏洞扫描任务。"""

    class Status(models.TextChoices):
        """漏洞扫描状态。"""

        QUEUED = "queued", "已排队"
        RUNNING = "running", "扫描中"
        SUCCEEDED = "succeeded", "已完成"
        FAILED = "failed", "失败"

    scan_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="vulnerability_scans")
    sbom = models.ForeignKey(NodeSbomArtifact, on_delete=models.CASCADE, related_name="vulnerability_scans")
    source = models.ForeignKey(VulnerabilitySource, on_delete=models.PROTECT, related_name="scans")
    source_config_version = models.PositiveIntegerField()
    source_configuration = models.JSONField(default=dict)
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="requested_vulnerability_scans")
    idempotency_key = models.CharField(max_length=96)
    worker_task_id = models.UUIDField(null=True, blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.QUEUED)
    summary = models.JSONField(default=dict)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=512, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_vulnerability_scans"
        constraints = [
            models.UniqueConstraint(fields=("requested_by", "idempotency_key"), name="uniq_node_vuln_scan_idem"),
            models.UniqueConstraint(fields=("sbom", "source", "source_config_version"), name="uniq_node_vuln_scan_source_version"),
        ]
        indexes = [models.Index(fields=("node", "created_at"), name="node_vuln_scan_created_idx")]


class VulnerabilityFindingQuerySet(models.QuerySet):
    """漏洞发现查询集：批量创建前统一计算身份哈希。"""

    def bulk_create(self, objs, *args, **kwargs):
        """批量创建漏洞发现，写入前为每条记录计算身份哈希。

        Args:
            objs: 待创建的漏洞发现对象集合。
            *args: 透传给父类的位置参数。
            **kwargs: 透传给父类的关键字参数。

        Returns:
            Django ``bulk_create`` 的创建结果列表。
        """
        objs = list(objs)
        for obj in objs:
            obj.identity_hash = obj.build_identity_hash()
        return super().bulk_create(objs, *args, **kwargs)


class VulnerabilityFinding(models.Model):
    """单条漏洞发现：SBOM 包条目与漏洞数据的匹配结果。"""

    finding_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="vulnerability_findings")
    sbom = models.ForeignKey(NodeSbomArtifact, on_delete=models.CASCADE, related_name="vulnerability_findings")
    source = models.ForeignKey(VulnerabilitySource, on_delete=models.PROTECT, related_name="findings")
    scan = models.ForeignKey(VulnerabilityScan, on_delete=models.CASCADE, related_name="findings")
    vulnerability_id = models.CharField(max_length=128)
    match_status = models.CharField(max_length=16)
    confidence = models.CharField(max_length=16, default="")
    severity = models.CharField(max_length=16, blank=True, default="")
    summary = models.CharField(max_length=512, blank=True, default="")
    source_data_version = models.CharField(max_length=64, blank=True, default="")
    match_rule = models.CharField(max_length=256, blank=True, default="")
    package_name = models.CharField(max_length=256)
    package_version = models.CharField(max_length=256)
    package_source = models.CharField(max_length=256)
    identity_hash = models.CharField(max_length=64, editable=False, default="")
    fixed_version = models.CharField(max_length=256, blank=True, default="")
    patch_available = models.BooleanField(default=False)
    source_updated_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = VulnerabilityFindingQuerySet.as_manager()

    def build_identity_hash(self) -> str:
        """计算漏洞发现的身份哈希，用于扫描内去重。

        Returns:
            由漏洞 ID、包名、包版本与包来源序列化后的 SHA-256 十六进制串。
        """
        identity = [
            self.vulnerability_id,
            self.package_name,
            self.package_version,
            self.package_source,
        ]
        payload = json.dumps(identity, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def save(self, *args, **kwargs):
        """保存前重算身份哈希，保证唯一约束基于最新字段值。"""
        self.identity_hash = self.build_identity_hash()
        return super().save(*args, **kwargs)

    class Meta:
        db_table = "node_vulnerability_findings"
        constraints = [models.UniqueConstraint(fields=("scan", "identity_hash"), name="uniq_node_vuln_finding")]
        indexes = [models.Index(fields=("node", "severity"), name="node_vuln_finding_severity_idx")]


class ClusterMaintenanceRun(models.Model):
    """滚动维护编排的聚合根，只保存已冻结的节点与操作快照。"""

    class Status(models.TextChoices):
        """集群维护运行状态。"""

        DRAFT = "draft", "草稿"
        PRECHECKING = "prechecking", "全局预检"
        WAITING_APPROVAL = "waiting_approval", "等待审批"
        ENTERING_MAINTENANCE = "entering_maintenance", "进入维护"
        DRAINING = "draining", "排空"
        EXECUTING = "executing", "执行中"
        WAITING_HEALTH_GATE = "waiting_health_gate", "健康闸门"
        PAUSED = "paused", "已暂停"
        WAITING_MANUAL_RELEASE = "waiting_manual_release", "等待人工放行"
        RECOVERING = "recovering", "恢复中"
        COMPLETED = "completed", "已完成"
        PARTIALLY_COMPLETED = "partially_completed", "部分完成"
        FAILED = "failed", "失败"
        CANCELLED = "cancelled", "已取消"

    ACTIVE_STATUSES = (
        Status.PRECHECKING, Status.WAITING_APPROVAL, Status.ENTERING_MAINTENANCE,
        Status.DRAINING, Status.EXECUTING, Status.WAITING_HEALTH_GATE,
        Status.PAUSED, Status.WAITING_MANUAL_RELEASE, Status.RECOVERING,
    )

    run_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="cluster_maintenance_runs")
    idempotency_key = models.CharField(max_length=96)
    action_type = models.CharField(max_length=64)
    action_snapshot = models.JSONField(default=dict)
    target_snapshot = models.JSONField(default=list)
    batch_policy = models.JSONField(default=dict)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.DRAFT)
    approval_request_id = models.UUIDField(null=True, blank=True)
    deadline_at = models.DateTimeField()
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    failure_reason = models.CharField(max_length=1024, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "cluster_maintenance_runs"
        indexes = [models.Index(fields=["status", "created_at"], name="cluster_maint_status_idx")]
        constraints = [models.UniqueConstraint(fields=("requested_by", "idempotency_key"), name="uniq_cluster_maint_idem")]


class ClusterMaintenanceBatch(models.Model):
    """集群滚动维护的单个执行批次。"""

    class Status(models.TextChoices):
        """维护批次状态。"""

        PENDING = "pending", "待执行"
        DRAINING = "draining", "排空"
        EXECUTING = "executing", "执行中"
        WAITING_HEALTH_GATE = "waiting_health_gate", "健康闸门"
        PAUSED = "paused", "已暂停"
        SUCCEEDED = "succeeded", "成功"
        FAILED = "failed", "失败"
        CANCELLED = "cancelled", "已取消"

    batch_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    run = models.ForeignKey(ClusterMaintenanceRun, on_delete=models.CASCADE, related_name="batches")
    ordinal = models.PositiveIntegerField()
    target_snapshot = models.JSONField(default=list)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING)
    attempt = models.PositiveIntegerField(default=0)
    health_deadline_at = models.DateTimeField(null=True, blank=True)
    manual_released_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="released_maintenance_batches")
    manual_release_reason = models.CharField(max_length=512, blank=True, default="")
    manual_released_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "cluster_maintenance_batches"
        constraints = [models.UniqueConstraint(fields=("run", "ordinal"), name="uniq_cluster_maint_batch")]


class ClusterMaintenanceNodeRun(models.Model):
    """集群维护中单节点的执行记录。"""

    class Status(models.TextChoices):
        """单节点维护执行状态。"""

        PENDING = "pending", "待执行"
        ENTERING_MAINTENANCE = "entering_maintenance", "进入维护"
        DRAINING = "draining", "排空"
        EXECUTING = "executing", "执行中"
        WAITING_HEALTH_GATE = "waiting_health_gate", "健康闸门"
        RECOVERING = "recovering", "恢复中"
        SUCCEEDED = "succeeded", "成功"
        FAILED = "failed", "失败"
        SKIPPED = "skipped", "跳过"
        CANCELLED = "cancelled", "已取消"

    node_run_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    run = models.ForeignKey(ClusterMaintenanceRun, on_delete=models.CASCADE, related_name="node_runs")
    batch = models.ForeignKey(ClusterMaintenanceBatch, on_delete=models.CASCADE, related_name="node_runs")
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="cluster_maintenance_runs")
    target_snapshot = models.JSONField(default=dict)
    operation_snapshot = models.JSONField(default=dict)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING)
    attempt = models.PositiveIntegerField(default=0)
    maintenance_window = models.ForeignKey(NodeMaintenanceWindow, null=True, blank=True, on_delete=models.SET_NULL, related_name="cluster_node_runs")
    operation_request_id = models.UUIDField(null=True, blank=True)
    recovery_action = models.JSONField(default=dict)
    result = models.JSONField(default=dict)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=1024, blank=True, default="")
    deadline_at = models.DateTimeField(null=True, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "cluster_maintenance_node_runs"
        constraints = [models.UniqueConstraint(fields=("run", "node"), name="uniq_cluster_maint_node")]
        indexes = [models.Index(fields=("batch", "status"), name="cluster_maint_node_status_idx")]


class HealthGateResult(models.Model):
    """维护健康闸门的单项检查结果。"""

    class Status(models.TextChoices):
        """健康检查状态。"""

        PENDING = "pending", "待检查"
        PASSED = "passed", "通过"
        FAILED = "failed", "失败"
        TIMED_OUT = "timed_out", "超时"
        MANUALLY_RELEASED = "manually_released", "人工放行"

    result_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    run = models.ForeignKey(ClusterMaintenanceRun, on_delete=models.CASCADE, related_name="health_gates")
    batch = models.ForeignKey(ClusterMaintenanceBatch, null=True, blank=True, on_delete=models.CASCADE, related_name="health_gates")
    node_run = models.ForeignKey(ClusterMaintenanceNodeRun, null=True, blank=True, on_delete=models.CASCADE, related_name="health_gates")
    check_name = models.CharField(max_length=128)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING)
    attempt = models.PositiveIntegerField(default=0)
    result = models.JSONField(default=dict)
    checked_at = models.DateTimeField(null=True, blank=True)
    deadline_at = models.DateTimeField(null=True, blank=True)
    manual_released_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="released_health_gates")
    manual_release_reason = models.CharField(max_length=512, blank=True, default="")

    class Meta:
        db_table = "cluster_maintenance_health_gates"
        indexes = [models.Index(fields=("run", "status"), name="cluster_maint_gate_status_idx")]


class NodeSystemManagementProfile(models.Model):
    """服务与防火墙能力探测快照；真实探测只在 Node Agent 侧完成。"""

    node = models.OneToOneField(Node, on_delete=models.CASCADE, related_name="system_management_profile")
    platform = models.CharField(max_length=32, default="unknown")
    version = models.CharField(max_length=128, default="")
    distribution = models.CharField(max_length=128, default="")
    service_backend = models.CharField(max_length=64, default="")
    firewall_backend = models.CharField(max_length=64, default="")
    service_operations = models.JSONField(default=list, blank=True)
    firewall_capabilities = models.JSONField(default=list, blank=True)
    elevated = models.BooleanField(default=False)
    restricted = models.BooleanField(default=False)
    reasons = models.JSONField(default=list, blank=True)
    raw = models.JSONField(default=dict, blank=True)
    detected_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "node_system_management_profiles"
        db_table_comment = "节点服务和防火墙能力快照"


class NodeSystemManagementOperation(models.Model):
    """服务、防火墙的异步受控操作，不保存可执行命令。"""

    class Status(models.TextChoices):
        """服务与防火墙操作状态。"""

        PENDING = "pending", "等待下发"
        WAITING_APPROVAL = "waiting_approval", "等待审批"
        SENT = "sent", "已下发"
        SUCCEEDED = "succeeded", "执行成功"
        FAILED = "failed", "执行失败"
        TIMEOUT = "timeout", "执行超时"

    ACTIVE_STATUSES = (Status.PENDING, Status.WAITING_APPROVAL, Status.SENT)

    operation_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="system_management_operations")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_system_management_operations")
    idempotency_key = models.CharField(max_length=96)
    domain = models.CharField(max_length=16)
    operation = models.CharField(max_length=48)
    resource_id = models.CharField(max_length=128, blank=True, default="")
    request_payload = models.JSONField(default=dict)
    preview = models.JSONField(default=dict, blank=True)
    result = models.JSONField(default=dict, blank=True)
    risk_connection = models.BooleanField(default=False)
    approval_request_id = models.UUIDField(null=True, blank=True)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING)
    error_code = models.CharField(max_length=64, default="", blank=True)
    error_message = models.CharField(max_length=1024, default="", blank=True)
    submitted_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    deadline_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_system_management_operations"
        indexes = [models.Index(fields=["node", "status"], name="node_sys_mgmt_node_status_idx")]
        constraints = [
            models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_sys_mgmt_idempotency"),
            models.UniqueConstraint(condition=models.Q(status__in=["pending", "waiting_approval", "sent"]), fields=("node",), name="uniq_active_node_sys_mgmt"),
        ]


class NodeStorageInventory(models.Model):
    """一次磁盘/RAID/网络存储采集的结构化快照。

    设备以 ``fingerprint``（序列号 + 型号 + WWN 派生）标识而不是 ``/dev/sdX``：
    后者在重启、插拔、热添加后会漂移，用它做操作目标可能把命令打到另一块盘上。
    """

    snapshot_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="storage_inventories")
    request_id = models.UUIDField()
    content_sha256 = models.CharField(max_length=64)
    platform = models.CharField(max_length=16, default="")
    elevated = models.BooleanField(default=False)
    devices = models.JSONField(default=list, blank=True)
    raids = models.JSONField(default=list, blank=True)
    network_mounts = models.JSONField(default=list, blank=True)
    warnings = models.JSONField(default=list, blank=True)
    # 采集时的活动工作负载 ID：切根前的"节点是否空闲"判据之一。
    active_workloads = models.JSONField(default=list, blank=True)
    collected_at = models.DateTimeField(auto_now_add=True)
    is_current = models.BooleanField(default=True)

    class Meta:
        db_table = "node_storage_inventories"
        db_table_comment = "节点磁盘与网络存储采集快照"
        indexes = [models.Index(fields=["node", "is_current"], name="node_storage_inv_current_idx")]
        constraints = [
            models.UniqueConstraint(fields=("node", "request_id"), name="uniq_node_storage_inv_req"),
        ]


class NodeStorageHealth(models.Model):
    """磁盘健康采样；保留策略独立于资产快照，避免高频采样挤占清单历史。"""

    class Status(models.TextChoices):
        """磁盘健康状态。"""

        PASSED = "passed", "正常"
        WARNING = "warning", "警告"
        FAILED = "failed", "故障"
        UNKNOWN = "unknown", "未知"

    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="storage_health_samples")
    device_fingerprint = models.CharField(max_length=128)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.UNKNOWN)
    temperature_c = models.IntegerField(null=True, blank=True)
    power_on_hours = models.BigIntegerField(null=True, blank=True)
    wear_level_percent = models.IntegerField(null=True, blank=True)
    reallocated_sectors = models.BigIntegerField(null=True, blank=True)
    raw = models.JSONField(default=dict, blank=True)
    collected_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "node_storage_health_samples"
        db_table_comment = "节点磁盘健康采样"
        indexes = [
            models.Index(fields=["node", "device_fingerprint", "collected_at"], name="node_storage_health_idx"),
        ]


class NodeStorageOperation(models.Model):
    """磁盘管理的异步受控操作，结构对齐 ``NodeSystemManagementOperation``。

    只保存闭集操作名与结构化目标，不保存可执行命令。
    """

    class Tier(models.TextChoices):
        """存储操作风险层级。"""

        READ = "a_read", "只读"
        REVERSIBLE = "b_reversible", "可逆"
        DESTRUCTIVE = "c_destructive", "破坏性"

    class Status(models.TextChoices):
        """存储操作状态。"""

        PENDING = "pending", "等待下发"
        WAITING_APPROVAL = "waiting_approval", "等待审批"
        SENT = "sent", "已下发"
        SUCCEEDED = "succeeded", "执行成功"
        FAILED = "failed", "执行失败"
        TIMEOUT = "timeout", "执行超时"
        CANCELLED = "cancelled", "已取消"
        ROLLED_BACK = "rolled_back", "已回滚"

    ACTIVE_STATUSES = (Status.PENDING, Status.WAITING_APPROVAL, Status.SENT)

    operation_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="storage_operations")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_storage_operations")
    idempotency_key = models.CharField(max_length=96)
    tier = models.CharField(max_length=16, choices=Tier.choices, default=Tier.READ)
    operation = models.CharField(max_length=48)
    target_fingerprint = models.CharField(max_length=128, blank=True, default="")
    request_payload = models.JSONField(default=dict, blank=True)
    preview = models.JSONField(default=dict, blank=True)
    result = models.JSONField(default=dict, blank=True)
    risk_connection = models.BooleanField(default=False)
    approval_request_id = models.UUIDField(null=True, blank=True)
    # strict 二次验证证据：谁、何时、对哪份请求通过了验证。下发前复核三者一致
    # 且未消费；派发成功后标记消费时间，保证一次验证只用一次。
    step_up_actor_id = models.IntegerField(null=True, blank=True)
    step_up_verified_at = models.DateTimeField(null=True, blank=True)
    step_up_request_digest = models.CharField(max_length=64, blank=True, default="")
    step_up_consumed_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING)
    error_code = models.CharField(max_length=64, default="", blank=True)
    error_message = models.CharField(max_length=1024, default="", blank=True)
    submitted_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    deadline_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_storage_operations"
        db_table_comment = "节点磁盘管理受控操作"
        indexes = [models.Index(fields=["node", "status"], name="node_storage_op_status_idx")]
        constraints = [
            models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_storage_op_idem"),
            models.UniqueConstraint(
                condition=models.Q(status__in=["pending", "waiting_approval", "sent"]),
                fields=("node",),
                name="uniq_active_node_storage_op",
            ),
        ]


class NodeStorageReservation(models.Model):
    """在指定挂载点上为某个所有者预留的容量。"""

    class State(models.TextChoices):
        """存储预留状态。"""

        ACTIVE = "active", "生效中"
        RELEASED = "released", "已释放"
        VIOLATED = "violated", "已超限"

    reservation_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="storage_reservations")
    mount_point = models.CharField(max_length=512)
    owner_plugin = models.CharField(max_length=128)
    owner_ref = models.CharField(max_length=128, blank=True, default="")
    # **释放前的业务引用**：``owner_ref`` 在释放时会被改写为内部哨兵
    # （``__released__:<reservation_id>``，见 Meta 注释）以让出槽位键；
    # 审计与展示仍需要原值，这里保存一份。
    original_owner_ref = models.CharField(max_length=128, blank=True, default="")
    reserved_bytes = models.BigIntegerField(default=0)
    used_bytes = models.BigIntegerField(default=0)
    state = models.CharField(max_length=16, choices=State.choices, default=State.ACTIVE)
    note = models.CharField(max_length=512, blank=True, default="")
    created_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_storage_reservations")
    created_at = models.DateTimeField(auto_now_add=True)
    released_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_storage_reservations"
        db_table_comment = "节点存储空间预留"
        indexes = [models.Index(fields=["node", "mount_point", "state"], name="node_storage_resv_idx")]
        constraints = [
            # **槽位唯一必须无条件**：条件唯一（``state != "released"``）在
            # PostgreSQL 上是 partial unique index，但 OceanBase(MySQL 模式)
            # 没有 partial index，Django 的 MySQL 后端会**静默丢弃**
            # condition——线上库根本没建约束，重槽照插（Codex 第 36 轮
            # MAJOR-6）。改为无条件唯一 + ``release_reservation`` 把
            # ``owner_ref`` 重写为 ``__released__:<reservation_id>``：
            # released 行永远不与新行同键，约束语义不变且三库一致。
            models.UniqueConstraint(
                fields=("node", "mount_point", "owner_plugin", "owner_ref"),
                name="uniq_active_storage_resv",
            ),
        ]


class NodeStorageConfig(models.Model):
    """节点存储根目录的期望值与节点回执的实际生效值。"""

    class MigrationState(models.TextChoices):
        """存储根目录迁移状态。"""

        IDLE = "idle", "未迁移"
        PENDING = "pending", "等待节点确认"
        COPYING = "copying", "复制中"
        COPIED = "copied", "复制完成待切换"
        SWITCHED = "switched", "已切换"
        VERIFIED = "verified", "已校验"
        FAILED = "failed", "迁移失败"

    node = models.OneToOneField(Node, on_delete=models.CASCADE, related_name="storage_config")
    data_root = models.CharField(max_length=512, blank=True, default="")
    applied_root = models.CharField(max_length=512, blank=True, default="")
    previous_root = models.CharField(max_length=512, blank=True, default="")
    # 只接受与当前绑定一致的变更回执；避免旧请求的迟到回执覆盖新期望值。
    active_change_id = models.UUIDField(null=True, blank=True)
    # 已生效变更的**单调代际**：取该变更的 ``submitted_at``。活动指针被清空
    # 之后，晚到的旧回执仍满足 ``active_change_id is None``，从而把
    # ``applied_root`` 改回旧根。这里记下最近一次真正生效的变更时间，
    # 只允许**更新**的回执推进当前配置。
    applied_change_at = models.DateTimeField(null=True, blank=True)
    migration_state = models.CharField(max_length=24, choices=MigrationState.choices, default=MigrationState.IDLE)
    last_result = models.JSONField(default=dict, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "node_storage_configs"
        db_table_comment = "节点存储根目录配置"


class NodeStorageCredential(models.Model):
    """网络存储凭据的引用记录。

    只保存**引用 ID** 与用途标签，绝不保存密码或密文：真正的凭据存在节点本地
    加密文件里，面板数据库即便泄露也拿不到可用的登录凭据。
    """

    class Kind(models.TextChoices):
        """网络存储凭据类型。"""

        SMB = "smb", "SMB"
        NFS = "nfs", "NFS"
        ISCSI = "iscsi", "iSCSI"

    class Status(models.TextChoices):
        """凭据写入状态。"""

        PENDING = "pending", "等待节点确认"
        STORED = "stored", "已存入节点"
        FAILED = "failed", "写入失败"

    credential_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="storage_credentials")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_storage_credentials")
    idempotency_key = models.CharField(max_length=96)
    # 节点回执按 request_id 精确配对；只靠"节点 + pending"批量更新会在并发
    # 提交多条凭据时把回执错标到别的记录上。
    request_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    kind = models.CharField(max_length=16, choices=Kind.choices)
    username = models.CharField(max_length=256, blank=True, default="")
    domain = models.CharField(max_length=256, blank=True, default="")
    credential_ref = models.CharField(max_length=64, blank=True, default="")
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=1024, blank=True, default="")
    submitted_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_storage_credentials"
        db_table_comment = "节点网络存储凭据引用"
        indexes = [models.Index(fields=["node", "status"], name="node_storage_cred_idx")]
        constraints = [
            models.UniqueConstraint(
                fields=("node", "requested_by", "idempotency_key"),
                name="uniq_node_storage_cred_idem",
            ),
        ]


class NodeStorageDataRootChange(models.Model):
    """节点数据根目录变更记录；旧目录清理需人工确认，避免静默丢数据。"""

    class Status(models.TextChoices):
        """数据根目录变更状态。"""

        PENDING = "pending", "等待下发"
        RUNNING = "running", "执行中"
        SUCCEEDED = "succeeded", "执行成功"
        FAILED = "failed", "执行失败"
        TIMEOUT = "timeout", "执行超时"

    ACTIVE_STATUSES = (Status.PENDING, Status.RUNNING)

    change_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="storage_data_root_changes")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_storage_data_root_changes")
    idempotency_key = models.CharField(max_length=96)
    previous_root = models.CharField(max_length=512, blank=True, default="")
    target_root = models.CharField(max_length=512)
    migrate_existing = models.BooleanField(default=False)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    result = models.JSONField(default=dict, blank=True)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=1024, blank=True, default="")
    submitted_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    deadline_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_storage_data_root_changes"
        db_table_comment = "节点数据根目录变更记录"
        indexes = [models.Index(fields=["node", "status"], name="node_storage_root_change_idx")]
        constraints = [
            models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_storage_root_idem"),
            models.UniqueConstraint(
                condition=models.Q(status__in=["pending", "running"]),
                fields=("node",),
                name="uniq_active_storage_root",
            ),
        ]


class Node_Tag(models.Model):
    """节点标签"""
    id = models.AutoField("标签ID", primary_key=True)
    tag_name = models.CharField("标签名", max_length=100, unique=True, null=True)
    key = models.CharField("标签键", max_length=64, blank=True, default="")
    value = models.CharField("标签值", max_length=128, blank=True, default="")
    scope = models.CharField("作用域", max_length=16, default="node",
                              choices=[("node", "节点"), ("group", "组")])

    class Meta:
        db_table = 'node_tags'
        db_table_comment = '节点标签列表'
        constraints = [
            models.UniqueConstraint(
                fields=["key", "value", "scope"],
                condition=~models.Q(key=""),
                name="uniq_node_tag_kv",
            ),
        ]
        indexes = [
            models.Index(fields=["key", "value"], name="node_tag_kv_idx"),
        ]


class Node_DiskPartition(models.Model):
    """磁盘分区信息"""
    node = models.ForeignKey(Node, on_delete=models.CASCADE)
    device = models.CharField("设备", max_length=100, null=False)
    mount_point = models.CharField("挂载点", max_length=100, null=True)
    fs_type = models.CharField("文件系统", max_length=100, null=True)
    total = models.BigIntegerField("容量", null=True)
    used = models.BigIntegerField("已用空间", null=True)

    class Meta:
        db_table = 'node_disk_partition_list'
        db_table_comment = '分区列表'


class Node_Event(models.Model):
    """节点事件记录：类型、级别、起止时间与所属阶段。"""

    SEVERITY_CHOICES = [
        ('Info', 'Info'),
        ('Warning', 'Warning'),
        ('Error', 'Error'),
        ('Critical', 'Critical'),
    ]
    id = models.AutoField("事件ID", primary_key=True)
    node = models.ForeignKey(Node, on_delete=models.CASCADE)
    type = models.CharField("事件类型", max_length=100)
    description = models.CharField("事件详细描述", max_length=200, null=True)
    level = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    start_time = models.DateTimeField(auto_now_add=True)
    update_time = models.DateTimeField(auto_now=True)
    end_time = models.DateTimeField(null=True)
    phase = models.ManyToManyField('EventPhase', related_name='event_phase_mapping')

    class EventPhase(models.Model):
        """
        事件阶段
        """
        id = models.AutoField("ID", primary_key=True)
        title = models.CharField(max_length=100)
        description = models.CharField(max_length=200, null=True)
        timestamp = models.DateTimeField("更新时间", auto_now_add=True)

    class Meta:
        db_table = 'node_events'
        db_table_comment = '节点事件'


class Node_AlarmSetting(models.Model):
    """节点阈值告警设置：启停、延迟、间隔与关联规则。"""

    node = models.ForeignKey(Node, on_delete=models.CASCADE)
    enable = models.BooleanField(default=False)
    delay_seconds = models.IntegerField("告警延迟时间(秒)", null=False, default=1)
    interval = models.IntegerField("告警间隔时间", null=False, default=60)
    general_rules = models.ManyToManyField('GeneralAlarmRule', related_name='alarm_rule_mapping')
    disk_used_rules = models.ManyToManyField('DiskUsedAlarmRule', related_name='disk_used_rule_mapping')
    # 网络告警规则与告警设置为强关联：每条告警设置对应一条专属网络规则，
    # 规则生命周期与告警设置一致，删除规则时级联删除告警设置。
    network_rule = models.ForeignKey('NetworkAlarmRule', on_delete=models.CASCADE)

    class Base_AlarmRule(models.Model):
        """告警规则基类：监控模块与启停开关。"""

        MODULE_CHOICES = [
            ('CPU', 'CPU'),  # 百分比
            ('Memory', 'Memory'),  # 百分比
            ('Disk', 'Disk'),  # 设备 百分比
            ('Network', 'Network'),  # 最大Bytes
        ]
        module = models.CharField(max_length=50, choices=MODULE_CHOICES)
        enable = models.BooleanField(default=True)
        created_at = models.DateTimeField(auto_now_add=True)
        updated_at = models.DateTimeField(auto_now=True)

    class GeneralAlarmRule(Base_AlarmRule):
        """通用告警规则（百分比阈值）。"""

        threshold = models.BigIntegerField("阈值")

    class DiskUsedAlarmRule(Base_AlarmRule):
        """磁盘使用率告警规则。"""

        device = models.ForeignKey('Node_DiskPartition', on_delete=models.CASCADE)
        threshold = models.IntegerField("磁盘空间百分比")

    class NetworkAlarmRule(Base_AlarmRule):
        """网络速率告警规则。"""

        send_threshold = models.BigIntegerField("发送阈值数值")
        send_threshold_unit = models.CharField(
            "发送阈值单位",
            max_length=8,
            choices=NETWORK_RATE_UNIT_CHOICES,
            default=NETWORK_RATE_UNIT_DEFAULT,
        )
        receive_threshold = models.BigIntegerField("接收阈值数值")
        receive_threshold_unit = models.CharField(
            "接收阈值单位",
            max_length=8,
            choices=NETWORK_RATE_UNIT_CHOICES,
            default=NETWORK_RATE_UNIT_DEFAULT,
        )


class Node_TerminalRecord(models.Model):
    """节点终端会话记录：用户、来源 IP、会话与关闭事件派发状态。"""

    user = models.ForeignKey(User, on_delete=models.CASCADE)
    user_ip_address = models.GenericIPAddressField(null=False, default='127.0.0.1')
    node = models.ForeignKey(Node, on_delete=models.CASCADE)
    session_id = models.CharField(max_length=100, null=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    opened_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    close_event_dispatch_claimed_at = models.DateTimeField(null=True, blank=True)
    close_audit_written_at = models.DateTimeField(null=True, blank=True)
    close_event_dispatched_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'node_terminal_record'
        db_table_comment = '终端会话录制'


class NodeSshCredential(models.Model):
    """节点远程安装 SSH 凭据。敏感字段只保存加密密文。"""

    class AuthMethod(models.IntegerChoices):
        """SSH 认证方式。"""

        PASSWORD = 1, "password"
        PRIVATE_KEY = 2, "private_key"

    node = models.OneToOneField(
        Node,
        on_delete=models.CASCADE,
        primary_key=True,
        related_name="ssh_credential",
        serialize=False,
    )
    host = models.CharField("SSH 主机", max_length=255)
    port = models.PositiveIntegerField("SSH 端口", default=22)
    username = models.CharField("SSH 用户名", max_length=128, default="root")
    auth_method = models.IntegerField("认证方式", choices=AuthMethod.choices)
    secret_ciphertext = models.TextField("密码或私钥密文", blank=True, default="")
    passphrase_ciphertext = models.TextField("私钥口令密文", blank=True, default="")
    host_key_sha256 = models.CharField("主机公钥 SHA256 指纹", max_length=128, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "node_ssh_credentials"
        db_table_comment = "节点远程安装 SSH 凭据"


class NodeInstallTask(models.Model):
    """节点远程安装任务。"""

    class Action(models.IntegerChoices):
        """安装任务动作类型。"""

        INSTALL = 1, "install"
        REINSTALL = 2, "reinstall"
        UNINSTALL = 3, "uninstall"

    class Status(models.IntegerChoices):
        """安装任务状态。"""

        PENDING = 1, "pending"
        RUNNING = 2, "running"
        SUCCESS = 3, "success"
        FAILED = 4, "failed"
        CANCELED = 5, "canceled"
        WAITING_ONLINE = 6, "waiting_online"
        WAITING_SUDO_PASSWORD = 7, "waiting_sudo_password"

    task_id = models.CharField("任务 ID", max_length=64, unique=True, default=generate_install_task_id)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="install_tasks")
    action = models.IntegerField("安装动作", choices=Action.choices, default=Action.INSTALL)
    status = models.IntegerField("任务状态", choices=Status.choices, default=Status.PENDING)
    allow_unknown_host = models.BooleanField("允许未知 SSH 主机", default=False)
    use_saved_credential = models.BooleanField("使用已保存凭据", default=False)
    save_credential = models.BooleanField("鉴权成功后保存 SSH 凭据", default=True)
    delete_node_on_success = models.BooleanField("卸载成功后自动删除节点", default=False)
    enable_docker = models.BooleanField("安装 Docker", default=False)
    safe_config = models.JSONField("节点安全配置覆盖", default=dict, blank=True,
                                   db_default=models.Value({}, output_field=models.JSONField()))
    provision_ssh_key = models.BooleanField("配置 SSH 登录密钥", default=False)
    auto_elevate_root = models.BooleanField("自动提权到 root 安装", default=False)
    python_version = models.CharField("Python 版本", max_length=32, default="3.11", blank=True)
    target_host = models.CharField("目标主机", max_length=255, blank=True, default="")
    target_arch = models.CharField("目标架构", max_length=64, blank=True, default="")
    target_os = models.CharField("目标系统", max_length=64, blank=True, default="")
    batch_id = models.CharField("批量安装 ID", max_length=64, blank=True, default="")
    repair_session_id = models.CharField("修复会话 ID", max_length=64, blank=True, default="")
    repair_version = models.PositiveIntegerField("修复会话版本", default=0)
    error_message = models.TextField("错误信息", blank=True, default="")
    worker_task_id = models.CharField("Worker 任务 ID", max_length=128, blank=True, default="")
    progress_current = models.PositiveIntegerField("当前进度", default=0)
    progress_total = models.PositiveIntegerField("总进度", default=0)
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    finished_at = models.DateTimeField("完成时间", null=True, blank=True)
    initiator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="install_tasks")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "node_install_tasks"
        db_table_comment = "节点远程安装任务"
        indexes = [
            models.Index(fields=["node", "-created_at"], name="install_task_node_created_idx"),
            models.Index(fields=["status"], name="node_install_task_status_idx"),
            models.Index(fields=["batch_id"], name="node_install_task_batch_idx"),
        ]


class NodeInstallTaskLog(models.Model):
    """节点远程安装任务日志。"""

    task = models.ForeignKey(NodeInstallTask, on_delete=models.CASCADE, related_name="logs")
    sequence = models.PositiveIntegerField("序号")
    step = models.CharField("步骤", max_length=64, blank=True, default="")
    level = models.CharField("级别", max_length=16, default="info")
    message = models.TextField("日志内容", blank=True, default="")
    progress_current = models.PositiveIntegerField("当前进度", default=0)
    progress_total = models.PositiveIntegerField("总进度", default=0)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "node_install_task_logs"
        db_table_comment = "节点远程安装任务日志"
        ordering = ["sequence"]
        constraints = [
            models.UniqueConstraint(fields=["task", "sequence"], name="uniq_node_install_task_log_sequence"),
        ]


class NodeRepairCommand(models.Model):
    """宿主执行的节点修复命令。

    该表是修复命令的持久化幂等边界。插件仅能取得 request_id、状态和经过
    脱敏的结果；SSH 凭据始终只在 node_manager Worker 内短暂使用。
    """

    class Status(models.TextChoices):
        """修复命令执行状态。"""

        QUEUED = "queued", "queued"
        RUNNING = "running", "running"
        SUCCEEDED = "succeeded", "succeeded"
        FAILED = "failed", "failed"

    task = models.ForeignKey(NodeInstallTask, on_delete=models.CASCADE, related_name="repair_commands")
    request_id = models.CharField("修复请求 ID", max_length=64, unique=True)
    idempotency_key = models.CharField("幂等键", max_length=128)
    command = models.CharField("受控修复命令", max_length=4096)
    status = models.CharField("执行状态", max_length=16, choices=Status.choices, default=Status.QUEUED)
    exit_status = models.IntegerField("退出码", null=True, blank=True)
    redacted_log = models.TextField("脱敏输出", blank=True, default="")
    duration_ms = models.PositiveIntegerField("执行耗时毫秒", default=0)
    worker_task_id = models.CharField("Worker 任务 ID", max_length=128, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "node_repair_commands"
        db_table_comment = "节点安装修复命令"
        constraints = [
            models.UniqueConstraint(fields=["task", "idempotency_key"], name="uniq_node_repair_task_idempotency"),
        ]
        indexes = [
            models.Index(fields=["task", "-created_at"], name="node_repair_task_created_idx"),
            models.Index(fields=["status"], name="node_repair_status_idx"),
        ]


class NodeSystemUserOperation(models.Model):
    """受管系统用户的异步管理操作，结构对齐 ``NodeStorageOperation``。

    只保存闭集操作名（create/update/delete/cleanup）与结构化目标，
    不保存任何可执行命令：具体 argv 由节点侧按白名单自行拼装。
    """

    class Status(models.TextChoices):
        """系统用户操作状态。"""

        PENDING = "pending", "等待下发"
        SENT = "sent", "已下发"
        SUCCEEDED = "succeeded", "执行成功"
        FAILED = "failed", "执行失败"
        TIMEOUT = "timeout", "执行超时"

    ACTIVE_STATUSES = (Status.PENDING, Status.SENT)

    operation_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="system_user_operations")
    requested_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="node_system_user_operations")
    idempotency_key = models.CharField(max_length=96)
    operation = models.CharField(max_length=16)
    target = models.CharField(max_length=64, blank=True, default="")
    request_payload = models.JSONField(default=dict, blank=True)
    result = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error_message = models.CharField(max_length=1024, blank=True, default="")
    submitted_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    deadline_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "node_system_user_operations"
        db_table_comment = "节点受管系统用户操作"
        indexes = [
            models.Index(fields=["node", "status"], name="node_sys_user_op_status_idx"),
            models.Index(fields=["operation", "-submitted_at"], name="node_sys_user_op_time_idx"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=("node", "requested_by", "idempotency_key"),
                name="uniq_node_sys_user_op_idem",
            ),
        ]


class NodeCertificateAuthority(models.Model):
    """节点 mTLS PKI 证书颁发机构（内置自签 CA 或外部挂载 CA）。"""

    class Source(models.TextChoices):
        """CA 来源类型。"""

        BUILTIN = "builtin", "内置 CA"
        EXTERNAL = "external", "外部 CA"

    ca_id = models.UUIDField("CA ID", primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("CA 名称", max_length=128)
    source = models.CharField("CA 来源", max_length=16, choices=Source.choices, default=Source.BUILTIN)
    cert_pem = models.TextField("CA 证书 PEM")
    private_key_ciphertext = models.TextField("CA 私钥密文", blank=True, default="")
    fingerprint_sha256 = models.CharField("CA SHA-256 指纹", max_length=64, unique=True)
    is_active = models.BooleanField("是否活跃", default=False, db_index=True)
    not_before = models.DateTimeField("生效时间")
    not_after = models.DateTimeField("过期时间")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "node_certificate_authorities"
        db_table_comment = "节点 mTLS 证书颁发机构"
        constraints = [
            models.UniqueConstraint(
                fields=("is_active",),
                condition=models.Q(is_active=True),
                name="uniq_active_node_ca",
            ),
        ]


class NodeBootstrapToken(models.Model):
    """节点 mTLS 证书首次签发的一次性引导令牌（DB 仅存 SHA-256 哈希）。"""

    token_id = models.UUIDField("引导令牌 ID", primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="bootstrap_tokens")
    token_hash = models.CharField("令牌 SHA-256 哈希", max_length=64, unique=True)
    expires_at = models.DateTimeField("过期时间")
    used_at = models.DateTimeField("使用时间", null=True, blank=True)
    created_by = models.ForeignKey(
        User,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_node_bootstrap_tokens",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "node_bootstrap_tokens"
        db_table_comment = "节点 mTLS 引导令牌"
        indexes = [
            models.Index(fields=("node", "expires_at"), name="node_boot_tok_node_exp_idx"),
        ]


class NodeCertificate(models.Model):
    """已签发给节点的 mTLS 客户端叶证书台账与吊销状态。"""

    serial_number = models.CharField("证书序列号", max_length=64, unique=True)
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="certificates")
    authority = models.ForeignKey(
        NodeCertificateAuthority,
        on_delete=models.PROTECT,
        related_name="issued_certificates",
    )
    fingerprint_sha256 = models.CharField("证书 SHA-256 指纹", max_length=64, db_index=True)
    issued_at = models.DateTimeField("签发时间")
    expires_at = models.DateTimeField("过期时间")
    revoked_at = models.DateTimeField("吊销时间", null=True, blank=True)
    revoke_reason = models.CharField("吊销原因", max_length=128, blank=True, default="")

    class Meta:
        db_table = "node_certificates"
        db_table_comment = "节点 mTLS 客户端证书"
        indexes = [
            models.Index(fields=("node", "revoked_at"), name="node_cert_node_revoked_idx"),
            models.Index(fields=("revoked_at", "expires_at"), name="node_cert_revoked_exp_idx"),
        ]
