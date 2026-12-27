"""配置漂移检测数据模型。"""
import uuid
import re

from django.db import models

from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.models import Node
from src.apps.user_manager.models import User


class DriftProfile(models.Model):
    """漂移检测配置文件 — 定义对哪个集群做哪些探针检测。"""
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("配置名称", max_length=200)
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE, related_name="drift_profiles", verbose_name="目标集群")
    enabled = models.BooleanField("启用", default=True)
    interval_minutes = models.IntegerField("检测间隔(分钟)", default=60)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="+", verbose_name="创建者")

    class Meta:
        """漂移检测配置模型元数据。"""

        db_table = 'drift_profile'
        db_table_comment = '漂移检测配置文件'
        ordering = ['-created_at']

    def __str__(self):
        """返回漂移检测配置的字符串表示。"""
        return f"DriftProfile({self.name})"


class DriftProbe(models.Model):
    """漂移探针 — 定义单项检测内容。"""

    class ProbeType(models.TextChoices):
        """探针类型枚举。"""

        SERVICE_STATUS = "service_status", "服务状态"
        FILE_HASH = "file_hash", "文件哈希"
        PACKAGE_VERSION = "package_version", "软件包版本"
        KERNEL_PARAM = "kernel_param", "内核参数"
        CUSTOM_COMMAND = "custom_command", "自定义命令"

    class Comparator(models.TextChoices):
        """基线比较器类型枚举。"""

        STRICT = "strict", "严格匹配"
        NORMALIZE = "normalize", "归一化比较"
        VERSION = "version", "版本号比较"

    class Severity(models.TextChoices):
        """漂移发现严重程度枚举。"""

        INFO = "info", "提示"
        WARNING = "warning", "警告"
        CRITICAL = "critical", "严重"

    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    profile = models.ForeignKey(DriftProfile, on_delete=models.CASCADE, related_name="probes", verbose_name="所属配置")
    name = models.CharField("探针名称", max_length=200)
    probe_type = models.CharField("探针类型", max_length=32, choices=ProbeType.choices)
    config = models.JSONField("探针配置", default=dict)
    severity = models.CharField("严重程度", max_length=16, choices=Severity.choices, default=Severity.WARNING)
    comparator = models.CharField("比较器", max_length=16, choices=Comparator.choices, default=Comparator.STRICT)

    class Meta:
        """漂移探针模型元数据。"""

        db_table = 'drift_probe'
        db_table_comment = '漂移探针'

    def __str__(self):
        """返回漂移探针的字符串表示。"""
        return f"DriftProbe({self.name}, {self.probe_type})"


class CustomCommandSchema:
    """自定义命令配置白名单校验。"""

    ALLOWED_ARG_KEYS = {
        "port": int,
        "host": str,
        "path": str,
        "param": str,
        "value": str,
        "timeout": int,
        "count": int,
        "interval": int,
    }
    COMMAND_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    @classmethod
    def validate_command_config(cls, config: dict) -> None:
        """校验自定义命令配置，拒绝非法键。

        Args:
            config: 探针配置字典

        Raises:
            ValueError: 包含非法键或缺少必要字段
        """
        if not isinstance(config, dict):
            raise ValueError("探针配置必须为字典类型")
        unknown_keys = set(config.keys()) - {"command_id", "args"}
        if unknown_keys:
            raise ValueError(f"自定义命令配置包含非法键: {unknown_keys}")
        command_id = config.get("command_id")
        if not command_id or not isinstance(command_id, str):
            raise ValueError("自定义命令探针必须包含 'command_id' 字段")
        if not cls.COMMAND_ID_RE.fullmatch(command_id):
            raise ValueError(f"command_id 格式无效: {command_id}")
        args = config.get("args", {})
        if not isinstance(args, dict):
            raise ValueError("自定义命令 args 必须为字典")
        for key, value in args.items():
            expected_type = cls.ALLOWED_ARG_KEYS.get(key)
            if expected_type is None:
                raise ValueError(f"args 包含非法参数: {key}")
            if not isinstance(value, expected_type):
                raise ValueError(f"args.{key} 必须为 {expected_type.__name__}")


class DriftBaseline(models.Model):
    """漂移基线 — 存储某个探针的基准值。"""
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    probe = models.OneToOneField(DriftProbe, on_delete=models.CASCADE, related_name="baseline", verbose_name="所属探针")
    baseline_value = models.TextField("基线值")
    reference_node = models.ForeignKey(Node, on_delete=models.SET_NULL, null=True, related_name="+", verbose_name="参考节点")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        """漂移基线模型元数据。"""

        db_table = 'drift_baseline'
        db_table_comment = '漂移基线'
        constraints = [
            models.UniqueConstraint(fields=["probe"], name="uq_drift_baseline_probe"),
        ]

    def __str__(self):
        """返回漂移基线的字符串表示。"""
        return f"Baseline({self.probe_id})"


class BaselineRequest(models.Model):
    """基线采集请求 — 从节点采集探针值作为基线。"""

    class Status(models.TextChoices):
        """基线采集请求状态枚举。"""

        PENDING = "pending", "等待中"
        DISPATCHED = "dispatched", "已下发"
        COMPLETED = "completed", "已完成"
        FAILED = "failed", "失败"

    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    probe = models.ForeignKey(DriftProbe, on_delete=models.CASCADE, related_name="baseline_requests", verbose_name="目标探针")
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="+", verbose_name="参考节点")
    requester = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="+", verbose_name="发起者")
    status = models.CharField("状态", max_length=16, choices=Status.choices, default=Status.PENDING)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)

    class Meta:
        """基线采集请求模型元数据。"""

        db_table = 'drift_baseline_request'
        db_table_comment = '基线采集请求'
        ordering = ['-created_at']


class DriftRun(models.Model):
    """漂移检测执行记录。"""

    class Status(models.TextChoices):
        """漂移检测运行状态枚举。"""

        PENDING = "pending", "等待中"
        WAITING_GUARD = "waiting_guard", "等待确认/审批"
        DISPATCHED = "dispatched", "已下发"
        COLLECTING = "collecting", "收集中"
        COMPLETED = "completed", "已完成"
        ABORTED = "aborted", "已中止"

    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    profile = models.ForeignKey(DriftProfile, on_delete=models.CASCADE, related_name="runs", verbose_name="检测配置")
    status = models.CharField("状态", max_length=16, choices=Status.choices, default=Status.PENDING)
    started_at = models.DateTimeField("开始时间", auto_now_add=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)
    total_nodes = models.IntegerField("总节点数", default=0)
    total_findings = models.IntegerField("总发现数", default=0)
    drifted_nodes = models.IntegerField("漂移节点数", default=0)
    # 快照：记录本次运行时的节点列表，用于判断边界完成
    expected_nodes_snapshot = models.JSONField("预期节点快照", default=list)
    triggered_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="+", verbose_name="发起者")

    class Meta:
        """漂移检测执行记录模型元数据。"""

        db_table = 'drift_run'
        db_table_comment = '漂移检测执行记录'
        ordering = ['-started_at']

    def __str__(self):
        """返回漂移检测执行记录的字符串表示。"""
        return f"DriftRun({self.uuid}, {self.status})"


class DriftRunNodeStatus(models.Model):
    """漂移检测 — 单节点运行状态追踪。"""

    class NodeStatus(models.TextChoices):
        """单节点运行状态枚举。"""

        PENDING = "pending", "等待中"
        SUCCESS = "success", "已完成"
        FAILED = "failed", "失败"
        TIMEOUT = "timeout", "超时"

    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    run = models.ForeignKey(DriftRun, on_delete=models.CASCADE, related_name="node_statuses", verbose_name="所属运行")
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="+", verbose_name="节点")
    status = models.CharField("状态", max_length=16, choices=NodeStatus.choices, default=NodeStatus.PENDING)
    received_at = models.DateTimeField("收到时间", null=True, blank=True)
    expected_at = models.DateTimeField("预期时间", null=True, blank=True)

    class Meta:
        """漂移检测节点状态模型元数据。"""

        db_table = 'drift_run_node_status'
        db_table_comment = '漂移检测节点状态'
        constraints = [
            models.UniqueConstraint(fields=["run", "node"], name="uq_drift_run_node"),
        ]

    def __str__(self):
        """返回漂移检测节点状态的字符串表示。"""
        return f"NodeStatus({self.run_id}, {self.node_id}, {self.status})"


class DriftFinding(models.Model):
    """漂移发现 — 记录节点探针值与基线的偏差。"""
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    run = models.ForeignKey(DriftRun, on_delete=models.CASCADE, related_name="findings", verbose_name="所属运行")
    node = models.ForeignKey(Node, on_delete=models.CASCADE, related_name="+", verbose_name="节点")
    probe = models.ForeignKey(DriftProbe, on_delete=models.CASCADE, related_name="+", verbose_name="探针")
    baseline_value = models.TextField("基线值")
    actual_value = models.TextField("实际值")
    severity = models.CharField("严重程度", max_length=16, choices=DriftProbe.Severity.choices)
    detected_at = models.DateTimeField("检测时间", auto_now_add=True)

    class Meta:
        """漂移发现模型元数据。"""

        db_table = 'drift_finding'
        db_table_comment = '漂移发现'
        ordering = ['-detected_at']
        indexes = [
            models.Index(fields=["node", "detected_at"], name="idx_drift_finding_node_time"),
            models.Index(fields=["run", "severity", "detected_at"], name="idx_drift_finding_run_sev"),
        ]
        constraints = [
            models.UniqueConstraint(fields=["run", "node", "probe"], name="uq_drift_finding_run_node_probe"),
        ]

    def __str__(self):
        """返回漂移发现的字符串表示。"""
        return f"Finding({self.node_id}, {self.probe_id}, {self.severity})"
