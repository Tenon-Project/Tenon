"""命令模板与Playbook数据模型"""
import uuid

from django.db import models

from src.apps.group.manager.models import Node_Group
from src.apps.user_manager.models import User


class CommandTemplate(models.Model):
    """命令模板 —— 可复用的Shell命令片段，支持参数占位符。"""

    AUDIT_LEVEL_CHOICES = [
        ("none", "无审计"),
        ("command", "记录命令"),
        ("full", "完整审计"),
    ]

    uuid = models.UUIDField("模板UUID", primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("模板名称", max_length=128, unique=True)
    description = models.TextField("模板描述", blank=True, default="")
    body = models.TextField("模板内容", help_text="Shell命令正文，支持 ${param} 占位符")
    params_schema = models.JSONField(
        "参数定义",
        default=list,
        blank=True,
        help_text='参数定义列表，如 [{"name": "path", "type": "path", "required": true}]',
    )
    audit_level = models.CharField(
        "审计级别",
        max_length=16,
        choices=AUDIT_LEVEL_CHOICES,
        default="command",
    )
    owner = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="command_templates")
    version = models.PositiveIntegerField("版本号", default=1)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """CommandTemplate 模型元数据。"""

        db_table = "command_template"
        db_table_comment = "命令模板"
        ordering = ["-updated_at"]

    def __str__(self):
        """返回模板名称字符串。

        Returns:
            模板名称。
        """
        return self.name


class Playbook(models.Model):
    """Playbook —— 有序的步骤集合，每个步骤引用一个命令模板。"""

    AUDIT_LEVEL_CHOICES = [
        ("low", "低"),
        ("medium", "中"),
        ("high", "高"),
    ]

    uuid = models.UUIDField("PlaybookUUID", primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("Playbook名称", max_length=128, unique=True)
    description = models.TextField("描述", blank=True, default="")
    audit_level = models.CharField(
        "审计级别",
        max_length=16,
        choices=AUDIT_LEVEL_CHOICES,
        default="low",
    )
    owner = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="playbooks")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """Playbook 模型元数据。"""

        db_table = "playbook"
        db_table_comment = "Playbook"
        ordering = ["-updated_at"]

    def __str__(self):
        """返回 Playbook 名称字符串。

        Returns:
            Playbook 名称。
        """
        return self.name


class PlaybookStep(models.Model):
    """Playbook步骤 —— 每一步引用一个命令模板，支持参数覆盖和失败策略。"""

    ON_FAILURE_CHOICES = [
        ("stop", "停止执行"),
        ("continue", "继续下一步"),
        ("rollback", "回滚后停止"),
    ]

    uuid = models.UUIDField("步骤UUID", primary_key=True, default=uuid.uuid4, editable=False)
    playbook = models.ForeignKey(Playbook, on_delete=models.CASCADE, related_name="steps")
    order = models.PositiveIntegerField("步骤顺序", default=0)
    name = models.CharField("步骤名称", max_length=128, blank=True, default="")
    template = models.ForeignKey(CommandTemplate, on_delete=models.PROTECT, related_name="playbook_steps")
    params_override = models.JSONField(
        "参数覆盖",
        default=dict,
        blank=True,
        help_text="覆盖模板默认参数值",
    )
    on_failure = models.CharField(
        "失败策略",
        max_length=16,
        choices=ON_FAILURE_CHOICES,
        default="stop",
    )
    rollback_template = models.ForeignKey(
        CommandTemplate,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="rollback_steps",
        help_text="回滚时使用的命令模板",
    )
    rollback_params = models.JSONField(
        "回滚参数",
        default=dict,
        blank=True,
        help_text="回滚模板的参数值",
    )
    register_as = models.CharField(
        "注册变量名",
        max_length=64,
        blank=True,
        default="",
        help_text="将执行结果注册为后续步骤可用的变量",
    )

    class Meta:
        """PlaybookStep 模型元数据。"""

        db_table = "playbook_step"
        db_table_comment = "Playbook步骤"
        ordering = ["order"]
        constraints = [
            models.UniqueConstraint(fields=["playbook", "order"], name="uniq_playbook_step_order"),
        ]

    def __str__(self):
        """返回步骤可读标识。

        Returns:
            包含 Playbook 名称、步骤顺序与名称的字符串。
        """
        return f"{self.playbook.name} - Step {self.order}: {self.name}"


class PlaybookRun(models.Model):
    """Playbook运行记录 —— 每次运行创建一条记录，跟踪整体状态。"""

    STATUS_CHOICES = [
        ("pending", "等待中"),
        ("running", "执行中"),
        ("blocked", "等待审批"),
        ("completed", "已完成"),
        ("failed", "失败"),
        ("rolled_back", "已回滚"),
    ]

    uuid = models.UUIDField("运行UUID", primary_key=True, default=uuid.uuid4, editable=False)
    playbook = models.ForeignKey(Playbook, on_delete=models.CASCADE, related_name="runs")
    target_group = models.ForeignKey(Node_Group, on_delete=models.CASCADE, related_name="playbook_runs")
    status = models.CharField("运行状态", max_length=16, choices=STATUS_CHOICES, default="pending")
    current_step = models.PositiveIntegerField("当前步骤序号", default=0)
    started_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name="playbook_runs")
    started_at = models.DateTimeField("开始时间", auto_now_add=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)
    variables = models.JSONField(
        "运行变量",
        default=dict,
        blank=True,
        help_text="运行时变量上下文，包括用户传入变量和步骤注册变量",
    )

    class Meta:
        """PlaybookRun 模型元数据。"""

        db_table = "playbook_run"
        db_table_comment = "Playbook运行记录"
        ordering = ["-started_at"]

    def __str__(self):
        """返回运行记录可读标识。

        Returns:
            包含 Playbook 名称与运行 UUID 的字符串。
        """
        return f"{self.playbook.name} - {self.uuid}"


class PlaybookRunStep(models.Model):
    """Playbook运行步骤记录 —— 每一步的执行详情。"""

    STATUS_CHOICES = [
        ("pending", "等待中"),
        ("running", "执行中"),
        ("completed", "已完成"),
        ("failed", "失败"),
        ("skipped", "已跳过"),
        ("rolled_back", "已回滚"),
    ]

    uuid = models.UUIDField("步骤运行UUID", primary_key=True, default=uuid.uuid4, editable=False)
    run = models.ForeignKey(PlaybookRun, on_delete=models.CASCADE, related_name="step_runs")
    step = models.ForeignKey(PlaybookStep, on_delete=models.CASCADE, related_name="run_steps")
    execute = models.ForeignKey(
        "commandExecution.ClusterExecute",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="playbook_step_runs",
        help_text="关联的集群执行记录",
    )
    status = models.CharField("步骤状态", max_length=16, choices=STATUS_CHOICES, default="pending")
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)

    class Meta:
        """PlaybookRunStep 模型元数据。"""

        db_table = "playbook_run_step"
        db_table_comment = "Playbook运行步骤记录"
        ordering = ["step__order"]

    def __str__(self):
        """返回步骤运行记录可读标识。

        Returns:
            包含运行 UUID、步骤顺序与状态的字符串。
        """
        return f"Run {self.run.uuid} - Step {self.step.order}: {self.status}"
