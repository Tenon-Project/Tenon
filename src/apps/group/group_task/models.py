"""集群定时任务领域的模型：任务定义、运行批次、审计与 DAG 依赖。"""

from django.db import models
from django.utils import timezone
import uuid

from django.core.exceptions import ValidationError

from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.models import Node


class GroupTask(models.Model):
    """集群定时任务主记录：定义任务的执行方式、周期、命令与执行配额。"""

    uuid = models.UUIDField("uuid", primary_key=True, unique=True, default=uuid.uuid4, editable=False)
    name = models.CharField("任务名称", max_length=64, unique=True)
    node_group = models.ForeignKey(to=Node_Group, on_delete=models.CASCADE, related_name='group_tasks')
    exec_type = models.CharField("执行类型", max_length=32)
    """
    指定时间 -> 'date-time'
    周期 -> 'cycle'
    间隔 -> 'interval'
    """
    interval = models.IntegerField("执行间隔", null=True)
    that_time = models.DateTimeField("指定时间", null=True)
    exec_count = models.IntegerField("执行次数", null=True)
    command = models.TextField("执行命令", max_length=8192)
    enable = models.BooleanField("启用", default=True)
    skip_if_running = models.BooleanField("跳过重叠运行", default=True, help_text="当任务正在运行时是否跳过新触发")
    exec_path = models.CharField("执行路径", max_length=256, null=True)
    owner = models.ForeignKey(
        "user_manager.User",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="owned_group_tasks",
        verbose_name="任务负责人",
        help_text="定时任务需要确认时由其负责人处理",
    )
    schedule_version = models.PositiveIntegerField(
        "计划版本",
        default=1,
        help_text="每次创建、更新、启停或负责人变更递增；用于计划下发幂等与失效检查",
    )
    suspend_reason = models.CharField(
        "暂停原因",
        max_length=64,
        blank=True,
        default="",
        help_text="负责人失效、确认被拒或下发失败时记录；非空表示任务已暂停",
    )

    class Meta:
        db_table = "group_task"
        db_table_comment = "任务记录"


class GroupTask_Cycle(models.Model):
    """任务周期配置：每周哪些天、在什么时刻执行。"""

    group_task = models.ForeignKey(to="GroupTask", on_delete=models.CASCADE, related_name='group_task_cycles')
    time = models.TimeField("执行时间")
    sunday = models.BooleanField("周日", default=False, null=False)
    monday = models.BooleanField("周一", default=False, null=False)
    tuesday = models.BooleanField("周二", default=False, null=False)
    wednesday = models.BooleanField("周三", default=False, null=False)
    thursday = models.BooleanField("周四", default=False, null=False)
    friday = models.BooleanField("周五", default=False, null=False)
    saturday = models.BooleanField("周六", default=False, null=False)

    class Meta:
        db_table = "group_task_cycle"
        db_table_comment = "任务周期"


class Group_Task_Audit(models.Model):
    """任务单次执行审计：按节点记录状态、起止时间、返回码与输出摘要。"""

    uuid = models.UUIDField("uuid", primary_key=True, default=uuid.uuid4, editable=False)
    group_task = models.ForeignKey(to="GroupTask", on_delete=models.CASCADE, related_name='group_task_audits')
    node = models.ForeignKey(to=Node, on_delete=models.CASCADE, related_name='group_task_audits')
    status = models.CharField("状态", max_length=32)
    # 节点上报的 task:process_start 携带实际执行开始的 Unix 时间戳；未显式指定时才取 Panel 当前时间。
    start_time = models.DateTimeField("开始时间", default=timezone.now, db_column="start_time")
    end_time = models.DateTimeField("结束时间", null=True)
    returncode = models.IntegerField("返回码", null=True, blank=True)
    duration_ms = models.IntegerField("执行耗时(ms)", null=True, blank=True)
    stdout_hash = models.CharField("stdout内容hash", max_length=64, blank=True, default="")
    stdout_excerpt = models.TextField("stdout前4KB", blank=True, default="")
    stderr_excerpt = models.TextField("stderr前1KB", blank=True, default="")

    run_batch = models.ForeignKey(
        "GroupTaskRunBatch", on_delete=models.SET_NULL, null=True, blank=True, related_name="audits"
    )

    class Meta:
        db_table = "group_task_audit"
        db_table_comment = "任务审计"


class GroupTaskRunBatch(models.Model):
    """任务执行批次 —— 一次定时/手动触发产生的一组节点执行记录"""
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group_task = models.ForeignKey(GroupTask, on_delete=models.CASCADE, related_name="run_batches")
    trigger_source = models.CharField(
        "触发来源", max_length=16, default="cron",
        choices=[("cron", "定时"), ("manual", "手动"), ("dag", "DAG编排")],
    )
    started_at = models.DateTimeField("开始时间", auto_now_add=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)
    total_nodes = models.IntegerField("总节点数", default=0)
    ok_count = models.IntegerField("成功数", default=0)
    fail_count = models.IntegerField("失败数", default=0)
    avg_duration_ms = models.IntegerField("平均耗时(ms)", null=True, blank=True)
    dominant_hash = models.CharField("主要输出hash", max_length=64, blank=True, default="")
    dominant_hash_count = models.IntegerField("主簇节点数", default=0)

    class Meta:
        db_table = "group_task_run_batch"
        indexes = [
            models.Index(fields=["group_task", "started_at"], name="gtask_batch_task_time_idx"),
        ]


class GroupTaskDependency(models.Model):
    """任务依赖关系 —— DAG 编排的边"""

    CONDITION_CHOICES = [
        ("on_success", "上游成功后触发"),
        ("on_failure", "上游失败后触发"),
        ("always", "上游完成后始终触发"),
    ]

    downstream = models.ForeignKey(
        "group_task.GroupTask", on_delete=models.CASCADE, related_name="upstream_deps"
    )
    upstream = models.ForeignKey(
        "group_task.GroupTask", on_delete=models.CASCADE, related_name="downstream_deps"
    )
    condition = models.CharField("触发条件", max_length=16, choices=CONDITION_CHOICES, default="on_success")

    class Meta:
        db_table = "group_task_dependency"
        constraints = [
            models.UniqueConstraint(fields=["downstream", "upstream"], name="uniq_task_dependency"),
        ]

    def clean(self):
        """校验依赖边合法性：任务不能依赖自身。"""
        if self.downstream_id == self.upstream_id:
            raise ValidationError("任务不能依赖自己")
