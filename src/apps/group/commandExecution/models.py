"""集群命令执行模块的数据模型：执行任务与单节点执行结果。"""

import uuid
from django.db import models

from src.apps.group.manager.models import Node_Group
from src.apps.user_manager.models import User


class ClusterExecute(models.Model):
    """集群执行记录。"""

    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    base_path = models.CharField(max_length=512, null=True)
    shell = models.CharField(max_length=8192, null=False)
    timestamp = models.DateTimeField(auto_now_add=True)

    strategy = models.JSONField("执行策略", default=dict, blank=True)
    # 限定执行的目标节点 UUID 列表（为空表示对整组节点执行）。
    # 由集群动作（如 shell.run）传入，用于将执行范围收敛到请求子集，
    # 避免回退为整组执行而越权扩大目标面。
    target_node_uuids = models.JSONField(
        "目标节点UUID列表", default=list, blank=True,
    )
    # 失败重试溯源：指向被重试的原任务 UUID；空字符串表示非重试任务。
    # retry_failed_command_task 并发守卫据此检测同原任务是否已存在
    # pending/paused 的重试行，防并发双 retry 在同节点上双跑/双审批。
    retry_of = models.UUIDField(
        "重试源任务UUID", null=True, blank=True, default=None,
    )
    # 仅集群动作提交使用：保存规范化请求的 SHA-256，不保存 shell 等敏感原文。
    # 空字符串表示普通命令任务或迁移前记录。
    action_request_fingerprint = models.CharField(
        "集群动作请求指纹", max_length=64, blank=True, default="",
    )
    phase = models.CharField(
        "执行阶段", max_length=16, default="pending",
        choices=[
            ("pending", "待执行"),
            ("canary", "金丝雀"),
            ("running", "执行中"),
            ("paused", "已暂停(待审批)"),
            ("completed", "已完成"),
            ("failed", "已失败"),
            ("aborted", "已中止"),
        ],
    )
    total_nodes = models.IntegerField("总节点数", default=0)
    succeeded = models.IntegerField("成功数", default=0)
    failed = models.IntegerField("失败数", default=0)
    skipped = models.IntegerField("跳过数", default=0)
    started_at = models.DateTimeField("开始执行时间", null=True, blank=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)
    abort_reason = models.TextField("中止原因", blank=True, default="")

    class Meta:
        """ClusterExecute 的数据库表配置。"""

        db_table = "commandExecution_cluster_execute"


class ClusterExecuteResult(models.Model):
    """集群执行单节点返回结果。"""

    result_uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    node = models.ForeignKey("node_manager.Node", on_delete=models.CASCADE)
    task = models.ForeignKey(ClusterExecute, on_delete=models.CASCADE)
    status_code = models.IntegerField()
    timestamp = models.DateTimeField(auto_now_add=True)
    duration_ms = models.IntegerField("执行耗时(ms)", null=True, blank=True)
    output_hash = models.CharField("输出内容hash", max_length=64, blank=True, default="")
    stderr_excerpt = models.TextField("stderr前1KB", blank=True, default="")

    class Meta:
        """ClusterExecuteResult 的数据库表配置。"""

        db_table = "commandExecution_cluster_executeresult"
