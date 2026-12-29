"""集群文件分发领域的模型：分发任务（V1/V2）、文件清单与节点进度。"""

import uuid
import hashlib
from django.db import models

from src.apps.node_manager.models import Node
from src.apps.group.manager.models import Node_Group
from src.apps.user_manager.models import User


class File_DistributionTask(models.Model):
    """文件分发任务（旧版 V1）：集群维度的分发记录与各节点进度。"""

    uuid = models.UUIDField("节点UUID", primary_key=True, unique=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE)  # 分发集群
    files = models.ManyToManyField("FileDistribution_FileList", related_name='files')
    receive_directory = models.CharField("文件接收目录", max_length=1024, null=True)
    creation_time = models.DateTimeField("分发任务创建时间", auto_now_add=True)
    creator = models.ForeignKey(User, on_delete=models.CASCADE)
    progress = models.ManyToManyField("Progress", related_name='progress')

    class Meta:
        db_table = 'file_distribution_task'
        db_table_comment = '文件分发任务'

    class Progress(models.Model):
        """任务在单个节点上的分发进度与成败文件明细。"""

        PROGRESS_CHOICES = [
            ('Activity', 'Activity'),
            ('Success', 'Success'),
            ('Failure', 'Failure'),
            ('Offline', 'Offline'),
        ]
        node = models.ForeignKey(Node, on_delete=models.CASCADE)
        status = models.CharField("节点分发状态", max_length=15, choices=PROGRESS_CHOICES)
        success_files = models.ManyToManyField("FileDistribution_FileList", related_name='success_files')
        failure_files = models.ManyToManyField("FileDistribution_FileList", related_name='failure_files')

        class Meta:
            db_table = 'file_distribution:progress'
            db_table_comment = "文件分发任务 - 进度"


class FileDistribution_FileList(models.Model):
    """分发文件清单：按哈希去重的文件记录及其在各任务下的文件名映射。"""

    file_name = models.ManyToManyField('FileName')
    file_hash = models.CharField("文件哈希", max_length=255, unique=True)
    upload_time = models.DateTimeField("文件上传时间", auto_now_add=True)
    uploader = models.ForeignKey(User, on_delete=models.CASCADE)

    class Meta:
        db_table = 'file_distribution:file_list'
        db_table_comment = "文件分发任务 - 文件列表"

    class FileName(models.Model):
        """文件在某个分发任务下的文件名记录。"""

        task = models.ForeignKey(File_DistributionTask, null=False, on_delete=models.CASCADE)
        name = models.CharField(max_length=255)

        class Meta:
            db_table = 'file_distribution:file_name'
            db_table_comment = '文件分发任务 - 文件名'


class FileBundle(models.Model):
    """文件包：一组待分发文件的逻辑集合"""
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("包名称", max_length=255)
    bundle_type = models.CharField(
        "类型", max_length=16,
        choices=[("file", "单文件"), ("dir", "目录"), ("archive", "压缩包")],
        default="file",
    )
    total_size = models.BigIntegerField("总大小(bytes)", default=0)
    file_count = models.IntegerField("文件数", default=0)
    manifest_hash = models.CharField("清单hash", max_length=64, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    creator = models.ForeignKey(User, on_delete=models.CASCADE, related_name="file_bundles")

    class Meta:
        db_table = "file_bundle"


class FileBundleEntryQuerySet(models.QuerySet):
    """文件包条目查询集：创建前自动补算相对路径哈希。"""

    def bulk_create(self, objs, *args, **kwargs):
        """批量创建条目前，为每个条目计算 rel_path_hash。"""
        objs = list(objs)
        for obj in objs:
            obj.rel_path_hash = hashlib.sha256(obj.rel_path.encode("utf-8")).hexdigest()
        return super().bulk_create(objs, *args, **kwargs)


class FileBundleEntry(models.Model):
    """文件包中的单个文件条目"""
    bundle = models.ForeignKey(FileBundle, on_delete=models.CASCADE, related_name="entries")
    rel_path = models.CharField("相对路径", max_length=1024)
    rel_path_hash = models.CharField("相对路径hash", max_length=64, editable=False, default="")
    file_hash = models.CharField("文件hash", max_length=64)
    size = models.BigIntegerField("文件大小(bytes)", default=0)
    mode = models.CharField("文件权限", max_length=16, blank=True, default="0644")

    objects = FileBundleEntryQuerySet.as_manager()

    def save(self, *args, **kwargs):
        """保存前重算相对路径哈希，保证唯一约束输入为最新值。"""
        self.rel_path_hash = hashlib.sha256(self.rel_path.encode("utf-8")).hexdigest()
        return super().save(*args, **kwargs)

    class Meta:
        db_table = "file_bundle_entry"
        constraints = [models.UniqueConstraint(fields=["bundle", "rel_path_hash"], name="uniq_bundle_entry_path")]


class DistributionTaskV2(models.Model):
    """文件分发任务（V2 版）：基于文件包的新一代分发记录与派发租约字段。"""
    STATUS_CHOICES = [
        ("pending", "待执行"),
        ("waiting_guard", "等待确认/审批"),
        ("running", "执行中"),
        ("completed", "已完成"),
        ("partial", "部分完成"),
        ("failed", "失败"),
    ]
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE)
    bundle = models.ForeignKey(FileBundle, on_delete=models.CASCADE, related_name="tasks")
    receive_directory = models.CharField("目标目录", max_length=1024)
    strategy = models.JSONField("分发策略", default=dict, blank=True)
    status = models.CharField("状态", max_length=16, default="pending", choices=STATUS_CHOICES)
    dispatch_generation = models.PositiveIntegerField("派发代次", default=0)
    dispatch_enqueued_at = models.DateTimeField("最近派发入队时间", null=True, blank=True)
    dispatch_claim_token = models.CharField("派发租约令牌", max_length=32, blank=True, default="")
    dispatch_claimed_at = models.DateTimeField("派发租约时间", null=True, blank=True)
    creator = models.ForeignKey(User, on_delete=models.CASCADE)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    completed_at = models.DateTimeField("完成时间", null=True, blank=True)

    class Meta:
        db_table = "file_distribution_task_v2"
        indexes = [
            models.Index(
                fields=["status", "dispatch_enqueued_at"],
                name="file_v2_status_enq_idx",
            ),
            models.Index(
                fields=["status", "dispatch_claimed_at"],
                name="file_v2_status_claim_idx",
            ),
        ]


class DistributionNodeProgress(models.Model):
    """分发任务（V2）中单个节点的进度与错误记录。"""
    STATUS_CHOICES = [
        ("pending", "待分发"),
        ("downloading", "下载中"),
        ("deploying", "部署中"),
        ("success", "成功"),
        ("failure", "失败"),
        ("rolled_back", "已回滚"),
    ]
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    task = models.ForeignKey(DistributionTaskV2, on_delete=models.CASCADE, related_name="node_progress")
    node = models.ForeignKey(Node, on_delete=models.CASCADE)
    status = models.CharField("状态", max_length=16, default="pending", choices=STATUS_CHOICES)
    downloaded_files = models.IntegerField("已下载文件数", default=0)
    total_files = models.IntegerField("总文件数", default=0)
    error_message = models.TextField("错误信息", blank=True, default="")
    backup_manifest_hash = models.CharField("备份清单根hash", max_length=64, blank=True, default="")
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "file_distribution_node_progress"
        constraints = [models.UniqueConstraint(fields=["task", "node"], name="uniq_dist_node_progress")]
        indexes = [
            models.Index(
                fields=["status", "updated_at"],
                name="file_v2_progress_stale_idx",
            ),
        ]
