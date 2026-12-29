"""Worker 执行去重与在途执行记录的模型定义。"""

from django.db import models


class WorkerExecution(models.Model):
    """在途/已完成的 Worker 执行记录：以指纹为主键防止重复认领。"""

    fingerprint = models.CharField(max_length=64, primary_key=True)
    task_id = models.UUIDField(db_index=True)
    owner = models.UUIDField()
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, db_index=True)
    plugin_id = models.CharField(max_length=255, blank=True, db_index=True)
