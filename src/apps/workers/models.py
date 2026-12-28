from django.db import models


class WorkerExecution(models.Model):
    fingerprint = models.CharField(max_length=64, primary_key=True)
    task_id = models.UUIDField(db_index=True)
    owner = models.UUIDField()
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, db_index=True)
    plugin_id = models.CharField(max_length=255, blank=True, db_index=True)
