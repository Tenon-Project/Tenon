"""宿主侧托管子进程与运行时包持久化模型。"""
from __future__ import annotations

import uuid

from django.db import models


class DesiredProcessState(models.TextChoices):
    """托管子进程期望状态。"""

    RUNNING = "running", "运行中"
    STOPPED = "stopped", "已停止"


class RestartPolicy(models.TextChoices):
    """托管子进程崩溃重启策略。"""

    ALWAYS = "always", "总是重启"
    ON_FAILURE = "on_failure", "仅异常退出重启"
    NEVER = "never", "不自动重启"


class HostRuntimePackage(models.Model):
    """经宿主校验并解压落盘的不可变运行时包。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin_id = models.CharField(max_length=100, db_index=True)
    name = models.CharField(max_length=64)
    version = models.CharField(max_length=64)
    arch = models.CharField(max_length=32)
    install_dir = models.CharField(max_length=512)
    archive_sha256 = models.CharField(max_length=64)
    manifest_sha256 = models.CharField(max_length=64)
    file_hashes = models.JSONField(default=dict)
    executables = models.JSONField(default=list)
    verified = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "core_host_runtime_package"
        unique_together = (("plugin_id", "name", "version", "arch"),)
        indexes = [
            models.Index(fields=["plugin_id", "name"]),
        ]

    def __str__(self) -> str:
        """返回插件、名称、版本与架构组合的标识串。"""
        return f"{self.plugin_id}:{self.name}/{self.version}/{self.arch}"


class HostManagedProcess(models.Model):
    """宿主 worker supervisor 负责协调的托管子进程期望状态。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin_id = models.CharField(max_length=100, db_index=True)
    process_name = models.CharField(max_length=120)
    runtime_package = models.ForeignKey(
        HostRuntimePackage,
        on_delete=models.PROTECT,
        related_name="managed_processes",
    )
    executable_relpath = models.CharField(max_length=255)
    executable_sha256 = models.CharField(max_length=64)
    args = models.JSONField(default=list)
    env = models.JSONField(default=dict)
    env_whitelist = models.JSONField(default=list)
    working_subdir = models.CharField(max_length=255, default="", blank=True)
    run_as_user = models.CharField(max_length=64, default="", blank=True)
    desired_state = models.CharField(
        max_length=20,
        choices=DesiredProcessState.choices,
        default=DesiredProcessState.STOPPED,
        db_index=True,
    )
    desired_generation = models.BigIntegerField(default=1)
    restart_policy = models.CharField(
        max_length=24,
        choices=RestartPolicy.choices,
        default=RestartPolicy.ON_FAILURE,
    )
    max_restarts = models.PositiveIntegerField(default=10)
    backoff_initial_seconds = models.FloatField(default=1.0)
    backoff_max_seconds = models.FloatField(default=60.0)
    stop_timeout_seconds = models.FloatField(default=5.0)
    enabled = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "core_host_managed_process"
        unique_together = (("plugin_id", "process_name"),)
        indexes = [
            models.Index(fields=["desired_state", "enabled"]),
        ]

    def __str__(self) -> str:
        """返回托管进程名与期望状态组合的标识串。"""
        return f"{self.plugin_id}/{self.process_name} ({self.desired_state})"
