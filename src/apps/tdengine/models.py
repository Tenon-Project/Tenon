"""TDengine 降级存储的 ORM 模型。

TDengine 未配置或不可用时，节点遥测与插件指标降级写入本组表；恢复后由
``apps.tdengine.recovery`` 按时间戳重放回 TDengine 并删除降级行。字段与
对应 TDengine 超级表列一一镜像，查询侧输出行形状与 TDengine 行一致
（``ts`` 为毫秒时间戳），使调用方无需感知当前存储后端。
"""

from __future__ import annotations

from django.db import models


class TelemetryNodeUsage(models.Model):
    """``st_node_usage`` 降级行：CPU、内存、swap、磁盘 IO 与负载。"""

    node_uuid = models.CharField("节点UUID", max_length=64, db_index=True)
    ts = models.BigIntegerField("采样时间戳(ms)", db_index=True)
    cpu_usage = models.IntegerField("CPU使用率", default=0)
    memory_used = models.BigIntegerField("已用内存(B)", default=0)
    swap_used = models.BigIntegerField("已用Swap(B)", default=0)
    disk_io_read = models.BigIntegerField("磁盘读字节", default=0)
    disk_io_write = models.BigIntegerField("磁盘写字节", default=0)
    loadavg_1m = models.FloatField("1分钟负载", default=0.0)
    loadavg_5m = models.FloatField("5分钟负载", default=0.0)
    loadavg_15m = models.FloatField("15分钟负载", default=0.0)
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True, db_index=True)

    class Meta:
        """节点使用率降级表元数据配置。"""

        verbose_name = "遥测降级-节点使用率"
        verbose_name_plural = "遥测降级-节点使用率"
        constraints = [models.UniqueConstraint(fields=['node_uuid', 'ts'], name='td_fb_usage_sample_unique')]
        indexes = [
            models.Index(fields=["node_uuid", "ts"], name="td_fb_node_usage_uuid_ts"),
            models.Index(fields=["migrated_at"], name="td_fb_node_usage_migrated"),
        ]


class TelemetryCpuCoreUsage(models.Model):
    """``st_node_cpu_core`` 降级行：每核 CPU 使用率。"""

    node_uuid = models.CharField("节点UUID", max_length=64, db_index=True)
    core_index = models.IntegerField("核心序号")
    ts = models.BigIntegerField("采样时间戳(ms)", db_index=True)
    usage = models.FloatField("核心使用率", default=0.0)
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True, db_index=True)

    class Meta:
        """每核 CPU 使用率降级表元数据配置。"""

        verbose_name = "遥测降级-CPU核心"
        verbose_name_plural = "遥测降级-CPU核心"
        constraints = [models.UniqueConstraint(fields=['node_uuid', 'core_index', 'ts'], name='td_fb_core_sample_unique')]
        indexes = [
            models.Index(fields=["node_uuid", "ts"], name="td_fb_cpu_core_uuid_ts"),
            models.Index(fields=["migrated_at"], name="td_fb_cpu_core_migrated"),
        ]


class TelemetryNetworkUsage(models.Model):
    """``st_node_network`` 降级行：每网卡收发字节。"""

    node_uuid = models.CharField("节点UUID", max_length=64, db_index=True)
    port_name = models.CharField("网卡名", max_length=40)
    ts = models.BigIntegerField("采样时间戳(ms)", db_index=True)
    bytes_sent = models.BigIntegerField("发送字节", default=0)
    bytes_recv = models.BigIntegerField("接收字节", default=0)
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True, db_index=True)

    class Meta:
        """网卡流量降级表元数据配置。"""

        verbose_name = "遥测降级-网络"
        verbose_name_plural = "遥测降级-网络"
        constraints = [models.UniqueConstraint(fields=['node_uuid', 'port_name', 'ts'], name='td_fb_net_sample_unique')]
        indexes = [
            models.Index(fields=["node_uuid", "ts"], name="td_fb_network_uuid_ts"),
            models.Index(fields=["migrated_at"], name="td_fb_network_migrated"),
        ]


class TelemetryAcceleratorUsage(models.Model):
    """``st_node_accelerator`` 降级行：加速器使用率、显存、温度与功耗。"""

    node_uuid = models.CharField("节点UUID", max_length=64, db_index=True)
    accelerator_id = models.CharField("加速器ID", max_length=80)
    accelerator_type = models.CharField("加速器类型", max_length=64, default="")
    vendor = models.CharField("厂商", max_length=64, default="")
    name = models.CharField("名称", max_length=128, default="")
    device_index = models.IntegerField("物理索引", null=True, blank=True)
    ts = models.BigIntegerField("采样时间戳(ms)", db_index=True)
    usage = models.FloatField("使用率", null=True, blank=True)
    memory_total = models.BigIntegerField("显存总量(B)", null=True, blank=True)
    memory_used = models.BigIntegerField("显存已用(B)", null=True, blank=True)
    memory_usage = models.FloatField("显存使用率", null=True, blank=True)
    temperature = models.FloatField("温度", null=True, blank=True)
    power = models.FloatField("功耗", null=True, blank=True)
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True, db_index=True)

    class Meta:
        """加速器指标降级表元数据配置。"""

        verbose_name = "遥测降级-加速器"
        verbose_name_plural = "遥测降级-加速器"
        constraints = [models.UniqueConstraint(fields=['node_uuid', 'accelerator_id', 'ts'], name='td_fb_acc_sample_unique')]
        indexes = [
            models.Index(fields=["node_uuid", "ts"], name="td_fb_accelerator_uuid_ts"),
            models.Index(fields=["migrated_at"], name="td_fb_accelerator_migrated"),
        ]


class TelemetryNodeDiskHealth(models.Model):
    """``st_node_disk_health`` 降级行：磁盘温度、寿命与坏道计数。"""

    node_uuid = models.CharField("节点UUID", max_length=64, db_index=True)
    device_fingerprint = models.CharField("设备指纹", max_length=128)
    ts = models.BigIntegerField("采样时间戳(ms)", db_index=True)
    temperature_c = models.IntegerField("温度(°C)", null=True, blank=True)
    wear_level_percent = models.IntegerField("寿命已用(%)", null=True, blank=True)
    power_on_hours = models.BigIntegerField("通电小时", null=True, blank=True)
    reallocated_sectors = models.BigIntegerField("重映射扇区", null=True, blank=True)
    status_code = models.IntegerField("健康状态码", null=True, blank=True)
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True, db_index=True)

    class Meta:
        """磁盘健康降级表元数据配置。"""

        verbose_name = "遥测降级-磁盘健康"
        verbose_name_plural = "遥测降级-磁盘健康"
        constraints = [
            models.UniqueConstraint(
                fields=["node_uuid", "device_fingerprint", "ts"],
                name="td_fb_disk_health_unique",
            ),
        ]
        indexes = [
            models.Index(fields=["node_uuid", "ts"], name="td_fb_disk_health_uuid_ts"),
            models.Index(fields=["migrated_at"], name="td_fb_disk_health_migrated"),
        ]


class TelemetryAcceleratorProcess(models.Model):
    """``st_node_accelerator_process`` 降级行：按进程的加速器采样。

    ``process_start_time_ns`` 参与进程身份区分（PID 复用），必须与
    ``accelerator_id``、``pid`` 一起作为回迁去重依据。
    """

    node_uuid = models.CharField("节点UUID", max_length=64, db_index=True)
    accelerator_id = models.CharField("加速器ID", max_length=80)
    pid = models.IntegerField("进程PID")
    container_id = models.CharField("容器ID", max_length=128, default="host")
    process_start_time_ns = models.BigIntegerField("进程启动时间(ns)")
    ts = models.BigIntegerField("采样时间戳(ms)", db_index=True)
    gpu_mem_used_bytes = models.BigIntegerField("显存已用(B)", null=True, blank=True)
    sm_util_pct = models.FloatField("SM使用率", null=True, blank=True)
    enc_util_pct = models.FloatField("编码使用率", null=True, blank=True)
    dec_util_pct = models.FloatField("解码使用率", null=True, blank=True)
    job_id_hint = models.CharField("任务提示", max_length=128, default="")
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True, db_index=True)

    class Meta:
        """按进程加速器采样降级表元数据配置。"""

        verbose_name = "遥测降级-加速器进程"
        verbose_name_plural = "遥测降级-加速器进程"
        constraints = [models.UniqueConstraint(
            fields=['node_uuid', 'accelerator_id', 'pid', 'process_start_time_ns', 'ts'],
            name='td_fb_proc_sample_unique',
        )]
        indexes = [
            models.Index(fields=["node_uuid", "ts"], name="td_fb_acc_proc_uuid_ts"),
            models.Index(fields=["migrated_at"], name="td_fb_acc_proc_migrated"),
        ]


class TelemetryPluginMetric(models.Model):
    """``st_plugin_metric`` 降级行：插件上报的通用高频指标。"""

    plugin_id = models.CharField("插件ID", max_length=100)
    project_id = models.CharField("项目ID", max_length=128, default="")
    stream = models.CharField("数据流", max_length=80)
    entity_id = models.CharField("实体ID", max_length=128)
    metric_name = models.CharField("指标名", max_length=160)
    sequence = models.BigIntegerField("序号", default=0)
    numeric_value = models.FloatField("数值")
    source = models.CharField("来源", max_length=32, default="")
    partition = models.IntegerField("分区", default=0)
    ts = models.BigIntegerField("采样时间戳(ms)", db_index=True)
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True, db_index=True)

    class Meta:
        """插件指标降级表元数据配置。"""

        verbose_name = "遥测降级-插件指标"
        verbose_name_plural = "遥测降级-插件指标"
        constraints = [models.UniqueConstraint(
            fields=['plugin_id', 'project_id', 'stream', 'entity_id', 'metric_name', 'sequence', 'partition', 'ts'],
            name='td_fb_metric_sample_unique',
        )]
        indexes = [
            models.Index(fields=["plugin_id", "ts"], name="td_fb_plugin_metric_ts"),
            models.Index(fields=["migrated_at"], name="td_fb_plugin_metric_migrated"),
        ]


class TelemetryFallbackQuarantine(models.Model):
    """无法回迁的降级遥测行隔离记录。

    降级表里的行如果缺少合法时间戳或必需标签，TDengine 会永久拒绝写入；
    继续留在待回迁队列会让每轮恢复任务重复失败。隔离表保留原始行内容与
    失败原因，供人工排查后再决定修复或丢弃。
    """

    family = models.CharField("遥测族", max_length=32, db_index=True)
    source_pk = models.BigIntegerField("原降级行ID")
    node_uuid = models.CharField("节点UUID", max_length=64, default="", blank=True)
    reason = models.CharField("隔离原因", max_length=64)
    payload = models.JSONField("原始行", default=dict)
    quarantined_at = models.DateTimeField("隔离时间", auto_now_add=True, db_index=True)

    class Meta:
        """不可回迁降级行隔离表元数据配置。"""

        verbose_name = "遥测降级-隔离行"
        verbose_name_plural = "遥测降级-隔离行"
        constraints = [
            models.UniqueConstraint(
                fields=["family", "source_pk"],
                name="td_fb_quarantine_source_unique",
            ),
        ]
        indexes = [
            models.Index(fields=["family", "quarantined_at"], name="td_fb_quarantine_family_at"),
        ]
