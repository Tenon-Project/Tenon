"""审计日志模型：操作审计、系统/访问/文件变更/会话日志与持久投递队列。"""
from django.db import models
from django.core.serializers.json import DjangoJSONEncoder
from django.utils import timezone
import django.db.models.deletion


class AuditI18nMixin(models.Model):
    """提供 i18n 元数据与请求追踪字段的抽象混入类。"""

    module_key = models.CharField("模块i18n键", max_length=256, blank=True, default="")
    module_params = models.JSONField("模块i18n参数", default=dict, blank=True)
    content_key = models.CharField("内容i18n键", max_length=256, blank=True, default="")
    content_params = models.JSONField("内容i18n参数", default=dict, blank=True)
    request_id = models.CharField("请求ID", max_length=64, blank=True, default="")

    class Meta:
        """``AuditI18nMixin`` 的 Django 模型元选项。"""

        abstract = True


class ActorAuditI18nMixin(AuditI18nMixin):
    """扩展操作者请求元数据的审计记录抽象混入类。"""

    ip = models.GenericIPAddressField("IP地址", null=True, blank=True)
    user_agent = models.CharField("User-Agent", max_length=512, blank=True, default="")
    actor_snapshot = models.JSONField("操作者快照", default=dict, blank=True)

    class Meta:
        """``ActorAuditI18nMixin`` 的 Django 模型元选项。"""

        abstract = True


class Audit(ActorAuditI18nMixin):
    """操作审计日志模型，记录动作、快照与元数据。"""

    id = models.AutoField(primary_key=True, unique=True)
    delivery_id = models.UUIDField(null=True, blank=True, editable=False)
    user = models.ForeignKey(
        "user_manager.User",
        blank=True,
        null=True,
        on_delete=django.db.models.deletion.SET_NULL,
    )
    time = models.DateTimeField("发生时间", default=timezone.now, editable=False, blank=True)
    action = models.CharField("动作", max_length=256)
    action_key = models.CharField("动作i18n键", max_length=256, blank=True, default="")
    action_params = models.JSONField("动作i18n参数", default=dict, blank=True)
    module = models.CharField("模块", max_length=256)
    module_id = models.CharField("审计模块ID", max_length=128, blank=True, default="")
    action_id = models.CharField("审计动作ID", max_length=128, blank=True, default="")
    category = models.CharField("审计分类", max_length=32, default="operation")
    severity = models.CharField("严重级别", max_length=16, default="info")
    content = models.CharField("数据", max_length=4096)
    node_snapshot = models.JSONField("节点快照", default=dict, blank=True)
    group_snapshot = models.JSONField("节点组快照", default=dict, blank=True)
    plugin_snapshot = models.JSONField("插件快照", default=dict, blank=True)

    class Meta:
        """``Audit`` 的 Django 模型元选项。"""

        db_table = "audit"
        db_table_comment = "审计"
        constraints = [models.UniqueConstraint(fields=["delivery_id"], condition=models.Q(delivery_id__isnull=False), name="audit_delivery_id_uq")]
        indexes = [
            models.Index(fields=["-time"], name="audit_time_idx"),
            models.Index(fields=["module"], name="audit_module_idx"),
            models.Index(fields=["action"], name="audit_action_idx"),
            models.Index(fields=["request_id"], name="audit_request_id_idx"),
            models.Index(fields=["category", "module_id", "-time"], name="audit_cat_mod_time_idx"),
            models.Index(fields=["action_id", "-time"], name="audit_action_id_time_idx"),
            models.Index(fields=["severity", "-time"], name="audit_severity_time_idx"),
        ]


class AuditDelivery(models.Model):
    """可靠持久审计投递；与业务事务同原子提交，消费成功才删除。"""

    event_id = models.UUIDField(primary_key=True, editable=False)
    occurred_at = models.DateTimeField()
    record = models.JSONField(encoder=DjangoJSONEncoder)
    next_attempt_at = models.DateTimeField(default=timezone.now)
    attempts = models.PositiveIntegerField(default=0)

    class Meta:
        db_table = "audit_delivery"
        indexes = [models.Index(fields=["next_attempt_at", "occurred_at"], name="audit_delivery_due_idx")]


class AuditExtension(models.Model):
    """与 ``Audit`` 一对一关联的结构化扩展载荷模型。"""

    id = models.AutoField(primary_key=True, unique=True)
    audit = models.OneToOneField(Audit, on_delete=models.CASCADE, related_name="extension")
    schema_id = models.CharField("载荷Schema ID", max_length=128, db_index=True)
    schema_version = models.IntegerField("载荷Schema版本", default=1)
    payload = models.JSONField("扩展载荷", default=dict, blank=True)
    target_type = models.CharField("目标类型", max_length=64, blank=True, default="", db_index=True)
    target_id = models.CharField("目标ID", max_length=128, blank=True, default="", db_index=True)
    related_node_uuid = models.CharField("关联节点UUID", max_length=64, blank=True, default="", db_index=True)
    related_user_id = models.IntegerField("关联用户ID", null=True, blank=True, db_index=True)

    class Meta:
        """``AuditExtension`` 的 Django 模型元选项。"""

        db_table = "audit_extension"
        db_table_comment = "审计扩展载荷"
        indexes = [
            models.Index(fields=["schema_id", "-audit_id"], name="audit_ext_schema_idx"),
            models.Index(fields=["target_type", "target_id"], name="audit_ext_target_idx"),
        ]


class System_Log(AuditI18nMixin):
    """无交互式操作者的系统级日志模型。"""

    id = models.AutoField(primary_key=True, unique=True)
    time = models.DateTimeField("发生时间", auto_now_add=True)
    level = models.IntegerField("日志等级")
    module = models.CharField("模块", max_length=256)
    content = models.CharField("日志内容", max_length=1024)

    class Meta:
        """``System_Log`` 的 Django 模型元选项。"""

        db_table = "system_log"
        db_table_comment = "系统日志"
        indexes = [
            models.Index(fields=["-time"], name="system_log_time_idx"),
            models.Index(fields=["level"], name="system_log_level_idx"),
            models.Index(fields=["module"], name="system_log_module_idx"),
            models.Index(fields=["request_id"], name="system_log_request_id_idx"),
        ]


class Access_Log(ActorAuditI18nMixin):
    """记录用户访问系统模块的访问日志模型。"""

    id = models.AutoField(primary_key=True, unique=True)
    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    time = models.DateTimeField("操作时间", auto_now_add=True)
    module = models.CharField("访问的模块", max_length=512)
    content = models.CharField("数据", max_length=4096, default="")

    class Meta:
        """``Access_Log`` 的 Django 模型元选项。"""

        db_table = "access_log"
        db_table_comment = "访问日志"
        indexes = [
            models.Index(fields=["-time"], name="access_log_time_idx"),
            models.Index(fields=["module"], name="access_log_module_idx"),
            models.Index(fields=["ip"], name="access_log_ip_idx"),
            models.Index(fields=["request_id"], name="access_log_request_id_idx"),
        ]


class FileChange_Log(ActorAuditI18nMixin):
    """记录文件修改动作与目标路径的审计日志模型。"""

    id = models.AutoField(primary_key=True, unique=True)
    user = models.ForeignKey(
        "user_manager.User",
        db_column="用户",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    time = models.DateTimeField("操作时间", auto_now_add=True)
    action = models.CharField("动作", max_length=512)
    action_key = models.CharField("动作i18n键", max_length=256, blank=True, default="")
    action_params = models.JSONField("动作i18n参数", default=dict, blank=True)
    filepath = models.CharField("目标文件", max_length=4096)

    class Meta:
        """``FileChange_Log`` 的 Django 模型元选项。"""

        db_table = "file_change_log"
        db_table_comment = "文件修改记录"
        indexes = [
            models.Index(fields=["-time"], name="file_change_time_idx"),
            models.Index(fields=["action"], name="file_change_action_idx"),
            models.Index(fields=["request_id"], name="file_change_req_id_idx"),
        ]


class User_Session_Log(ActorAuditI18nMixin):
    """记录用户登录与登出会话事件的审计日志模型。"""

    id = models.AutoField(primary_key=True, unique=True)
    user = models.ForeignKey("user_manager.User", db_column="user", on_delete=models.CASCADE)
    action = models.IntegerField("动作")
    time = models.DateTimeField("操作时间", auto_now_add=True)

    class Meta:
        """``User_Session_Log`` 的 Django 模型元选项。"""

        db_table = "user_session_log"
        db_table_comment = "用户会话记录"
        indexes = [
            models.Index(fields=["-time"], name="user_session_time_idx"),
            models.Index(fields=["action"], name="user_session_action_idx"),
            models.Index(fields=["ip"], name="user_session_ip_idx"),
            models.Index(fields=["request_id"], name="user_session_req_id_idx"),
        ]


class Node_Session_Log(ActorAuditI18nMixin):
    """记录节点上线与下线会话事件的审计日志模型。"""

    id = models.AutoField(primary_key=True, unique=True)
    node = models.ForeignKey("node_manager.Node", db_column="node", on_delete=models.CASCADE)
    node_snapshot = models.JSONField("节点快照", default=dict, blank=True)
    action = models.IntegerField("动作")
    time = models.DateTimeField("操作时间", auto_now_add=True)

    class Meta:
        """``Node_Session_Log`` 的 Django 模型元选项。"""

        db_table = "node_session_log"
        db_table_comment = "节点会话记录"
        indexes = [
            models.Index(fields=["-time"], name="node_session_time_idx"),
            models.Index(fields=["action"], name="node_session_action_idx"),
            models.Index(fields=["ip"], name="node_session_ip_idx"),
            models.Index(fields=["request_id"], name="node_session_req_id_idx"),
        ]
