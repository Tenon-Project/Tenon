import uuid

from django.db import models

from src.apps.user_manager.models import User


class Plugin(models.Model):
    STATUS_CHOICES = [
        ('enabled', '已启用'),
        ('disabled', '已禁用'),
        ('uninstalling', '卸载中'),
    ]

    id = models.UUIDField("插件ID", primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("插件名称", max_length=100, unique=True)
    version = models.CharField("版本号", max_length=50)
    author = models.CharField("作者", max_length=100, blank=True, default='')
    description = models.TextField("描述", blank=True, default='')
    manifest = models.JSONField("插件清单", default=dict)
    manifest_version = models.PositiveIntegerField("插件清单版本", default=1)
    api_version = models.PositiveIntegerField("宿主API版本", default=1)
    validation_status = models.CharField("校验状态", max_length=20, default="valid")
    validation_errors = models.JSONField("校验错误", default=list, blank=True)
    last_validated_at = models.DateTimeField("上次校验时间", null=True, blank=True)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default='disabled')
    error_message = models.TextField("错误信息", blank=True, default='')
    permissions = models.JSONField("授权权限", default=list)
    approved_permissions = models.JSONField("已审批权限", default=list)
    accepted_agreements = models.JSONField("已同意协议", default=dict, blank=True)
    install_source = models.JSONField("安装来源", default=dict, blank=True)
    sandbox_disabled = models.BooleanField("沙箱已禁用", default=False)
    sandbox_confirmed = models.BooleanField("沙箱禁用已确认", default=False)
    has_isolated_packages = models.BooleanField("使用隔离包环境", default=False)
    directory_name = models.CharField("目录名", max_length=100)
    is_builtin = models.BooleanField("内置插件", default=False,
        help_text="内置插件随源码交付（src/plugins），禁止通过安装/卸载流程改写")
    icon = models.JSONField("插件图标", default=dict, blank=True,
        help_text='''图标配置，支持以下类型:
        MDI: {"type": "mdi", "value": "mdi-puzzle-outline"}
        Emoji: {"type": "emoji", "value": "🎮", "background": "#4CAF50"}
        图片: {"type": "image", "url": "https://..."}
        SVG: {"type": "svg", "value": "<svg>...</svg>"}
        字体: {"type": "font", "class": "fas fa-gamepad", "background": "#2196F3"}
        ''')
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)
    installed_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)

    class Meta:
        db_table = 'plugin'
        db_table_comment = '插件'


class PluginStreamAuthorizationContract(models.Model):
    """Host-owned, monotonic protection identity for a loaded plugin stream."""

    plugin = models.OneToOneField(Plugin, on_delete=models.CASCADE, primary_key=True,
                                  related_name="stream_authorization_contract")
    fingerprints = models.JSONField(default=list)

    class Meta:
        db_table = "plugin_stream_authorization_contract"


class PluginDedicatedQueueGrant(models.Model):
    """Host-managed exact allocation of a reserved worker or scheduler lane."""

    owner_plugin_id = models.CharField(max_length=100)
    kind = models.CharField(max_length=16, choices=(("worker", "Worker"), ("scheduler", "Scheduler")))
    queue = models.CharField(max_length=80)
    task_type = models.CharField(max_length=160)
    job_id = models.CharField(max_length=160, blank=True, default="")

    class Meta:
        db_table = "plugin_dedicated_queue_grant"
        constraints = [
            models.UniqueConstraint(fields=["owner_plugin_id", "kind", "job_id", "task_type"],
                                    name="plugin_queue_grant_exact_unique"),
            models.CheckConstraint(condition=(models.Q(kind="worker", job_id="") |
                (models.Q(kind="scheduler") & ~models.Q(job_id=""))), name="plugin_queue_grant_kind_job"),
        ]


class PluginSourceMutationGrant(models.Model):
    """Host-reviewed owner for each narrowly scoped Git mutation port.

    This is host policy, separate from a plugin's manifest/permission approval.
    Plugin API and data-model registration cannot create these records.
    """

    owner_plugin_id = models.CharField(max_length=100)
    operation = models.CharField(max_length=40, choices=(
        ("edit_text", "Edit existing text file"), ("add_files", "Add new files"),
    ))

    class Meta:
        db_table = "plugin_source_mutation_grant"
        constraints = [
            models.UniqueConstraint(fields=["owner_plugin_id", "operation"],
                                    name="plugin_source_mutation_grant_uniq"),
            models.CheckConstraint(condition=models.Q(operation__in=("edit_text", "add_files")),
                                   name="plugin_source_mutation_grant_op"),
        ]


class PluginRouteExecutionGrant(models.Model):
    """Host-only exact route allocation to the bounded slow-response lane."""

    owner_plugin_id = models.CharField(max_length=100)
    route_path = models.CharField(max_length=255)
    permission = models.CharField(max_length=180)

    class Meta:
        db_table = "plugin_route_execution_grant"
        constraints = [models.UniqueConstraint(
            fields=["owner_plugin_id", "route_path", "permission"],
            name="plugin_route_execution_grant_uniq",
        )]


class PluginRuntimePackageGrant(models.Model):
    """A host-approved exact runtime owner for lease-bound package credentials."""

    owner_plugin_id = models.CharField(max_length=100, unique=True)

    class Meta:
        db_table = "plugin_runtime_package_grant"



class PluginHostGrantInstallation(models.Model):
    """宿主操作员审查授权配置的一次性收据，不由插件管理。"""

    installation_id = models.UUIDField(primary_key=True, editable=False)
    policy_sha256 = models.CharField(max_length=64)
    release_sha256 = models.CharField(max_length=64)
    applied_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "plugin_host_grant_installation"

class PluginEvent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='events')
    event_name = models.CharField("事件名", max_length=200)
    description = models.CharField("描述", max_length=500, blank=True, default='')
    payload_schema = models.JSONField("数据格式", default=dict, blank=True)

    class Meta:
        db_table = 'plugin_event'
        db_table_comment = '插件事件定义'
        unique_together = [('plugin', 'event_name')]


class PluginEventHandler(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='event_handlers')
    event_name = models.CharField("事件名", max_length=200)
    handler_path = models.CharField("处理函数路径", max_length=500)

    class Meta:
        db_table = 'plugin_event_handler'
        db_table_comment = '插件事件处理'
        unique_together = [('plugin', 'event_name')]


class PluginNodeAction(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='node_actions')
    action_name = models.CharField("动作名", max_length=200)
    description = models.CharField("描述", max_length=500, blank=True, default='')
    needs_signature = models.BooleanField("需要签名", default=False)
    payload_schema = models.JSONField("数据格式", default=dict, blank=True)

    class Meta:
        db_table = 'plugin_node_action'
        db_table_comment = '插件节点动作'
        unique_together = [('plugin', 'action_name')]


class PluginFrontendComponent(models.Model):
    COMPONENT_TYPE_CHOICES = [
        ('page', '页面'),
        ('widget', '小组件'),
        ('dashboard', '仪表盘模块'),
        ('tab', '标签页'),
        ('menu_item', '菜单项'),
        ('config', '配置页'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='frontend_components')
    component_name = models.CharField("组件名", max_length=200)
    component_type = models.CharField("组件类型", max_length=20, choices=COMPONENT_TYPE_CHOICES)
    entry_file = models.CharField("入口文件", max_length=500)
    route_path = models.CharField("路由路径", max_length=500, blank=True, default='')
    menu_title = models.CharField("菜单标题", max_length=100, blank=True, default='')
    menu_icon = models.CharField("菜单图标", max_length=100, blank=True, default='')
    menu_order = models.IntegerField("排序", default=0)
    props = models.JSONField("组件属性", default=dict, blank=True)

    class Meta:
        db_table = 'plugin_frontend_component'
        db_table_comment = '插件前端组件'
        unique_together = [('plugin', 'component_name')]


class PluginSettingDefinition(models.Model):
    DATA_TYPE_CHOICES = [
        ('str', '字符串'),
        ('int', '整数'),
        ('float', '浮点数'),
        ('bool', '布尔值'),
        ('list', '列表'),
        ('dict', '字典'),
        ('secret', 'Secret 引用'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='setting_definitions')
    key = models.CharField("设置项键", max_length=120)
    label = models.CharField("显示名称", max_length=100)
    description = models.CharField("描述", max_length=500, blank=True, default='')
    default_value = models.JSONField("默认值", default=str, blank=True)
    data_type = models.CharField("数据类型", max_length=20, choices=DATA_TYPE_CHOICES, default='str')
    verify = models.CharField("验证规则", max_length=512, blank=True, default='')
    use_verify = models.BooleanField("启用验证", default=False)
    ui = models.JSONField("UI元数据", default=dict, blank=True)
    order = models.IntegerField("排序", default=0)
    active = models.BooleanField("是否启用", default=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = 'plugin_setting_definition'
        db_table_comment = '插件设置定义'
        unique_together = [('plugin', 'key')]


class PluginPermissionDefinition(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='permission_definitions')
    permission = models.CharField("权限名", max_length=160, unique=True)
    description = models.CharField("权限项介绍", max_length=300, blank=True, default="")
    translate = models.CharField("权限翻译", max_length=120, blank=True, default="")
    label_i18n = models.JSONField("显示名称多语言字典", default=dict, blank=True)
    description_i18n = models.JSONField("描述多语言字典", default=dict, blank=True)
    risk_level = models.CharField("风险等级", max_length=20, default="read")
    category = models.CharField("权限分类", max_length=120, blank=True, default="")
    scopes = models.JSONField("支持的作用域列表", default=list, blank=True)
    default_resource_roles = models.JSONField("默认归属资源角色模板", default=list, blank=True)
    active = models.BooleanField("是否启用", default=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = 'plugin_permission_definition'
        db_table_comment = '插件权限定义'
        unique_together = [('plugin', 'permission')]


class PluginAuditActionDefinition(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='audit_action_definitions')
    action = models.CharField("审计动作", max_length=120)
    module = models.CharField("审计模块", max_length=120)
    description = models.CharField("描述", max_length=500, blank=True, default='')
    active = models.BooleanField("是否启用", default=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = 'plugin_audit_action_definition'
        db_table_comment = '插件审计动作定义'
        unique_together = [('plugin', 'action', 'module')]


class PluginSchemaVersion(models.Model):
    STATUS_CHOICES = [
        ("applied", "已应用"),
        ("failed", "失败"),
        ("pending", "待应用"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="schema_versions")
    schema_name = models.CharField("Schema名称", max_length=120)
    version = models.PositiveIntegerField("Schema版本")
    checksum = models.CharField("校验和", max_length=128, blank=True, default="")
    applied_at = models.DateTimeField("应用时间", null=True, blank=True)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default="pending")
    error_message = models.TextField("错误信息", blank=True, default="")

    class Meta:
        db_table = "plugin_schema_version"
        db_table_comment = "插件业务Schema版本"
        constraints = [
            models.UniqueConstraint(fields=["plugin", "schema_name", "version"], name="uniq_plugin_schema_version"),
        ]


class PluginSecret(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="secrets")
    namespace = models.CharField("命名空间", max_length=120, default="default")
    key = models.CharField("密钥名称", max_length=160)
    encrypted_value = models.TextField("加密值")
    key_version = models.PositiveIntegerField("密钥版本", default=0)
    claim_token = models.CharField("原子声明令牌", max_length=128, blank=True, default="", db_index=True)
    claim_generation = models.PositiveBigIntegerField("原子声明代次", default=0)
    value_fingerprint = models.CharField("带密钥明文指纹", max_length=64, blank=True, default="")
    metadata = models.JSONField("元数据", default=dict, blank=True)
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
        db_column="created_by_id",
        verbose_name="创建人",
    )
    updated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
        db_column="updated_by_id",
        verbose_name="更新人",
    )
    expires_at = models.DateTimeField("过期时间", null=True, blank=True)
    revoked_at = models.DateTimeField("吊销时间", null=True, blank=True)
    last_used_at = models.DateTimeField("最后使用时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_secret"
        db_table_comment = "插件宿主密钥"
        constraints = [
            models.UniqueConstraint(fields=["plugin", "namespace", "key"], name="uniq_plugin_secret_key"),
        ]
        indexes = [
            models.Index(fields=["plugin", "namespace"], name="plugin_secret_ns_idx"),
            models.Index(fields=["plugin", "revoked_at"], name="plugin_secret_revoked_idx"),
        ]


class PluginNotificationDelivery(models.Model):
    """Durable idempotency fact for Host-managed plugin site notifications."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(
        Plugin,
        on_delete=models.CASCADE,
        related_name="notification_deliveries",
    )
    idempotency_key = models.CharField("幂等键", max_length=128)
    payload_digest = models.CharField("投递事实摘要", max_length=64)
    delivered_count = models.PositiveIntegerField("成功投递数", default=0)
    skipped_count = models.PositiveIntegerField("跳过投递数", default=0)
    final_user_id = models.PositiveBigIntegerField("最终用户 ID", null=True, blank=True)
    project_ids = models.JSONField("可信项目范围", default=list)
    invocation_id = models.CharField("调用 ID", max_length=128)
    source = models.CharField("调用来源", max_length=32)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "plugin_notification_delivery"
        db_table_comment = "插件宿主通知幂等投递事实"
        constraints = [
            models.UniqueConstraint(
                fields=["plugin", "idempotency_key"],
                name="uniq_plugin_notification_delivery",
            ),
        ]
        indexes = [
            models.Index(
                fields=["plugin", "created_at"],
                name="plugin_notify_delivery_idx",
            ),
        ]


class PluginDevTraceSession(models.Model):
    STATUS_CHOICES = [
        ("active", "活跃"),
        ("closed", "已关闭"),
        ("expired", "已过期"),
        ("buffer_lost", "缓冲丢失"),
    ]
    REDACTION_CHOICES = [
        ("standard", "标准脱敏"),
        ("strict", "严格脱敏"),
    ]

    session_id = models.UUIDField("Trace Session ID", primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="dev_trace_sessions")
    actor = models.ForeignKey(User, on_delete=models.CASCADE, related_name="plugin_dev_trace_sessions")
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default="active")
    scopes = models.JSONField("调试范围", default=list, blank=True)
    redaction_level = models.CharField("脱敏级别", max_length=20, choices=REDACTION_CHOICES, default="strict")
    expires_at = models.DateTimeField("过期时间")
    closed_at = models.DateTimeField("关闭时间", null=True, blank=True)
    idempotency_key = models.CharField("幂等键", max_length=128, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_dev_trace_session"
        db_table_comment = "插件开发调试 Trace 会话"
        constraints = [
            models.UniqueConstraint(
                fields=["plugin", "actor", "idempotency_key"],
                condition=~models.Q(idempotency_key=""),
                name="uniq_plugin_trace_idempotency",
            ),
        ]
        indexes = [
            models.Index(fields=["plugin", "status"], name="plugin_trace_status_idx"),
            models.Index(fields=["actor", "status"], name="plugin_trace_actor_idx"),
            models.Index(fields=["expires_at"], name="plugin_trace_expires_idx"),
        ]


class PluginUserPreference(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="user_preferences")
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="plugin_preferences")
    namespace = models.CharField("命名空间", max_length=120, default="default")
    key = models.CharField("键", max_length=160)
    value = models.JSONField("值", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_user_preference"
        db_table_comment = "插件用户偏好"
        constraints = [
            models.UniqueConstraint(fields=["plugin", "user", "namespace", "key"], name="uniq_plugin_user_preference"),
        ]
        indexes = [
            models.Index(fields=["plugin", "user", "namespace"], name="plugin_pref_user_ns_idx"),
            models.Index(fields=["updated_at"], name="plugin_pref_updated_idx"),
        ]


class PluginInstallSnapshot(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="install_snapshots")
    version = models.CharField("版本号", max_length=80)
    manifest = models.JSONField("插件清单", default=dict, blank=True)
    permissions = models.JSONField("权限快照", default=list, blank=True)
    frontend_assets = models.JSONField("前端资源摘要", default=dict, blank=True)
    package_hash = models.CharField("插件包 SHA-256", max_length=128, blank=True, default="")
    schema_version = models.PositiveIntegerField("Schema版本", default=0)
    rollback_path = models.CharField("回滚路径", max_length=500, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "plugin_install_snapshot"
        db_table_comment = "插件安装回滚快照"
        indexes = [
            models.Index(fields=["plugin", "created_at"], name="plugin_snapshot_created_idx"),
        ]


class PluginBuildArtifact(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="build_artifacts")
    package_hash = models.CharField("插件包 SHA-256", max_length=128)
    signature_verified = models.BooleanField("签名已验证", default=False)
    sbom = models.JSONField("SBOM摘要", default=dict, blank=True)
    build_metadata = models.JSONField("构建元数据", default=dict, blank=True)
    source_map_index = models.JSONField("Source Map索引", default=dict, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "plugin_build_artifact"
        db_table_comment = "插件构建产物元数据"
        constraints = [
            models.UniqueConstraint(fields=["plugin", "package_hash"], name="uniq_plugin_build_artifact_hash"),
        ]


class PluginLifecycleRun(models.Model):
    STATUS_CHOICES = [
        ("pending", "待执行"),
        ("running", "执行中"),
        ("succeeded", "成功"),
        ("failed", "失败"),
        ("rolled_back", "已回滚"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name="lifecycle_runs")
    lifecycle = models.CharField("生命周期", max_length=40)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default="pending")
    idempotency_key = models.CharField("幂等键", max_length=128, blank=True, default="")
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    finished_at = models.DateTimeField("完成时间", null=True, blank=True)
    error_message = models.TextField("错误信息", blank=True, default="")
    rollback_result = models.JSONField("回滚结果", default=dict, blank=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_lifecycle_run"
        db_table_comment = "插件生命周期执行记录"
        indexes = [
            models.Index(fields=["plugin", "lifecycle", "status"], name="plugin_lifecycle_status_idx"),
            models.Index(fields=["created_at"], name="plugin_lifecycle_created_idx"),
        ]


class PluginLifecycleHistory(models.Model):
    STATUS_CHOICES = PluginLifecycleRun.STATUS_CHOICES

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    run_id = models.UUIDField("生命周期执行ID", null=True, blank=True)
    plugin_uuid = models.UUIDField("插件UUID", null=True, blank=True)
    plugin_name = models.CharField("插件名称", max_length=100)
    plugin_version = models.CharField("插件版本", max_length=80, blank=True, default="")
    lifecycle = models.CharField("生命周期", max_length=40)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default="pending")
    idempotency_key = models.CharField("幂等键", max_length=128, blank=True, default="")
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    finished_at = models.DateTimeField("完成时间", null=True, blank=True)
    error_message = models.TextField("错误信息", blank=True, default="")
    rollback_result = models.JSONField("回滚结果", default=dict, blank=True)
    metadata = models.JSONField("元数据", default=dict, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "plugin_lifecycle_history"
        db_table_comment = "插件生命周期历史归档"
        indexes = [
            models.Index(fields=["plugin_name", "lifecycle", "status"], name="plugin_lifecycle_hist_idx"),
            models.Index(fields=["created_at"], name="plugin_life_hist_cr_idx"),
        ]


class PluginDevtoolsJob(models.Model):
    JOB_CHOICES = [
        ("validate", "校验"),
        ("test", "测试"),
        ("analyze", "分析"),
        ("profile", "性能画像"),
    ]
    STATUS_CHOICES = [
        ("queued", "排队中"),
        ("running", "运行中"),
        ("succeeded", "成功"),
        ("failed", "失败"),
        ("cancelled", "已取消"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    job_type = models.CharField("任务类型", max_length=20, choices=JOB_CHOICES)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default="queued")
    plugin = models.ForeignKey(Plugin, on_delete=models.SET_NULL, null=True, blank=True, related_name="devtools_jobs")
    plugin_name = models.CharField("插件名称", max_length=100, blank=True, default="")
    actor = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name="plugin_devtools_jobs")
    idempotency_key = models.CharField("幂等键", max_length=128, blank=True, default="")
    dedupe_key = models.CharField("去重键", max_length=256, unique=True, null=True, blank=True)
    worker_task_id = models.CharField("Worker任务ID", max_length=128, blank=True, default="")
    payload = models.JSONField("请求载荷", default=dict, blank=True)
    result = models.JSONField("执行结果", default=dict, blank=True)
    error_message = models.TextField("错误信息", blank=True, default="")
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    finished_at = models.DateTimeField("完成时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_devtools_job"
        db_table_comment = "插件开发者工具任务"
        indexes = [
            models.Index(fields=["actor", "status", "-created_at"], name="plugin_devjob_actor_idx"),
            models.Index(fields=["plugin_name", "job_type", "status"], name="plugin_devjob_type_idx"),
            models.Index(fields=["created_at"], name="plugin_devjob_created_idx"),
        ]


# Register host guarded storage durable quota/audit models.
from src.apps.plugin.core.guarded_object_admission import (  # noqa: E402,F401
    GuardedStorageOwnerQuota, GuardedStorageReservation, GuardedStorageAudit,
)
