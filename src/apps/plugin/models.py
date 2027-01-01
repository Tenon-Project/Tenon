"""插件系统核心数据模型：插件主体、事件、动作、前端组件、设置、权限、密钥与生命周期等。"""

import uuid

from django.db import models

from src.apps.user_manager.models import User


class Plugin(models.Model):
    """插件主体：清单、状态、权限、沙箱与安装来源等核心信息。"""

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
    """宿主持有的已加载插件实时流的单调保护身份契约。"""

    plugin = models.OneToOneField(Plugin, on_delete=models.CASCADE, primary_key=True,
                                  related_name="stream_authorization_contract")
    fingerprints = models.JSONField(default=list)

    class Meta:
        db_table = "plugin_stream_authorization_contract"


class PluginDedicatedQueueGrant(models.Model):
    """宿主管理的预留 Worker / Scheduler 通道的精确分配授权。"""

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
    """宿主审查授权的窄范围 Git 变更端口归属。

    这是宿主策略，独立于插件 manifest / 权限审批；
    插件 API 与数据模型注册不能创建这些记录。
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
    """宿主独占的、分配到有界慢响应通道的精确路由授权。"""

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
    """宿主审批的、绑定租约的运行时包凭据精确归属。"""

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
    """插件事件定义：事件名、描述与载荷数据格式。"""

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
    """插件事件处理注册：事件名到处理函数路径的映射。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plugin = models.ForeignKey(Plugin, on_delete=models.CASCADE, related_name='event_handlers')
    event_name = models.CharField("事件名", max_length=200)
    handler_path = models.CharField("处理函数路径", max_length=500)

    class Meta:
        db_table = 'plugin_event_handler'
        db_table_comment = '插件事件处理'
        unique_together = [('plugin', 'event_name')]


class PluginNodeAction(models.Model):
    """插件节点动作定义：动作名、签名要求与载荷数据格式。"""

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
    """插件前端组件注册：页面、小组件、仪表盘模块、标签页、菜单项与配置页。"""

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
    """插件设置项定义：键、类型、默认值、验证规则与 UI 元数据。"""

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
    """插件权限项定义：权限名、多语言描述、风险等级与作用域。"""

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
    """插件审计动作定义：动作、模块与描述。"""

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
    """插件业务 Schema 版本记录：版本、校验和与应用状态。"""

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
    """插件宿主密钥：按命名空间存储的加密值及原子声明、指纹与生命周期字段。"""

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
    """宿主托管插件站内通知的持久幂等投递事实。"""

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
    """插件开发调试 Trace 会话：调试范围、脱敏级别与过期控制。"""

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
    """插件用户偏好：按用户与命名空间存储的键值配置。"""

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
    """插件安装回滚快照：版本、清单、权限与前端资源摘要。"""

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


class PluginInstallSnapshotIdentity(models.Model):
    """新快照的完整内容身份；不重写历史快照表。"""

    fingerprint = models.CharField(primary_key=True, max_length=64)
    snapshot = models.OneToOneField(
        PluginInstallSnapshot, on_delete=models.CASCADE, related_name="content_identity"
    )
    plugin_id = models.UUIDField()
    created_at = models.DateTimeField()
    rollback_protected = models.BooleanField(default=False)

    class Meta:
        db_table = "plugin_install_snapshot_identity"
        indexes = [
            models.Index(fields=["plugin_id", "rollback_protected", "created_at"], name="plugin_snapshot_retention_idx"),
        ]


class PluginBuildArtifact(models.Model):
    """插件构建产物元数据：包哈希、签名验证、SBOM 与 Source Map 索引。"""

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
    """插件生命周期执行记录：阶段、状态、幂等键与回滚结果。"""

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
    """插件生命周期历史归档：执行完成后的持久化历史记录。"""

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
    """插件开发者工具任务：校验、测试、分析与性能画像的异步执行记录。"""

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


class GatewayPolicy(models.Model):
    """插件网关转发策略：服务级入口范围、目标授权、公开许可与失联容错配置。"""

    OUTAGE_MODE_CHOICES = [
        ("deny", "失联即停"),
        ("grace", "限时宽限"),
        ("until_expiry", "延续至授权到期"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner_plugin_id = models.CharField("所属插件ID", max_length=100, db_index=True)
    service = models.CharField("服务名", max_length=64)
    version = models.BigIntegerField("策略版本", default=1)
    entry_rules = models.JSONField("入口规则", default=list)
    target_rules = models.JSONField("目标规则", default=list)
    allow_public = models.BooleanField("允许公开访问", default=False)
    outage_mode = models.CharField(
        "失联容错模式",
        max_length=20,
        choices=OUTAGE_MODE_CHOICES,
        default="deny",
    )
    grace_seconds = models.IntegerField("宽限秒数", null=True, blank=True)
    enabled = models.BooleanField("启用状态", default=True, db_index=True)
    approval_ref = models.UUIDField("审批引用", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_policy"
        db_table_comment = "插件网关转发策略"
        constraints = [
            models.UniqueConstraint(
                fields=["owner_plugin_id", "service"],
                name="uniq_gw_policy_plugin_service",
            ),
            models.CheckConstraint(
                condition=models.Q(version__gte=1),
                name="chk_gw_policy_version_pos",
            ),
            models.CheckConstraint(
                condition=models.Q(outage_mode__in=["deny", "grace", "until_expiry"]),
                name="chk_gw_policy_outage_mode",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(outage_mode="grace", grace_seconds__gte=1, grace_seconds__lte=3600)
                    | (~models.Q(outage_mode="grace") & models.Q(grace_seconds__isnull=True))
                ),
                name="chk_gw_policy_grace_bounds",
            ),
        ]


class GatewayNamespace(models.Model):
    """网关主机入口命名空间：提供主机级路径并发互斥锁与证书绑定引用。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host_ascii = models.CharField("规范化ASCII主机名", max_length=253, unique=True)
    version = models.BigIntegerField("命名空间版本", default=1)
    enabled = models.BooleanField("启用状态", default=True, db_index=True)
    tls_binding = models.CharField("TLS证书绑定名", max_length=128)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_namespace"
        db_table_comment = "插件网关主机命名空间"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(version__gte=1),
                name="chk_gw_namespace_version_pos",
            ),
        ]


class GatewayEndpoint(models.Model):
    """插件网关上游端点绑定：受管实例证明或管理员授权目标的不可变代次记录。"""

    TRANSPORT_CHOICES = [
        ("direct", "网关直连"),
        ("node", "节点反向流"),
    ]
    PROOF_KIND_CHOICES = [
        ("managed", "受管启动器证明"),
        ("grant", "管理员策略授权"),
    ]
    READINESS_CHOICES = [
        ("pending", "待确认"),
        ("ready", "已就绪"),
        ("failed", "校验失败"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    policy = models.ForeignKey(
        GatewayPolicy,
        on_delete=models.PROTECT,
        related_name="endpoints",
    )
    resource_id = models.CharField("资源标识", max_length=180)
    binding_name = models.CharField("目标绑定名", max_length=64, default="default")
    transport = models.CharField("传输方式", max_length=16, choices=TRANSPORT_CHOICES)
    proof_kind = models.CharField("归属证明类别", max_length=16, choices=PROOF_KIND_CHOICES)
    node_uuid = models.UUIDField("节点UUID", null=True, blank=True)
    instance_id = models.CharField("不可变实例标识", max_length=180)
    generation = models.BigIntegerField("端点代次", default=1)
    binding_ref = models.UUIDField("绑定引用UUID")
    scheme = models.CharField("上游协议", max_length=16, default="http")
    target_host = models.CharField("目标主机或地址", max_length=253, default="127.0.0.1")
    target_port = models.IntegerField("目标端口")
    readiness_state = models.CharField(
        "就绪状态",
        max_length=16,
        choices=READINESS_CHOICES,
        default="ready",
    )
    expires_at = models.DateTimeField("失效时间", null=True, blank=True)
    revoked_at = models.DateTimeField("撤销时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_endpoint"
        db_table_comment = "插件网关上游端点"
        constraints = [
            models.UniqueConstraint(
                fields=["policy", "binding_ref", "generation"],
                name="uniq_gw_endpoint_policy_binding_gen",
            ),
            models.CheckConstraint(
                condition=models.Q(generation__gte=1),
                name="chk_gw_endpoint_gen_pos",
            ),
            models.CheckConstraint(
                condition=models.Q(transport__in=["direct", "node"]),
                name="chk_gw_endpoint_transport",
            ),
            models.CheckConstraint(
                condition=models.Q(proof_kind__in=["managed", "grant"]),
                name="chk_gw_endpoint_proof_kind",
            ),
            models.CheckConstraint(
                condition=models.Q(scheme__in=["http", "https"]),
                name="chk_gw_endpoint_scheme",
            ),
            models.CheckConstraint(
                condition=models.Q(readiness_state__in=["pending", "ready", "failed"]),
                name="chk_gw_endpoint_readiness",
            ),
            models.CheckConstraint(
                condition=models.Q(target_port__gte=1, target_port__lte=65535),
                name="chk_gw_endpoint_port_range",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(transport="direct")
                    | (models.Q(transport="node") & models.Q(node_uuid__isnull=False))
                ),
                name="chk_gw_endpoint_node_required",
            ),
        ]
        indexes = [
            models.Index(fields=["node_uuid", "instance_id"], name="idx_gw_endpoint_node_inst"),
        ]


class GatewayRoute(models.Model):
    """插件网关转发路由：规范化入口、访问模式、版本、租约与生命周期状态。"""

    ACCESS_CHOICES = [
        ("public", "公开访问"),
        ("login", "登录认证"),
        ("permission", "权限码校验"),
        ("resource", "资源级授权"),
    ]
    STATE_CHOICES = [
        ("pending", "待发布"),
        ("active", "已生效"),
        ("failed", "发布失败"),
        ("revoked", "已撤销"),
        ("expired", "已过期"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    policy = models.ForeignKey(
        GatewayPolicy,
        on_delete=models.PROTECT,
        related_name="routes",
    )
    namespace = models.ForeignKey(
        GatewayNamespace,
        on_delete=models.PROTECT,
        related_name="routes",
    )
    endpoint = models.ForeignKey(
        GatewayEndpoint,
        on_delete=models.PROTECT,
        related_name="routes",
    )
    resource_id = models.CharField("资源标识", max_length=180)
    path_prefix = models.CharField("规范化路径前缀", max_length=512)
    access = models.CharField("访问认证模式", max_length=16, choices=ACCESS_CHOICES)
    protocols = models.JSONField("支持协议列表", default=list)
    version = models.BigIntegerField("路由版本", default=1)
    lease_id = models.UUIDField("当前租约ID", null=True, blank=True)
    expires_at = models.DateTimeField("租约到期时间", null=True, blank=True)
    state = models.CharField("路由状态", max_length=16, choices=STATE_CHOICES, default="pending")
    revision = models.BigIntegerField("同步修订号")
    required_gateways = models.JSONField("发布目标副本集合", default=list)
    error_code = models.CharField("脱敏错误码", max_length=64, null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_route"
        db_table_comment = "插件网关转发路由"
        constraints = [
            models.UniqueConstraint(
                fields=["policy", "resource_id"],
                name="uniq_gw_route_policy_resource",
            ),
            models.CheckConstraint(
                condition=models.Q(version__gte=1),
                name="chk_gw_route_version_pos",
            ),
            models.CheckConstraint(
                condition=models.Q(revision__gte=1),
                name="chk_gw_route_revision_pos",
            ),
            models.CheckConstraint(
                condition=models.Q(access__in=["public", "login", "permission", "resource"]),
                name="chk_gw_route_access",
            ),
            models.CheckConstraint(
                condition=models.Q(state__in=["pending", "active", "failed", "revoked", "expired"]),
                name="chk_gw_route_state",
            ),
        ]
        indexes = [
            models.Index(fields=["state", "expires_at"], name="idx_gw_route_state_exp"),
        ]


class GatewayEntryClaim(models.Model):
    """有效入口占用表：同一主机命名空间下的活动路径前缀唯一登记，撤销同事务释放。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    namespace = models.ForeignKey(
        GatewayNamespace,
        on_delete=models.PROTECT,
        related_name="entry_claims",
    )
    normalized_path = models.CharField("规范化路径前缀", max_length=512)
    route = models.OneToOneField(
        GatewayRoute,
        on_delete=models.PROTECT,
        related_name="entry_claim",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_entry_claim"
        db_table_comment = "插件网关有效入口占用"
        constraints = [
            models.UniqueConstraint(
                fields=["namespace", "normalized_path"],
                name="uniq_gw_claim_ns_path",
            ),
        ]


class GatewayMutation(models.Model):
    """网关写操作幂等去重记录：保存请求摘要与脱敏原结果引用。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner_plugin_id = models.CharField("调用主体标识", max_length=100)
    operation = models.CharField("操作名", max_length=64)
    key = models.CharField("幂等请求键", max_length=128)
    request_digest = models.CharField("请求参数摘要", max_length=64)
    result_ref = models.UUIDField("结果对象主键")
    result_version = models.BigIntegerField("结果对象版本", default=1)
    result_json = models.JSONField("脱敏结果载荷", default=dict)
    retain_until = models.DateTimeField("保留截止时间", db_index=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_mutation"
        db_table_comment = "插件网关写操作幂等记录"
        constraints = [
            models.UniqueConstraint(
                fields=["owner_plugin_id", "operation", "key"],
                name="uniq_gw_mutation_plugin_op_key",
            ),
            models.CheckConstraint(
                condition=models.Q(result_version__gte=1),
                name="chk_gw_mutation_res_ver_pos",
            ),
        ]


class GatewayRevision(models.Model):
    """全局单行同步修订计数器：写事务末尾加锁递增以严格保证提交次序。"""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    current = models.BigIntegerField("当前提交修订号", default=0)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_revision"
        db_table_comment = "插件网关单行修订计数器"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(id=1),
                name="chk_gw_revision_singleton",
            ),
            models.CheckConstraint(
                condition=models.Q(current__gte=0),
                name="chk_gw_revision_current_nonneg",
            ),
        ]


class GatewayChange(models.Model):
    """网关配置与授权变更事件流：保留撤销墓碑以防旧事件复活路由。"""

    KIND_CHOICES = [
        ("policy_upserted", "策略新增或更新"),
        ("policy_disabled", "策略停用"),
        ("route_upserted", "路由新增或更新"),
        ("route_revoked", "路由撤销"),
        ("endpoint_invalidated", "端点失效"),
        ("grant_revoked", "授权代次递增"),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    revision = models.BigIntegerField("全局唯一修订号", unique=True)
    kind = models.CharField("变更类别", max_length=32, choices=KIND_CHOICES)
    object_id = models.UUIDField("目标对象ID")
    object_version = models.BigIntegerField("目标对象版本")
    payload = models.JSONField("变更同步载荷", default=dict)
    published_at = models.DateTimeField("通知投递时间", null=True, blank=True)
    attempts = models.PositiveIntegerField("投递尝试次数", default=0)
    next_retry_at = models.DateTimeField("下次重试时间")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_change"
        db_table_comment = "插件网关增量同步变更流"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(revision__gte=1),
                name="chk_gw_change_revision_pos",
            ),
            models.CheckConstraint(
                condition=models.Q(object_version__gte=1),
                name="chk_gw_change_obj_ver_pos",
            ),
            models.CheckConstraint(
                condition=models.Q(
                    kind__in=[
                        "policy_upserted",
                        "policy_disabled",
                        "route_upserted",
                        "route_revoked",
                        "endpoint_invalidated",
                        "grant_revoked",
                    ]
                ),
                name="chk_gw_change_kind",
            ),
        ]
        indexes = [
            models.Index(fields=["published_at", "next_retry_at"], name="idx_gw_change_pub_retry"),
        ]


class GatewayGrantEpoch(models.Model):
    """主体或资源级网关访问授权代次：提高代次后旧会话立即失效并断开长连接。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    policy = models.ForeignKey(
        GatewayPolicy,
        on_delete=models.PROTECT,
        related_name="grant_epochs",
    )
    resource_id = models.CharField("资源标识", max_length=180)
    subject_key = models.CharField("授权主体键", max_length=128)
    epoch = models.BigIntegerField("最低有效授权代次", default=1)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "plugin_gateway_grant_epoch"
        db_table_comment = "插件网关资源授权代次"
        constraints = [
            models.UniqueConstraint(
                fields=["policy", "resource_id", "subject_key"],
                name="uniq_gw_grant_epoch_scope",
            ),
            models.CheckConstraint(
                condition=models.Q(epoch__gte=1),
                name="chk_gw_grant_epoch_pos",
            ),
        ]

