from rest_framework import serializers
from src.util.drf_serializers import JSONPrimitiveField, JSON_PRIMITIVE_SCHEMA, structured_dict_field, structured_map_field
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class SettingsUpdateSerializer(serializers.Serializer):
    """接收任意设置更新对象的请求序列化器。"""

    def to_internal_value(self, data):
        """将空输入归一化为空字典并校验对象形态。

        Args:
            data: 原始反序列化请求负载。

        Returns:
            ``data`` 的浅拷贝字典。

        Raises:
            serializers.ValidationError: ``data`` 非空且不是字典时抛出。
        """
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)


class SettingsBaseDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``base`` 设置分组的响应序列化器。"""

    website_url = serializers.CharField(required=False, allow_blank=True, help_text="站点访问地址")
    website_name = serializers.CharField(required=False, allow_blank=True, help_text="站点名称")


class SettingsSecurityDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``security`` 设置分组的响应序列化器。"""

    password_level = serializers.IntegerField(required=False, allow_null=True, help_text="用户密码强度等级")
    force_otp_bind = serializers.BooleanField(required=False, help_text="是否强制绑定 OTP")
    auth_code_resend_interval = serializers.IntegerField(required=False, allow_null=True, help_text="邮箱验证码重发间隔")
    auth_code_timeout = serializers.IntegerField(required=False, allow_null=True, help_text="邮箱验证码有效时长")
    auth_code_length = serializers.IntegerField(required=False, allow_null=True, help_text="邮箱验证码长度")
    login_error_count = serializers.IntegerField(required=False, allow_null=True, help_text="允许连续登录失败次数")
    login_expiry = serializers.IntegerField(required=False, allow_null=True, help_text="登录失败锁定时长")
    account_lock_threshold = serializers.IntegerField(required=False, allow_null=True, help_text="账户锁定阈值")
    account_lock_minutes = serializers.IntegerField(required=False, allow_null=True, help_text="账户锁定时长（分钟）")
    ip_lock_threshold = serializers.IntegerField(required=False, allow_null=True, help_text="来源 IP 锁定阈值")
    ip_lock_minutes = serializers.IntegerField(required=False, allow_null=True, help_text="来源 IP 锁定时长（分钟）")
    otp_trust_max_hours = serializers.IntegerField(
        required=False, allow_null=True, min_value=0, max_value=24,
        help_text="二次验证信任窗上限（小时）；0 表示每次都需验证",
    )


class SettingsTwoFactorDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``two_factor`` 设置分组的响应序列化器。"""

    enabled = serializers.BooleanField(required=False, help_text="是否启用系统二次验证核心")
    preferred_provider = serializers.CharField(required=False, allow_blank=True, help_text="默认二次验证服务商 ID")


class SettingsCaptchaDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``captcha`` 设置分组的响应序列化器。"""

    enabled = serializers.BooleanField(required=False, help_text="是否启用登录验证码")
    provider = serializers.CharField(required=False, allow_blank=True, help_text="登录验证码服务商 ID")
    trigger_after_failures = serializers.IntegerField(required=False, allow_null=True, help_text="触发验证码的失败次数")


class SettingsOAuth2DataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``oauth2`` 设置分组的响应序列化器。"""

    enabled = serializers.BooleanField(required=False, help_text="是否启用 OAuth2 登录")
    auto_create_user = serializers.BooleanField(required=False, help_text="是否自动创建 OAuth2 用户")
    default_permission_group = serializers.CharField(required=False, allow_blank=True, help_text="自动创建用户默认权限组")
    frontend_callback_url = serializers.CharField(required=False, allow_blank=True, help_text="OAuth2 登录成功回跳地址")
    state_ttl_seconds = serializers.IntegerField(required=False, allow_null=True, help_text="OAuth2 state 有效期秒数")
    login_ticket_ttl_seconds = serializers.IntegerField(required=False, allow_null=True, help_text="OAuth2 二次验证登录票据有效期秒数")


class SettingsNodeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``node`` 设置分组的响应序列化器。"""

    timeout = serializers.IntegerField(required=False, allow_null=True, help_text="节点请求超时时间")
    heartbeat_time = serializers.IntegerField(required=False, allow_null=True, help_text="节点心跳间隔")
    diagnostic_retention_days = serializers.IntegerField(required=False, allow_null=True, help_text="节点诊断包保留天数")
    system_log_retention_hours = serializers.IntegerField(required=False, allow_null=True, help_text="节点受限日志保留小时数")
    clock_offset_warning_seconds = serializers.IntegerField(required=False, allow_null=True, help_text="节点时钟偏差告警阈值（秒）")


class SettingsNodeUsageDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``node_usage`` 设置分组的响应序列化器。"""

    upload_data_interval = serializers.IntegerField(required=False, allow_null=True, help_text="节点监控数据上报间隔")
    data_save_interval = serializers.IntegerField(required=False, allow_null=True, help_text="节点监控数据保存间隔")
    data_storage_time = serializers.IntegerField(required=False, allow_null=True, help_text="节点监控数据保留时长")


class SettingsNodeDefaultAlarmDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``node_default_alarm_setting`` 分组的响应序列化器。"""

    enable = serializers.BooleanField(required=False, help_text="是否启用节点默认告警")
    delay_seconds = serializers.IntegerField(required=False, allow_null=True, help_text="默认告警延迟触发秒数")
    interval = serializers.IntegerField(required=False, allow_null=True, help_text="默认告警检测间隔")
    cpu__enable = serializers.BooleanField(required=False, help_text="是否启用默认 CPU 告警")
    cpu__threshold = serializers.IntegerField(required=False, allow_null=True, help_text="默认 CPU 使用率告警阈值")
    memory__enable = serializers.BooleanField(required=False, help_text="是否启用默认内存告警")
    memory__threshold = serializers.IntegerField(required=False, allow_null=True, help_text="默认内存使用率告警阈值")
    network__enable = serializers.BooleanField(required=False, help_text="是否启用默认网络告警")
    network__send_threshold = serializers.IntegerField(required=False, allow_null=True, help_text="默认网络发送速率告警阈值")
    network__receive_threshold = serializers.IntegerField(required=False, allow_null=True, help_text="默认网络接收速率告警阈值")


class SettingsMessageDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``message`` 设置分组的响应序列化器。"""

    message_send_type = serializers.ListField(
        child=serializers.CharField(allow_blank=False),
        required=False,
        help_text="系统消息发送渠道列表",
    )
    email_method = serializers.CharField(required=False, allow_blank=True, help_text="邮件发送协议")
    email_host = serializers.CharField(required=False, allow_blank=True, help_text="邮件服务器地址")
    email_port = serializers.IntegerField(required=False, allow_null=True, help_text="邮件服务器端口")
    email_username = serializers.CharField(required=False, allow_blank=True, help_text="邮件账号用户名")
    email_password = serializers.CharField(required=False, allow_blank=True, help_text="邮件账号密码")
    email_ssl = serializers.BooleanField(required=False, help_text="邮件发送是否启用 SSL")
    email_from_address = serializers.CharField(required=False, allow_blank=True, help_text="邮件发件地址")
    email_from_name = serializers.CharField(required=False, allow_blank=True, help_text="邮件发件人名称")


class SettingsTerminalAuditDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``terminal_audit`` 设置分组的响应序列化器。"""

    enable = serializers.BooleanField(required=False, help_text="是否启用终端审计")
    disable_tab_key = serializers.BooleanField(required=False, help_text="终端是否禁用 Tab 键")
    warn_command_list = serializers.CharField(required=False, allow_blank=True, help_text="终端告警命令列表")
    danger_command_list = serializers.CharField(required=False, allow_blank=True, help_text="终端危险命令列表")
    danger_command_mode = serializers.CharField(required=False, allow_blank=True, help_text="危险命令处理模式")
    disable_command_list = serializers.CharField(required=False, allow_blank=True, help_text="终端禁用命令列表")
    ai_safety_enabled = serializers.BooleanField(required=False, help_text="是否启用 AI 安全评估")
    ai_safety_llm_connector = serializers.CharField(required=False, allow_blank=True, help_text="AI 安全评估 LLM 连接器")
    ai_safety_llm_model = serializers.CharField(required=False, allow_blank=True, help_text="AI 安全评估模型")
    ai_safety_threshold = serializers.FloatField(required=False, allow_null=True, help_text="AI 风险阈值")
    ai_safety_timeout_s = serializers.IntegerField(required=False, allow_null=True, help_text="AI 评估超时秒数")
    ai_safety_cache_ttl_s = serializers.IntegerField(required=False, allow_null=True, help_text="AI 评估缓存秒数")


class SettingsApprovalDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``approval`` 设置分组的响应序列化器。"""

    operating_mode = serializers.CharField(required=False, allow_blank=True, help_text="审批运行模式")


class SettingsGuardDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``guard`` 设置分组的响应序列化器。"""

    preset = serializers.CharField(required=False, allow_blank=True, help_text="审批预设")
    receipt_ttl_seconds = serializers.IntegerField(required=False, help_text="回执有效期秒数")
    challenge_ttl_seconds = serializers.IntegerField(required=False, help_text="确认挑战有效期秒数")
    offline_ticket_ttl_seconds = serializers.IntegerField(required=False, help_text="离线确认链接有效期秒数")
    cooldown_default_seconds = serializers.IntegerField(required=False, help_text="默认冷静期秒数")
    agent_risk_bump = serializers.BooleanField(required=False, help_text="Agent 发起操作是否上调风险")
    grant_suggest_threshold = serializers.IntegerField(required=False, help_text="预授权建议阈值")
    approval_backend = serializers.CharField(required=False, allow_blank=True, help_text="团队审批后端")
    approval_backend_by_kind = serializers.DictField(required=False, help_text="按类型指定审批后端")
    nudge_interval_minutes = serializers.IntegerField(required=False, help_text="催办最小间隔分钟")
    daily_digest_time = serializers.CharField(required=False, allow_blank=True, help_text="每日摘要时间")
    im_callback_secret = serializers.CharField(required=False, allow_blank=True, help_text="IM 回调密钥")
    im_callback_skew_seconds = serializers.IntegerField(required=False, help_text="IM 回调时间窗秒数")


class SettingsScreenDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``screen`` 设置分组的响应序列化器。"""

    layout = serializers.CharField(required=False, allow_blank=True, help_text="大屏布局配置")


class SettingsPluginDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """``plugin`` 设置分组的响应序列化器。"""

    hot_reload_enabled = serializers.BooleanField(required=False, help_text="是否启用插件自动热重载")
    hot_reload_poll_interval_seconds = serializers.IntegerField(required=False, help_text="插件热重载扫描间隔秒数")
    hot_reload_debounce_seconds = serializers.IntegerField(required=False, help_text="插件热重载防抖秒数")
    database_migration_timeout_seconds = serializers.IntegerField(required=False, help_text="插件动态数据库迁移超时秒数")
    auto_generate_migrations_enabled = serializers.BooleanField(required=False, help_text="是否自动生成插件迁移文件")


class SettingsResponseDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """汇总全部宿主设置分组的响应序列化器。"""

    base = SettingsBaseDataSerializer(required=False, help_text="基础系统设置")
    security = SettingsSecurityDataSerializer(required=False, help_text="安全策略设置")
    two_factor = SettingsTwoFactorDataSerializer(required=False, help_text="二次验证核心设置")
    captcha = SettingsCaptchaDataSerializer(required=False, help_text="登录验证码核心设置")
    oauth2 = SettingsOAuth2DataSerializer(required=False, help_text="OAuth2 核心设置")
    node = SettingsNodeDataSerializer(required=False, help_text="节点连接设置")
    node_usage = SettingsNodeUsageDataSerializer(required=False, help_text="节点监控数据设置")
    node_default_alarm_setting = SettingsNodeDefaultAlarmDataSerializer(required=False, help_text="节点默认告警设置")
    message = SettingsMessageDataSerializer(required=False, help_text="消息通知设置")
    terminal_audit = SettingsTerminalAuditDataSerializer(required=False, help_text="终端审计设置")
    approval = SettingsApprovalDataSerializer(required=False, help_text="审批策略设置")
    guard = SettingsGuardDataSerializer(required=False, help_text="审批与操作确认设置")
    plugin = SettingsPluginDataSerializer(required=False, help_text="插件运行设置")
    screen = SettingsScreenDataSerializer(required=False, help_text="大屏设置")


class SettingsSchemaUIOptionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """设置项 UI 元数据中单个可选项的序列化器。"""

    label = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="配置项选项显示名称")
    value = JSONPrimitiveField(required=False, help_text="配置项选项值")


class SettingsSchemaUISerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """描述设置项前端渲染元数据的序列化器。"""

    label = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="配置项显示名称")
    hint = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="配置项提示说明")
    component = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="配置项前端组件类型")
    component_props = structured_map_field(
        JSON_PRIMITIVE_SCHEMA,
        example_key="propName",
        required=False,
        help_text="配置项前端组件属性",
    )
    options = SettingsSchemaUIOptionSerializer(many=True, required=False, help_text="配置项可选项")
    visible_if = structured_map_field(
        JSON_PRIMITIVE_SCHEMA,
        example_key="settingKey",
        required=False,
        help_text="配置项可见条件",
    )
    readonly = serializers.BooleanField(required=False, help_text="配置项是否只读")
    resettable = serializers.BooleanField(required=False, help_text="配置项是否允许重置")
    auto_generate = serializers.BooleanField(required=False, help_text="配置项是否可自动生成")
    required = serializers.BooleanField(required=False, help_text="配置项是否必填")
    order = serializers.IntegerField(required=False, help_text="配置项显示顺序")


class SettingsSchemaItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单个设置项的值、类型、校验规则及 UI schema 序列化器。"""

    value = JSONPrimitiveField(required=False, help_text="配置项当前值")
    default_value = JSONPrimitiveField(required=False, help_text="配置项默认值")
    data_type = serializers.CharField(required=False, allow_blank=True, help_text="配置项数据类型")
    verify = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="配置项校验规则")
    use_verify = serializers.BooleanField(required=False, help_text="配置项是否启用校验")
    ui = SettingsSchemaUISerializer(required=False, help_text="配置项界面元数据")
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="配置项所属插件 ID")
    plugin_name = serializers.CharField(required=False, allow_blank=True, help_text="配置项所属插件名称")


class SettingsServerConfigDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """返回给前端的公开启动配置序列化器。"""

    installed = serializers.BooleanField(required=False, help_text="系统是否已完成安装")
    webSite_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="站点名称")
    forceOTP_Bind = serializers.BooleanField(required=False, help_text="是否强制绑定 OTP")


SettingsResponseSerializer = response_serializer(
    "SettingsResponseSerializer",
    SettingsResponseDataSerializer,
    data_help_text="系统设置当前配置数据",
    module=__name__,
)
SettingsSchemaResponseSerializer = response_serializer(
    "SettingsSchemaResponseSerializer",
    data_field=structured_dict_field(
        structured_dict_field(
            SettingsSchemaItemSerializer(),
            {"$ref": "#/components/schemas/SettingsSchemaItem"},
            example_key="settingKey",
        ),
        {
            "type": "object",
            "properties": {"settingKey": {"$ref": "#/components/schemas/SettingsSchemaItem"}},
            "additionalProperties": {"$ref": "#/components/schemas/SettingsSchemaItem"},
        },
        example_key="sectionKey",
        required=False,
        help_text="按分组返回的系统设置 schema",
    ),
    module=__name__,
)
SettingsServerConfigResponseSerializer = response_serializer(
    "SettingsServerConfigResponseSerializer",
    SettingsServerConfigDataSerializer,
    data_help_text="前端启动所需服务端配置数据",
    module=__name__,
)
