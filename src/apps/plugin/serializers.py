"""插件应用对外暴露的 DRF 请求与响应序列化器集合。"""

from rest_framework import serializers

from src.apps.node_manager.entity.alarm_setting import NETWORK_RATE_UNIT_CHOICES
from src.apps.plugin.serializer_utils import RejectUnknownFieldsMixin
from src.util.drf_serializers import JSONPrimitiveField, JSON_PRIMITIVE_SCHEMA, structured_dict_field, structured_map_field
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class PluginConfirmSandboxSerializer(serializers.Serializer):
    """插件安装或启用时确认禁用沙箱与联动启用依赖的请求体。"""
    confirm_sandbox_disable = serializers.BooleanField(required=False, default=False, help_text="是否确认允许插件禁用沙箱")
    enable_dependencies = serializers.BooleanField(required=False, default=False, help_text="是否确认一起启用已安装且版本兼容的必要依赖插件")


class PluginInstallSerializer(PluginConfirmSandboxSerializer):
    """通过插件 ID 或本地目录安装插件的请求体。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="待安装插件 ID")
    directory_name = serializers.CharField(required=False, allow_blank=True, help_text="待安装插件目录名")

    def validate(self, attrs):
        """校验安装请求至少提供 plugin_id 或 directory_name。"""
        if not attrs.get("plugin_id") and not attrs.get("directory_name"):
            raise serializers.ValidationError("缺少 plugin_id 或 directory_name")
        return attrs


class PluginUploadSerializer(serializers.Serializer):
    """上传插件包文件安装插件的请求体。"""
    file = serializers.FileField(required=True, help_text="待上传安装的插件包文件")
    confirm_sandbox_disable = serializers.BooleanField(required=False, default=False, help_text="上传安装时是否确认允许插件禁用沙箱")


class PluginInstallGitSerializer(PluginConfirmSandboxSerializer):
    """从 Git 仓库安装插件的请求体。"""
    git_url = serializers.CharField(required=True, allow_blank=False, help_text="待安装插件 Git 仓库地址")
    branch = serializers.CharField(required=False, allow_blank=True, help_text="待安装插件 Git 分支")


class PluginGitUpgradeSerializer(PluginConfirmSandboxSerializer):
    """升级 Git 插件时一并审批新增必要权限的请求体。"""
    approved_permissions = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="升级时一并审批的新必要权限",
    )


class PluginConfigUpdateSerializer(serializers.Serializer):
    """更新插件配置项键值的请求体。"""
    values = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="settingKey", required=False, help_text="待更新插件配置项键值")

    def to_internal_value(self, data):
        """将配置数据规范化为字典，空值返回空字典。"""
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("配置数据必须是对象")
        return dict(data)


class PluginPackageSerializer(serializers.Serializer):
    """指定插件依赖包名称的请求体。"""
    package = serializers.CharField(required=True, allow_blank=False, help_text="插件依赖包名称")


class PluginEmptyPayloadSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """无请求体 POST 端点的空对象校验器，拒绝任意未知字段。"""


class PluginLogsQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """查询插件服务日志的分页与级别过滤参数。"""
    limit = serializers.IntegerField(required=False, default=200, min_value=1, max_value=500, help_text="返回的最近插件日志条数")
    level = serializers.ChoiceField(
        required=False,
        allow_blank=True,
        default="",
        choices=["", "TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL"],
        help_text="按日志级别过滤（留空返回全部）",
    )


class PluginDumpsQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """查询插件崩溃 Dump 列表的数量参数。"""
    limit = serializers.IntegerField(required=False, default=50, min_value=1, max_value=200, help_text="返回的最近插件崩溃 Dump 条数")


class PluginDumpDetailQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """查询 Dump 详情时是否以附件下载的开关参数。"""
    download = serializers.BooleanField(required=False, default=False, help_text="是否以 JSON 附件下载 Dump 快照")


class PluginDevtoolsValidateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """插件校验任务的输入参数。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, default="", help_text="待校验插件 ID；为空时返回工具链 catalog")
    package_ref = serializers.CharField(required=False, allow_blank=True, default="", help_text="待校验插件包引用")
    idempotency_key = serializers.CharField(required=False, allow_blank=True, default="", max_length=128, help_text="任务幂等键")


class PluginDevtoolsTestSerializer(PluginDevtoolsValidateSerializer):
    """插件测试任务的测试目标参数。"""
    target = serializers.ChoiceField(
        required=False,
        default="all",
        choices=["all", "unit", "component", "contract", "e2e", "security", "a11y"],
        help_text="测试目标",
    )


class PluginTraceSessionCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建 Trace 会话的参数。"""
    scopes = serializers.ListField(child=serializers.CharField(allow_blank=False), required=False, default=list, help_text="Trace 范围")
    redaction_level = serializers.ChoiceField(required=False, default="strict", choices=["standard", "strict"], help_text="脱敏等级")
    ttl_seconds = serializers.IntegerField(required=False, default=900, min_value=60, max_value=7200, help_text="Trace 会话 TTL")
    idempotency_key = serializers.CharField(required=False, allow_blank=True, default="", max_length=128, help_text="幂等键")


class PluginTraceQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """查询 Trace 事件的分页参数。"""
    session_id = serializers.CharField(required=False, allow_blank=True, default="", help_text="Trace 会话 ID")
    limit = serializers.IntegerField(required=False, default=200, min_value=1, max_value=1000, help_text="最多返回事件数量")


class PluginApiProbeSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """探测插件 API 路由的请求参数。"""
    route_path = serializers.CharField(required=True, allow_blank=False, help_text="插件 API 路由路径")
    method = serializers.ChoiceField(required=False, default="GET", choices=["GET", "POST", "PUT", "PATCH", "DELETE"], help_text="探测方法")
    payload = serializers.JSONField(required=False, default=dict, help_text="请求体")
    query = serializers.JSONField(required=False, default=dict, help_text="查询参数")
    confirm = serializers.BooleanField(required=False, default=False, help_text="是否确认执行写入型 probe")
    idempotency_key = serializers.CharField(required=False, allow_blank=True, default="", max_length=128, help_text="幂等键")

    def validate_payload(self, value):
        """校验 payload 字段必须为对象类型。"""
        if value in (None, ""):
            return {}
        if not isinstance(value, dict):
            raise serializers.ValidationError("payload 必须是对象")
        return dict(value)

    def validate_query(self, value):
        """校验 query 字段必须为对象类型。"""
        if value in (None, ""):
            return {}
        if not isinstance(value, dict):
            raise serializers.ValidationError("query 必须是对象")
        return dict(value)


class PluginStreamProbeSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """探测插件数据流的参数。"""
    stream_id = serializers.CharField(required=False, allow_blank=True, default="", help_text="可选流 ID")


class PluginStorageProbeSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """探测插件对象存储前缀的参数。"""
    prefix = serializers.CharField(required=False, allow_blank=True, default="", help_text="对象前缀；响应只返回脱敏摘要")


class PluginDevtoolsPageQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """开发者工具分页查询参数。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, default=25, min_value=1, max_value=100, help_text="每页数量")


class PluginHookProbeSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """探测插件 Hook 的请求参数。"""
    hook_name = serializers.CharField(required=True, allow_blank=False, help_text="插件 Hook 名称")
    payload = serializers.JSONField(required=False, default=dict, help_text="Hook payload")
    confirm = serializers.BooleanField(required=False, default=False, help_text="是否确认实际执行 Hook")
    idempotency_key = serializers.CharField(required=False, allow_blank=True, default="", max_length=128, help_text="幂等键")

    def validate_payload(self, value):
        """校验 payload 字段必须为对象类型。"""
        if value in (None, ""):
            return {}
        if not isinstance(value, dict):
            raise serializers.ValidationError("payload 必须是对象")
        return dict(value)


class PluginActionProbeSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """探测节点 Action 的请求参数。"""
    action_name = serializers.CharField(required=True, allow_blank=False, help_text="节点 Action 名称或完整 action")
    payload = serializers.JSONField(required=False, default=dict, help_text="Action payload")
    confirm = serializers.BooleanField(required=False, default=False, help_text="是否确认实际执行节点 Action")
    idempotency_key = serializers.CharField(required=False, allow_blank=True, default="", max_length=128, help_text="幂等键")

    def validate_payload(self, value):
        """校验 payload 字段必须为对象类型。"""
        if value in (None, ""):
            return {}
        if not isinstance(value, dict):
            raise serializers.ValidationError("payload 必须是对象")
        return dict(value)


class PluginUserPreferenceQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """查询用户偏好的参数。"""
    namespace = serializers.CharField(required=False, allow_blank=True, default="", help_text="偏好命名空间")
    key = serializers.CharField(required=False, allow_blank=True, default="", help_text="偏好 key")


class PluginUserPreferenceItemSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """单条用户偏好项。"""
    namespace = serializers.CharField(required=False, allow_blank=True, default="default", help_text="偏好命名空间")
    key = serializers.CharField(required=True, allow_blank=False, help_text="偏好 key")
    value = serializers.JSONField(required=False, default=dict, help_text="偏好值")
    version = serializers.IntegerField(required=False, min_value=1, allow_null=True, help_text="乐观锁版本号")


class PluginUserPreferenceDeleteItemSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """删除单条用户偏好的参数。"""
    namespace = serializers.CharField(required=False, allow_blank=True, default="default", help_text="偏好命名空间")
    key = serializers.CharField(required=True, allow_blank=False, help_text="偏好 key")


class PluginUserPreferenceUpsertSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """批量保存用户偏好的请求体。"""
    preferences = PluginUserPreferenceItemSerializer(many=True, required=True, allow_empty=False, help_text="待保存偏好列表")


class PluginUserPreferenceDeleteSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """批量删除用户偏好的请求体。"""
    preferences = PluginUserPreferenceDeleteItemSerializer(many=True, required=True, allow_empty=False, help_text="待删除偏好列表")


class PluginStacktraceSymbolicateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """请求对堆栈进行符号化的参数。"""
    stack = serializers.CharField(required=True, allow_blank=False, help_text="浏览器或后端堆栈")
    trace_id = serializers.CharField(required=False, allow_blank=True, default="", help_text="Trace ID")


class PluginDeleteConfirmSerializer(serializers.Serializer):
    """卸载插件的二次确认与清理范围请求体。"""
    confirm = serializers.BooleanField(required=False, help_text="是否确认卸载插件")
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="二次确认的插件 ID")
    cleanup_options = serializers.DictField(
        child=serializers.BooleanField(),
        required=False,
        default=dict,
        help_text="删除插件时可选清理范围：registered_data、object_storage、local_data",
    )


class PluginPermissionsApproveSerializer(serializers.Serializer):
    """审批插件权限的请求体。"""
    approved_permissions = serializers.ListField(
        child=serializers.CharField(allow_blank=False, help_text="审批通过的插件权限编码"),
        required=True,
        allow_empty=True,
        help_text="审批通过的插件权限列表",
    )
    require_required = serializers.BooleanField(
        required=False,
        default=False,
        help_text="是否要求本次审批包含全部启用所需必要权限",
    )
    enable_flow = serializers.BooleanField(
        required=False,
        default=False,
        help_text="兼容字段：是否来自启用插件流程",
    )


class PluginAgreementsAcceptSerializer(serializers.Serializer):
    """确认同意插件协议的请求体。"""
    agreement_ids = serializers.ListField(
        child=serializers.CharField(allow_blank=False, help_text="同意的插件协议 ID"),
        required=True,
        allow_empty=True,
        help_text="同意的插件协议 ID 列表",
    )


class PluginNodeUuidQuerySerializer(serializers.Serializer):
    """按节点 UUID 访问插件能力的通用参数。"""
    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="插件访问的节点 UUID")


class PluginNodeEventsQuerySerializer(PluginNodeUuidQuerySerializer):
    """查询节点事件的分页参数。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="节点事件页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页节点事件数量")


class PluginCreateNodeEventSerializer(serializers.Serializer):
    """插件创建节点事件的请求体。"""
    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="插件创建事件的节点 UUID")
    type = serializers.CharField(required=False, allow_blank=True, default="", help_text="插件创建节点事件类型")
    desc = serializers.CharField(required=False, allow_blank=True, default="", help_text="插件创建节点事件描述")
    level = serializers.CharField(required=False, allow_blank=True, default="Info", help_text="插件创建节点事件级别")
    end_directly = serializers.BooleanField(required=False, default=False, help_text="插件创建节点事件后是否立即结束")


class PluginNodePerformanceQuerySerializer(PluginNodeUuidQuerySerializer):
    """查询节点性能时间区间的参数。"""
    start_time = serializers.CharField(required=True, allow_blank=False, help_text="插件查询节点性能开始时间")
    end_time = serializers.CharField(required=True, allow_blank=False, help_text="插件查询节点性能结束时间")
    device = serializers.CharField(required=False, allow_blank=True, default="cpu", help_text="插件查询节点性能设备类型")


class PluginKillProcessSerializer(serializers.Serializer):
    """插件终止节点进程的参数。"""
    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="插件终止进程的节点 UUID")
    pid = serializers.IntegerField(required=True, help_text="插件要终止的进程 PID")
    tree_mode = serializers.BooleanField(required=False, default=False, help_text="插件是否按进程树终止")


class PluginGroupsQuerySerializer(serializers.Serializer):
    """查询插件可访问集群的分页参数。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="插件查询集群页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页插件集群数量")
    search = serializers.CharField(required=False, allow_blank=True, help_text="插件查询集群搜索关键词")


class PluginGroupIdQuerySerializer(serializers.Serializer):
    """按集群 ID 访问的请求参数。"""
    group_id = serializers.IntegerField(required=True, help_text="插件访问的集群 ID")


class PluginGroupSerializer(serializers.Serializer):
    """插件创建集群的请求体。"""
    name = serializers.CharField(required=True, allow_blank=False, help_text="插件创建集群名称")
    description = serializers.CharField(required=False, allow_blank=True, default="", help_text="插件创建集群描述")
    leader_id = serializers.IntegerField(required=False, allow_null=True, help_text="插件创建集群负责人用户 ID")
    node_uuids = serializers.ListField(
        child=serializers.CharField(help_text="插件创建集群节点 UUID"),
        required=False,
        allow_empty=True,
        help_text="插件创建集群节点 UUID 列表",
    )
    rules = serializers.ListField(
        child=structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="ruleKey"),
        required=False,
        allow_empty=True,
        help_text="插件创建集群值班规则列表",
    )


class PluginGroupUpdateSerializer(PluginGroupSerializer):
    """插件更新集群的请求体。"""
    group_id = serializers.IntegerField(required=True, help_text="插件更新的集群 ID")
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件更新后的集群名称")


class PluginGroupDeleteSerializer(serializers.Serializer):
    """插件删除集群的参数。"""
    group_id = serializers.IntegerField(required=True, help_text="插件删除的集群 ID")


class PluginExecuteCommandSerializer(serializers.Serializer):
    """插件在集群执行命令的请求体。"""
    group_id = serializers.IntegerField(required=True, help_text="插件执行命令的集群 ID")
    shell = serializers.CharField(required=True, allow_blank=False, help_text="插件执行的命令内容")
    base_path = serializers.CharField(required=False, allow_blank=True, default="/", help_text="插件执行命令的工作目录")


class PluginTaskUuidQuerySerializer(serializers.Serializer):
    """按命令任务 UUID 访问的参数。"""
    task_uuid = serializers.CharField(required=True, allow_blank=False, help_text="插件访问的命令任务 UUID")


class PluginCommandOutputQuerySerializer(PluginTaskUuidQuerySerializer):
    """查询命令输出行数的参数。"""
    max_lines = serializers.IntegerField(required=False, default=1000, min_value=1, help_text="插件读取命令输出最大行数")


class PluginDistributionFileSerializer(serializers.Serializer):
    """分发任务中单个文件的名称与哈希。"""
    file_name = serializers.CharField(required=True, allow_blank=False, help_text="插件分发文件名")
    hash = serializers.CharField(required=True, allow_blank=False, help_text="插件分发文件哈希")


class PluginDistributionTaskCreateSerializer(serializers.Serializer):
    """插件创建文件分发任务的请求体。"""
    group_id = serializers.IntegerField(required=True, help_text="插件创建分发任务的集群 ID")
    files = serializers.ListField(child=PluginDistributionFileSerializer(), required=True, allow_empty=False, help_text="插件创建分发任务的文件列表")
    receive_directory = serializers.CharField(required=True, allow_blank=False, help_text="插件创建分发任务的接收目录")


class PluginDistributionTasksQuerySerializer(serializers.Serializer):
    """查询文件分发任务的分页参数。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="插件分发任务页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页插件分发任务数量")


class PluginRoutePayloadSerializer(serializers.Serializer):
    """插件动态路由的顶层对象请求体。"""

    def to_internal_value(self, data: object) -> dict[str, object]:
        """返回对象字段或标准字段错误。"""
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError({"non_field_errors": ["请求数据必须是对象"]})
        return dict(data)


class PluginManifestEventSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件清单中的事件定义。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件清单事件名称")
    handler = serializers.CharField(required=False, allow_blank=True, help_text="插件清单事件处理函数")
    description = serializers.CharField(required=False, allow_blank=True, help_text="插件清单事件描述")


class PluginManifestNodeActionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件清单中的节点动作定义。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件清单节点动作名称")
    handler = serializers.CharField(required=False, allow_blank=True, help_text="插件清单节点动作处理函数")
    description = serializers.CharField(required=False, allow_blank=True, help_text="插件清单节点动作描述")
    needs_signature = serializers.BooleanField(required=True, help_text="插件节点动作必须显式启用协议签名")
    direction = serializers.ChoiceField(
        choices=("panel_to_node", "node_to_panel", "bidirectional"),
        required=False,
        help_text="插件节点动作方向",
    )
    protocol_version = serializers.IntegerField(required=False, min_value=1, help_text="节点动作协议版本")
    channel = serializers.ChoiceField(
        choices=("control", "telemetry", "command"),
        required=False,
        help_text="节点动作通道",
    )


class PluginManifestFrontendSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件清单中的前端组件定义。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件清单前端组件名称")
    type = serializers.CharField(required=False, allow_blank=True, help_text="插件清单前端组件类型")
    entry = serializers.CharField(required=False, allow_blank=True, help_text="插件清单前端组件入口")
    route = serializers.CharField(required=False, allow_blank=True, help_text="插件清单前端组件路由")
    menu_title = serializers.CharField(required=False, allow_blank=True, help_text="插件清单前端菜单标题")
    menu_icon = serializers.CharField(required=False, allow_blank=True, help_text="插件清单前端菜单图标")
    menu_order = serializers.IntegerField(required=False, help_text="插件清单前端菜单排序")
    title = serializers.CharField(required=False, allow_blank=True, help_text="插件前端组件标题")
    icon = serializers.CharField(required=False, allow_blank=True, help_text="插件前端组件图标")
    required_permission = JSONPrimitiveField(required=False, help_text="访问插件前端组件所需用户权限")
    dashboard = serializers.JSONField(required=False, help_text="仪表盘模块元数据")
    props = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="propName", required=False, help_text="插件清单前端组件属性")


class PluginManifestConfigEntrySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件清单中的自定义配置入口定义。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口名称")
    component_name = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口组件名称")
    entry = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口路径")
    entry_file = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口文件")
    title = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口标题")
    icon = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口图标")
    menu_title = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口菜单标题")
    menu_icon = serializers.CharField(required=False, allow_blank=True, help_text="插件清单配置入口菜单图标")
    props = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="propName", required=False, help_text="插件清单配置入口组件属性")
    required_permission = JSONPrimitiveField(required=False, help_text="插件清单配置入口所需权限")


class PluginManifestDependencySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件清单中的依赖定义。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="插件清单依赖 ID")
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="插件清单依赖插件 ID")
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件清单依赖名称")
    version = serializers.CharField(required=False, allow_blank=True, help_text="插件清单依赖版本")
    optional = serializers.BooleanField(required=False, help_text="插件清单依赖是否可选")


class PluginManifestAgreementSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件清单中的协议与说明定义。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="插件协议 ID")
    type = serializers.CharField(required=False, allow_blank=True, help_text="插件协议类型，例如 agreement/privacy/risk/usage")
    title = JSONPrimitiveField(required=False, help_text="插件协议标题，支持 i18n 对象")
    summary = JSONPrimitiveField(required=False, help_text="插件协议摘要，支持 i18n 对象")
    content = JSONPrimitiveField(required=False, help_text="插件协议正文，支持 i18n 对象")
    version = serializers.CharField(required=False, allow_blank=True, help_text="插件协议版本")
    required = serializers.BooleanField(required=False, help_text="是否必须同意")
    url = serializers.CharField(required=False, allow_blank=True, help_text="协议外部链接")


class PluginCallableDefinitionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件可调用能力（API/Hook）定义。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件可调用能力名称")
    handler = serializers.CharField(required=False, allow_blank=True, help_text="插件可调用能力处理函数")
    description = serializers.CharField(required=False, allow_blank=True, help_text="插件可调用能力描述")


class PluginSettingDefinitionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件设置项定义。"""
    key = serializers.CharField(required=False, allow_blank=True, help_text="插件设置定义键")
    label = serializers.CharField(required=False, allow_blank=True, help_text="插件设置定义显示名称")
    description = serializers.CharField(required=False, allow_blank=True, help_text="插件设置定义描述")
    type = serializers.CharField(required=False, allow_blank=True, help_text="插件设置定义类型")
    data_type = serializers.CharField(required=False, allow_blank=True, help_text="插件设置定义数据类型")
    default = JSONPrimitiveField(required=False, help_text="插件设置定义默认值")
    default_value = JSONPrimitiveField(required=False, help_text="插件设置定义默认值兼容字段")
    verify = serializers.CharField(required=False, allow_blank=True, help_text="插件设置定义校验规则")
    use_verify = serializers.BooleanField(required=False, help_text="插件设置定义是否启用校验")
    ui = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="uiKey", required=False, help_text="插件设置定义界面元数据")
    order = serializers.IntegerField(required=False, help_text="插件设置定义排序")


class PluginSettingSchemaUIOptionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件设置项可选项定义。"""
    label = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件设置选项显示名称")
    value = JSONPrimitiveField(required=False, help_text="插件设置选项值")


class PluginSettingSchemaUISerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件设置项界面元数据定义。"""
    label = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件设置项显示名称")
    hint = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件设置项提示说明")
    component = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件设置项前端组件类型")
    component_props = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="propName", required=False, help_text="插件设置项前端组件属性")
    options = PluginSettingSchemaUIOptionSerializer(many=True, required=False, help_text="插件设置项可选项")
    visible_if = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="settingKey", required=False, help_text="插件设置项可见条件")
    readonly = serializers.BooleanField(required=False, help_text="插件设置项是否只读")
    resettable = serializers.BooleanField(required=False, help_text="插件设置项是否允许重置")
    auto_generate = serializers.BooleanField(required=False, help_text="插件设置项是否可自动生成")
    order = serializers.IntegerField(required=False, help_text="插件设置项显示顺序")


class PluginSettingSchemaItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件设置项 schema 定义。"""
    value = JSONPrimitiveField(required=False, help_text="插件设置项当前值")
    default_value = JSONPrimitiveField(required=False, help_text="插件设置项默认值")
    data_type = serializers.CharField(required=False, allow_blank=True, help_text="插件设置项数据类型")
    verify = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件设置项校验规则")
    use_verify = serializers.BooleanField(required=False, help_text="插件设置项是否启用校验")
    ui = PluginSettingSchemaUISerializer(required=False, help_text="插件设置项界面元数据")
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="插件设置项所属插件 ID")
    plugin_name = serializers.CharField(required=False, allow_blank=True, help_text="插件设置项所属插件名称")
    secret_configured = serializers.BooleanField(required=False, help_text="Secret 设置是否已有宿主保管的引用")


class PluginPermissionDefinitionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件权限项定义。"""
    permission = serializers.CharField(required=False, allow_blank=True, help_text="插件权限定义编码")
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件权限定义名称")
    translate = serializers.CharField(required=False, allow_blank=True, help_text="插件权限定义翻译")
    label = serializers.CharField(required=False, allow_blank=True, help_text="插件权限定义显示名称")
    description = serializers.CharField(required=False, allow_blank=True, help_text="插件权限定义描述")


class PluginPermissionRequirementSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件权限的用途与影响声明。"""
    permission = serializers.CharField(required=False, allow_blank=True, help_text="插件请求权限编码")
    capability_id = serializers.CharField(required=False, allow_blank=True, help_text="结构化能力稳定 ID")
    group = serializers.CharField(required=False, allow_blank=True, help_text="审批能力分组")
    required = serializers.BooleanField(required=False, help_text="该权限是否为启用必要权限")
    purpose = JSONPrimitiveField(required=False, help_text="插件请求该权限的用途，可为本地化对象")
    effect = JSONPrimitiveField(required=False, help_text="授权该权限后的影响，可为本地化对象")
    risk = serializers.CharField(required=False, allow_blank=True, help_text="权限风险等级")
    risk_label = serializers.CharField(required=False, allow_blank=True, help_text="权限风险等级显示名称")
    warning = serializers.CharField(required=False, allow_blank=True, help_text="系统风险提示")
    metadata_complete = serializers.BooleanField(required=False, help_text="用途和影响声明是否完整")


class PluginAuditActionDefinitionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件审计动作定义。"""
    action = serializers.CharField(required=False, allow_blank=True, help_text="插件审计动作名称")
    module = serializers.CharField(required=False, allow_blank=True, help_text="插件审计动作所属模块")
    description = serializers.CharField(required=False, allow_blank=True, help_text="插件审计动作描述")


class PluginDependencyLifecycleSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件依赖的生命周期状态。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="依赖插件 ID")
    name = serializers.CharField(required=False, allow_blank=True, help_text="依赖插件名称")
    version = serializers.CharField(required=False, allow_blank=True, help_text="依赖版本要求")
    optional = serializers.BooleanField(required=False, help_text="依赖是否可选")
    installed = serializers.BooleanField(required=False, help_text="依赖插件是否已安装")
    enabled = serializers.BooleanField(required=False, help_text="依赖插件是否已启用")
    status = serializers.CharField(required=False, allow_blank=True, help_text="依赖插件当前状态")
    installed_version = serializers.CharField(required=False, allow_blank=True, help_text="依赖插件已安装版本")
    version_satisfied = serializers.BooleanField(required=False, help_text="依赖插件版本是否满足要求")
    blocking = serializers.BooleanField(required=False, help_text="该依赖是否阻止当前插件启用")
    requires_enable = serializers.BooleanField(required=False, help_text="该依赖是否需要联动启用")
    auto_enable_available = serializers.BooleanField(required=False, help_text="该依赖是否允许在用户确认后联动启用")
    hard_blocking = serializers.BooleanField(required=False, help_text="该依赖是否必须先安装、升级或等待卸载完成")


class PluginDependentLifecycleSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """依赖当前插件的插件状态。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="依赖当前插件的插件 ID")
    name = serializers.CharField(required=False, allow_blank=True, help_text="依赖当前插件的插件名称")
    version = serializers.CharField(required=False, allow_blank=True, help_text="依赖当前插件的插件版本")
    status = serializers.CharField(required=False, allow_blank=True, help_text="依赖当前插件的插件状态")


class PluginLifecycleSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件启停生命周期摘要。"""
    can_enable = serializers.BooleanField(required=False, help_text="依赖条件是否允许启用")
    can_disable = serializers.BooleanField(required=False, help_text="依赖条件是否允许禁用")
    dependencies = PluginDependencyLifecycleSerializer(many=True, required=False, help_text="插件依赖状态列表")
    enabled_dependents = PluginDependentLifecycleSerializer(many=True, required=False, help_text="当前依赖该插件的已启用插件")


class PluginInfoSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件详情响应序列化器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="插件 ID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件名称")
    version = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件版本")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件描述")
    author = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件作者")
    status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件运行状态")
    desired_status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件期望状态")
    runtime_status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件实时运行状态")
    loaded = serializers.BooleanField(required=False, help_text="插件当前进程是否已加载")
    is_builtin = serializers.BooleanField(required=False, help_text="是否为随源码交付的内置插件（不可卸载，可清除数据）")
    error_message = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件错误信息")
    runtime_error_message = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件当前运行时错误信息")
    last_error_message = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件最近一次错误信息")
    installed_at = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件安装时间")
    permissions = serializers.ListField(
        child=serializers.CharField(help_text="插件声明权限编码"),
        required=False,
        help_text="插件声明权限列表",
    )
    approved_permissions = serializers.ListField(
        child=serializers.CharField(help_text="插件已审批权限编码"),
        required=False,
        help_text="插件已审批权限列表",
    )
    permission_requirements = PluginPermissionRequirementSerializer(
        many=True,
        required=False,
        help_text="插件权限用途和影响声明列表",
    )
    sandbox_disabled = serializers.BooleanField(required=False, help_text="插件是否禁用沙箱")
    sandbox_confirmed = serializers.BooleanField(required=False, help_text="插件禁用沙箱是否已确认")
    events = PluginManifestEventSerializer(many=True, required=False, help_text="插件事件定义列表")
    node_actions = PluginManifestNodeActionSerializer(many=True, required=False, help_text="插件声明的节点动作定义列表")
    frontend = PluginManifestFrontendSerializer(many=True, required=False, help_text="插件前端组件定义列表")
    config_entry = PluginManifestConfigEntrySerializer(required=False, allow_null=True, help_text="插件自定义配置入口")
    dependencies = PluginManifestDependencySerializer(many=True, required=False, help_text="插件依赖定义列表")
    agreements = PluginManifestAgreementSerializer(many=True, required=False, help_text="插件协议和说明定义列表")
    accepted_agreements = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="agreementId", required=False, help_text="已同意的插件协议版本")
    usage_guide = JSONPrimitiveField(required=False, help_text="插件使用说明，支持 i18n 对象")
    install_source = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="type", required=False, help_text="插件安装来源信息")
    plugin_apis = PluginCallableDefinitionSerializer(many=True, required=False, help_text="插件 API 能力定义列表")
    plugin_hooks = PluginCallableDefinitionSerializer(many=True, required=False, help_text="插件 Hook 能力定义列表")
    settings = PluginSettingDefinitionSerializer(many=True, required=False, help_text="插件设置定义列表")
    permission_items = PluginPermissionDefinitionSerializer(many=True, required=False, help_text="插件权限项定义列表")
    audit_actions = PluginAuditActionDefinitionSerializer(many=True, required=False, help_text="插件审计动作定义列表")
    lifecycle = PluginLifecycleSerializer(required=False, help_text="插件启停生命周期摘要")


class PluginListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件列表项响应序列化器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="插件 ID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件名称")
    version = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件版本")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件描述")
    author = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件作者")
    group = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件分组（内置插件为声明值，外置插件固定为 custom）")
    icon = JSONPrimitiveField(required=False, help_text="插件图标")
    status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件运行状态")
    desired_status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件期望状态")
    runtime_status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件实时运行状态")
    loaded = serializers.BooleanField(required=False, help_text="插件当前进程是否已加载")
    is_builtin = serializers.BooleanField(required=False, help_text="是否为随源码交付的内置插件（不可卸载，可清除数据）")
    error_message = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件错误信息")
    runtime_error_message = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件当前运行时错误信息")
    last_error_message = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件最近一次错误信息")
    installed_at = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件安装时间")
    sandbox_disabled = serializers.BooleanField(required=False, help_text="插件是否禁用沙箱")
    sandbox_confirmed = serializers.BooleanField(required=False, help_text="插件禁用沙箱是否已确认")
    install_source = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="type", required=False, help_text="插件安装来源信息")
    config_entry = PluginManifestConfigEntrySerializer(required=False, allow_null=True, help_text="插件自定义配置入口")
    dependencies = PluginManifestDependencySerializer(many=True, required=False, help_text="插件依赖定义列表")
    lifecycle = PluginLifecycleSerializer(required=False, help_text="插件启停生命周期摘要")


class PluginInstallDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件安装结果数据。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="插件安装结果 ID")
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="插件安装结果插件 ID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件安装结果名称")
    version = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件安装结果版本")
    sandbox_disabled = serializers.BooleanField(required=False, help_text="插件安装结果是否禁用沙箱")
    warning = serializers.CharField(required=False, allow_blank=True, help_text="插件安装风险提示")
    manifest = PluginInfoSerializer(required=False, help_text="插件安装结果清单信息")


class PluginPermissionApprovalDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件权限审批结果数据。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="权限审批关联插件 ID")
    unapproved_permissions = serializers.ListField(
        child=serializers.CharField(help_text="插件未审批权限编码"),
        required=False,
        help_text="插件未审批权限列表",
    )
    approved_permissions = serializers.ListField(
        child=serializers.CharField(help_text="插件已审批权限编码"),
        required=False,
        help_text="插件已审批权限列表",
    )
    invalid_permissions = serializers.ListField(
        child=serializers.CharField(help_text="插件无效审批权限编码"),
        required=False,
        help_text="插件无效审批权限列表",
    )
    required_approval = serializers.ListField(
        child=serializers.CharField(help_text="插件需要审批的权限编码"),
        required=False,
        help_text="插件需要审批的权限列表",
    )
    permission_details = PluginPermissionRequirementSerializer(
        many=True,
        required=False,
        help_text="插件权限审批详情",
    )


class PluginAgreementApprovalDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件协议确认结果数据。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="协议确认关联插件 ID")
    agreements = PluginManifestAgreementSerializer(many=True, required=False, help_text="待确认插件协议")
    usage_guide = JSONPrimitiveField(required=False, help_text="插件使用说明")
    accepted_agreements = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="agreementId", required=False, help_text="已同意插件协议版本")
    required_agreements = PluginManifestAgreementSerializer(many=True, required=False, help_text="当前插件声明的协议")


class PluginGitSourceSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件 Git 来源信息。"""
    type = serializers.CharField(required=False, allow_blank=True, help_text="插件来源类型")
    url = serializers.CharField(required=False, allow_blank=True, help_text="Git 仓库地址")
    branch = serializers.CharField(required=False, allow_blank=True, help_text="Git 分支")
    commit = serializers.CharField(required=False, allow_blank=True, help_text="Git 提交")


class PluginGitUpdateDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件 Git 更新检查结果数据。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="插件 ID")
    has_update = serializers.BooleanField(required=False, help_text="是否存在更新")
    current_commit = serializers.CharField(required=False, allow_blank=True, help_text="当前提交")
    remote_commit = serializers.CharField(required=False, allow_blank=True, help_text="远端提交")
    current_version = serializers.CharField(required=False, allow_blank=True, help_text="当前版本")
    remote_version = serializers.CharField(required=False, allow_blank=True, help_text="远端版本")
    manifest = PluginInfoSerializer(required=False, help_text="远端插件清单")
    source = PluginGitSourceSerializer(required=False, help_text="插件 Git 来源")
    requires_permission_approval = serializers.BooleanField(required=False, help_text="升级是否需要先审批权限")
    new_required_permissions = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="升级新增的必要权限",
    )
    unapproved_permissions = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="升级前尚未审批的必要权限",
    )
    permission_details = PluginPermissionRequirementSerializer(
        many=True,
        required=False,
        help_text="升级前需要审批的权限详情",
    )


class PluginDependencyDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件依赖检查结果数据。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="依赖检查关联插件 ID")
    missing_or_disabled_dependencies = serializers.ListField(
        child=serializers.CharField(help_text="缺失或未启用的插件依赖 ID"),
        required=False,
        help_text="缺失或未启用的插件依赖列表",
    )
    detail = serializers.CharField(required=False, allow_blank=True, help_text="插件依赖错误详情")


class PluginErrorDetailSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件错误详情。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="插件错误关联插件 ID")
    operation = serializers.CharField(required=False, allow_blank=True, help_text="插件错误发生的操作")
    error_type = serializers.CharField(required=False, allow_blank=True, help_text="插件错误类型")
    message = serializers.CharField(required=False, allow_blank=True, help_text="插件错误消息")


class PluginErrorDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件错误响应数据。"""
    error = PluginErrorDetailSerializer(required=False, help_text="插件错误详情")


class PluginFailedNodeSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件卸载失败的节点。"""
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="插件卸载失败节点 UUID")
    error = serializers.CharField(required=False, allow_blank=True, help_text="插件卸载失败原因")


class PluginUninstallProgressDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件卸载进度数据。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="卸载进度关联插件 ID")
    total_nodes = serializers.IntegerField(required=False, help_text="插件卸载涉及节点总数")
    completed_nodes = serializers.IntegerField(required=False, help_text="插件卸载已完成节点数")
    success_nodes = serializers.ListField(
        child=serializers.CharField(help_text="插件卸载成功节点 UUID"),
        required=False,
        help_text="插件卸载成功节点 UUID 列表",
    )
    failed_nodes = PluginFailedNodeSerializer(many=True, required=False, help_text="插件卸载失败节点列表")
    progress = serializers.IntegerField(required=False, help_text="插件卸载进度百分比")
    status = serializers.CharField(required=False, allow_blank=True, help_text="插件卸载进度状态")


class PluginEventSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件事件定义响应。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件事件名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件事件描述")
    payload_schema = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="fieldName", required=False, help_text="插件事件载荷 schema")


class PluginFrontendComponentSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件前端组件响应。"""
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="前端组件所属插件 ID")
    component = serializers.CharField(required=False, allow_blank=True, help_text="插件前端组件名称")
    component_type = serializers.CharField(required=False, allow_blank=True, help_text="插件前端组件类型")
    route = serializers.CharField(required=False, allow_blank=True, help_text="插件前端组件路由")
    title = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端组件标题")
    icon = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端组件图标")
    entry_file = serializers.CharField(required=False, allow_blank=True, help_text="插件前端组件入口文件")
    route_path = serializers.CharField(required=False, allow_blank=True, help_text="插件前端组件路由路径")
    menu_title = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单标题")
    menu_icon = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单图标")
    menu_order = serializers.IntegerField(required=False, help_text="插件前端菜单排序")
    menu_section = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单所属侧边栏分区")
    menu_parent = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单父级分组 ID")
    menu_title_key = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单标题 i18n key")
    menu_parent_title = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单父级分组标题")
    menu_parent_title_key = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单父级分组标题 i18n key")
    menu_parent_icon = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端菜单父级分组图标")
    menu_parent_order = serializers.IntegerField(required=False, allow_null=True, help_text="插件前端菜单父级分组排序")
    menu_active_route = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="进入该页面时在侧边栏高亮的关联菜单路由")
    title = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端组件标题")
    icon = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件前端组件图标")
    props = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="propName", required=False, help_text="插件前端组件属性")
    required_permission = JSONPrimitiveField(required=False, help_text="访问插件前端组件所需权限")
    dashboard = serializers.JSONField(required=False, help_text="仪表盘模块元数据")
    frontend_dependencies = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="插件前端组件声明的宿主依赖",
    )
    styles = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="插件前端组件声明的本地 CSS 资源",
    )
    scripts = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="插件前端组件声明的本地 JS 资源",
    )


class PluginDashboardLayoutItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仪表盘模块布局项。"""
    module_id = serializers.CharField(required=False, allow_blank=True, help_text="仪表盘模块 ID")
    order = serializers.IntegerField(required=False, help_text="仪表盘模块排序")
    size = serializers.CharField(required=False, allow_blank=True, help_text="仪表盘模块尺寸")
    hidden = serializers.BooleanField(required=False, help_text="仪表盘模块是否隐藏")
    span = serializers.IntegerField(required=False, help_text="仪表盘模块网格跨度")


class PluginDashboardSizeSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仪表盘模块尺寸定义。"""
    value = serializers.CharField(required=False, allow_blank=True, help_text="尺寸值")
    label = serializers.CharField(required=False, allow_blank=True, help_text="尺寸显示名")
    span = serializers.IntegerField(required=False, help_text="尺寸网格跨度")


class PluginDashboardDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件仪表盘模块与布局数据。"""
    modules = PluginFrontendComponentSerializer(many=True, required=False, help_text="启用插件注册的仪表盘模块")
    layout = PluginDashboardLayoutItemSerializer(many=True, required=False, help_text="当前用户仪表盘布局")
    sizes = PluginDashboardSizeSerializer(many=True, required=False, help_text="支持的仪表盘模块尺寸")


class PluginDashboardLayoutUpdateSerializer(serializers.Serializer):
    """保存当前用户仪表盘布局的请求体。"""
    modules = serializers.ListField(
        child=serializers.DictField(child=JSONPrimitiveField(), help_text="单个仪表盘模块布局"),
        required=True,
        allow_empty=True,
        help_text="要保存的当前用户仪表盘模块布局",
    )


class PluginConfigEntrySerializer(PluginFrontendComponentSerializer):
    """插件配置入口响应。"""
    section = serializers.CharField(required=False, allow_blank=True, help_text="插件配置入口所属配置分组")


class PluginConfigDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件配置详情数据。"""
    section = serializers.CharField(required=False, allow_blank=True, help_text="插件配置分组")
    schema = structured_dict_field(
        PluginSettingSchemaItemSerializer(),
        {"$ref": "#/components/schemas/PluginSettingSchemaItem"},
        example_key="settingKey",
        required=False,
        help_text="插件配置 schema",
    )
    values = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="settingKey", required=False, help_text="插件配置当前值")
    entry = PluginConfigEntrySerializer(required=False, allow_null=True, help_text="插件自定义配置页面入口")
    has_custom_page = serializers.BooleanField(required=False, help_text="插件是否有自定义配置页面")
    changed = serializers.ListField(
        child=serializers.CharField(help_text="本次更新变更的插件配置项键"),
        required=False,
        help_text="本次更新变更的插件配置项",
    )


class PluginPackageItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件依赖包列表项。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件依赖包名称")
    version = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件依赖包版本")
    installed = serializers.BooleanField(required=False, help_text="插件依赖包是否已安装")


class PluginPermissionInfoSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件权限说明。"""
    label = serializers.CharField(required=False, allow_blank=True, help_text="插件权限显示名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件权限说明")
    risk = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件权限风险等级")


class PluginPermissionRiskSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件权限风险等级。"""
    label = serializers.CharField(required=False, allow_blank=True, help_text="插件权限风险等级显示名称")
    permissions = structured_dict_field(
        serializers.CharField(help_text="该风险等级下的插件权限说明"),
        {"type": "string"},
        example_key="permissionCode",
        required=False,
        help_text="该风险等级下的插件权限说明映射",
    )


class PluginEventIdDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件创建的节点事件 ID。"""
    event_id = serializers.IntegerField(required=False, help_text="插件创建的节点事件 ID")


class PluginGroupDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件集群详情数据。"""
    group_id = serializers.IntegerField(required=False, help_text="插件集群详情 ID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件集群详情名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件集群详情描述")
    leader_id = serializers.IntegerField(required=False, allow_null=True, help_text="插件集群详情负责人用户 ID")


class PluginGroupIdDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件创建集群后的集群 ID 数据。"""
    group_id = serializers.IntegerField(required=False, help_text="插件集群 ID")


class PluginTaskUuidDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件创建任务后的任务 UUID 数据。"""
    task_uuid = serializers.CharField(required=False, allow_blank=True, help_text="插件命令任务 UUID")


class PluginRouteDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件动态路由路径数据。"""
    route_path = serializers.CharField(required=False, allow_blank=True, help_text="插件动态路由路径")


class PluginNodeUsageCpuCoreSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点单核 CPU 使用率。"""
    usage = serializers.FloatField(required=False, allow_null=True, help_text="节点单 CPU 核心使用率")


class PluginNodeUsageDiskIOSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点磁盘读写 IO。"""
    read = serializers.IntegerField(required=False, allow_null=True, help_text="节点磁盘读取字节数")
    write = serializers.IntegerField(required=False, allow_null=True, help_text="节点磁盘写入字节数")


class PluginNodeUsageLoadavgSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点平均负载。"""
    one_minute = serializers.FloatField(required=False, allow_null=True, help_text="节点 1 分钟平均负载")
    five_minute = serializers.FloatField(required=False, allow_null=True, help_text="节点 5 分钟平均负载")
    fifteen_minute = serializers.FloatField(required=False, allow_null=True, help_text="节点 15 分钟平均负载")


class PluginNodeUsageDiskSpaceSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点磁盘空间。"""
    device = serializers.CharField(required=False, allow_blank=True, help_text="节点磁盘设备名")
    mount_point = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点磁盘挂载点")
    fs_type = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点磁盘文件系统类型")
    total = serializers.IntegerField(required=False, allow_null=True, help_text="节点磁盘总容量")
    used = serializers.IntegerField(required=False, allow_null=True, help_text="节点磁盘已用容量")
    free = serializers.IntegerField(required=False, allow_null=True, help_text="节点磁盘可用容量")
    usage = serializers.FloatField(required=False, allow_null=True, help_text="节点磁盘使用率")


class PluginNodeUsageNetworkIOSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点网卡 IO 统计。"""
    bytes_sent = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡发送字节数")
    bytes_recv = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡接收字节数")
    packets_sent = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡发送包数")
    packets_recv = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡接收包数")
    errin = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡接收错误数")
    errout = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡发送错误数")
    dropin = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡接收丢包数")
    dropout = serializers.IntegerField(required=False, allow_null=True, help_text="节点网卡发送丢包数")


class PluginNodeUsageAcceleratorMemorySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点加速器显存。"""
    total = serializers.IntegerField(required=False, allow_null=True, help_text="节点加速器显存总量")
    used = serializers.IntegerField(required=False, allow_null=True, help_text="节点加速器显存已用量")
    usage = serializers.FloatField(required=False, allow_null=True, help_text="节点加速器显存使用率")


class PluginNodeUsageAcceleratorSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点加速器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="节点加速器 ID")
    type = serializers.CharField(required=False, allow_blank=True, help_text="节点加速器类型")
    vendor = serializers.CharField(required=False, allow_blank=True, help_text="节点加速器厂商")
    name = serializers.CharField(required=False, allow_blank=True, help_text="节点加速器名称")
    usage = serializers.FloatField(required=False, allow_null=True, help_text="节点加速器使用率")
    memory = PluginNodeUsageAcceleratorMemorySerializer(required=False, help_text="节点加速器显存信息")
    temperature = serializers.FloatField(required=False, allow_null=True, help_text="节点加速器温度")
    power = serializers.FloatField(required=False, allow_null=True, help_text="节点加速器功耗")


class PluginNodeUsageDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点实时资源使用数据。"""
    timestamp = serializers.CharField(required=False, allow_blank=True, help_text="节点实时使用率时间戳")
    cpu_core = structured_dict_field(
        serializers.FloatField(help_text="节点单个 CPU 核心使用率"),
        {"type": "number", "format": "double"},
        example_key="0",
        required=False,
        help_text="节点各 CPU 核心使用率",
    )
    cpu_usage = serializers.FloatField(required=False, allow_null=True, help_text="节点 CPU 使用率")
    memory = serializers.IntegerField(required=False, allow_null=True, help_text="节点内存总量")
    memory_used = serializers.FloatField(required=False, allow_null=True, help_text="节点内存已用量")
    swap = serializers.IntegerField(required=False, allow_null=True, help_text="节点交换空间用量")
    disk_io = PluginNodeUsageDiskIOSerializer(required=False, help_text="节点磁盘 IO 数据")
    disk_space = PluginNodeUsageDiskSpaceSerializer(many=True, required=False, help_text="节点磁盘空间列表")
    network_io = structured_dict_field(
        PluginNodeUsageNetworkIOSerializer(),
        {"$ref": "#/components/schemas/PluginNodeUsageNetworkIO"},
        example_key="eth0",
        required=False,
        help_text="节点各网卡 IO 数据",
    )
    loadavg = PluginNodeUsageLoadavgSerializer(required=False, help_text="节点平均负载")
    accelerators = PluginNodeUsageAcceleratorSerializer(many=True, required=False, help_text="节点加速器列表")


class PluginNodeEventItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点事件列表项。"""
    event_id = serializers.IntegerField(required=False, help_text="节点事件 ID")
    type = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件类型")
    desc = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件描述")
    level = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件级别")
    update_time = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件更新时间")
    closed = serializers.BooleanField(required=False, help_text="节点事件是否关闭")


class PluginNodeEventsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点事件分页数据。"""
    total = serializers.IntegerField(required=False, help_text="节点事件总数")
    max_page = serializers.IntegerField(required=False, help_text="节点事件最大页数")
    current_page = serializers.IntegerField(required=False, help_text="节点事件当前页码")
    events = PluginNodeEventItemSerializer(many=True, required=False, help_text="节点事件列表")


class PluginAlarmRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点通用告警规则。"""
    enable = serializers.BooleanField(required=False, help_text="节点通用告警是否启用")
    threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点通用告警阈值")


class PluginNetworkAlarmRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点网络告警规则。"""
    enable = serializers.BooleanField(required=False, help_text="节点网络告警是否启用")
    send_threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点网络发送阈值")
    send_threshold_unit = serializers.ChoiceField(
        required=False,
        allow_null=True,
        choices=NETWORK_RATE_UNIT_CHOICES,
        help_text="节点网络发送阈值单位",
    )
    receive_threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点网络接收阈值")
    receive_threshold_unit = serializers.ChoiceField(
        required=False,
        allow_null=True,
        choices=NETWORK_RATE_UNIT_CHOICES,
        help_text="节点网络接收阈值单位",
    )


class PluginDiskAlarmRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点磁盘告警规则。"""
    device = serializers.CharField(required=False, allow_blank=True, help_text="节点磁盘告警设备名")
    threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点磁盘告警阈值")


class PluginNodeAlarmDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点告警设置。"""
    enable = serializers.BooleanField(required=False, help_text="节点告警是否启用")
    delay_seconds = serializers.IntegerField(required=False, allow_null=True, help_text="节点告警延迟秒数")
    interval = serializers.IntegerField(required=False, allow_null=True, help_text="节点告警检测间隔")
    cpu = PluginAlarmRuleDataSerializer(required=False, help_text="节点 CPU 告警设置")
    memory = PluginAlarmRuleDataSerializer(required=False, help_text="节点内存告警设置")
    network = PluginNetworkAlarmRuleDataSerializer(required=False, help_text="节点网络告警设置")
    disk = PluginDiskAlarmRuleDataSerializer(many=True, required=False, help_text="节点磁盘告警设置列表")


class PluginSetNodeAlarmSerializer(serializers.Serializer):
    """插件设置节点告警的请求体。"""
    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="插件设置告警的节点 UUID")
    settings = PluginNodeAlarmDataSerializer(required=False, help_text="插件提交的节点告警设置")


class PluginPerformanceCpuCoreSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点性能 CPU 核心项。"""
    core = serializers.IntegerField(required=False, help_text="节点性能 CPU 核心编号")
    usage = serializers.FloatField(required=False, allow_null=True, help_text="节点性能 CPU 核心使用率")


class PluginPerformanceNetworkSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点性能网卡项。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="节点性能网卡名称")
    bytes_sent = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能网卡发送字节数")
    bytes_recv = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能网卡接收字节数")


class PluginPerformanceLoadavgSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点性能负载。"""
    processor_count = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能处理器线程数")
    one_minute = serializers.FloatField(required=False, allow_null=True, help_text="节点性能 1 分钟平均负载")
    five_minute = serializers.FloatField(required=False, allow_null=True, help_text="节点性能 5 分钟平均负载")
    fifteen_minute = serializers.FloatField(required=False, allow_null=True, help_text="节点性能 15 分钟平均负载")


class PluginPerformanceAcceleratorMemorySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点性能加速器显存。"""
    total = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能加速器显存总量")
    used = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能加速器显存已用量")
    usage = serializers.FloatField(required=False, allow_null=True, help_text="节点性能加速器显存使用率")


class PluginPerformanceAcceleratorSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点性能加速器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="节点性能加速器 ID")
    type = serializers.CharField(required=False, allow_blank=True, help_text="节点性能加速器类型")
    vendor = serializers.CharField(required=False, allow_blank=True, help_text="节点性能加速器厂商")
    name = serializers.CharField(required=False, allow_blank=True, help_text="节点性能加速器名称")
    usage = serializers.FloatField(required=False, allow_null=True, help_text="节点性能加速器使用率")
    memory = PluginPerformanceAcceleratorMemorySerializer(required=False, help_text="节点性能加速器显存信息")
    temperature = serializers.FloatField(required=False, allow_null=True, help_text="节点性能加速器温度")
    power = serializers.FloatField(required=False, allow_null=True, help_text="节点性能加速器功耗")


class PluginNodePerformanceItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点性能采样项。"""
    timestamp = serializers.CharField(required=False, allow_blank=True, help_text="节点性能采样时间")
    cpu_usage = serializers.FloatField(required=False, allow_null=True, help_text="节点性能 CPU 使用率")
    cpu_cores_usage = PluginPerformanceCpuCoreSerializer(many=True, required=False, help_text="节点性能 CPU 核心使用率列表")
    memory_total = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能内存总量")
    memory_used = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能内存已用量")
    disk_io_read_bytes = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能磁盘读取字节数")
    disk_io_write_bytes = serializers.IntegerField(required=False, allow_null=True, help_text="节点性能磁盘写入字节数")
    network_usage = PluginPerformanceNetworkSerializer(many=True, required=False, help_text="节点性能网络使用列表")
    system_loadavg = PluginPerformanceLoadavgSerializer(required=False, help_text="节点性能系统负载")
    accelerator_usage = PluginPerformanceAcceleratorSerializer(many=True, required=False, help_text="节点性能加速器使用列表")


class PluginProcessItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点进程项。"""
    pid = serializers.IntegerField(required=False, allow_null=True, help_text="节点进程 PID")
    ppid = serializers.IntegerField(required=False, allow_null=True, help_text="节点进程父 PID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点进程名称")
    username = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点进程所属用户")
    cpu_percent = serializers.FloatField(required=False, allow_null=True, help_text="节点进程 CPU 使用率")
    memory_percent = serializers.FloatField(required=False, allow_null=True, help_text="节点进程内存使用率")
    status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点进程状态")
    cmdline = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点进程命令行")


class PluginNodeProcessesDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点进程列表数据。"""
    process_list = PluginProcessItemSerializer(many=True, required=False, help_text="节点进程列表")


class PluginLogEntrySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件日志条目。"""
    timestamp = serializers.CharField(required=False, allow_blank=True, help_text="插件日志时间")
    level = serializers.CharField(required=False, allow_blank=True, help_text="插件日志级别")
    source = serializers.CharField(required=False, allow_blank=True, help_text="插件日志来源")
    message = serializers.CharField(required=False, allow_blank=True, help_text="已脱敏的插件日志内容")


class PluginDumpSummarySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件崩溃 Dump 摘要。"""
    dump_id = serializers.CharField(required=False, allow_blank=True, help_text="崩溃 Dump 唯一标识")
    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="插件 ID")
    created_at = serializers.CharField(required=False, allow_blank=True, help_text="生成时间 (ISO-8601)")
    phase = serializers.CharField(required=False, allow_blank=True, help_text="触发阶段")
    callable_name = serializers.CharField(required=False, allow_blank=True, help_text="触发函数或入口名")
    error_type = serializers.CharField(required=False, allow_blank=True, help_text="异常类型")
    error_message = serializers.CharField(required=False, allow_blank=True, help_text="已脱敏的异常摘要")
    fingerprint = serializers.CharField(required=False, allow_blank=True, help_text="故障指纹")
    size_bytes = serializers.IntegerField(required=False, help_text="快照文件字节数")


class PluginGroupsItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件集群列表项。"""
    group_id = serializers.IntegerField(required=False, help_text="插件集群列表项 ID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件集群列表项名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件集群列表项描述")
    leader_id = serializers.IntegerField(required=False, allow_null=True, help_text="插件集群列表项负责人用户 ID")


class PluginGroupsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件集群分页数据。"""
    total = serializers.IntegerField(required=False, help_text="插件集群总数")
    max_page = serializers.IntegerField(required=False, help_text="插件集群最大页数")
    current_page = serializers.IntegerField(required=False, help_text="插件集群当前页码")
    groups = PluginGroupsItemSerializer(many=True, required=False, help_text="插件集群列表")


class PluginGroupNodeItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件集群节点项。"""
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="插件集群节点 UUID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件集群节点名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件集群节点描述")


class PluginCommandInfoDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件命令任务基础信息。"""
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="插件命令任务 UUID")
    group_id = serializers.IntegerField(required=False, allow_null=True, help_text="插件命令任务集群 ID")
    shell = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件命令任务命令内容")
    base_path = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件命令任务工作目录")
    timestamp = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件命令任务创建时间")


class PluginCommandNodeResultSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件命令节点执行结果。"""
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="插件命令结果节点 UUID")
    node_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件命令结果节点名称")
    status_code = serializers.IntegerField(required=False, allow_null=True, help_text="插件命令结果状态码")
    timestamp = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件命令结果时间")


class PluginCommandOutputDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """插件命令输出内容。"""
    too_big = serializers.BooleanField(required=False, help_text="插件命令输出是否过大")
    lines = serializers.ListField(
        child=serializers.CharField(help_text="插件命令输出单行内容"),
        required=False,
        allow_empty=True,
        help_text="插件命令输出行列表",
    )


class PluginDistributionTaskFileSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务文件项。"""
    name = serializers.CharField(required=False, allow_blank=True, help_text="插件分发任务文件名")
    hash = serializers.CharField(required=False, allow_blank=True, help_text="插件分发任务文件哈希")


class PluginDistributionTaskProgressSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务节点进度。"""
    status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件分发任务节点状态")
    success_files = serializers.ListField(
        child=serializers.CharField(help_text="插件分发任务节点成功文件名"),
        required=False,
        allow_empty=True,
        help_text="插件分发任务节点成功文件列表",
    )
    failure_files = serializers.ListField(
        child=serializers.CharField(help_text="插件分发任务节点失败文件名"),
        required=False,
        allow_empty=True,
        help_text="插件分发任务节点失败文件列表",
    )


class PluginDistributionTaskDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务详情数据。"""
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="插件分发任务 UUID")
    group_id = serializers.IntegerField(required=False, allow_null=True, help_text="插件分发任务集群 ID")
    receive_directory = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件分发任务接收目录")
    creation_time = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件分发任务创建时间")
    files = PluginDistributionTaskFileSerializer(many=True, required=False, help_text="插件分发任务文件列表")
    progress = structured_dict_field(
        PluginDistributionTaskProgressSerializer(),
        {"$ref": "#/components/schemas/PluginDistributionTaskProgress"},
        example_key="node-name",
        required=False,
        help_text="插件分发任务按节点分组的进度",
    )


class PluginDistributionTaskSummaryProgressSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务摘要进度。"""
    activity = serializers.IntegerField(required=False, help_text="插件分发任务进行中节点数量")
    success = serializers.IntegerField(required=False, help_text="插件分发任务成功节点数量")
    failure = serializers.IntegerField(required=False, help_text="插件分发任务失败节点数量")
    offline = serializers.IntegerField(required=False, help_text="插件分发任务离线节点数量")


class PluginDistributionTaskSummarySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务摘要。"""
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="插件分发任务摘要 UUID")
    group_id = serializers.IntegerField(required=False, allow_null=True, help_text="插件分发任务摘要集群 ID")
    receive_directory = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件分发任务摘要接收目录")
    creation_time = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="插件分发任务摘要创建时间")
    progress = PluginDistributionTaskSummaryProgressSerializer(required=False, help_text="插件分发任务摘要进度")


class PluginDistributionTasksDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务分页数据。"""
    total = serializers.IntegerField(required=False, help_text="插件分发任务总数")
    max_page = serializers.IntegerField(required=False, help_text="插件分发任务最大页数")
    current_page = serializers.IntegerField(required=False, help_text="插件分发任务当前页码")
    tasks = PluginDistributionTaskSummarySerializer(many=True, required=False, help_text="插件分发任务列表")


PluginListResponseSerializer = response_serializer(
    "PluginListResponseSerializer",
    PluginListItemSerializer,
    list_data=True,
    data_help_text="插件列表数据",
    module=__name__,
)
PluginDetailResponseSerializer = response_serializer(
    "PluginDetailResponseSerializer",
    PluginInfoSerializer,
    data_help_text="插件详情数据",
    module=__name__,
)
PluginInstallResponseSerializer = response_serializer(
    "PluginInstallResponseSerializer",
    PluginInstallDataSerializer,
    data_help_text="插件安装结果数据",
    module=__name__,
)
PluginEnableResponseSerializer = response_serializer(
    "PluginEnableResponseSerializer",
    data_field=serializers.JSONField(required=False, help_text="插件启用结果、沙箱确认、权限审批或依赖错误数据"),
    module=__name__,
)
PluginPermissionApprovalResponseSerializer = response_serializer(
    "PluginPermissionApprovalResponseSerializer",
    PluginPermissionApprovalDataSerializer,
    data_help_text="插件权限审批结果数据",
    module=__name__,
)
PluginAgreementApprovalResponseSerializer = response_serializer(
    "PluginAgreementApprovalResponseSerializer",
    PluginAgreementApprovalDataSerializer,
    data_help_text="插件协议确认结果数据",
    module=__name__,
)
PluginGitUpdateResponseSerializer = response_serializer(
    "PluginGitUpdateResponseSerializer",
    PluginGitUpdateDataSerializer,
    data_help_text="插件 Git 更新检查数据",
    module=__name__,
)
PluginDependencyResponseSerializer = response_serializer(
    "PluginDependencyResponseSerializer",
    PluginDependencyDataSerializer,
    data_help_text="插件依赖检查结果数据",
    module=__name__,
)
PluginErrorResponseSerializer = response_serializer(
    "PluginErrorResponseSerializer",
    PluginErrorDataSerializer,
    data_help_text="插件错误详情数据",
    module=__name__,
)
PluginUninstallProgressResponseSerializer = response_serializer(
    "PluginUninstallProgressResponseSerializer",
    PluginUninstallProgressDataSerializer,
    data_help_text="插件卸载进度数据",
    module=__name__,
)
PluginEventsResponseSerializer = response_serializer(
    "PluginEventsResponseSerializer",
    PluginEventSerializer,
    list_data=True,
    data_help_text="插件事件列表数据",
    module=__name__,
)
PluginFrontendComponentsResponseSerializer = response_serializer(
    "PluginFrontendComponentsResponseSerializer",
    PluginFrontendComponentSerializer,
    list_data=True,
    data_help_text="插件前端组件列表数据",
    module=__name__,
)
PluginConfigEntriesResponseSerializer = response_serializer(
    "PluginConfigEntriesResponseSerializer",
    PluginConfigEntrySerializer,
    list_data=True,
    data_help_text="插件配置项列表数据",
    module=__name__,
)
PluginConfigResponseSerializer = response_serializer(
    "PluginConfigResponseSerializer",
    PluginConfigDataSerializer,
    data_help_text="插件配置详情数据",
    module=__name__,
)
PluginDashboardResponseSerializer = response_serializer(
    "PluginDashboardResponseSerializer",
    PluginDashboardDataSerializer,
    data_help_text="插件仪表盘模块和布局数据",
    module=__name__,
)
PluginPackagesResponseSerializer = response_serializer(
    "PluginPackagesResponseSerializer",
    PluginPackageItemSerializer,
    list_data=True,
    data_help_text="插件 Python 依赖包列表数据",
    module=__name__,
)
PluginLogsResponseSerializer = response_serializer(
    "PluginLogsResponseSerializer",
    PluginLogEntrySerializer,
    list_data=True,
    data_help_text="已过滤并脱敏的插件服务日志列表数据",
    module=__name__,
)
PluginDumpsResponseSerializer = response_serializer(
    "PluginDumpsResponseSerializer",
    PluginDumpSummarySerializer,
    list_data=True,
    data_help_text="插件自动崩溃 Dump 摘要列表",
    module=__name__,
)
PluginDumpDetailResponseSerializer = response_serializer(
    "PluginDumpDetailResponseSerializer",
    data_field=serializers.JSONField(required=False, help_text="已脱敏的插件崩溃 Dump 详情快照"),
    module=__name__,
)
PluginDumpDeleteResponseSerializer = response_serializer(
    "PluginDumpDeleteResponseSerializer",
    data_field=serializers.JSONField(required=False, help_text="插件崩溃 Dump 删除结果"),
    module=__name__,
)
PluginDevtoolsResponseSerializer = response_serializer(
    "PluginDevtoolsResponseSerializer",
    data_field=serializers.JSONField(required=False, help_text="插件开发者工具链响应数据"),
    module=__name__,
)
PluginUserPreferenceResponseSerializer = response_serializer(
    "PluginUserPreferenceResponseSerializer",
    data_field=serializers.JSONField(required=False, help_text="当前用户在本插件下的偏好数据"),
    module=__name__,
)
PluginPermissionsInfoResponseSerializer = response_serializer(
    "PluginPermissionsInfoResponseSerializer",
    data_field=structured_dict_field(
        serializers.CharField(help_text="插件权限说明"),
        {"type": "string"},
        example_key="permissionCode",
        required=False,
        help_text="插件权限编码说明映射",
    ),
    module=__name__,
)
PluginPermissionRisksResponseSerializer = response_serializer(
    "PluginPermissionRisksResponseSerializer",
    data_field=structured_dict_field(
        PluginPermissionRiskSerializer(),
        {"$ref": "#/components/schemas/PluginPermissionRisk"},
        example_key="riskLevel",
        required=False,
        help_text="插件权限风险等级映射",
    ),
    module=__name__,
)
PluginEventIdResponseSerializer = response_serializer(
    "PluginEventIdResponseSerializer",
    PluginEventIdDataSerializer,
    data_help_text="插件事件记录 ID 数据",
    module=__name__,
)
PluginGroupDetailResponseSerializer = response_serializer(
    "PluginGroupDetailResponseSerializer",
    PluginGroupDetailDataSerializer,
    data_help_text="插件可访问的集群详情数据",
    module=__name__,
)
PluginGroupIdResponseSerializer = response_serializer(
    "PluginGroupIdResponseSerializer",
    PluginGroupIdDataSerializer,
    data_help_text="插件创建集群后的集群 ID 数据",
    module=__name__,
)
PluginTaskUuidResponseSerializer = response_serializer(
    "PluginTaskUuidResponseSerializer",
    PluginTaskUuidDataSerializer,
    data_help_text="插件创建任务后的任务 UUID 数据",
    module=__name__,
)
PluginNodeUsageResponseSerializer = response_serializer(
    "PluginNodeUsageResponseSerializer",
    PluginNodeUsageDataSerializer,
    data_help_text="插件查询节点资源使用数据",
    module=__name__,
)
PluginNodeEventsResponseSerializer = response_serializer(
    "PluginNodeEventsResponseSerializer",
    PluginNodeEventsDataSerializer,
    data_help_text="插件查询节点事件分页数据",
    module=__name__,
)
PluginNodeAlarmResponseSerializer = response_serializer(
    "PluginNodeAlarmResponseSerializer",
    PluginNodeAlarmDataSerializer,
    data_help_text="插件查询节点告警数据",
    module=__name__,
)
PluginNodePerformanceResponseSerializer = response_serializer(
    "PluginNodePerformanceResponseSerializer",
    PluginNodePerformanceItemSerializer,
    list_data=True,
    data_help_text="插件查询节点性能指标列表数据",
    module=__name__,
)
PluginNodeProcessesResponseSerializer = response_serializer(
    "PluginNodeProcessesResponseSerializer",
    PluginNodeProcessesDataSerializer,
    data_help_text="插件查询节点进程列表数据",
    module=__name__,
)
PluginGroupsResponseSerializer = response_serializer(
    "PluginGroupsResponseSerializer",
    PluginGroupsDataSerializer,
    data_help_text="插件可访问的集群分页列表数据",
    module=__name__,
)
PluginGroupNodesResponseSerializer = response_serializer(
    "PluginGroupNodesResponseSerializer",
    PluginGroupNodeItemSerializer,
    list_data=True,
    data_help_text="插件可访问的集群节点列表数据",
    module=__name__,
)
PluginCommandInfoResponseSerializer = response_serializer(
    "PluginCommandInfoResponseSerializer",
    PluginCommandInfoDataSerializer,
    data_help_text="插件查询命令任务基础信息数据",
    module=__name__,
)
PluginCommandResultsResponseSerializer = response_serializer(
    "PluginCommandResultsResponseSerializer",
    PluginCommandNodeResultSerializer,
    list_data=True,
    data_help_text="插件查询命令节点执行结果列表数据",
    module=__name__,
)
PluginCommandOutputResponseSerializer = response_serializer(
    "PluginCommandOutputResponseSerializer",
    PluginCommandOutputDataSerializer,
    data_help_text="插件查询命令输出内容数据",
    module=__name__,
)
PluginDistributionTasksResponseSerializer = response_serializer(
    "PluginDistributionTasksResponseSerializer",
    PluginDistributionTasksDataSerializer,
    data_help_text="插件查询文件分发任务分页列表数据",
    module=__name__,
)
PluginDistributionTaskDetailResponseSerializer = response_serializer(
    "PluginDistributionTaskDetailResponseSerializer",
    PluginDistributionTaskDetailDataSerializer,
    data_help_text="插件查询文件分发任务详情数据",
    module=__name__,
)
PluginRouteResponseSerializer = response_serializer(
    "PluginRouteResponseSerializer",
    data_field=structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="resultKey", required=False, help_text="插件动态路由返回数据"),
    module=__name__,
)
PluginMessageResponseSerializer = response_serializer(
    "PluginMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="插件操作返回信息"),
    module=__name__,
)
