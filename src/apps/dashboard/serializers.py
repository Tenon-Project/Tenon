from rest_framework import serializers

from src.util.drf_serializers import JSONPrimitiveField, structured_map_field
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class DashboardOverviewDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仪表盘节点总览汇总计数的序列化器。"""

    node_count = serializers.IntegerField(help_text="节点总数")
    node_online_count = serializers.IntegerField(help_text="在线节点数量")
    node_offline_count = serializers.IntegerField(help_text="离线节点数量")
    node_warning_count = serializers.IntegerField(help_text="告警节点数量")


class DashboardNodeItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仪表盘节点列表中单个节点条目的序列化器。"""

    uuid = serializers.CharField(help_text="节点 UUID")
    name = serializers.CharField(allow_blank=True, allow_null=True, help_text="节点名称")
    auth_ip = serializers.CharField(allow_blank=True, allow_null=True, help_text="节点认证 IP")
    online = serializers.BooleanField(allow_null=True, help_text="节点是否在线")
    warning = serializers.CharField(allow_blank=True, allow_null=True, help_text="节点告警状态")


class DashboardStatisticsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """API 调用速率与告警趋势统计数据的序列化器。"""

    API_Speed = structured_map_field({"type": "integer"}, example_key="60", help_text="每分钟 API 请求数，索引 1 至 60 由旧到新")
    alarm_trend = structured_map_field({"type": "integer"}, example_key="60", help_text="每分钟正在告警节点数，索引 1 至 60 由旧到新")
    latest_bucket_start_ms = serializers.IntegerField(help_text="索引 60 对应的分钟开始时间，Unix 毫秒时间戳")


class DashboardRecentAlarmSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仪表盘最近活动告警条目的序列化器。"""

    id = serializers.IntegerField(help_text="告警事件 ID")
    node_uuid = serializers.CharField(allow_blank=True, help_text="节点 UUID")
    node_name = serializers.CharField(allow_blank=True, allow_null=True, help_text="节点名称")
    level = serializers.CharField(allow_blank=True, allow_null=True, help_text="告警级别")
    type = serializers.CharField(allow_blank=True, allow_null=True, help_text="告警类型")
    description = serializers.CharField(allow_blank=True, allow_null=True, help_text="告警描述")
    update_time = serializers.DateTimeField(required=False, allow_null=True, help_text="更新时间")


class DashboardQuickStatsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仪表盘扩展态势统计数据的序列化器。"""

    unread_messages = serializers.IntegerField(help_text="当前用户未读消息数量")
    active_alarms = serializers.IntegerField(help_text="可见节点活动告警数量")
    today_node_sessions = serializers.IntegerField(help_text="今日节点连接会话数量")
    enabled_group_tasks = serializers.IntegerField(help_text="启用的集群任务数量")
    today_group_task_runs = serializers.IntegerField(help_text="今日集群任务执行次数")
    failed_group_task_runs = serializers.IntegerField(help_text="今日失败集群任务执行次数")
    recent_alarms = DashboardRecentAlarmSerializer(many=True, required=False, help_text="最近活动告警")


class DashboardTasksQuerySerializer(serializers.Serializer):
    """最近任务接口查询参数的序列化器。"""

    limit = serializers.IntegerField(required=False, default=20, min_value=1, max_value=50, help_text="最近任务返回数量")
    source = serializers.CharField(required=False, allow_blank=True, default="", help_text="任务来源过滤")


class DashboardTaskItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """标准化最近任务条目的序列化器。"""

    id = serializers.CharField(required=False, allow_blank=True, help_text="任务 ID")
    source = serializers.CharField(required=False, allow_blank=True, help_text="任务来源")
    source_label = serializers.CharField(required=False, allow_blank=True, help_text="任务来源显示名称")
    name = serializers.CharField(required=False, allow_blank=True, help_text="任务名称")
    status = serializers.CharField(required=False, allow_blank=True, help_text="任务状态")
    status_label = serializers.CharField(required=False, allow_blank=True, help_text="任务状态显示名称")
    created_at = serializers.CharField(required=False, allow_blank=True, help_text="创建时间")
    started_at = serializers.CharField(required=False, allow_blank=True, help_text="开始时间")
    finished_at = serializers.CharField(required=False, allow_blank=True, help_text="完成时间")
    target = serializers.JSONField(required=False, help_text="任务目标摘要")
    progress = serializers.JSONField(required=False, help_text="任务进度摘要")
    actor = serializers.CharField(required=False, allow_blank=True, help_text="发起人")
    detail_url = serializers.CharField(required=False, allow_blank=True, help_text="详情页路径")


class DashboardConfigCreateSerializer(serializers.Serializer):
    """创建仪表盘配置请求的序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, max_length=64, help_text="仪表盘名称")


class DashboardConfigUpdateSerializer(serializers.Serializer):
    """更新仪表盘配置请求的序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, max_length=64, help_text="仪表盘名称")
    layout = serializers.JSONField(required=False, help_text="仪表盘布局结构")


class DashboardConfigDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已保存仪表盘配置记录的序列化器。"""

    id = serializers.IntegerField(required=False, help_text="仪表盘配置 ID")
    name = serializers.CharField(required=False, allow_blank=True, help_text="仪表盘名称")
    layout = serializers.JSONField(required=False, help_text="仪表盘布局")
    isActive = serializers.BooleanField(required=False, help_text="是否当前启用")
    sortOrder = serializers.IntegerField(required=False, help_text="排序")
    createdAt = serializers.DateTimeField(required=False, allow_null=True, help_text="创建时间")
    updatedAt = serializers.DateTimeField(required=False, allow_null=True, help_text="更新时间")


class DashboardModuleDefinitionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已注册仪表盘模块定义的序列化器。"""

    moduleType = serializers.CharField(required=False, allow_blank=True, help_text="模块类型")
    source = serializers.CharField(required=False, allow_blank=True, help_text="模块来源")
    presentation = serializers.JSONField(required=False, help_text="展示元数据")
    layoutConstraints = serializers.JSONField(required=False, help_text="布局约束")
    displayModes = serializers.JSONField(required=False, help_text="显示方式定义")
    dataSourceKey = serializers.CharField(required=False, allow_blank=True, help_text="数据源键")
    requiredPermission = JSONPrimitiveField(required=False, help_text="所需权限")
    component = serializers.CharField(required=False, allow_blank=True, help_text="前端组件类型")
    pluginId = serializers.CharField(required=False, allow_blank=True, help_text="插件 ID")
    entryFile = serializers.CharField(required=False, allow_blank=True, help_text="插件前端入口")
    props = serializers.JSONField(required=False, help_text="组件属性")


class DashboardDataSourceDefinitionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已注册仪表盘数据源定义的序列化器。"""

    sourceKey = serializers.CharField(required=False, allow_blank=True, help_text="数据源键")
    title = serializers.CharField(required=False, allow_blank=True, help_text="数据源标题")
    icon = serializers.CharField(required=False, allow_blank=True, help_text="图标")
    color = serializers.CharField(required=False, allow_blank=True, help_text="主题色")
    permission = JSONPrimitiveField(required=False, help_text="所需权限")
    fields = serializers.JSONField(required=False, help_text="字段展示元数据")
    defaultFields = serializers.ListField(child=serializers.CharField(), required=False, help_text="默认字段")
    filters = serializers.JSONField(required=False, help_text="过滤控件")
    sortOptions = serializers.JSONField(required=False, help_text="排序选项")
    defaultSort = serializers.CharField(required=False, allow_blank=True, help_text="默认排序")
    defaultLimit = serializers.IntegerField(required=False, help_text="默认数量")
    displayModes = serializers.JSONField(required=False, help_text="显示方式")


class DashboardCustomDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """自定义仪表盘配置、模块与数据源集合的序列化器。"""

    configs = DashboardConfigDataSerializer(many=True, required=False, help_text="当前用户仪表盘配置")
    activeConfig = DashboardConfigDataSerializer(required=False, help_text="当前启用仪表盘配置")
    modules = DashboardModuleDefinitionSerializer(many=True, required=False, help_text="可用模块定义")
    dataSources = DashboardDataSourceDefinitionSerializer(many=True, required=False, help_text="可用数据源定义")
    maxConfigs = serializers.IntegerField(required=False, help_text="最大配置数量")


class DashboardModuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已渲染仪表盘模块数据负载的序列化器。"""

    configId = serializers.IntegerField(required=False, help_text="仪表盘配置 ID")
    modules = serializers.JSONField(required=False, help_text="模块数据")


DashboardOverviewResponseSerializer = response_serializer(
    "DashboardOverviewResponseSerializer",
    DashboardOverviewDataSerializer,
    data_help_text="仪表盘节点概览统计数据",
    module=__name__,
)
DashboardNodesResponseSerializer = response_serializer(
    "DashboardNodesResponseSerializer",
    DashboardNodeItemSerializer,
    list_data=True,
    data_help_text="仪表盘节点状态列表数据",
    module=__name__,
)
DashboardStatisticsResponseSerializer = response_serializer(
    "DashboardStatisticsResponseSerializer",
    DashboardStatisticsDataSerializer,
    data_help_text="仪表盘 API 速度与告警趋势统计数据",
    module=__name__,
)
DashboardQuickStatsResponseSerializer = response_serializer(
    "DashboardQuickStatsResponseSerializer",
    DashboardQuickStatsDataSerializer,
    data_help_text="仪表盘扩展态势统计数据",
    module=__name__,
)
DashboardTasksResponseSerializer = response_serializer(
    "DashboardTasksResponseSerializer",
    DashboardTaskItemSerializer,
    list_data=True,
    data_help_text="仪表盘最近任务列表",
    module=__name__,
)
DashboardCustomResponseSerializer = response_serializer(
    "DashboardCustomResponseSerializer",
    DashboardCustomDataSerializer,
    data_help_text="自定义仪表盘配置、模块和数据源定义",
    module=__name__,
)
DashboardConfigResponseSerializer = response_serializer(
    "DashboardConfigResponseSerializer",
    DashboardConfigDataSerializer,
    data_help_text="仪表盘配置",
    module=__name__,
)
DashboardModuleDataResponseSerializer = response_serializer(
    "DashboardModuleDataResponseSerializer",
    DashboardModuleDataSerializer,
    data_help_text="自定义仪表盘模块数据",
    module=__name__,
)
