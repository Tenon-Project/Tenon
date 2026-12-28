from rest_framework import serializers

from src.util.drf_serializers import structured_dict_field
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class ScreenLayoutModuleSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏布局单个模块配置序列化器。"""

    id = serializers.CharField(required=False, allow_blank=True, help_text="大屏布局模块 ID")
    type = serializers.CharField(required=False, allow_blank=True, help_text="大屏布局模块类型")
    key = serializers.CharField(required=False, allow_blank=True, help_text="大屏布局模块数据键")
    x = serializers.IntegerField(required=False, help_text="大屏布局模块横向位置")
    y = serializers.IntegerField(required=False, help_text="大屏布局模块纵向位置")
    w = serializers.IntegerField(required=False, help_text="大屏布局模块宽度")
    h = serializers.IntegerField(required=False, help_text="大屏布局模块高度")


class ScreenLayoutDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏布局数据序列化器。"""

    version = serializers.IntegerField(required=False, help_text="大屏布局版本")
    columns = serializers.IntegerField(required=False, help_text="大屏布局列数")
    rows = serializers.IntegerField(required=False, help_text="大屏布局行数")
    stat_cards = serializers.ListField(
        child=serializers.CharField(help_text="大屏统计卡片键"),
        required=False,
        allow_empty=True,
        help_text="大屏统计卡片键列表",
    )
    panels = serializers.ListField(
        child=serializers.CharField(help_text="大屏面板键"),
        required=False,
        allow_empty=True,
        help_text="大屏面板键列表",
    )
    modules = ScreenLayoutModuleSerializer(many=True, required=False, help_text="大屏模块布局列表")


class ScreenLayoutSerializer(serializers.Serializer):
    """保存大屏布局请求序列化器。"""

    layout = ScreenLayoutDataSerializer(required=True, help_text="待保存的大屏布局配置")

    def validate_layout(self, value):
        """校验布局配置必须包含旧版双列表或新版模块列表。

        Args:
            value: 待校验的布局配置字典。

        Returns:
            校验通过后的布局配置字典。

        Raises:
            serializers.ValidationError: 布局不是字典或缺少必要字段。
        """
        if not isinstance(value, dict):
            raise serializers.ValidationError("参数错误")
        has_legacy_layout = "stat_cards" in value and "panels" in value
        has_module_layout = isinstance(value.get("modules"), list)
        if not has_legacy_layout and not has_module_layout:
            raise serializers.ValidationError("缺少必要字段")
        return value


class ScreenTopDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏顶部统计指标序列化器。"""

    total_count = serializers.IntegerField(required=False, help_text="大屏节点总数")
    on_line_count = serializers.IntegerField(required=False, help_text="大屏在线节点数量")
    off_line_count = serializers.IntegerField(required=False, help_text="大屏离线节点数量")
    warning_count = serializers.IntegerField(required=False, help_text="大屏告警节点数量")
    task_count = serializers.IntegerField(required=False, help_text="大屏执行中任务数量")
    account_count = serializers.IntegerField(required=False, help_text="大屏平台用户数量")
    monitor_site_count = serializers.IntegerField(required=False, help_text="大屏监控站点数量")
    open_incident_count = serializers.IntegerField(required=False, help_text="大屏进行中故障数量")
    cluster_count = serializers.IntegerField(required=False, help_text="大屏集群数量")
    today_audit_count = serializers.IntegerField(required=False, help_text="大屏今日审计数量")


class ScreenRankValueSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏通用排行项序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, help_text="大屏排行项名称")
    data = serializers.FloatField(required=False, allow_null=True, help_text="大屏排行项数值")


class ScreenNetworkValueSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏网络流量排行数值序列化器。"""

    ip = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="大屏网络排行节点 IP")
    send = serializers.IntegerField(required=False, allow_null=True, help_text="大屏网络发送字节数")
    recv = serializers.IntegerField(required=False, allow_null=True, help_text="大屏网络接收字节数")


class ScreenNetworkRankItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏网络流量排行项序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, help_text="大屏网络排行节点名称")
    data = ScreenNetworkValueSerializer(required=False, help_text="大屏网络排行数据")


class ScreenDiskValueSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏磁盘使用排行数值序列化器。"""

    total = serializers.FloatField(required=False, allow_null=True, help_text="大屏磁盘总容量")
    used = serializers.FloatField(required=False, allow_null=True, help_text="大屏磁盘已用容量")
    free = serializers.FloatField(required=False, allow_null=True, help_text="大屏磁盘可用容量")


class ScreenDiskRankItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏磁盘状态排行项序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, help_text="大屏磁盘排行节点名称")
    data = ScreenDiskValueSerializer(required=False, help_text="大屏磁盘排行数据")


class ScreenAlarmPointSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏告警趋势单个采样点。"""

    time = serializers.CharField(required=False, allow_blank=True, help_text="大屏告警趋势时间")
    data = serializers.IntegerField(required=False, help_text="大屏告警趋势数量")


class ScreenAlarmTrendSerializer(ScreenAlarmPointSerializer):
    """大屏告警趋势：当前点与按权限过滤的历史采样。"""

    history = ScreenAlarmPointSerializer(many=True, required=False, help_text="最近九个完整分钟的告警节点数")


class ScreenBodyDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏主体面板数据序列化器。"""

    host_status = serializers.ListField(
        child=serializers.IntegerField(help_text="大屏主机状态数量"),
        required=False,
        allow_empty=True,
        help_text="大屏主机状态统计",
    )
    average_load = ScreenRankValueSerializer(many=True, required=False, help_text="大屏平均负载排行")
    network = ScreenNetworkRankItemSerializer(many=True, required=False, help_text="大屏网络流量排行")
    memory = ScreenRankValueSerializer(many=True, required=False, help_text="大屏内存使用率排行")
    cpu = ScreenRankValueSerializer(many=True, required=False, help_text="大屏 CPU 使用率排行")
    disk = ScreenDiskRankItemSerializer(many=True, required=False, help_text="大屏磁盘状态排行")
    alarm_trend = ScreenAlarmTrendSerializer(required=False, help_text="大屏告警趋势")


class ScreenTrendSeriesSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏趋势图的数据序列（中性契约，不绑定具体图表库）。"""

    name = serializers.CharField(required=False, allow_blank=True, help_text="大屏趋势图序列名称")
    values = serializers.ListField(
        child=serializers.FloatField(allow_null=True, help_text="大屏趋势图单个数据点"),
        required=False,
        allow_empty=True,
        help_text="大屏趋势图数据点，与 labels 一一对应",
    )
    color = serializers.CharField(required=False, allow_blank=True, help_text="大屏趋势图序列颜色")
    area = serializers.BooleanField(required=False, help_text="大屏趋势图是否填充面积")
    dashed = serializers.BooleanField(required=False, help_text="大屏趋势图是否使用虚线")


class ScreenTrendChartSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏单张趋势图数据序列化器。"""

    labels = serializers.ListField(
        child=serializers.CharField(allow_blank=True, help_text="大屏趋势图横轴标签"),
        required=False,
        allow_empty=True,
        help_text="大屏趋势图横轴标签",
    )
    series = ScreenTrendSeriesSerializer(many=True, required=False, help_text="大屏趋势图数据序列")


class ScreenTrendsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏趋势图集合序列化器。"""

    cpu_trend = ScreenTrendChartSerializer(required=False, help_text="大屏 CPU 趋势")
    memory_trend = ScreenTrendChartSerializer(required=False, help_text="大屏内存趋势")
    load_trend = ScreenTrendChartSerializer(required=False, help_text="大屏负载趋势")
    disk_io_trend = ScreenTrendChartSerializer(required=False, help_text="大屏磁盘 IO 趋势")
    network_trend = ScreenTrendChartSerializer(required=False, help_text="大屏网络流量趋势")


class ScreenRecentEventSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏最近节点事件条目序列化器。"""

    node_name = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近节点事件节点名称")
    type = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近节点事件类型")
    description = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近节点事件描述")
    level = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近节点事件级别")
    time = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近节点事件时间")


class ScreenRecentAuditSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏最近审计日志条目序列化器。"""

    user = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近审计用户")
    action = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近审计动作")
    module = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近审计模块")
    time = serializers.CharField(required=False, allow_blank=True, help_text="大屏最近审计时间")


class ScreenAuditHeatmapDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏审计操作热力图数据序列化器。"""

    days = serializers.ListField(
        child=serializers.CharField(help_text="大屏审计热力图日期标签"),
        required=False,
        allow_empty=True,
        help_text="大屏审计热力图日期标签",
    )
    hours = serializers.ListField(
        child=serializers.CharField(help_text="大屏审计热力图小时标签"),
        required=False,
        allow_empty=True,
        help_text="大屏审计热力图小时标签",
    )
    matrix = serializers.ListField(
        child=serializers.ListField(
            child=serializers.IntegerField(help_text="大屏审计热力图单元格数量"),
            help_text="大屏审计热力图单小时矩阵行",
        ),
        required=False,
        allow_empty=True,
        help_text="大屏审计热力图矩阵数据",
    )


class ScreenDistributionItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏分布统计项序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="大屏分布项名称")
    count = serializers.IntegerField(required=False, help_text="大屏分布项数量")


class ScreenGridPositionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏插件面板网格坐标序列化器。"""

    column = serializers.IntegerField(required=False, help_text="大屏插件面板网格列位置")
    row = serializers.IntegerField(required=False, help_text="大屏插件面板网格行位置")


class ScreenPluginPanelSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏插件面板配置序列化器。"""

    plugin_id = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件面板所属插件 ID")
    id = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件面板 ID")
    title = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件面板标题")
    entry_file = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件面板入口文件")
    span = serializers.IntegerField(required=False, help_text="大屏插件面板占用宽度")
    position = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件面板位置")
    grid_pos = ScreenGridPositionSerializer(required=False, allow_null=True, help_text="大屏插件面板网格位置")
    priority = serializers.IntegerField(required=False, help_text="大屏插件面板优先级")


class ScreenPluginPanelsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏插件面板布局结果序列化器。"""

    hidden = serializers.ListField(
        child=serializers.CharField(help_text="大屏隐藏面板键"),
        required=False,
        allow_empty=True,
        help_text="大屏隐藏面板键列表",
    )
    replaced = structured_dict_field(
        ScreenPluginPanelSerializer(),
        {"$ref": "#/components/schemas/ScreenPluginPanel"},
        example_key="panelKey",
        required=False,
        help_text="大屏被插件替换的面板配置",
    )
    added = ScreenPluginPanelSerializer(many=True, required=False, help_text="大屏插件新增面板列表")


class ScreenPluginStatSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏插件统计卡片配置序列化器。"""

    id = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件统计项 ID")
    label = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件统计项显示名称")
    icon = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件统计项图标")
    color = serializers.CharField(required=False, allow_blank=True, help_text="大屏插件统计项颜色")
    order = serializers.IntegerField(required=False, help_text="大屏插件统计项排序")


class ScreenPluginStatsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏插件统计卡片布局结果序列化器。"""

    hidden = serializers.ListField(
        child=serializers.CharField(help_text="大屏隐藏统计项键"),
        required=False,
        allow_empty=True,
        help_text="大屏隐藏统计项键列表",
    )
    added = ScreenPluginStatSerializer(many=True, required=False, help_text="大屏插件新增统计项列表")


class ScreenDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏聚合数据响应载荷序列化器。"""

    top = ScreenTopDataSerializer(required=False, help_text="大屏顶部统计数据")
    body = ScreenBodyDataSerializer(required=False, help_text="大屏主体面板数据")
    time = serializers.CharField(required=False, allow_blank=True, help_text="大屏数据生成时间")
    trends = ScreenTrendsDataSerializer(required=False, help_text="大屏趋势图数据")
    recent_events = ScreenRecentEventSerializer(many=True, required=False, help_text="大屏最近节点事件列表")
    recent_audit = ScreenRecentAuditSerializer(many=True, required=False, help_text="大屏最近审计日志列表")
    audit_heatmap = ScreenAuditHeatmapDataSerializer(required=False, help_text="大屏审计热力图数据")
    cluster_distribution = ScreenDistributionItemSerializer(many=True, required=False, help_text="大屏集群分布数据")
    arch_distribution = ScreenDistributionItemSerializer(many=True, required=False, help_text="大屏架构分布数据")
    plugin_panels = ScreenPluginPanelsDataSerializer(required=False, help_text="大屏插件面板配置")
    plugin_stats = ScreenPluginStatsDataSerializer(required=False, help_text="大屏插件统计项配置")


class ScreenConfigDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏布局与模块定义配置序列化器。"""

    layout = ScreenLayoutDataSerializer(required=False, help_text="大屏当前布局配置")
    definitions = structured_dict_field(
        structured_dict_field(
            serializers.CharField(help_text="大屏模块定义名称"),
            {"type": "string"},
            example_key="moduleKey",
        ),
        {
            "type": "object",
            "properties": {"moduleKey": {"type": "string"}},
            "additionalProperties": {"type": "string"},
        },
        example_key="sectionKey",
        required=False,
        help_text="大屏模块定义映射",
    )


class ScreenHookPanelDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏 Hook 面板配置序列化器。"""

    hidden = serializers.ListField(
        child=serializers.CharField(help_text="大屏 Hook 隐藏面板键"),
        required=False,
        help_text="大屏 Hook 隐藏面板键列表",
    )
    replaced = structured_dict_field(
        ScreenPluginPanelSerializer(),
        {"$ref": "#/components/schemas/ScreenPluginPanel"},
        example_key="panelKey",
        required=False,
        help_text="大屏 Hook 替换面板配置",
    )
    added = ScreenPluginPanelSerializer(many=True, required=False, help_text="大屏 Hook 新增面板列表")


class ScreenHookStatDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏 Hook 统计项配置序列化器。"""

    hidden = serializers.ListField(
        child=serializers.CharField(help_text="大屏 Hook 隐藏统计项键"),
        required=False,
        help_text="大屏 Hook 隐藏统计项键列表",
    )
    added = ScreenPluginStatSerializer(many=True, required=False, help_text="大屏 Hook 新增统计项列表")


class ScreenHooksDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """大屏 Hook 完整响应载荷序列化器。"""

    panels = ScreenHookPanelDataSerializer(required=False, help_text="大屏 Hook 面板配置")
    stats = ScreenHookStatDataSerializer(required=False, help_text="大屏 Hook 统计项配置")


ScreenDataResponseSerializer = response_serializer(
    "ScreenDataResponseSerializer",
    ScreenDataSerializer,
    data_help_text="大屏聚合展示数据",
    module=__name__,
)
ScreenConfigResponseSerializer = response_serializer(
    "ScreenConfigResponseSerializer",
    ScreenConfigDataSerializer,
    data_help_text="大屏布局与展示配置数据",
    module=__name__,
)
ScreenSaveResponseSerializer = response_serializer(
    "ScreenSaveResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="大屏配置保存返回信息"),
    module=__name__,
)
ScreenHooksResponseSerializer = response_serializer(
    "ScreenHooksResponseSerializer",
    ScreenHooksDataSerializer,
    data_help_text="插件注入的大屏 Hook 配置数据",
    module=__name__,
)
