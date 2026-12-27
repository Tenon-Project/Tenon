from rest_framework import serializers
from drf_spectacular.utils import extend_schema_field
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer
from src.util.drf_serializers import RejectUnknownFieldsMixin


class GroupListQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """集群列表查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="集群列表页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页集群数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="集群搜索关键词")


class GroupRuleWeekSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """集群值班规则星期项序列化器。"""
    title = serializers.CharField(required=False, allow_blank=True, help_text="值班规则星期显示名称")
    value = serializers.CharField(required=False, allow_blank=True, help_text="值班规则星期值")


class GroupRuleUserSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """集群值班规则用户项序列化器。"""
    id = serializers.IntegerField(required=False, help_text="值班规则用户 ID")
    userName = serializers.CharField(required=False, allow_blank=True, help_text="值班规则用户名")


@extend_schema_field(
    {
        "oneOf": [
            {"type": "string"},
            {
                "type": "object",
                "properties": {"uuid": {"type": "string"}},
                "required": ["uuid"],
                "additionalProperties": False,
            },
        ]
    }
)
class GroupNodeInputField(serializers.Field):
    """接受 UUID 字符串或 ``{"uuid": ...}`` 对象的节点输入字段。"""

    def to_internal_value(self, data):
        """校验并归一化节点 UUID 输入。

        Args:
            data: UUID 字符串或仅含 ``uuid`` 键的字典。

        Returns:
            标准化后的 UUID 字符串。

        Raises:
            serializers.ValidationError: 包含未知字段、缺失或 UUID 格式不合法时抛出。
        """
        if isinstance(data, dict):
            unknown_fields = sorted(set(data.keys()) - {"uuid"})
            if unknown_fields:
                raise serializers.ValidationError({field: "未知字段" for field in unknown_fields})
            node_uuid = data.get("uuid")
            if not node_uuid:
                raise serializers.ValidationError("节点UUID不能为空")
        else:
            node_uuid = data
        if data in (None, ""):
            raise serializers.ValidationError("节点UUID不能为空")
        try:
            from uuid import UUID
            return str(UUID(str(node_uuid)))
        except (TypeError, ValueError, AttributeError) as exc:
            raise serializers.ValidationError("节点UUID格式不合法") from exc

    def to_representation(self, value):
        """原样返回节点 UUID 表示值。

        Args:
            value: 待序列化的节点值。

        Returns:
            原始表示值。
        """
        return value


class GroupRuleSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """集群值班规则输入序列化器。"""
    week = serializers.ListField(
        child=serializers.ChoiceField(
            choices=("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"),
            help_text="集群值班规则星期值",
        ),
        required=False,
        allow_empty=True,
        default=list,
        help_text="集群值班规则星期列表",
    )
    start_time = serializers.TimeField(required=True, help_text="集群值班规则开始时间")
    end_time = serializers.TimeField(required=True, help_text="集群值班规则结束时间")
    users = serializers.ListField(
        child=serializers.IntegerField(min_value=1, help_text="集群值班规则用户 ID"),
        required=False,
        allow_empty=True,
        default=list,
        help_text="集群值班规则用户 ID 列表",
    )


class GroupCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建集群请求序列化器。"""
    group_name = serializers.CharField(required=True, allow_blank=False, help_text="待创建集群名称")
    group_desc = serializers.CharField(
        required=False,
        allow_blank=True,
        allow_null=True,
        default="",
        help_text="待创建集群描述",
    )
    group_leader = serializers.IntegerField(required=True, help_text="待创建集群负责人用户 ID")
    group_nodes = serializers.ListField(
        child=GroupNodeInputField(),
        required=False,
        allow_empty=True,
        default=list,
        help_text="待创建集群节点列表",
    )
    rules = serializers.ListField(
        child=GroupRuleSerializer(),
        required=False,
        allow_empty=True,
        default=list,
        help_text="待创建集群值班规则列表",
    )

    def validate_group_nodes(self, value):
        """校验节点 UUID 列表不包含重复项。

        Args:
            value: 已归一化的节点 UUID 列表。

        Returns:
            通过校验的节点 UUID 列表。

        Raises:
            serializers.ValidationError: 存在重复节点 UUID 时抛出。
        """
        if len(value) != len(set(value)):
            raise serializers.ValidationError("节点列表不能包含重复 UUID")
        return value

class GroupUpdateSerializer(GroupCreateSerializer):
    """更新集群请求序列化器。"""
    group_id = serializers.IntegerField(required=False, help_text="待更新集群 ID")
    group_nodes = serializers.ListField(
        child=GroupNodeInputField(),
        required=False,
        allow_empty=True,
        default=list,
        help_text="待更新集群节点列表",
    )


class GroupDeleteSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """删除集群请求序列化器。"""
    group_id = serializers.IntegerField(required=False, help_text="待删除集群 ID")
    code = serializers.CharField(required=False, allow_blank=False, help_text="删除集群 OTP 验证码")


class GroupListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群列表项响应序列化器。"""
    group_id = serializers.IntegerField(help_text="集群 ID")
    group_name = serializers.CharField(allow_blank=True, allow_null=True, help_text="集群名称")
    group_leader = serializers.CharField(allow_blank=True, allow_null=True, help_text="集群负责人名称")
    group_desc = serializers.CharField(allow_blank=True, allow_null=True, help_text="集群描述")


class GroupListDataSerializer(PaginationDataSerializer):
    """集群分页列表响应数据序列化器。"""
    list = GroupListItemSerializer(many=True, help_text="集群列表内容")


class GroupLeaderDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群负责人信息响应序列化器。"""
    id = serializers.IntegerField(help_text="集群负责人用户 ID")
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="集群负责人用户名")


class GroupNodeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群成员节点摘要响应序列化器。"""
    uuid = serializers.CharField(help_text="集群节点 UUID")
    name = serializers.CharField(allow_blank=True, allow_null=True, help_text="集群节点名称")
    online = serializers.BooleanField(help_text="节点当前是否在线")


class GroupWeekDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """值班星期响应序列化器。"""
    title = serializers.CharField(help_text="值班星期显示名称")
    value = serializers.CharField(help_text="值班星期值")


class GroupRuleUserDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """值班用户响应序列化器。"""
    id = serializers.IntegerField(help_text="值班用户 ID")
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="值班用户名")


class GroupRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群值班规则响应序列化器。"""
    week = GroupWeekDataSerializer(many=True, help_text="集群值班星期列表")
    start_time = serializers.CharField(help_text="集群值班开始时间")
    end_time = serializers.CharField(help_text="集群值班结束时间")
    users = GroupRuleUserDataSerializer(many=True, help_text="集群值班用户列表")


class GroupDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群详情响应数据序列化器。"""
    group_id = serializers.IntegerField(help_text="集群 ID")
    group_name = serializers.CharField(allow_blank=True, allow_null=True, help_text="集群名称")
    group_leader = GroupLeaderDataSerializer(help_text="集群负责人")
    group_desc = serializers.CharField(allow_blank=True, allow_null=True, help_text="集群描述")
    node_list = GroupNodeDataSerializer(many=True, help_text="集群节点列表")
    rules = GroupRuleDataSerializer(many=True, help_text="集群值班规则列表")


class ClusterWorkspaceOverviewSummarySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群工作区总览汇总响应序列化器。"""
    group_count = serializers.IntegerField(help_text="可见集群总数")
    healthy_group_count = serializers.IntegerField(help_text="健康集群数量")
    warning_group_count = serializers.IntegerField(help_text="告警集群数量")
    critical_group_count = serializers.IntegerField(help_text="严重异常集群数量")
    node_count = serializers.IntegerField(help_text="成员节点总数")
    online_node_count = serializers.IntegerField(help_text="在线成员节点数")
    gpu_total = serializers.IntegerField(help_text="已上报加速器数量")
    gpu_busy = serializers.IntegerField(help_text="使用中的加速器数量")
    active_task_count = serializers.IntegerField(help_text="进行中的集群执行数量")


class ClusterWorkspaceOverviewClusterSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群工作区单个集群状态响应序列化器。"""
    group_id = serializers.IntegerField(help_text="集群 ID")
    group_name = serializers.CharField(help_text="集群名称")
    group_desc = serializers.CharField(allow_blank=True, help_text="集群描述")
    group_leader = serializers.CharField(allow_blank=True, help_text="集群负责人")
    health = serializers.ChoiceField(choices=("healthy", "warning", "critical"), help_text="集群健康状态")
    member_count = serializers.IntegerField(help_text="成员节点数量")
    online_count = serializers.IntegerField(help_text="在线节点数量")
    cpu_usage = serializers.FloatField(help_text="平均 CPU 使用率")
    memory_usage = serializers.FloatField(help_text="平均内存使用率")
    disk_usage = serializers.FloatField(help_text="平均磁盘使用率")
    gpu_total = serializers.IntegerField(help_text="加速器总数")
    gpu_busy = serializers.IntegerField(help_text="使用中加速器数")
    warning_count = serializers.IntegerField(help_text="未恢复告警数量")
    maintenance_count = serializers.IntegerField(help_text="维护流程节点数量")
    active_task_count = serializers.IntegerField(help_text="进行中的集群执行数量")
    last_telemetry_at = serializers.CharField(allow_blank=True, help_text="最近遥测时间")


class ClusterWorkspaceAttentionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群工作区待关注项响应序列化器。"""
    kind = serializers.ChoiceField(choices=("offline", "alarm", "maintenance", "task"), help_text="关注项类型")
    level = serializers.ChoiceField(choices=("critical", "warning", "info"), help_text="关注等级")
    group_id = serializers.IntegerField(help_text="所属集群 ID")
    group_name = serializers.CharField(help_text="所属集群名称")
    count = serializers.IntegerField(help_text="关注项数量")
    message = serializers.CharField(help_text="关注项摘要")


class ClusterWorkspaceOverviewDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群工作区总览响应数据序列化器。"""
    summary = ClusterWorkspaceOverviewSummarySerializer(help_text="集群工作区汇总")
    clusters = ClusterWorkspaceOverviewClusterSerializer(many=True, help_text="集群资源与健康对比")
    attention = ClusterWorkspaceAttentionSerializer(many=True, help_text="需要优先处理的事项")


GroupListResponseSerializer = response_serializer(
    "GroupListResponseSerializer",
    GroupListDataSerializer,
    data_help_text="集群分页列表数据",
    module=__name__,
)
GroupDetailResponseSerializer = response_serializer(
    "GroupDetailResponseSerializer",
    GroupDetailDataSerializer,
    data_help_text="集群详情、节点与值班规则数据",
    module=__name__,
)
ClusterWorkspaceOverviewResponseSerializer = response_serializer(
    "ClusterWorkspaceOverviewResponseSerializer",
    ClusterWorkspaceOverviewDataSerializer,
    data_help_text="当前用户可见集群的资源、健康与关注项总览",
    module=__name__,
)
GroupMessageResponseSerializer = response_serializer(
    "GroupMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="集群操作返回信息"),
    module=__name__,
)


class GroupTagItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点组标签项响应序列化器。"""
    id = serializers.IntegerField(help_text="标签 ID")
    tag_name = serializers.CharField(allow_blank=True, allow_null=True, help_text="标签名")
    key = serializers.CharField(help_text="标签键")
    value = serializers.CharField(help_text="标签值")
    scope = serializers.CharField(help_text="作用域")


class GroupTagListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点组标签列表响应数据序列化器。"""
    tags = GroupTagItemSerializer(many=True, help_text="节点组标签列表")


GroupTagListResponseSerializer = response_serializer(
    "GroupTagListResponseSerializer",
    GroupTagListDataSerializer,
    data_help_text="节点组标签数据",
    module=__name__,
)


class GroupRuleConditionSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """动态规则叶子条件输入序列化器。"""
    key = serializers.CharField(help_text="条件键（标签键或属性键）")
    op = serializers.CharField(help_text="操作符（=, !=, in, not_in, contains, starts_with, ends_with）")
    value = serializers.JSONField(help_text="条件值")


class GroupRuleExpressionSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """动态规则组合表达式输入序列化器。"""
    all = GroupRuleConditionSerializer(many=True, required=False, help_text="所有条件均满足")
    any = GroupRuleConditionSerializer(many=True, required=False, help_text="任一条件满足")
    not_expression = GroupRuleConditionSerializer(required=False, help_text="取反条件", source="not")


class GroupRuleRequestSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点组动态规则创建或更新请求序列化器。"""
    kind = serializers.ChoiceField(choices=["static", "dynamic"], help_text="规则类型")
    expression = serializers.JSONField(required=False, default=dict, help_text="规则表达式")


class GroupRulePreviewRequestSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点组动态规则预览请求序列化器。"""
    expression = serializers.JSONField(required=True, help_text="待预览的动态规则表达式")


class GroupRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点组动态规则响应数据序列化器。"""
    id = serializers.IntegerField(help_text="规则 ID")
    group_id = serializers.IntegerField(help_text="所属组 ID")
    kind = serializers.CharField(help_text="规则类型")
    expression = serializers.JSONField(help_text="规则表达式")
    last_resolved_at = serializers.DateTimeField(allow_null=True, help_text="上次解析时间")
    last_resolved_count = serializers.IntegerField(help_text="上次解析节点数")


GroupRuleResponseSerializer = response_serializer(
    "GroupRuleResponseSerializer",
    GroupRuleDataSerializer,
    data_help_text="节点组动态规则数据",
    module=__name__,
)


class ResolvedNodeItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """动态规则解析节点项响应序列化器。"""
    uuid = serializers.CharField(help_text="节点 UUID")
    name = serializers.CharField(allow_blank=True, allow_null=True, help_text="节点名称")
    resolved_at = serializers.DateTimeField(help_text="解析时间")
    source = serializers.CharField(help_text="来源（rule/manual）")


class ResolvedNodesDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点组已解析节点列表响应数据序列化器。"""
    nodes = ResolvedNodeItemSerializer(many=True, help_text="已解析节点列表")
    total = serializers.IntegerField(help_text="节点总数")
    last_resolved_at = serializers.DateTimeField(allow_null=True, help_text="上次解析时间")
    kind = serializers.CharField(help_text="规则类型")


GroupResolvedNodesResponseSerializer = response_serializer(
    "GroupResolvedNodesResponseSerializer",
    ResolvedNodesDataSerializer,
    data_help_text="节点组已解析节点数据",
    module=__name__,
)
