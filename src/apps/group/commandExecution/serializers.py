from rest_framework import serializers
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


class ExecuteListQuerySerializer(serializers.Serializer):
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="集群命令记录页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页集群命令记录数量")


class ExecuteCreateSerializer(serializers.Serializer):
    node_group = serializers.IntegerField(required=False, help_text="执行命令的集群 ID")
    base_path = serializers.CharField(
        required=False,
        allow_blank=True,
        allow_null=True,
        default="",
        help_text="集群命令执行目录",
    )
    shell = serializers.CharField(required=False, allow_blank=True, help_text="集群命令内容")
    strategy = serializers.DictField(
        required=False,
        default=dict,
        help_text="执行策略（batch_size, canary_count, timeout_per_node, max_retries, circuit_breaker, stop_on_failure）",
    )


class ExecuteCreateDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    task_uuid = serializers.CharField(help_text="新建集群命令任务 UUID")
    uuid = serializers.CharField(help_text="新建集群命令任务 UUID 别名")


class ExecuteDeleteQuerySerializer(serializers.Serializer):
    code = serializers.CharField(required=False, allow_blank=True, help_text="删除命令记录 OTP 验证码")


class ExecuteAbortSerializer(serializers.Serializer):
    reason = serializers.CharField(
        required=False,
        allow_blank=True,
        default="用户中止",
        help_text="中止原因",
    )


class ExecuteListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="集群命令记录 UUID")
    user = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="命令执行用户")
    group = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="命令执行集群名称")
    shell = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="命令内容")
    timestamp = serializers.DateTimeField(required=False, allow_null=True, help_text="命令执行时间")


class ExecuteListDataSerializer(PaginationDataSerializer):
    list = ExecuteListItemSerializer(many=True, help_text="集群命令记录列表")


class ExecuteInfoDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    group = serializers.IntegerField(required=False, allow_null=True, help_text="集群命令所属集群 ID")
    shell = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群命令内容")
    basePath = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群命令执行目录")
    phase = serializers.CharField(required=False, allow_blank=True, help_text="执行阶段")
    total_nodes = serializers.IntegerField(required=False, help_text="总节点数")
    succeeded = serializers.IntegerField(required=False, help_text="成功数")
    failed = serializers.IntegerField(required=False, help_text="失败数")
    skipped = serializers.IntegerField(required=False, help_text="跳过数")
    started_at = serializers.DateTimeField(required=False, allow_null=True, help_text="开始执行时间")
    completed_at = serializers.DateTimeField(required=False, allow_null=True, help_text="完成时间")
    abort_reason = serializers.CharField(required=False, allow_blank=True, help_text="中止原因")
    strategy = serializers.DictField(required=False, help_text="执行策略")


class ExecuteNodeResultItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    nodeName = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="命令执行节点名称")
    success = serializers.BooleanField(required=False, help_text="节点命令是否执行成功")
    resultUuid = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点命令结果 UUID")


class ExecuteResultDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    tooBig = serializers.BooleanField(required=False, help_text="命令输出是否过大")
    lines = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="命令输出内容")


ExecuteListResponseSerializer = response_serializer(
    "ExecuteListResponseSerializer",
    ExecuteListDataSerializer,
    data_help_text="集群命令执行任务分页列表数据",
    module=__name__,
)
ExecuteCreateResponseSerializer = response_serializer(
    "ExecuteCreateResponseSerializer",
    ExecuteCreateDataSerializer,
    data_help_text="新建集群命令任务定位信息",
    module=__name__,
)
ExecuteInfoResponseSerializer = response_serializer(
    "ExecuteInfoResponseSerializer",
    ExecuteInfoDataSerializer,
    data_help_text="集群命令任务基础信息数据",
    module=__name__,
)
ExecuteNodeResultsResponseSerializer = response_serializer(
    "ExecuteNodeResultsResponseSerializer",
    ExecuteNodeResultItemSerializer,
    list_data=True,
    data_help_text="集群命令各节点执行结果列表数据",
    module=__name__,
)
ExecuteResultResponseSerializer = response_serializer(
    "ExecuteResultResponseSerializer",
    ExecuteResultDataSerializer,
    data_help_text="集群命令单节点输出内容数据",
    module=__name__,
)
ExecuteMessageResponseSerializer = response_serializer(
    "ExecuteMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="集群命令操作返回信息"),
    module=__name__,
)


class ExecuteProgressDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    phase = serializers.CharField(required=False, allow_blank=True, help_text="执行阶段")
    total_nodes = serializers.IntegerField(required=False, help_text="总节点数")
    succeeded = serializers.IntegerField(required=False, help_text="成功数")
    failed = serializers.IntegerField(required=False, help_text="失败数")
    skipped = serializers.IntegerField(required=False, help_text="跳过数")
    started_at = serializers.DateTimeField(required=False, allow_null=True, help_text="开始执行时间")
    completed_at = serializers.DateTimeField(required=False, allow_null=True, help_text="完成时间")
    abort_reason = serializers.CharField(required=False, allow_blank=True, help_text="中止原因")
    strategy = serializers.DictField(required=False, help_text="执行策略")


ExecuteProgressResponseSerializer = response_serializer(
    "ExecuteProgressResponseSerializer",
    ExecuteProgressDataSerializer,
    data_help_text="集群命令执行进度数据",
    module=__name__,
)


class ActionParamSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    name = serializers.CharField(help_text="参数名")
    type = serializers.CharField(help_text="参数类型")
    required = serializers.BooleanField(help_text="是否必填")
    default = serializers.JSONField(required=False, allow_null=True, help_text="默认值")
    description = serializers.CharField(required=False, allow_blank=True, help_text="参数描述")
    choices = serializers.ListField(child=serializers.CharField(), required=False, help_text="可选值")
    shell_safe = serializers.BooleanField(required=False, help_text="是否需要 shell 安全转义")


class ClusterActionItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    action_id = serializers.CharField(help_text="动作 ID")
    label = serializers.CharField(help_text="动作标签")
    description = serializers.CharField(required=False, allow_blank=True, help_text="动作描述")
    params = ActionParamSerializer(many=True, required=False, help_text="参数定义")
    icon = serializers.CharField(required=False, allow_blank=True, help_text="图标")
    risk_level = serializers.CharField(help_text="风险等级")
    required_permission = serializers.CharField(required=False, allow_blank=True, help_text="所需权限")
    provider_id = serializers.CharField(help_text="提供者 ID")


ClusterActionsListResponseSerializer = response_serializer(
    "ClusterActionsListResponseSerializer",
    ClusterActionItemSerializer,
    list_data=True,
    data_help_text="集群动作列表",
    module=__name__,
)


class ClusterActionExecuteSerializer(serializers.Serializer):
    group_id = serializers.IntegerField(required=True, help_text="目标集群 ID")
    node_uuids = serializers.ListField(
        child=serializers.UUIDField(),
        required=True,
        help_text="目标节点 UUID 列表",
    )
    params = serializers.DictField(
        required=False,
        default=dict,
        help_text="动作参数",
    )
    idempotency_key = serializers.CharField(
        required=False,
        allow_blank=False,
        max_length=128,
        help_text="动作提交幂等键",
    )

    def to_internal_value(self, data):
        if isinstance(data, dict):
            unknown_fields = set(data) - set(self.fields)
            if unknown_fields:
                raise serializers.ValidationError({
                    "non_field_errors": [
                        "包含未知字段: " + ", ".join(sorted(unknown_fields))
                    ]
                })
        return super().to_internal_value(data)


class ClusterActionExecuteDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    task_uuid = serializers.CharField(help_text="持久执行记录 UUID")
    action_id = serializers.CharField(help_text="动作 ID")
    status = serializers.CharField(help_text="动作排队状态")
    idempotency_key = serializers.CharField(help_text="动作提交幂等键")


ClusterActionExecuteResponseSerializer = response_serializer(
    "ClusterActionExecuteResponseSerializer",
    ClusterActionExecuteDataSerializer,
    data_help_text="可追踪的集群动作执行记录",
    module=__name__,
)
