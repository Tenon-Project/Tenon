"""集群联邦序列化器"""
from rest_framework import serializers
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer
from src.util.drf_serializers import RejectUnknownFieldsMixin


class FederationMemberInputSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """联邦成员输入"""
    group_id = serializers.IntegerField(help_text="节点组 ID")
    role = serializers.ChoiceField(
        choices=["canary", "staging", "production"],
        default="production",
        help_text="成员角色",
    )
    order = serializers.IntegerField(default=0, min_value=0, help_text="执行顺序")


class FederationCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """联邦创建/更新请求"""
    name = serializers.CharField(max_length=128, help_text="联邦名称")
    description = serializers.CharField(required=False, allow_blank=True, default="", help_text="联邦描述")
    abort_policy = serializers.ChoiceField(
        choices=["on_failure", "continue"],
        default="on_failure",
        help_text="中止策略",
    )
    members = serializers.ListField(
        child=FederationMemberInputSerializer(),
        required=True,
        allow_empty=False,
        help_text="联邦成员列表",
    )


class FederationMemberDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """联邦成员响应"""
    group_id = serializers.IntegerField(help_text="节点组 ID")
    group_name = serializers.CharField(help_text="节点组名称")
    role = serializers.CharField(help_text="成员角色")
    order = serializers.IntegerField(help_text="执行顺序")


class FederationDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """联邦详情响应"""
    uuid = serializers.CharField(help_text="联邦 UUID")
    name = serializers.CharField(help_text="联邦名称")
    description = serializers.CharField(help_text="联邦描述")
    creator_id = serializers.IntegerField(help_text="创建者 ID")
    creator_name = serializers.CharField(help_text="创建者用户名")
    abort_policy = serializers.CharField(help_text="中止策略")
    created_at = serializers.DateTimeField(help_text="创建时间")
    members = FederationMemberDataSerializer(many=True, help_text="联邦成员列表")


class FederationListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """联邦列表响应"""
    federations = FederationDataSerializer(many=True, help_text="联邦列表")
    total = serializers.IntegerField(help_text="总数")


FederationListResponseSerializer = response_serializer(
    "FederationListResponseSerializer",
    FederationListDataSerializer,
    data_help_text="联邦列表数据",
    module=__name__,
)

FederationDetailResponseSerializer = response_serializer(
    "FederationDetailResponseSerializer",
    FederationDataSerializer,
    data_help_text="联邦详情数据",
    module=__name__,
)

FederationMessageResponseSerializer = response_serializer(
    "FederationMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="联邦操作返回信息"),
    module=__name__,
)


class FederationExecuteRequestSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """联邦执行请求"""
    shell = serializers.CharField(max_length=8192, help_text="Shell 命令")
    base_path = serializers.CharField(required=False, allow_blank=True, default="", help_text="执行目录")
    strategy = serializers.JSONField(required=False, default=dict, help_text="执行策略")
    abort_on_failure = serializers.BooleanField(default=True, help_text="成员失败时是否中止")
    idempotency_key = serializers.UUIDField(help_text="联邦执行幂等键")


class FederationMemberResultSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """联邦成员执行结果"""
    group_id = serializers.IntegerField(help_text="节点组 ID")
    group_name = serializers.CharField(help_text="节点组名称")
    role = serializers.CharField(help_text="成员角色")
    order = serializers.IntegerField(help_text="执行顺序")
    task_uuid = serializers.CharField(help_text="任务 UUID")
    phase = serializers.CharField(help_text="执行阶段")
    total_nodes = serializers.IntegerField(help_text="总节点数")
    succeeded = serializers.IntegerField(help_text="成功数")
    failed = serializers.IntegerField(help_text="失败数")
    skipped = serializers.IntegerField(help_text="跳过数")
    abort_reason = serializers.CharField(help_text="中止原因")
    duration_ms = serializers.IntegerField(help_text="执行耗时(ms)")


class FederationExecuteDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """联邦执行结果"""
    task_id = serializers.CharField(required=False, allow_blank=True, help_text="异步执行任务 ID")
    status = serializers.CharField(required=False, allow_blank=True, help_text="异步任务状态")
    federation_uuid = serializers.CharField(help_text="联邦 UUID")
    phase = serializers.CharField(help_text="整体执行阶段")
    total_groups = serializers.IntegerField(help_text="总成员组数")
    completed_groups = serializers.IntegerField(help_text="已完成成员组数")
    aborted_group = serializers.CharField(help_text="中止的成员组")
    abort_reason = serializers.CharField(help_text="中止原因")
    duration_ms = serializers.IntegerField(help_text="总执行耗时(ms)")
    members = FederationMemberResultSerializer(many=True, help_text="成员执行结果列表")


FederationExecuteResponseSerializer = response_serializer(
    "FederationExecuteResponseSerializer",
    FederationExecuteDataSerializer,
    data_help_text="联邦执行结果数据",
    module=__name__,
)
