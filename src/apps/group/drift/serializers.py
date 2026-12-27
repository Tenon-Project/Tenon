"""配置漂移检测 DRF 序列化器。"""
from rest_framework import serializers

from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


class ProfileCreateSerializer(serializers.Serializer):
    """创建漂移检测配置的请求序列化器。"""

    name = serializers.CharField(max_length=200, help_text="配置名称")
    group_id = serializers.IntegerField(required=False, help_text="目标集群 ID")
    group = serializers.IntegerField(required=False, help_text="兼容旧前端字段：目标集群 ID")
    enabled = serializers.BooleanField(required=False, default=True, help_text="是否启用")
    interval_minutes = serializers.IntegerField(required=False, default=60, min_value=1, help_text="检测间隔(分钟)")
    interval = serializers.IntegerField(required=False, min_value=1, help_text="兼容旧前端字段：检测间隔(秒)")
    probes = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        default=list,
        help_text="兼容旧前端字段：探针类型列表",
    )

    def validate(self, attrs):
        """校验创建漂移配置请求字段并兼容旧版参数。

        Args:
            attrs: 字段级校验后的请求数据字典

        Returns:
            归一化后的配置创建参数字典

        Raises:
            serializers.ValidationError: 包含未知字段或缺少目标集群时抛出
        """
        unknown = set(self.initial_data) - {"name", "group_id", "group", "enabled", "interval_minutes", "interval", "probes"}
        if unknown:
            raise serializers.ValidationError(f"漂移配置请求包含未知字段: {sorted(unknown)}")
        attrs["group_id"] = attrs.get("group_id") or attrs.get("group")
        if attrs.get("interval") and "interval_minutes" not in self.initial_data:
            attrs["interval_minutes"] = max(1, int(attrs["interval"]) // 60)
        if not attrs.get("group_id"):
            raise serializers.ValidationError("目标集群不能为空")
        return attrs


class ProfileUpdateSerializer(serializers.Serializer):
    """更新漂移检测配置的请求序列化器。"""

    name = serializers.CharField(required=False, max_length=200, help_text="配置名称")
    enabled = serializers.BooleanField(required=False, help_text="是否启用")
    interval_minutes = serializers.IntegerField(required=False, min_value=1, help_text="检测间隔(分钟)")


class ProbeCreateSerializer(serializers.Serializer):
    """创建漂移探针的请求序列化器。"""

    name = serializers.CharField(max_length=200, help_text="探针名称")
    probe_type = serializers.ChoiceField(choices=[
        "service_status", "file_hash", "package_version", "kernel_param", "custom_command"
    ], help_text="探针类型")
    config = serializers.DictField(help_text="探针配置")
    severity = serializers.ChoiceField(
        required=False, default="warning",
        choices=["info", "warning", "critical"],
        help_text="严重程度",
    )
    comparator = serializers.ChoiceField(
        required=False, default="strict",
        choices=["strict", "normalize", "version"],
        help_text="比较器",
    )


class ProbeUpdateSerializer(serializers.Serializer):
    """更新漂移探针的请求序列化器。"""

    name = serializers.CharField(required=False, max_length=200, help_text="探针名称")
    config = serializers.DictField(required=False, help_text="探针配置")
    severity = serializers.ChoiceField(
        required=False, choices=["info", "warning", "critical"],
        help_text="严重程度",
    )
    comparator = serializers.ChoiceField(
        required=False, choices=["strict", "normalize", "version"],
        help_text="比较器",
    )


class RunTriggerSerializer(serializers.Serializer):
    """手动触发漂移检测运行的请求序列化器。"""

    profile_uuid = serializers.UUIDField(help_text="漂移检测配置 UUID")


class BaselineRequestSerializer(serializers.Serializer):
    """发起基线采集请求的序列化器。"""

    probe_uuid = serializers.UUIDField(help_text="探针 UUID")
    node_uuid = serializers.UUIDField(help_text="参考节点 UUID")


class ProfileListQuerySerializer(serializers.Serializer):
    """漂移检测配置列表查询参数序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页数量")
    group_id = serializers.IntegerField(required=False, help_text="目标集群 ID")


class RunListQuerySerializer(serializers.Serializer):
    """漂移检测运行列表查询参数序列化器。"""

    profile_uuid = serializers.UUIDField(required=False, help_text="配置 UUID（可选筛选）")
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页数量")


class FindingListQuerySerializer(serializers.Serializer):
    """漂移发现列表查询参数序列化器。"""

    run_uuid = serializers.UUIDField(help_text="运行 UUID")
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页数量")
    severity = serializers.ChoiceField(
        required=False, choices=["info", "warning", "critical"],
        help_text="严重程度筛选",
    )


class ProbeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """漂移探针响应数据序列化器。"""

    uuid = serializers.CharField(help_text="探针 UUID")
    name = serializers.CharField(help_text="探针名称")
    probe_type = serializers.CharField(help_text="探针类型")
    config = serializers.DictField(help_text="探针配置")
    severity = serializers.CharField(help_text="严重程度")
    comparator = serializers.CharField(help_text="比较器")
    has_baseline = serializers.BooleanField(required=False, help_text="是否已设置基线")


class ProfileDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """漂移检测配置响应数据序列化器。"""

    uuid = serializers.CharField(help_text="配置 UUID")
    name = serializers.CharField(help_text="配置名称")
    group = serializers.DictField(help_text="集群信息")
    enabled = serializers.BooleanField(help_text="是否启用")
    interval_minutes = serializers.IntegerField(help_text="检测间隔(分钟)")
    created_at = serializers.DateTimeField(help_text="创建时间")
    created_by = serializers.DictField(required=False, allow_null=True, help_text="创建者摘要")
    probe_count = serializers.IntegerField(required=False, help_text="探针数量")
    probes = ProbeDataSerializer(many=True, required=False, help_text="探针列表")


class ProfileListDataSerializer(PaginationDataSerializer):
    """漂移检测配置分页列表数据序列化器。"""

    list = ProfileDataSerializer(many=True, help_text="配置列表")


class ProbeListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """漂移探针列表响应数据序列化器。"""

    profile_uuid = serializers.CharField(help_text="配置 UUID")
    list = ProbeDataSerializer(many=True, help_text="探针列表")


class RunDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """漂移检测运行摘要响应数据序列化器。"""

    uuid = serializers.CharField(help_text="运行 UUID")
    profile = serializers.DictField(help_text="所属配置")
    status = serializers.CharField(help_text="状态")
    started_at = serializers.DateTimeField(help_text="开始时间")
    completed_at = serializers.DateTimeField(required=False, allow_null=True, help_text="完成时间")
    total_nodes = serializers.IntegerField(help_text="总节点数")
    total_findings = serializers.IntegerField(help_text="总发现数")
    drifted_nodes = serializers.IntegerField(help_text="漂移节点数")
    triggered_by = serializers.DictField(required=False, help_text="发起者")


class RunListDataSerializer(PaginationDataSerializer):
    """漂移检测运行分页列表数据序列化器。"""

    list = RunDataSerializer(many=True, help_text="运行列表")


class FindingDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """漂移发现响应数据序列化器。"""

    uuid = serializers.CharField(help_text="发现 UUID")
    node = serializers.DictField(help_text="节点信息")
    probe = serializers.DictField(help_text="探针信息")
    baseline_value = serializers.CharField(help_text="基线值")
    actual_value = serializers.CharField(help_text="实际值")
    severity = serializers.CharField(help_text="严重程度")
    detected_at = serializers.DateTimeField(help_text="检测时间")


class FindingListDataSerializer(PaginationDataSerializer):
    """漂移发现分页列表数据序列化器。"""

    list = FindingDataSerializer(many=True, help_text="发现列表")


class RunDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """漂移检测运行详情响应数据序列化器。"""

    uuid = serializers.CharField(help_text="运行 UUID")
    profile = serializers.DictField(help_text="所属配置")
    status = serializers.CharField(help_text="状态")
    started_at = serializers.DateTimeField(help_text="开始时间")
    completed_at = serializers.DateTimeField(required=False, allow_null=True, help_text="完成时间")
    total_nodes = serializers.IntegerField(help_text="总节点数")
    total_findings = serializers.IntegerField(help_text="总发现数")
    drifted_nodes = serializers.IntegerField(help_text="漂移节点数")
    triggered_by = serializers.DictField(required=False, help_text="发起者")
    node_statuses = RunDataSerializer(many=True, required=False, help_text="节点状态列表")
    findings = FindingDataSerializer(many=True, required=False, help_text="发现列表")


DriftMessageResponseSerializer = response_serializer(
    "DriftMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="操作返回信息"),
    module=__name__,
)

DriftProfileResponseSerializer = response_serializer(
    "DriftProfileResponseSerializer",
    ProfileDataSerializer,
    data_help_text="漂移检测配置详情",
    module=__name__,
)

DriftProfileListResponseSerializer = response_serializer(
    "DriftProfileListResponseSerializer",
    ProfileListDataSerializer,
    data_help_text="漂移检测配置列表",
    module=__name__,
)

DriftProbeListResponseSerializer = response_serializer(
    "DriftProbeListResponseSerializer",
    ProbeListDataSerializer,
    data_help_text="漂移探针列表",
    module=__name__,
)

DriftRunResponseSerializer = response_serializer(
    "DriftRunResponseSerializer",
    RunDataSerializer,
    data_help_text="漂移检测运行信息",
    module=__name__,
)

DriftRunListResponseSerializer = response_serializer(
    "DriftRunListResponseSerializer",
    RunListDataSerializer,
    data_help_text="漂移检测运行列表",
    module=__name__,
)

DriftRunDetailResponseSerializer = response_serializer(
    "DriftRunDetailResponseSerializer",
    RunDetailDataSerializer,
    data_help_text="漂移检测运行详情",
    module=__name__,
)

DriftFindingListResponseSerializer = response_serializer(
    "DriftFindingListResponseSerializer",
    FindingListDataSerializer,
    data_help_text="漂移发现列表",
    module=__name__,
)
