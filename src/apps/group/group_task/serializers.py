from rest_framework import serializers
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class GroupTaskExecCycleSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群定时任务周期执行配置序列化器。"""

    time = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务周期执行时间")
    week = serializers.ListField(
        child=serializers.CharField(help_text="集群定时任务周期星期值"),
        required=False,
        allow_empty=True,
        default=list,
        help_text="集群定时任务周期星期列表",
    )


class GroupTaskCreateSerializer(serializers.Serializer):
    """集群定时任务创建请求序列化器。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="待保存集群定时任务 UUID")
    taskName = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务名称")
    group = serializers.IntegerField(required=False, help_text="集群定时任务所属集群 ID")
    execCount = serializers.IntegerField(required=False, allow_null=True, min_value=1, help_text="集群定时任务执行次数")
    execType = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务执行类型")
    command = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务命令")
    execPath = serializers.CharField(
        required=False,
        allow_blank=True,
        allow_null=True,
        default="",
        help_text="集群定时任务执行目录",
    )
    enable = serializers.BooleanField(required=False, default=False, help_text="集群定时任务是否启用")
    skipIfRunning = serializers.BooleanField(
        required=False,
        default=None,
        allow_null=True,
        help_text="集群定时任务是否在运行时跳过重叠触发（未传=创建默认开启/更新保留原值）",
    )
    execTime = serializers.DateTimeField(required=False, allow_null=True, help_text="集群定时任务指定执行时间")
    execInterval = serializers.IntegerField(required=False, allow_null=True, min_value=1, help_text="集群定时任务执行间隔")
    execCycle = GroupTaskExecCycleSerializer(required=False, default=dict, help_text="集群定时任务周期配置")
    ownerId = serializers.IntegerField(
        required=False,
        allow_null=True,
        min_value=1,
        help_text="任务负责人用户 ID；计划下发确认与失效暂停由其承接",
    )


class GroupTaskListQuerySerializer(serializers.Serializer):
    """集群定时任务列表查询参数序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="集群定时任务页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页集群定时任务数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="集群定时任务搜索关键词")
    enable = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务启用状态过滤")
    execType = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行类型过滤")
    node_group = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务所属集群过滤")


class GroupTaskUuidQuerySerializer(serializers.Serializer):
    """集群定时任务 UUID 查询参数序列化器。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务 UUID")


class GroupTaskNodeResultQuerySerializer(serializers.Serializer):
    """集群定时任务节点执行结果查询参数序列化器。"""

    uuid = serializers.CharField(required=True, allow_blank=False, help_text="集群定时任务执行记录 UUID")
    task_uuid = serializers.CharField(required=True, allow_blank=False, help_text="集群定时任务 UUID")
    show_count = serializers.IntegerField(required=False, default=30, min_value=1, help_text="返回节点执行结果数量")


class GroupTaskResultDetailQuerySerializer(serializers.Serializer):
    """集群定时任务结果详情查询参数序列化器。"""

    uuid = serializers.CharField(required=True, allow_blank=False, help_text="集群定时任务执行记录 UUID")
    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="查看结果的节点 UUID")
    task_uuid = serializers.CharField(required=True, allow_blank=False, help_text="集群定时任务 UUID")


class GroupTaskEnableSerializer(serializers.Serializer):
    """集群定时任务启用状态切换序列化器。"""

    uuid = serializers.CharField(
        required=False,
        allow_blank=False,
        help_text="兼容字段；任务 UUID 以路由参数为准",
    )


class GroupTaskCommandLegalSerializer(serializers.Serializer):
    """集群定时任务命令合法性检测序列化器。"""

    command = serializers.CharField(required=False, allow_blank=True, help_text="待检测合法性的集群定时任务命令")


class GroupTaskListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群定时任务列表项序列化器。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务 UUID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务名称")
    node_group_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务所属集群名称")
    exec_type = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行类型")
    exec_count = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务执行次数")
    interval = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行间隔")
    that_time = serializers.DateTimeField(required=False, allow_null=True, help_text="集群定时任务指定执行时间")
    enable = serializers.BooleanField(required=False, help_text="集群定时任务是否启用")
    exec_path = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行目录")
    command = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行命令")
    cycle = GroupTaskExecCycleSerializer(required=False, help_text="集群定时任务周期配置")
    owner_id = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务负责人用户 ID")
    owner_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务负责人用户名")
    suspend_reason = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务暂停原因")
    guard = serializers.DictField(required=False, allow_null=True, help_text="等待确认/审批的 Guard 记录")
    next_run = serializers.CharField(required=False, allow_null=True, allow_blank=True, help_text="集群定时任务下次运行时间（ISO 时间串，无下一次时为 null）")
    skip_if_running = serializers.BooleanField(required=False, help_text="集群定时任务是否跳过重叠运行")
    latest_batch_id = serializers.CharField(required=False, allow_null=True, help_text="集群定时任务最近已完成批次 UUID（批次差异入口，无则 null）")


class GroupTaskListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群定时任务列表数据序列化器。"""

    list = GroupTaskListItemSerializer(many=True, help_text="集群定时任务列表")
    maxPage = serializers.IntegerField(help_text="集群定时任务最大页数")
    total = serializers.IntegerField(help_text="集群定时任务总数")


class GroupTaskTreeChildSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务结果树子节点序列化器。"""

    id = serializers.CharField(required=False, allow_blank=True, help_text="任务结果树子节点 ID")
    task_uuid = serializers.CharField(required=False, allow_blank=True, help_text="任务结果树子节点任务 UUID")
    title = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="任务结果树子节点标题")
    sign = serializers.CharField(required=False, allow_blank=True, help_text="任务结果树子节点标识")


class GroupTaskTreeItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务结果树节点序列化器。"""

    id = serializers.CharField(required=False, allow_blank=True, help_text="任务结果树节点 ID")
    task_uuid = serializers.CharField(required=False, allow_blank=True, help_text="任务结果树节点任务 UUID")
    title = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="任务结果树节点标题")
    sign = serializers.CharField(required=False, allow_blank=True, help_text="任务结果树节点标识")
    children = GroupTaskTreeChildSerializer(many=True, required=False, help_text="任务结果树子节点列表")


class GroupTaskResultValueSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务结果定位信息序列化器。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="任务结果执行记录 UUID")
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="任务结果节点 UUID")
    task_uuid = serializers.CharField(required=False, allow_blank=True, help_text="任务结果所属任务 UUID")


class GroupTaskResultItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务结果列表项序列化器。"""

    id = serializers.CharField(required=False, allow_blank=True, help_text="任务结果列表项 ID")
    title = serializers.DateTimeField(required=False, allow_null=True, help_text="任务结果列表项时间")
    value = GroupTaskResultValueSerializer(required=False, help_text="任务结果定位信息")


class GroupTaskDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群定时任务配置详情数据序列化器。"""

    taskName = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务名称")
    group = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务所属集群 ID")
    execCount = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务执行次数")
    execType = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行类型")
    execTime = serializers.DateTimeField(required=False, allow_null=True, help_text="集群定时任务指定执行时间")
    execInterval = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行间隔")
    command = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务命令")
    execPath = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务执行目录")
    enable = serializers.BooleanField(required=False, help_text="集群定时任务是否启用")
    execCycle = GroupTaskExecCycleSerializer(required=False, help_text="集群定时任务周期配置")
    ownerId = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务负责人用户 ID")
    suspendReason = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务暂停原因")


class GroupTaskDetailedDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群定时任务运行详情数据序列化器。"""

    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务详细名称")
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务详细 UUID")
    type = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务详细类型")
    exec_path = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务详细执行目录")
    time = serializers.FloatField(required=False, allow_null=True, help_text="集群定时任务详细时间值")
    exec_count = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务详细执行次数")
    shell = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务详细命令")
    week = serializers.ListField(
        child=serializers.IntegerField(help_text="集群定时任务详细星期值"),
        required=False,
        allow_empty=True,
        help_text="集群定时任务详细星期列表",
    )
    owner_id = serializers.IntegerField(required=False, allow_null=True, help_text="集群定时任务详细负责人用户 ID")
    owner_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="集群定时任务详细负责人用户名")
    suspend_reason = serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务详细暂停原因")


GroupTaskListResponseSerializer = response_serializer(
    "GroupTaskListResponseSerializer",
    GroupTaskListDataSerializer,
    data_help_text="集群定时任务分页列表数据",
    module=__name__,
)
GroupTaskTreeResponseSerializer = response_serializer(
    "GroupTaskTreeResponseSerializer",
    GroupTaskTreeItemSerializer,
    list_data=True,
    data_help_text="集群定时任务分组树数据",
    module=__name__,
)
GroupTaskResultListResponseSerializer = response_serializer(
    "GroupTaskResultListResponseSerializer",
    GroupTaskResultItemSerializer,
    list_data=True,
    data_help_text="集群定时任务执行结果列表数据",
    module=__name__,
)
GroupTaskResultDetailResponseSerializer = response_serializer(
    "GroupTaskResultDetailResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务节点执行输出"),
    module=__name__,
)
GroupTaskDetailResponseSerializer = response_serializer(
    "GroupTaskDetailResponseSerializer",
    GroupTaskDetailDataSerializer,
    data_help_text="集群定时任务配置详情数据",
    module=__name__,
)
GroupTaskDetailedResponseSerializer = response_serializer(
    "GroupTaskDetailedResponseSerializer",
    GroupTaskDetailedDataSerializer,
    data_help_text="集群定时任务运行详情数据",
    module=__name__,
)
GroupTaskBooleanResponseSerializer = response_serializer(
    "GroupTaskBooleanResponseSerializer",
    data_field=serializers.BooleanField(required=False, help_text="集群定时任务布尔结果"),
    module=__name__,
)
GroupTaskMessageResponseSerializer = response_serializer(
    "GroupTaskMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="集群定时任务操作返回信息"),
    module=__name__,
)


class GroupTaskTrendQuerySerializer(serializers.Serializer):
    """集群定时任务执行趋势查询参数序列化器。"""

    days = serializers.IntegerField(required=False, default=7, min_value=1, max_value=90, help_text="查询天数")


class GroupTaskTrendItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """集群定时任务执行趋势数据项序列化器。"""

    date = serializers.CharField(help_text="日期")
    total = serializers.IntegerField(help_text="执行总数")
    ok = serializers.IntegerField(help_text="成功数")
    fail = serializers.IntegerField(help_text="失败数")
    avg_duration_ms = serializers.IntegerField(required=False, allow_null=True, help_text="平均耗时(ms)")


class GroupTaskBatchDiffQuerySerializer(serializers.Serializer):
    """批次输出差异查询参数序列化器。"""

    batch_id = serializers.CharField(required=True, help_text="批次UUID")


class GroupTaskBatchDiffNodeSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """批次输出差异节点信息序列化器。"""

    node_uuid = serializers.CharField(help_text="节点UUID")
    node_name = serializers.CharField(required=False, allow_blank=True, help_text="节点名称")
    returncode = serializers.IntegerField(required=False, allow_null=True, help_text="返回码")
    duration_ms = serializers.IntegerField(required=False, allow_null=True, help_text="执行耗时(ms)")
    stdout_excerpt = serializers.CharField(required=False, allow_blank=True, help_text="stdout摘要")
    stderr_excerpt = serializers.CharField(required=False, allow_blank=True, help_text="stderr摘要")


class GroupTaskBatchDiffClusterSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """批次输出差异簇信息序列化器。"""

    hash = serializers.CharField(help_text="输出hash")
    count = serializers.IntegerField(help_text="该簇节点数")
    nodes = GroupTaskBatchDiffNodeSerializer(many=True, help_text="节点列表")


class GroupTaskBatchDiffSummarySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """批次输出差异摘要序列化器。"""

    total_nodes = serializers.IntegerField(help_text="总节点数")
    cluster_count = serializers.IntegerField(help_text="输出簇数")
    has_diff = serializers.BooleanField(help_text="是否存在差异")
    dominant_hash = serializers.CharField(required=False, allow_blank=True, help_text="主导输出hash")
    dominant_ratio = serializers.FloatField(help_text="主导hash占比")


class GroupTaskBatchInfoSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """批次摘要信息序列化器。"""

    uuid = serializers.CharField(help_text="批次UUID")
    task_name = serializers.CharField(required=False, allow_blank=True, help_text="任务名称")
    trigger_source = serializers.CharField(help_text="触发来源")
    started_at = serializers.CharField(required=False, allow_null=True, help_text="开始时间")
    completed_at = serializers.CharField(required=False, allow_null=True, help_text="完成时间")
    total_nodes = serializers.IntegerField(help_text="总节点数")
    ok_count = serializers.IntegerField(help_text="成功数")
    fail_count = serializers.IntegerField(help_text="失败数")
    avg_duration_ms = serializers.IntegerField(required=False, allow_null=True, help_text="平均耗时(ms)")
    dominant_hash = serializers.CharField(required=False, allow_blank=True, help_text="主要输出hash")
    dominant_hash_count = serializers.IntegerField(help_text="主簇节点数")


class GroupTaskBatchDiffDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """批次输出差异数据序列化器。"""

    batch = GroupTaskBatchInfoSerializer(help_text="批次摘要")
    clusters = GroupTaskBatchDiffClusterSerializer(many=True, help_text="输出簇列表")
    diff_summary = GroupTaskBatchDiffSummarySerializer(help_text="差异摘要")


GroupTaskTrendResponseSerializer = response_serializer(
    "GroupTaskTrendResponseSerializer",
    GroupTaskTrendItemSerializer,
    list_data=True,
    data_help_text="集群定时任务执行趋势数据",
    module=__name__,
)
GroupTaskBatchDiffResponseSerializer = response_serializer(
    "GroupTaskBatchDiffResponseSerializer",
    GroupTaskBatchDiffDataSerializer,
    data_help_text="批次输出差异数据",
    module=__name__,
)


class GroupTaskDependencyItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务依赖关系项序列化器。"""

    uuid = serializers.CharField(help_text="任务 UUID")
    name = serializers.CharField(help_text="任务名称")
    condition = serializers.CharField(help_text="触发条件")


class GroupTaskDependencyUpstreamItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务上游依赖项序列化器。"""

    uuid = serializers.CharField(help_text="任务 UUID")
    name = serializers.CharField(help_text="任务名称")
    condition = serializers.CharField(help_text="触发条件")
    depth = serializers.IntegerField(help_text="依赖深度")


class GroupTaskDependencyListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务依赖关系列表数据序列化器。"""

    upstream = GroupTaskDependencyUpstreamItemSerializer(many=True, help_text="上游依赖列表")
    downstream = GroupTaskDependencyItemSerializer(many=True, help_text="下游任务列表")


class GroupTaskDependencySetSerializer(serializers.Serializer):
    """任务依赖关系设置序列化器。"""

    upstream_uuids = serializers.ListField(
        child=serializers.UUIDField(help_text="上游任务 UUID"),
        help_text="上游任务 UUID 列表（全量替换）",
    )
    condition = serializers.ChoiceField(
        choices=[("on_success", "上游成功后触发"), ("on_failure", "上游失败后触发"), ("always", "上游完成后始终触发")],
        default="on_success",
        required=False,
        help_text="触发条件",
    )


class GroupTaskDAGNodeSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务 DAG 节点序列化器。"""

    uuid = serializers.CharField(help_text="任务 UUID")
    name = serializers.CharField(help_text="任务名称")
    is_root = serializers.BooleanField(help_text="是否为根节点（无上游）")
    is_leaf = serializers.BooleanField(help_text="是否为叶子节点（无下游）")


class GroupTaskDAGEdgeSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务 DAG 边序列化器。"""

    from_uuid = serializers.CharField(help_text="上游任务 UUID")
    to_uuid = serializers.CharField(help_text="下游任务 UUID")
    condition = serializers.CharField(help_text="触发条件")


class GroupTaskDAGDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """任务 DAG 拓扑数据序列化器。"""

    nodes = GroupTaskDAGNodeSerializer(many=True, help_text="DAG 节点列表")
    edges = GroupTaskDAGEdgeSerializer(many=True, help_text="DAG 边列表")


GroupTaskDependencyListResponseSerializer = response_serializer(
    "GroupTaskDependencyListResponseSerializer",
    GroupTaskDependencyListDataSerializer,
    data_help_text="任务依赖关系数据",
    module=__name__,
)
GroupTaskDAGResponseSerializer = response_serializer(
    "GroupTaskDAGResponseSerializer",
    GroupTaskDAGDataSerializer,
    data_help_text="任务 DAG 拓扑数据",
    module=__name__,
)
