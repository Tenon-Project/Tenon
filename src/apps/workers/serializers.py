from rest_framework import serializers

from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class WorkerDLQListQuerySerializer(serializers.Serializer):
    """死信队列分页列表查询参数序列化器。"""

    page = serializers.IntegerField(required=False, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, min_value=1, max_value=200, help_text="每页数量")


class WorkerDLQRecordSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单条死信队列任务记录序列化器。"""

    task_id = serializers.CharField(help_text="任务 ID")
    queue = serializers.CharField(help_text="队列名称")
    task_type = serializers.CharField(help_text="任务类型")
    payload = serializers.JSONField(required=False, help_text="任务载荷快照")
    error = serializers.CharField(required=False, allow_blank=True, help_text="失败原因")
    attempts = serializers.IntegerField(required=False, help_text="已尝试次数")
    status = serializers.CharField(required=False, allow_blank=True, help_text="死信任务状态")
    failed_at = serializers.CharField(required=False, allow_blank=True, help_text="失败时间")
    replayed_task_id = serializers.CharField(required=False, allow_blank=True, help_text="重放任务 ID")
    requeued_at = serializers.CharField(required=False, allow_blank=True, help_text="重新入队时间")


class WorkerDLQListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """死信队列分页列表响应数据序列化器。"""

    list = WorkerDLQRecordSerializer(many=True, help_text="死信任务列表")
    maxPage = serializers.IntegerField(help_text="最大页码")
    currentPage = serializers.IntegerField(help_text="当前页码")


class WorkerQueueStatsSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单个 Worker 队列待消费任务数统计序列化器。"""

    name = serializers.CharField(help_text="队列名称")
    pending = serializers.IntegerField(help_text="待消费任务数量")


class WorkerDLQStatsSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """死信队列总数与最近记录概况序列化器。"""

    count = serializers.IntegerField(help_text="死信任务总数")
    recent = WorkerDLQRecordSerializer(many=True, help_text="最近死信任务")


class WorkerRuntimeStatsSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """当前 Worker 运行模式配置快照序列化器。"""

    mode = serializers.CharField(help_text="Worker 运行模式")
    embedded_queues = serializers.ListField(child=serializers.CharField(), help_text="嵌入式 worker 队列")
    embedded_max_concurrent = serializers.IntegerField(help_text="嵌入式 worker 最大并发队列数")
    embedded_poll_interval = serializers.FloatField(help_text="嵌入式 worker 轮询间隔秒数")
    embedded_poll_timeout = serializers.IntegerField(help_text="嵌入式 worker BRPOP 超时秒数")


class WorkerRetryPolicySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单个重试策略参数序列化器。"""

    max_attempts = serializers.IntegerField(help_text="最大尝试次数")
    base_delay_ms = serializers.IntegerField(help_text="基础延迟毫秒")
    max_delay_ms = serializers.IntegerField(help_text="最大延迟毫秒")
    backoff_factor = serializers.FloatField(help_text="指数退避倍率")
    jitter = serializers.BooleanField(help_text="是否启用抖动")


class WorkerRetryPoliciesSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """聚合全部内置 Worker 重试策略的序列化器。"""

    default = WorkerRetryPolicySerializer(help_text="默认重试策略")
    fast = WorkerRetryPolicySerializer(help_text="快速重试策略")
    aggressive = WorkerRetryPolicySerializer(help_text="激进重试策略")


class WorkerDegradationPolicySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Worker 降级策略阈值序列化器。"""

    queue_full_threshold = serializers.IntegerField(help_text="队列满载阈值")
    dependency_check_interval = serializers.IntegerField(help_text="依赖检查间隔秒数")


class WorkerCircuitBreakerSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单个断路器只读状态序列化器。"""

    name = serializers.CharField(help_text="断路器名称")
    state = serializers.CharField(help_text="断路器状态")
    available = serializers.BooleanField(help_text="依赖是否可用")
    failure_count = serializers.IntegerField(help_text="当前失败计数")
    failure_threshold = serializers.IntegerField(help_text="打开断路器的失败阈值")
    recovery_timeout = serializers.IntegerField(help_text="恢复半开状态的等待秒数")
    last_failure_ts = serializers.FloatField(help_text="最近失败时间戳")


class WorkerDegradationStatsSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """聚合降级策略配置与断路器状态的序列化器。"""

    policy = WorkerDegradationPolicySerializer(help_text="降级策略")
    circuit_breakers = WorkerCircuitBreakerSerializer(many=True, help_text="断路器状态")


class WorkerStatsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """完整 Worker 运行态统计载荷序列化器。"""

    queues = WorkerQueueStatsSerializer(many=True, help_text="队列积压统计")
    handler_count = serializers.IntegerField(help_text="已注册任务处理器数量")
    handlers = serializers.ListField(child=serializers.CharField(), help_text="已注册任务处理器")
    dlq = WorkerDLQStatsSerializer(help_text="死信队列概况")
    runtime = WorkerRuntimeStatsSerializer(help_text="Worker 运行模式")
    retry_policies = WorkerRetryPoliciesSerializer(help_text="Worker 重试策略")
    degradation = WorkerDegradationStatsSerializer(help_text="Worker 降级与断路器状态")


WorkerDLQListResponseSerializer = response_serializer(
    "WorkerDLQListResponseSerializer",
    WorkerDLQListDataSerializer,
    data_help_text="死信队列列表",
    module=__name__,
)
WorkerDLQRecordResponseSerializer = response_serializer(
    "WorkerDLQRecordResponseSerializer",
    WorkerDLQRecordSerializer,
    data_help_text="死信任务详情",
    module=__name__,
)
WorkerDLQAckResponseSerializer = response_serializer(
    "WorkerDLQAckResponseSerializer",
    data_help_text="死信任务确认结果",
    module=__name__,
)
WorkerStatsResponseSerializer = response_serializer(
    "WorkerStatsResponseSerializer",
    WorkerStatsDataSerializer,
    data_help_text="Worker 运行态统计",
    module=__name__,
)
