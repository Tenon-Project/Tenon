"""Playbook模块序列化器。"""
from rest_framework import serializers
from src.util.drf_serializers import RejectUnknownFieldsMixin
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


MAX_PLAYBOOK_STEPS = 64


class TemplateListQuerySerializer(serializers.Serializer):
    """命令模板列表查询参数序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="模板列表页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页模板数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="模板搜索关键词")


class PlaybookListQuerySerializer(serializers.Serializer):
    """Playbook 列表查询参数序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="Playbook列表页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页Playbook数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="Playbook搜索关键词")


class PlaybookRunListQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """Playbook 运行历史列表查询参数序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="运行历史页码")
    pageSize = serializers.IntegerField(
        required=False,
        default=20,
        min_value=1,
        max_value=DEFAULT_MAX_PAGE_SIZE,
        help_text="每页运行记录数量",
    )
    playbook_uuid = serializers.UUIDField(required=False, help_text="按 Playbook UUID 筛选")
    status = serializers.ChoiceField(
        required=False,
        choices=["pending", "running", "blocked", "completed", "failed", "rolled_back"],
        help_text="按运行状态筛选",
    )


class ParamSchemaItemSerializer(serializers.Serializer):
    """命令模板单项参数定义序列化器。"""

    name = serializers.CharField(help_text="参数名称")
    type = serializers.ChoiceField(
        choices=["string", "int", "path", "bool", "choice"],
        default="string",
        help_text="参数类型",
    )
    required = serializers.BooleanField(default=False, help_text="是否必填")
    description = serializers.CharField(required=False, allow_blank=True, default="", help_text="参数描述")
    default = serializers.JSONField(required=False, help_text="默认值")
    choices = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        allow_empty=False,
        help_text="choice 类型允许值",
    )

    def validate(self, attrs):
        """校验 choice 类型参数是否声明允许值列表。

        Args:
            attrs: 待校验的参数字典。

        Returns:
            校验通过的参数字典。

        Raises:
            serializers.ValidationError: choice 类型缺少 choices 时抛出。
        """
        if attrs.get("type") == "choice" and not attrs.get("choices"):
            raise serializers.ValidationError("choice 类型参数必须提供 choices")
        return attrs


class TemplateCreateSerializer(serializers.Serializer):
    """创建命令模板请求序列化器。"""

    name = serializers.CharField(max_length=128, help_text="模板名称")
    body = serializers.CharField(help_text="模板内容，支持 ${param} 占位符")
    description = serializers.CharField(required=False, allow_blank=True, default="", help_text="模板描述")
    params_schema = serializers.ListField(
        child=ParamSchemaItemSerializer(),
        required=False,
        default=list,
        help_text="参数定义列表",
    )
    audit_level = serializers.ChoiceField(
        choices=["none", "command", "full"],
        default="command",
        help_text="审计级别",
    )


class TemplateUpdateSerializer(serializers.Serializer):
    """更新命令模板请求序列化器。"""

    name = serializers.CharField(max_length=128, required=False, help_text="模板名称")
    body = serializers.CharField(required=False, help_text="模板内容")
    description = serializers.CharField(required=False, allow_blank=True, help_text="模板描述")
    params_schema = serializers.ListField(
        child=ParamSchemaItemSerializer(),
        required=False,
        help_text="参数定义列表",
    )
    audit_level = serializers.ChoiceField(
        choices=["none", "command", "full"],
        required=False,
        help_text="审计级别",
    )


class PlaybookStepCreateSerializer(serializers.Serializer):
    """创建 Playbook 步骤请求序列化器。"""

    order = serializers.IntegerField(min_value=0, help_text="步骤顺序")
    name = serializers.CharField(max_length=128, required=False, allow_blank=True, default="", help_text="步骤名称")
    template_uuid = serializers.UUIDField(help_text="关联模板UUID")
    params_override = serializers.DictField(required=False, default=dict, help_text="参数覆盖")
    on_failure = serializers.ChoiceField(
        choices=["stop", "continue", "rollback"],
        default="stop",
        help_text="失败策略",
    )
    rollback_template_uuid = serializers.UUIDField(required=False, allow_null=True, help_text="回滚模板UUID")
    rollback_params = serializers.DictField(required=False, default=dict, help_text="回滚参数")
    register_as = serializers.CharField(max_length=64, required=False, allow_blank=True, default="", help_text="注册变量名")


class PlaybookCreateSerializer(serializers.Serializer):
    """创建 Playbook 请求序列化器。"""

    name = serializers.CharField(max_length=128, help_text="Playbook名称")
    description = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000, help_text="Playbook描述")
    steps = serializers.ListField(
        child=PlaybookStepCreateSerializer(),
        required=False,
        default=list,
        max_length=MAX_PLAYBOOK_STEPS,
        help_text=f"步骤列表（最多 {MAX_PLAYBOOK_STEPS} 步）",
    )

    def validate_steps(self, value):
        """校验步骤数量不超过上限。

        Args:
            value: 步骤列表。

        Returns:
            校验通过的步骤列表。

        Raises:
            serializers.ValidationError: 步骤数量超过 MAX_PLAYBOOK_STEPS 时抛出。
        """
        if len(value) > MAX_PLAYBOOK_STEPS:
            raise serializers.ValidationError(
                f"Playbook 步骤数量不能超过 {MAX_PLAYBOOK_STEPS}，当前为 {len(value)}"
            )
        return value


class PlaybookUpdateSerializer(serializers.Serializer):
    """更新 Playbook 请求序列化器。"""

    name = serializers.CharField(max_length=128, required=False, help_text="Playbook名称")
    description = serializers.CharField(required=False, allow_blank=True, max_length=2000, help_text="Playbook描述")
    steps = serializers.ListField(
        child=PlaybookStepCreateSerializer(),
        required=False,
        max_length=MAX_PLAYBOOK_STEPS,
        help_text=f"步骤列表；传入时整体替换原步骤（最多 {MAX_PLAYBOOK_STEPS} 步）",
    )

    def validate_steps(self, value):
        """校验更新传入的步骤数量不超过上限。

        Args:
            value: 步骤列表或 None。

        Returns:
            校验通过的步骤列表或 None。

        Raises:
            serializers.ValidationError: 步骤数量超过 MAX_PLAYBOOK_STEPS 时抛出。
        """
        if value is not None and len(value) > MAX_PLAYBOOK_STEPS:
            raise serializers.ValidationError(
                f"Playbook 步骤数量不能超过 {MAX_PLAYBOOK_STEPS}，当前为 {len(value)}"
            )
        return value


class PlaybookRunRequestSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """执行或预演 Playbook 请求序列化器。"""

    target_group = serializers.IntegerField(help_text="目标集群ID")
    variables = serializers.DictField(required=False, default=dict, help_text="运行时变量")
    audit_level = serializers.ChoiceField(
        choices=["execute", "dry_run"],
        required=False,
        default="execute",
        help_text="运行模式：execute 实际执行，dry_run 仅预演",
    )


class TemplateDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """命令模板响应数据序列化器。"""

    uuid = serializers.UUIDField(help_text="模板UUID")
    name = serializers.CharField(help_text="模板名称")
    description = serializers.CharField(help_text="模板描述")
    body = serializers.CharField(help_text="模板内容")
    params_schema = serializers.JSONField(help_text="参数定义")
    audit_level = serializers.CharField(help_text="审计级别")
    owner = serializers.CharField(required=False, allow_null=True, help_text="创建者用户名")
    version = serializers.IntegerField(help_text="版本号")
    created_at = serializers.DateTimeField(help_text="创建时间")
    updated_at = serializers.DateTimeField(help_text="更新时间")


class TemplateListDataSerializer(PaginationDataSerializer):
    """命令模板分页列表响应数据序列化器。"""

    list = TemplateDataSerializer(many=True, help_text="模板列表内容")


class PlaybookStepDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 步骤响应数据序列化器。"""

    uuid = serializers.UUIDField(help_text="步骤UUID")
    order = serializers.IntegerField(help_text="步骤顺序")
    name = serializers.CharField(help_text="步骤名称")
    template_uuid = serializers.UUIDField(help_text="关联模板UUID")
    template_name = serializers.CharField(help_text="关联模板名称")
    params_override = serializers.JSONField(help_text="参数覆盖")
    on_failure = serializers.CharField(help_text="失败策略")
    rollback_template_uuid = serializers.UUIDField(required=False, allow_null=True, help_text="回滚模板UUID")
    rollback_template_name = serializers.CharField(required=False, allow_null=True, help_text="回滚模板名称")
    rollback_params = serializers.JSONField(help_text="回滚参数")
    register_as = serializers.CharField(help_text="注册变量名")


class PlaybookDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 响应数据序列化器。"""

    uuid = serializers.UUIDField(help_text="PlaybookUUID")
    name = serializers.CharField(help_text="Playbook名称")
    description = serializers.CharField(help_text="描述")
    owner = serializers.CharField(required=False, allow_null=True, help_text="创建者用户名")
    steps = PlaybookStepDataSerializer(many=True, help_text="步骤列表")
    created_at = serializers.DateTimeField(help_text="创建时间")
    updated_at = serializers.DateTimeField(help_text="更新时间")


class PlaybookListDataSerializer(PaginationDataSerializer):
    """Playbook 分页列表响应数据序列化器。"""

    list = PlaybookDataSerializer(many=True, help_text="Playbook列表内容")


class PlaybookRunStepDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 运行步骤响应数据序列化器。"""

    uuid = serializers.UUIDField(help_text="步骤运行UUID")
    step_order = serializers.IntegerField(help_text="步骤顺序")
    step_name = serializers.CharField(help_text="步骤名称")
    execute_uuid = serializers.UUIDField(required=False, allow_null=True, help_text="关联执行UUID")
    status = serializers.CharField(help_text="步骤状态")
    started_at = serializers.DateTimeField(required=False, allow_null=True, help_text="开始时间")
    completed_at = serializers.DateTimeField(required=False, allow_null=True, help_text="完成时间")


class PlaybookRunDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 运行记录响应数据序列化器。"""

    uuid = serializers.UUIDField(help_text="运行UUID")
    playbook_uuid = serializers.UUIDField(help_text="PlaybookUUID")
    playbook_name = serializers.CharField(help_text="Playbook名称")
    target_group_id = serializers.IntegerField(help_text="目标集群ID")
    target_group_name = serializers.CharField(help_text="目标集群名称")
    status = serializers.CharField(help_text="运行状态")
    current_step = serializers.IntegerField(help_text="当前步骤序号")
    started_by = serializers.CharField(required=False, allow_null=True, help_text="发起者用户名")
    started_at = serializers.DateTimeField(help_text="开始时间")
    completed_at = serializers.DateTimeField(required=False, allow_null=True, help_text="完成时间")
    variables = serializers.JSONField(help_text="运行变量")
    step_runs = PlaybookRunStepDataSerializer(many=True, help_text="步骤运行记录")


class PlaybookRunListDataSerializer(PaginationDataSerializer):
    """Playbook 运行历史分页响应数据序列化器。"""

    total = serializers.IntegerField(help_text="可见运行记录总数")
    list = PlaybookRunDataSerializer(many=True, help_text="Playbook运行历史")


class PlaybookPreviewRiskSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 预演风险项响应序列化器。"""

    pattern_id = serializers.CharField(help_text="风险模式ID")
    pattern_name = serializers.CharField(help_text="风险名称")
    matched_line = serializers.CharField(help_text="命中行")
    matched_text = serializers.CharField(help_text="命中文本")


class PlaybookPreviewNodeSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 预演目标节点响应序列化器。"""

    uuid = serializers.UUIDField(help_text="节点UUID")
    name = serializers.CharField(help_text="节点名称")


class PlaybookPreviewStepSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 预演步骤响应序列化器。"""

    order = serializers.IntegerField(help_text="步骤顺序")
    name = serializers.CharField(help_text="步骤名称")
    rendered_command = serializers.CharField(help_text="渲染后的命令")
    risks = PlaybookPreviewRiskSerializer(many=True, help_text="步骤风险")


class PlaybookPreviewTargetSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 预演目标集群响应序列化器。"""

    group_id = serializers.IntegerField(help_text="目标集群ID")
    group_name = serializers.CharField(help_text="目标集群名称")
    node_count = serializers.IntegerField(help_text="目标节点数")
    nodes = PlaybookPreviewNodeSerializer(many=True, help_text="目标节点")


class PlaybookPreviewIdentitySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 预演身份信息响应序列化器。"""

    uuid = serializers.UUIDField(help_text="Playbook UUID")
    name = serializers.CharField(help_text="Playbook名称")


class PlaybookPreviewRiskSummarySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 预演风险摘要响应序列化器。"""

    total = serializers.IntegerField(help_text="风险总数")
    stored_audit_level = serializers.CharField(help_text="配置的审计等级")
    effective_audit_level = serializers.CharField(help_text="实际审计等级")


class PlaybookRunActionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Playbook 执行或预演操作响应数据序列化器。"""

    run_uuid = serializers.UUIDField(required=False, help_text="实际执行记录UUID")
    mode = serializers.ChoiceField(required=False, choices=["dry_run"], help_text="预演模式")
    playbook = PlaybookPreviewIdentitySerializer(required=False, help_text="Playbook信息")
    target = PlaybookPreviewTargetSerializer(required=False, help_text="预演目标")
    steps = PlaybookPreviewStepSerializer(required=False, many=True, help_text="预演步骤")
    risk_summary = PlaybookPreviewRiskSummarySerializer(required=False, help_text="风险摘要")


TemplateListResponseSerializer = response_serializer(
    "TemplateListResponseSerializer",
    TemplateListDataSerializer,
    data_help_text="命令模板分页列表数据",
    module=__name__,
)
TemplateDetailResponseSerializer = response_serializer(
    "TemplateDetailResponseSerializer",
    TemplateDataSerializer,
    data_help_text="命令模板详情数据",
    module=__name__,
)
PlaybookListResponseSerializer = response_serializer(
    "PlaybookListResponseSerializer",
    PlaybookListDataSerializer,
    data_help_text="Playbook分页列表数据",
    module=__name__,
)
PlaybookDetailResponseSerializer = response_serializer(
    "PlaybookDetailResponseSerializer",
    PlaybookDataSerializer,
    data_help_text="Playbook详情数据",
    module=__name__,
)
PlaybookRunResponseSerializer = response_serializer(
    "PlaybookRunResponseSerializer",
    PlaybookRunDataSerializer,
    data_help_text="Playbook运行详情数据",
    module=__name__,
)
PlaybookRunListResponseSerializer = response_serializer(
    "PlaybookRunListResponseSerializer",
    PlaybookRunListDataSerializer,
    data_help_text="Playbook运行历史分页数据",
    module=__name__,
)
PlaybookRunActionResponseSerializer = response_serializer(
    "PlaybookRunActionResponseSerializer",
    PlaybookRunActionDataSerializer,
    data_help_text="Playbook 执行或预演结果",
    module=__name__,
)
PlaybookMessageResponseSerializer = response_serializer(
    "PlaybookMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="Playbook操作返回信息"),
    module=__name__,
)
