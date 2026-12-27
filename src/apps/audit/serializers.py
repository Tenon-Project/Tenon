from rest_framework import serializers
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


class AuditLogQuerySerializer(serializers.Serializer):
    """审计日志列表与导出接口的查询参数序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="审计日志页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页审计日志数量")
    search = serializers.CharField(required=False, allow_blank=True, help_text="审计日志搜索关键词")
    user = serializers.CharField(required=False, allow_blank=True, help_text="按用户名或用户 ID 过滤")
    module = serializers.CharField(required=False, allow_blank=True, help_text="按模块名过滤")
    moduleId = serializers.CharField(required=False, allow_blank=True, help_text="按注册审计模块 ID 精确过滤")
    category = serializers.CharField(required=False, allow_blank=True, help_text="按审计分类精确过滤")
    severity = serializers.CharField(required=False, allow_blank=True, help_text="按严重级别精确过滤")
    node = serializers.CharField(required=False, allow_blank=True, help_text="按节点名称或 UUID 过滤")
    level = serializers.CharField(required=False, allow_blank=True, help_text="审计日志级别过滤")
    action = serializers.CharField(required=False, allow_blank=True, help_text="审计动作过滤")
    actionId = serializers.CharField(required=False, allow_blank=True, help_text="按注册审计动作 ID 精确过滤")
    node_id = serializers.CharField(required=False, allow_blank=True, help_text="按节点 UUID 过滤（匹配 node_snapshot.uuid）")
    resource_type = serializers.CharField(required=False, allow_blank=True, help_text="按资源类型/模块名过滤")
    target_id = serializers.CharField(required=False, allow_blank=True, help_text="按目标 ID 过滤（匹配 content 子串）")
    export_format = serializers.CharField(required=False, allow_blank=True, help_text="导出格式：csv")
    redact = serializers.CharField(required=False, allow_blank=True, help_text="导出时是否脱敏；管理员可传 false 关闭")
    lang = serializers.CharField(required=False, allow_blank=True, help_text="响应语言覆盖")
    locale = serializers.CharField(required=False, allow_blank=True, help_text="响应语言覆盖")

    def __init__(self, *args, **kwargs):
        """初始化序列化器并动态注册方括号格式的日期范围字段。

        Args:
            *args: 传递给 DRF ``Serializer`` 的位置参数。
            **kwargs: 传递给 DRF ``Serializer`` 的关键字参数。
        """
        super().__init__(*args, **kwargs)
        self.fields["date_range[start]"] = serializers.CharField(
            required=False,
            allow_blank=True,
            help_text="审计日志查询开始日期",
        )
        self.fields["date_range[end]"] = serializers.CharField(
            required=False,
            allow_blank=True,
            help_text="审计日志查询结束日期",
        )
        self.fields["date[start]"] = serializers.CharField(
            required=False,
            allow_blank=True,
            help_text="审计日志查询开始日期兼容别名",
        )
        self.fields["date[end]"] = serializers.CharField(
            required=False,
            allow_blank=True,
            help_text="审计日志查询结束日期兼容别名",
        )


class AuditOperationItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """操作审计记录的响应项序列化器。"""

    id = serializers.IntegerField(required=False, help_text="操作审计记录 ID")
    userId = serializers.IntegerField(required=False, allow_null=True, help_text="执行操作的用户 ID")
    userName = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="执行操作的用户名")
    user = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="执行操作的用户名")
    action = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作审计动作名称")
    operation = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作审计动作名称")
    module = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作所属模块")
    moduleId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="注册审计模块 ID")
    actionId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="注册审计动作 ID")
    category = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="审计分类")
    severity = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="严重级别")
    content = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作审计详情")
    detail = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作审计详情")
    level = serializers.IntegerField(required=False, allow_null=True, help_text="操作审计级别")
    ip = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作来源 IP")
    userAgent = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作来源 User-Agent")
    requestId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="请求追踪 ID")
    payload = serializers.JSONField(required=False, help_text="按 payload schema 保存的业务扩展字段")
    payloadSchemaId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="payload schema ID")
    payloadSchemaVersion = serializers.IntegerField(required=False, allow_null=True, help_text="payload schema 版本")
    targetType = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="审计目标类型")
    targetId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="审计目标 ID")
    relatedNodeUuid = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="关联节点 UUID")
    relatedUserId = serializers.IntegerField(required=False, allow_null=True, help_text="关联用户 ID")
    actionI18n = serializers.JSONField(required=False, help_text="动作 i18n 元数据")
    moduleI18n = serializers.JSONField(required=False, help_text="模块 i18n 元数据")
    contentI18n = serializers.JSONField(required=False, help_text="内容 i18n 元数据")
    time = serializers.DateTimeField(
        format="%Y-%m-%d %H:%M:%S",
        required=False,
        allow_null=True,
        help_text="操作发生时间",
    )


class AuditAccessItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """访问日志记录的响应项序列化器。"""

    id = serializers.IntegerField(required=False, help_text="访问审计记录 ID")
    userId = serializers.IntegerField(required=False, allow_null=True, help_text="访问用户 ID")
    userName = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="访问用户名")
    user = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="访问用户名")
    module = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="访问模块")
    content = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="访问审计详情")
    detail = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="访问审计详情")
    ip = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="访问来源 IP")
    userAgent = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="访问来源 User-Agent")
    requestId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="请求追踪 ID")
    moduleI18n = serializers.JSONField(required=False, help_text="模块 i18n 元数据")
    contentI18n = serializers.JSONField(required=False, help_text="内容 i18n 元数据")
    time = serializers.DateTimeField(
        format="%Y-%m-%d %H:%M:%S",
        required=False,
        allow_null=True,
        help_text="访问发生时间",
    )


class AuditFileChangeItemSerializer(AuditAccessItemSerializer):
    """文件变更日志记录的响应项序列化器。"""

    path = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="文件变更路径")
    filepath = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="文件变更路径")
    action = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="文件变更动作")
    actionI18n = serializers.JSONField(required=False, help_text="动作 i18n 元数据")


class AuditSystemItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """系统日志记录的响应项序列化器。"""

    id = serializers.IntegerField(required=False, help_text="系统审计记录 ID")
    level = serializers.IntegerField(required=False, allow_null=True, help_text="系统审计级别")
    module = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="系统审计模块")
    content = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="系统审计详情")
    detail = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="系统审计详情")
    requestId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="请求追踪 ID")
    moduleI18n = serializers.JSONField(required=False, help_text="模块 i18n 元数据")
    contentI18n = serializers.JSONField(required=False, help_text="内容 i18n 元数据")
    time = serializers.DateTimeField(
        format="%Y-%m-%d %H:%M:%S",
        required=False,
        allow_null=True,
        help_text="系统审计记录时间",
    )


class AuditSessionItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """用户与节点会话日志记录的响应项序列化器。"""

    id = serializers.IntegerField(required=False, help_text="终端会话审计记录 ID")
    userId = serializers.IntegerField(required=False, allow_null=True, help_text="终端会话用户 ID")
    userName = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端会话用户名")
    user = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端会话用户名")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点名称")
    nodeName = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端会话节点名称")
    nodeUuid = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端会话节点 UUID")
    action = serializers.IntegerField(required=False, allow_null=True, help_text="终端会话动作类型")
    actionText = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端会话动作文本")
    ip = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端会话来源 IP")
    userAgent = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端会话来源 User-Agent")
    requestId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="请求追踪 ID")
    actionI18n = serializers.JSONField(required=False, help_text="动作 i18n 元数据")
    time = serializers.DateTimeField(
        format="%Y-%m-%d %H:%M:%S",
        required=False,
        allow_null=True,
        help_text="终端会话审计时间",
    )


class AuditOperationPageDataSerializer(PaginationDataSerializer):
    """操作审计记录的分页响应包装序列化器。"""

    list = AuditOperationItemSerializer(many=True, help_text="操作审计记录列表")


class AuditAccessPageDataSerializer(PaginationDataSerializer):
    """访问日志记录的分页响应包装序列化器。"""

    list = AuditAccessItemSerializer(many=True, help_text="访问审计记录列表")


class AuditFileChangePageDataSerializer(PaginationDataSerializer):
    """文件变更日志记录的分页响应包装序列化器。"""

    list = AuditFileChangeItemSerializer(many=True, help_text="文件变更审计记录列表")


class AuditSystemPageDataSerializer(PaginationDataSerializer):
    """系统日志记录的分页响应包装序列化器。"""

    list = AuditSystemItemSerializer(many=True, help_text="系统审计记录列表")


class AuditSessionPageDataSerializer(PaginationDataSerializer):
    """用户与节点会话日志记录的分页响应包装序列化器。"""

    list = AuditSessionItemSerializer(many=True, help_text="终端会话审计记录列表")


class AuditRegistryCategorySerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已注册审计分类元数据的序列化器。"""

    id = serializers.CharField(help_text="审计分类 ID")
    labelKey = serializers.CharField(help_text="审计分类 i18n key")
    order = serializers.IntegerField(help_text="排序")


class AuditRegistryModuleSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已注册审计模块元数据的序列化器。"""

    id = serializers.CharField(help_text="审计模块 ID")
    moduleId = serializers.CharField(help_text="所属 app/module ID")
    labelKey = serializers.CharField(help_text="审计模块 i18n key")
    category = serializers.CharField(help_text="所属审计分类")
    permissionToView = serializers.CharField(help_text="查看该模块所需权限")
    label = serializers.CharField(required=False, allow_blank=True, help_text="插件动态审计模块展示名")
    pluginId = serializers.CharField(required=False, allow_blank=True, help_text="插件 ID")


class AuditRegistryActionSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已注册审计动作元数据的序列化器。"""

    id = serializers.CharField(help_text="审计动作 ID")
    auditModuleId = serializers.CharField(help_text="所属审计模块 ID")
    moduleId = serializers.CharField(help_text="所属 app/module ID")
    labelKey = serializers.CharField(help_text="审计动作 i18n key")
    severity = serializers.CharField(help_text="严重级别")
    sensitive = serializers.BooleanField(help_text="是否敏感动作")
    requiresActor = serializers.BooleanField(help_text="是否必须有操作者")
    payloadSchemaId = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="payload schema ID")
    descriptionKey = serializers.CharField(required=False, allow_blank=True, help_text="动作描述 i18n key")
    messageKey = serializers.CharField(required=False, allow_blank=True, help_text="审计详情 i18n key")
    messageParamsSchema = serializers.ListField(child=serializers.CharField(), required=False, help_text="审计详情参数字段列表")
    label = serializers.CharField(required=False, allow_blank=True, help_text="插件动态审计动作展示名")
    description = serializers.CharField(required=False, allow_blank=True, help_text="插件动态审计动作描述")
    pluginId = serializers.CharField(required=False, allow_blank=True, help_text="插件 ID")


class AuditRegistryPayloadFieldSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """审计载荷字段 Schema 定义的序列化器。"""

    name = serializers.CharField(help_text="payload 字段名")
    type = serializers.CharField(help_text="payload 字段类型")
    labelKey = serializers.CharField(help_text="字段 i18n key")
    redact = serializers.BooleanField(required=False, help_text="是否脱敏展示")
    indexable = serializers.BooleanField(required=False, help_text="是否可索引")
    pii = serializers.BooleanField(required=False, help_text="是否属于个人敏感信息")
    enum = serializers.ListField(child=serializers.CharField(), required=False, help_text="枚举值")


class AuditRegistryListColumnSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """审计载荷列表扩展列定义的序列化器。"""

    key = serializers.CharField(help_text="列表列对应的 payload 字段名")
    labelKey = serializers.CharField(help_text="列表列 i18n key")
    width = serializers.IntegerField(required=False, help_text="建议列宽")
    component = serializers.CharField(required=False, allow_blank=True, help_text="自定义列表渲染组件")
    sortable = serializers.BooleanField(required=False, help_text="是否可排序")
    filterable = serializers.BooleanField(required=False, help_text="是否可过滤")


class AuditRegistryPayloadSchemaSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """已注册审计载荷 Schema 元数据的序列化器。"""

    schemaId = serializers.CharField(help_text="payload schema ID")
    version = serializers.IntegerField(help_text="payload schema 版本")
    fields = AuditRegistryPayloadFieldSerializer(many=True, help_text="payload 字段声明")
    listColumns = AuditRegistryListColumnSerializer(many=True, help_text="列表扩展列声明")
    detailComponent = serializers.CharField(required=False, allow_blank=True, help_text="自定义详情组件")
    listComponent = serializers.CharField(required=False, allow_blank=True, help_text="自定义列表组件")


class AuditRegistryDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """聚合全部审计注册元数据的响应序列化器。"""

    categories = AuditRegistryCategorySerializer(many=True, help_text="审计分类列表")
    modules = AuditRegistryModuleSerializer(many=True, help_text="审计模块列表")
    actions = AuditRegistryActionSerializer(many=True, help_text="审计动作列表")
    schemas = AuditRegistryPayloadSchemaSerializer(many=True, help_text="审计 payload schema 列表")


AuditOperationPageResponseSerializer = response_serializer(
    "AuditOperationPageResponseSerializer",
    AuditOperationPageDataSerializer,
    data_help_text="操作审计分页列表数据",
    module=__name__,
)
AuditAccessPageResponseSerializer = response_serializer(
    "AuditAccessPageResponseSerializer",
    AuditAccessPageDataSerializer,
    data_help_text="访问审计分页列表数据",
    module=__name__,
)
AuditFileChangePageResponseSerializer = response_serializer(
    "AuditFileChangePageResponseSerializer",
    AuditFileChangePageDataSerializer,
    data_help_text="文件变更审计分页列表数据",
    module=__name__,
)
AuditSystemPageResponseSerializer = response_serializer(
    "AuditSystemPageResponseSerializer",
    AuditSystemPageDataSerializer,
    data_help_text="系统审计分页列表数据",
    module=__name__,
)
AuditSessionPageResponseSerializer = response_serializer(
    "AuditSessionPageResponseSerializer",
    AuditSessionPageDataSerializer,
    data_help_text="终端会话审计分页列表数据",
    module=__name__,
)
AuditRegistryResponseSerializer = response_serializer(
    "AuditRegistryResponseSerializer",
    AuditRegistryDataSerializer,
    data_help_text="审计注册元数据",
    module=__name__,
)
