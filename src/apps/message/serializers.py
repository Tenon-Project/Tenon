from rest_framework import serializers
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class _RejectUnknownFieldsMixin:
    """拒绝请求载荷中未声明未知字段的 DRF 序列化器混入类。"""

    def to_internal_value(self, data):
        """在委托反序列化前检查是否存在未知字段。

        Args:
            data: 原始请求载荷数据。

        Returns:
            父类反序列化校验后的内部数据表示。

        Raises:
            serializers.ValidationError: ``data`` 包含未声明键时抛出。
        """
        if isinstance(data, dict):
            unknown = set(data.keys()) - set(self.fields.keys())
            if unknown:
                raise serializers.ValidationError(
                    {key: "不允许的未知字段" for key in sorted(unknown)}
                )
        return super().to_internal_value(data)


class MessageListQuerySerializer(serializers.Serializer):
    """消息列表查询参数序列化器。"""

    method = serializers.ChoiceField(
        choices=("all", "read", "unread", "starred"),
        required=False,
        default="all",
        help_text="消息读取/星标状态过滤",
    )
    currentPage = serializers.IntegerField(required=False, default=1, min_value=1, help_text="消息列表当前页码")
    page = serializers.IntegerField(required=False, min_value=1, help_text="兼容页码参数")
    pageSize = serializers.IntegerField(
        required=False,
        default=20,
        min_value=1,
        max_value=DEFAULT_MAX_PAGE_SIZE,
        help_text="每页消息数量",
    )
    keyword = serializers.CharField(required=False, allow_blank=True, max_length=100, default="", help_text="搜索关键词")
    category = serializers.CharField(required=False, allow_blank=True, max_length=64, default="", help_text="消息分类过滤")
    level = serializers.ChoiceField(
        choices=("", "info", "success", "warning", "error"),
        required=False,
        default="",
        help_text="消息级别过滤",
    )


class MessageIdQuerySerializer(serializers.Serializer):
    """接受可选消息 ID 的查询参数序列化器。"""

    id = serializers.IntegerField(required=False, help_text="消息 ID")


class MessageStatePatchSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """切换消息已读或星标状态的请求序列化器。"""

    read = serializers.BooleanField(required=False, help_text="标记已读或未读")
    starred = serializers.BooleanField(required=False, help_text="标记星标或取消星标")

    def validate(self, attrs):
        """要求至少提供 ``read`` 或 ``starred`` 字段之一。

        Args:
            attrs: 反序列化后的状态更新属性。

        Returns:
            校验通过后的属性字典。

        Raises:
            serializers.ValidationError: 两个字段均未提供时抛出。
        """
        if "read" not in attrs and "starred" not in attrs:
            raise serializers.ValidationError("至少提供 read 或 starred 字段之一")
        return attrs


class MessageBatchOperateSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """消息批量操作请求序列化器。"""

    action = serializers.ChoiceField(
        choices=("mark_read", "mark_unread", "star", "unstar", "delete"),
        help_text="批量操作类型",
    )
    messageIds = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        min_length=1,
        max_length=200,
        help_text="目标消息 ID 列表（最多 200 条）",
    )


class MessageSendSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """管理员发送站内信与系统公告的请求序列化器。"""

    targetType = serializers.ChoiceField(choices=("all", "groups", "users"), help_text="发送范围")
    userIds = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        required=False,
        default=list,
        max_length=500,
    )
    groupIds = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        required=False,
        default=list,
        max_length=100,
    )
    category = serializers.CharField(required=False, allow_blank=True, max_length=64, default="announcement")
    level = serializers.ChoiceField(choices=("info", "success", "warning", "error"), required=False, default="info")
    title = serializers.CharField(required=False, allow_blank=True, max_length=100, default="")
    content = serializers.CharField(required=False, allow_blank=True, max_length=20000, default="")
    linkUrl = serializers.CharField(required=False, allow_blank=True, max_length=500, default="")
    linkLabel = serializers.CharField(required=False, allow_blank=True, max_length=100, default="")
    templateKey = serializers.CharField(required=False, allow_blank=True, max_length=64, default="")
    variables = serializers.DictField(required=False, default=dict)
    channels = serializers.ListField(
        child=serializers.CharField(max_length=64),
        required=False,
        default=list,
    )


class MessageTemplateUpsertSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """创建或更新消息模板的请求序列化器。"""

    key = serializers.CharField(required=False, allow_blank=True, max_length=64)
    name = serializers.CharField(required=False, allow_blank=True, max_length=100, default="")
    description = serializers.CharField(required=False, allow_blank=True, max_length=255, default="")
    category = serializers.CharField(required=False, allow_blank=True, max_length=64, default="system")
    level = serializers.ChoiceField(choices=("info", "success", "warning", "error"), required=False, default="info")
    titleTemplate = serializers.CharField(required=False, allow_blank=True, max_length=200, default="")
    contentTemplate = serializers.CharField(required=False, allow_blank=True, max_length=50000, default="")
    linkLabelTemplate = serializers.CharField(required=False, allow_blank=True, max_length=100, default="")
    enabled = serializers.BooleanField(required=False, default=True)
    channels = serializers.ListField(child=serializers.CharField(max_length=64), required=False, default=list)
    variables = serializers.ListField(child=serializers.DictField(), required=False, default=list)
    channelTemplates = serializers.DictField(required=False, default=dict)


class MessageTemplatePreviewSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """预览渠道消息模板的请求序列化器。"""

    channelId = serializers.CharField(required=False, default="site", max_length=64)
    format = serializers.CharField(required=False, default="text", max_length=32)
    titleTemplate = serializers.CharField(required=False, allow_blank=True, default="", max_length=200)
    contentTemplate = serializers.CharField(required=False, allow_blank=True, default="", max_length=50000)
    designSchema = serializers.DictField(required=False, default=dict)
    paramMapping = serializers.DictField(required=False, default=dict)
    level = serializers.ChoiceField(choices=("info", "success", "warning", "error"), required=False, default="info")
    variables = serializers.DictField(required=False, default=dict)


class MessageTemplateTestEmailSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """发送模板测试邮件的请求序列化器。"""

    recipientEmail = serializers.EmailField(required=True, help_text="测试收件邮箱")
    subjectTemplate = serializers.CharField(required=False, allow_blank=True, default="", max_length=200)
    format = serializers.ChoiceField(choices=("visual", "html"), required=False, default="visual")
    contentTemplate = serializers.CharField(required=False, allow_blank=True, default="", max_length=50000)
    designSchema = serializers.DictField(required=False, default=dict)
    level = serializers.ChoiceField(choices=("info", "success", "warning", "error"), required=False, default="info")
    variables = serializers.DictField(required=False, default=dict)


class MessageListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """描述单条消息记录的响应序列化器。"""

    id = serializers.IntegerField(help_text="消息 ID")
    title = serializers.CharField(allow_blank=True, allow_null=True, help_text="消息标题")
    content = serializers.CharField(allow_blank=True, allow_null=True, help_text="消息内容")
    category = serializers.CharField(allow_blank=True, required=False, help_text="消息分类")
    level = serializers.CharField(allow_blank=True, required=False, help_text="消息级别")
    source = serializers.CharField(allow_blank=True, required=False, help_text="消息来源")
    templateKey = serializers.CharField(allow_blank=True, required=False, help_text="模板标识")
    noticePresentation = serializers.DictField(required=False, help_text="可选插件纯文本结构化详情")
    senderName = serializers.CharField(allow_blank=True, required=False, help_text="发送人名称")
    linkUrl = serializers.CharField(allow_blank=True, help_text="站内跳转地址")
    linkLabel = serializers.CharField(allow_blank=True, help_text="跳转按钮文案")
    createTime = serializers.CharField(help_text="消息创建时间")
    read = serializers.BooleanField(help_text="消息是否已读")
    readAt = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="已读时间")
    starred = serializers.BooleanField(required=False, help_text="是否星标")


class MessageListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """描述分页消息列表与汇总统计的响应序列化器。"""

    list = MessageListItemSerializer(many=True, help_text="消息列表")
    maxPage = serializers.IntegerField(help_text="消息列表最大页数")
    totalCount = serializers.IntegerField(required=False, help_text="筛选后总数")
    unread = serializers.IntegerField(help_text="未读消息数量")
    read = serializers.IntegerField(help_text="已读消息数量")
    starred = serializers.IntegerField(required=False, help_text="星标消息数量")
    total = serializers.IntegerField(help_text="消息总数")
    categoryUnread = serializers.DictField(required=False, help_text="按分类未读统计")


MessageListResponseSerializer = response_serializer(
    "MessageListResponseSerializer",
    MessageListDataSerializer,
    data_help_text="消息分页列表与读未读统计数据",
    module=__name__,
)
MessageDetailResponseSerializer = response_serializer(
    "MessageDetailResponseSerializer",
    MessageListItemSerializer,
    data_help_text="消息详情：结构化正文、分类级别与状态",
    module=__name__,
)
MessageUnreadCountResponseSerializer = response_serializer(
    "MessageUnreadCountResponseSerializer",
    data_field=serializers.IntegerField(required=False, help_text="未读消息数量"),
    module=__name__,
)
MessageOperationResponseSerializer = response_serializer(
    "MessageOperationResponseSerializer",
    data_field=serializers.DictField(required=False, allow_null=True),
    data_help_text="消息操作结果",
    module=__name__,
)
MessageGenericDataResponseSerializer = response_serializer(
    "MessageGenericDataResponseSerializer",
    data_field=serializers.JSONField(required=False, allow_null=True),
    data_help_text="消息元数据或模板响应数据",
    module=__name__,
)
