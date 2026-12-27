from drf_spectacular.utils import extend_schema
from src.util.drf_views import SerializerAPIView

from src.apps.message.api import message
from src.apps.message.serializers import (
    MessageBatchOperateSerializer,
    MessageDetailResponseSerializer,
    MessageGenericDataResponseSerializer,
    MessageIdQuerySerializer,
    MessageListQuerySerializer,
    MessageListResponseSerializer,
    MessageOperationResponseSerializer,
    MessageSendSerializer,
    MessageStatePatchSerializer,
    MessageTemplatePreviewSerializer,
    MessageTemplateTestEmailSerializer,
    MessageTemplateUpsertSerializer,
    MessageUnreadCountResponseSerializer,
)


class MessageMetaAPIView(SerializerAPIView):
    """返回消息分类、级别、渠道及用户权限的 API 视图。"""

    response_serializer_class = MessageGenericDataResponseSerializer

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request):
        """返回消息模块元数据。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含消息元数据的 API 响应。
        """
        return message.get_meta(request)


class MessageListAPIView(SerializerAPIView):
    """消息列表查询、全部标为已读及删除全部已读消息的 API 视图。"""

    query_serializer_classes = {"get": MessageListQuerySerializer}
    response_serializer_classes = {
        "get": MessageListResponseSerializer,
        "put": MessageOperationResponseSerializer,
        "delete": MessageOperationResponseSerializer,
    }

    @extend_schema(parameters=[MessageListQuerySerializer], responses=MessageListResponseSerializer)
    def get(self, request):
        """获取当前用户的分页消息列表。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含消息列表与统计数据的 API 响应。
        """
        return message.get_message_list(request)

    @extend_schema(request=None, responses=MessageOperationResponseSerializer)
    def put(self, request):
        """将当前用户的全部消息标记为已读。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含更新数量的 API 响应。
        """
        return message.read_all(request)

    @extend_schema(request=None, responses=MessageOperationResponseSerializer)
    def delete(self, request):
        """删除当前用户的全部已读消息。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含删除数量的 API 响应。
        """
        return message.delete_all(request)


class MessageDetailAPIView(SerializerAPIView):
    """单条消息详情查询、状态更新及删除的 API 视图。"""

    query_serializer_classes = {"delete": MessageIdQuerySerializer}
    request_serializer_classes = {"patch": MessageStatePatchSerializer}
    response_serializer_classes = {
        "get": MessageDetailResponseSerializer,
        "patch": MessageDetailResponseSerializer,
        "delete": MessageOperationResponseSerializer,
    }

    @extend_schema(responses=MessageDetailResponseSerializer)
    def get(self, request, message_id):
        """获取单条消息详情并自动标记为已读。

        Args:
            request: DRF HTTP 请求对象。
            message_id: 目标消息 ID。

        Returns:
            包含消息详情的 API 响应。
        """
        return message.get_by_id(request, message_id=message_id)

    @extend_schema(request=MessageStatePatchSerializer, responses=MessageDetailResponseSerializer)
    def patch(self, request, message_id):
        """更新单条消息的已读或星标状态。

        Args:
            request: DRF HTTP 请求对象。
            message_id: 目标消息 ID。

        Returns:
            包含更新后消息详情的 API 响应。
        """
        return message.update_state_by_id(request, message_id=message_id)

    @extend_schema(parameters=[MessageIdQuerySerializer], request=None, responses=MessageOperationResponseSerializer)
    def delete(self, request, message_id):
        """删除当前用户的单条消息。

        Args:
            request: DRF HTTP 请求对象。
            message_id: 目标消息 ID。

        Returns:
            API 操作响应。
        """
        return message.delete_by_id(request, message_id=message_id)


class MessageBatchAPIView(SerializerAPIView):
    """对多条消息执行批量操作的 API 视图。"""

    request_serializer_classes = {"post": MessageBatchOperateSerializer}
    response_serializer_classes = {"post": MessageOperationResponseSerializer}

    @extend_schema(request=MessageBatchOperateSerializer, responses=MessageOperationResponseSerializer)
    def post(self, request):
        """对所选消息执行批量操作。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含受影响条数的 API 响应。
        """
        return message.batch_operate(request)


class MessageUnreadAPIView(SerializerAPIView):
    """获取当前用户未读消息数量的 API 视图。"""

    response_serializer_class = MessageUnreadCountResponseSerializer

    @extend_schema(responses=MessageUnreadCountResponseSerializer)
    def get(self, request):
        """返回未读消息数量。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含未读数量的 API 响应。
        """
        return message.get_unread(request)


class MessageRecipientsAPIView(SerializerAPIView):
    """列出管理员发信可选用户与权限组的 API 视图。"""

    response_serializer_class = MessageGenericDataResponseSerializer

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request):
        """返回可选收件人用户与权限组列表。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含收件人选项的 API 响应。
        """
        return message.list_recipients(request)


class MessageSendAPIView(SerializerAPIView):
    """发送管理员编写消息或系统公告的 API 视图。"""

    request_serializer_classes = {"post": MessageSendSerializer}
    response_serializer_classes = {"post": MessageOperationResponseSerializer}

    @extend_schema(request=MessageSendSerializer, responses=MessageOperationResponseSerializer)
    def post(self, request):
        """发送管理员消息或系统公告。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含已投递收件人数量的 API 响应。
        """
        return message.send_admin_message(request)


class MessageTemplateListAPIView(SerializerAPIView):
    """列出消息模板及创建自定义模板的 API 视图。"""

    request_serializer_classes = {"post": MessageTemplateUpsertSerializer}
    response_serializer_classes = {
        "get": MessageGenericDataResponseSerializer,
        "post": MessageGenericDataResponseSerializer,
    }

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request):
        """列出全部已注册消息模板。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含模板列表的 API 响应。
        """
        return message.list_templates(request)

    @extend_schema(request=MessageTemplateUpsertSerializer, responses=MessageGenericDataResponseSerializer)
    def post(self, request):
        """创建新的自定义消息模板。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含新建模板数据的 API 响应。
        """
        return message.create_template(request)


class MessageTemplateDetailAPIView(SerializerAPIView):
    """查询、更新、删除或重置单个消息模板的 API 视图。"""

    request_serializer_classes = {"put": MessageTemplateUpsertSerializer}
    response_serializer_classes = {
        "get": MessageGenericDataResponseSerializer,
        "put": MessageGenericDataResponseSerializer,
        "delete": MessageGenericDataResponseSerializer,
    }

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request, template_key):
        """按模板标识获取单个消息模板详情。

        Args:
            request: DRF HTTP 请求对象。
            template_key: 模板唯一标识。

        Returns:
            包含模板详情的 API 响应。
        """
        return message.get_template_detail(request, template_key=template_key)

    @extend_schema(request=MessageTemplateUpsertSerializer, responses=MessageGenericDataResponseSerializer)
    def put(self, request, template_key):
        """更新或覆写指定消息模板。

        Args:
            request: DRF HTTP 请求对象。
            template_key: 模板唯一标识。

        Returns:
            包含更新后模板数据的 API 响应。
        """
        return message.update_template(request, template_key=template_key)

    @extend_schema(request=None, responses=MessageGenericDataResponseSerializer)
    def delete(self, request, template_key):
        """删除自定义模板或清除覆写恢复默认值。

        Args:
            request: DRF HTTP 请求对象。
            template_key: 模板唯一标识。

        Returns:
            包含操作结果的 API 响应。
        """
        return message.delete_or_reset_template(request, template_key=template_key)


class MessageTemplatePreviewAPIView(SerializerAPIView):
    """实时渲染渠道消息模板预览的 API 视图。"""

    request_serializer_classes = {"post": MessageTemplatePreviewSerializer}
    response_serializer_classes = {"post": MessageGenericDataResponseSerializer}

    @extend_schema(request=MessageTemplatePreviewSerializer, responses=MessageGenericDataResponseSerializer)
    def post(self, request):
        """实时渲染模板预览。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含预览渲染结果的 API 响应。
        """
        return message.preview_template(request)


class MessageTemplateTestEmailAPIView(SerializerAPIView):
    """将模板渲染后的测试邮件入队发送的 API 视图。"""

    request_serializer_classes = {"post": MessageTemplateTestEmailSerializer}
    response_serializer_classes = {"post": MessageOperationResponseSerializer}

    @extend_schema(request=MessageTemplateTestEmailSerializer, responses=MessageOperationResponseSerializer)
    def post(self, request):
        """提交测试邮件异步投递任务。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含入队任务元数据的 API 响应。
        """
        return message.send_test_email(request)
