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
    response_serializer_class = MessageGenericDataResponseSerializer

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request):
        return message.get_meta(request)


class MessageListAPIView(SerializerAPIView):
    query_serializer_classes = {"get": MessageListQuerySerializer}
    response_serializer_classes = {
        "get": MessageListResponseSerializer,
        "put": MessageOperationResponseSerializer,
        "delete": MessageOperationResponseSerializer,
    }

    @extend_schema(parameters=[MessageListQuerySerializer], responses=MessageListResponseSerializer)
    def get(self, request):
        return message.get_message_list(request)

    @extend_schema(request=None, responses=MessageOperationResponseSerializer)
    def put(self, request):
        return message.read_all(request)

    @extend_schema(request=None, responses=MessageOperationResponseSerializer)
    def delete(self, request):
        return message.delete_all(request)


class MessageDetailAPIView(SerializerAPIView):
    query_serializer_classes = {"delete": MessageIdQuerySerializer}
    request_serializer_classes = {"patch": MessageStatePatchSerializer}
    response_serializer_classes = {
        "get": MessageDetailResponseSerializer,
        "patch": MessageDetailResponseSerializer,
        "delete": MessageOperationResponseSerializer,
    }

    @extend_schema(responses=MessageDetailResponseSerializer)
    def get(self, request, message_id):
        return message.get_by_id(request, message_id=message_id)

    @extend_schema(request=MessageStatePatchSerializer, responses=MessageDetailResponseSerializer)
    def patch(self, request, message_id):
        return message.update_state_by_id(request, message_id=message_id)

    @extend_schema(parameters=[MessageIdQuerySerializer], request=None, responses=MessageOperationResponseSerializer)
    def delete(self, request, message_id):
        return message.delete_by_id(request, message_id=message_id)


class MessageBatchAPIView(SerializerAPIView):
    request_serializer_classes = {"post": MessageBatchOperateSerializer}
    response_serializer_classes = {"post": MessageOperationResponseSerializer}

    @extend_schema(request=MessageBatchOperateSerializer, responses=MessageOperationResponseSerializer)
    def post(self, request):
        return message.batch_operate(request)


class MessageUnreadAPIView(SerializerAPIView):
    response_serializer_class = MessageUnreadCountResponseSerializer

    @extend_schema(responses=MessageUnreadCountResponseSerializer)
    def get(self, request):
        return message.get_unread(request)


class MessageRecipientsAPIView(SerializerAPIView):
    response_serializer_class = MessageGenericDataResponseSerializer

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request):
        return message.list_recipients(request)


class MessageSendAPIView(SerializerAPIView):
    request_serializer_classes = {"post": MessageSendSerializer}
    response_serializer_classes = {"post": MessageOperationResponseSerializer}

    @extend_schema(request=MessageSendSerializer, responses=MessageOperationResponseSerializer)
    def post(self, request):
        return message.send_admin_message(request)


class MessageTemplateListAPIView(SerializerAPIView):
    request_serializer_classes = {"post": MessageTemplateUpsertSerializer}
    response_serializer_classes = {
        "get": MessageGenericDataResponseSerializer,
        "post": MessageGenericDataResponseSerializer,
    }

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request):
        return message.list_templates(request)

    @extend_schema(request=MessageTemplateUpsertSerializer, responses=MessageGenericDataResponseSerializer)
    def post(self, request):
        return message.create_template(request)


class MessageTemplateDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": MessageTemplateUpsertSerializer}
    response_serializer_classes = {
        "get": MessageGenericDataResponseSerializer,
        "put": MessageGenericDataResponseSerializer,
        "delete": MessageGenericDataResponseSerializer,
    }

    @extend_schema(responses=MessageGenericDataResponseSerializer)
    def get(self, request, template_key):
        return message.get_template_detail(request, template_key=template_key)

    @extend_schema(request=MessageTemplateUpsertSerializer, responses=MessageGenericDataResponseSerializer)
    def put(self, request, template_key):
        return message.update_template(request, template_key=template_key)

    @extend_schema(request=None, responses=MessageGenericDataResponseSerializer)
    def delete(self, request, template_key):
        return message.delete_or_reset_template(request, template_key=template_key)


class MessageTemplatePreviewAPIView(SerializerAPIView):
    request_serializer_classes = {"post": MessageTemplatePreviewSerializer}
    response_serializer_classes = {"post": MessageGenericDataResponseSerializer}

    @extend_schema(request=MessageTemplatePreviewSerializer, responses=MessageGenericDataResponseSerializer)
    def post(self, request):
        return message.preview_template(request)


class MessageTemplateTestEmailAPIView(SerializerAPIView):
    request_serializer_classes = {"post": MessageTemplateTestEmailSerializer}
    response_serializer_classes = {"post": MessageOperationResponseSerializer}

    @extend_schema(request=MessageTemplateTestEmailSerializer, responses=MessageOperationResponseSerializer)
    def post(self, request):
        return message.send_test_email(request)
