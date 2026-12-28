"""浏览器消息订阅入口，仅允许当前认证用户管理自己的订阅。"""
from rest_framework import serializers

from src.apps.message.serializers import _RejectUnknownFieldsMixin, MessageGenericDataResponseSerializer
from src.apps.message.services import browser_push
from src.util.drf_views import SerializerAPIView
from src.util.requestUtils import get_user_id_from_request, is_node_request
from src.util.response_serializers import api_success, api_fail


class PushSubscribeSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """注册或更新浏览器消息推送订阅的序列化器。"""

    endpoint = serializers.CharField(max_length=2048, trim_whitespace=False)
    p256dh = serializers.CharField(max_length=100, trim_whitespace=False)
    auth = serializers.CharField(max_length=32, trim_whitespace=False)
    applicationKey = serializers.CharField(max_length=100, trim_whitespace=False)
    showPreview = serializers.BooleanField(required=False)

    def validate(self, attrs):
        """校验推送端点和加密密钥的有效性。

        Args:
            attrs: 反序列化后的订阅请求属性。

        Returns:
            校验通过后的订阅属性字典。

        Raises:
            serializers.ValidationError: 订阅端点或密钥无效时抛出。
        """
        try:
            browser_push.validate_subscription(attrs["endpoint"], attrs["p256dh"], attrs["auth"])
        except ValueError:
            raise serializers.ValidationError("浏览器推送订阅无效") from None
        return attrs


class PushPreviewSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """更新单个推送订阅预览偏好的序列化器。"""

    endpointHash = serializers.RegexField(r"\A[a-f0-9]{64}\Z")
    showPreview = serializers.BooleanField()


class PushUnsubscribeSerializer(_RejectUnknownFieldsMixin, serializers.Serializer):
    """取消单个或全部浏览器推送订阅的序列化器。"""

    endpointHash = serializers.RegexField(r"\A[a-f0-9]{64}\Z", required=False)
    all = serializers.BooleanField(required=False, default=False)

    def validate(self, attrs):
        """确保仅指定 ``endpointHash`` 或 ``all`` 之一。

        Args:
            attrs: 反序列化后的退订请求属性。

        Returns:
            校验通过后的退订属性字典。

        Raises:
            serializers.ValidationError: 同时指定或均未指定两个选项时抛出。
        """
        if bool(attrs.get("endpointHash")) == bool(attrs.get("all")):
            raise serializers.ValidationError("请选择一个订阅或全部订阅")
        return attrs


class BrowserPushAPIView(SerializerAPIView):
    """浏览器消息推送订阅的查询、创建、更新与删除接口。"""

    request_serializer_classes = {"post": PushSubscribeSerializer, "patch": PushPreviewSerializer, "delete": PushUnsubscribeSerializer}
    response_serializer_class = MessageGenericDataResponseSerializer

    def get(self, request):
        """获取当前认证用户的浏览器推送配置。

        Args:
            request: DRF HTTP 请求对象。

        Returns:
            包含公钥和订阅哈希列表的 API 响应。
        """
        user_id = get_user_id_from_request(request)
        if not user_id or is_node_request(request):
            return api_fail(http_status=401, code="NOT_AUTHENTICATED")
        return api_success(data=browser_push.configuration(user_id))

    def post(self, request):
        """为当前认证用户创建或更新浏览器推送订阅。

        Args:
            request: 包含已校验订阅数据的 DRF HTTP 请求对象。

        Returns:
            包含订阅端点哈希或错误状态的 API 响应。
        """
        user_id = get_user_id_from_request(request)
        if not user_id or is_node_request(request):
            return api_fail(http_status=401, code="NOT_AUTHENTICATED")
        data = request.validated_data
        try:
            digest = browser_push.subscribe(user_id=user_id, endpoint=data["endpoint"], p256dh=data["p256dh"],
                                            auth=data["auth"], application_key=data["applicationKey"],
                                            show_preview=data.get("showPreview"))
        except ValueError:
            return api_fail("无法开启浏览器推送，请重新订阅或检查订阅数量。", http_status=409,
                            code="BROWSER_PUSH_SUBSCRIPTION_CONFLICT")
        return api_success(data={"endpointHash": digest})

    def patch(self, request):
        """切换单个订阅的消息内容预览开关。

        Args:
            request: 包含已校验预览设置的 DRF HTTP 请求对象。

        Returns:
            包含更新后推送配置的 API 响应，或 404 错误响应。
        """
        user_id = get_user_id_from_request(request)
        if not user_id or is_node_request(request):
            return api_fail(http_status=401, code="NOT_AUTHENTICATED")
        data = request.validated_data
        if not browser_push.set_preview(user_id=user_id, digest=data["endpointHash"], show=data["showPreview"]):
            return api_fail("浏览器订阅不可用", http_status=404, code="BROWSER_PUSH_SUBSCRIPTION_NOT_FOUND")
        return api_success(data=browser_push.configuration(user_id))

    def delete(self, request):
        """移除当前认证用户的单个或全部浏览器推送订阅。

        Args:
            request: 包含已校验退订数据的 DRF HTTP 请求对象。

        Returns:
            操作成功的 API 响应，未认证时返回 401。
        """
        user_id = get_user_id_from_request(request)
        if not user_id or is_node_request(request):
            return api_fail(http_status=401, code="NOT_AUTHENTICATED")
        browser_push.unsubscribe(user_id=user_id, digest=request.validated_data.get("endpointHash"))
        return api_success()
