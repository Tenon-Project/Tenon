from rest_framework.generics import GenericAPIView

from src.util.drf_serializers import AnyObjectSerializer, EmptySerializer, serializer_data


class SerializerAPIView(GenericAPIView):
    """按 HTTP 方法自动选择请求/查询/响应序列化器的 DRF 通用视图基类。"""
    serializer_class = EmptySerializer
    request_serializer_classes = {}
    query_serializer_classes = {}
    response_serializer_classes = {}
    response_serializer_class = None

    def get_serializer_class(self):
        """根据当前请求的 HTTP 方法返回对应的序列化器类。

        Returns:
            匹配的请求或查询序列化器类。
        """
        method = self.request.method.lower() if self.request else ""
        if method in self.request_serializer_classes:
            return self.request_serializer_classes[method]
        if method in {"post", "put", "patch", "delete"}:
            return AnyObjectSerializer
        return self.query_serializer_classes.get(method, self.serializer_class)

    def initial(self, request, *args, **kwargs):
        """在执行业务方法前按配置校验查询参数与请求体。

        Args:
            request: 入站 DRF 请求对象。
            *args: 视图位置参数。
            **kwargs: 视图关键字参数。
        """
        super().initial(request, *args, **kwargs)
        method = request.method.lower()
        if method in self.query_serializer_classes:
            serializer_data(request, self.query_serializer_classes[method], source="query", partial=False)
            request.validated_query_params = request.validated_data
        if method in self.request_serializer_classes:
            serializer_data(request, self.request_serializer_classes[method], source="data", partial=False)
        elif method in {"post", "put", "patch", "delete"}:
            serializer_data(request, AnyObjectSerializer, source="data", partial=True)

    def get_response_serializer_class(self):
        """根据当前请求的 HTTP 方法返回对应的响应序列化器类。

        Returns:
            匹配的响应序列化器类，未配置时返回 ``None``。
        """
        method = self.request.method.lower() if self.request else ""
        return self.response_serializer_classes.get(method, self.response_serializer_class)

    def dispatch(self, request, *args, **kwargs):
        """将请求分发至父类 ``GenericAPIView.dispatch``。

        Args:
            request: 入站 Django/DRF 请求对象。
            *args: 视图位置参数。
            **kwargs: 视图关键字参数。

        Returns:
            视图生成的 HTTP 响应对象。
        """
        return super().dispatch(request, *args, **kwargs)
