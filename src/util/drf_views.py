from rest_framework.generics import GenericAPIView

from src.util.drf_serializers import AnyObjectSerializer, EmptySerializer, serializer_data


class SerializerAPIView(GenericAPIView):
    serializer_class = EmptySerializer
    request_serializer_classes = {}
    query_serializer_classes = {}
    response_serializer_classes = {}
    response_serializer_class = None

    def get_serializer_class(self):
        method = self.request.method.lower() if self.request else ""
        if method in self.request_serializer_classes:
            return self.request_serializer_classes[method]
        if method in {"post", "put", "patch", "delete"}:
            return AnyObjectSerializer
        return self.query_serializer_classes.get(method, self.serializer_class)

    def initial(self, request, *args, **kwargs):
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
        method = self.request.method.lower() if self.request else ""
        return self.response_serializer_classes.get(method, self.response_serializer_class)

    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)
