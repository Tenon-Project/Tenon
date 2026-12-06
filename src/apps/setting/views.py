from drf_spectacular.utils import extend_schema
from src.util.drf_views import SerializerAPIView

from src.apps.setting.api import settings
from src.apps.setting.serializers import (
    SettingsResponseSerializer,
    SettingsSchemaResponseSerializer,
    SettingsServerConfigResponseSerializer,
    SettingsUpdateSerializer,
)


class SettingsAPIView(SerializerAPIView):
    request_serializer_classes = {"put": SettingsUpdateSerializer}
    response_serializer_classes = {
        "get": SettingsResponseSerializer,
        "put": SettingsResponseSerializer,
    }

    @extend_schema(responses=SettingsResponseSerializer)
    def get(self, request):
        return settings.getSetting(request)

    @extend_schema(request=SettingsUpdateSerializer, responses=SettingsResponseSerializer)
    def put(self, request):
        return settings.editSetting(request)


class SettingsSchemaAPIView(SerializerAPIView):
    response_serializer_class = SettingsSchemaResponseSerializer

    @extend_schema(responses=SettingsSchemaResponseSerializer)
    def get(self, request):
        return settings.getSettingSchema(request)


class SettingsServerConfigAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(responses=SettingsServerConfigResponseSerializer)
    def get(self, request):
        return settings.getPageConfig(request)


class SettingsEnvironmentCheckAPIView(SerializerAPIView):
    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(responses=SettingsServerConfigResponseSerializer)
    def get(self, request):
        return settings.checkEnvironment(request)


class SettingsEnvironmentInstallAPIView(SerializerAPIView):
    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(request=None, responses=SettingsServerConfigResponseSerializer)
    def post(self, request):
        return settings.installEnvironment(request)


class SettingsEnvironmentInstallStatusAPIView(SerializerAPIView):
    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(responses=SettingsServerConfigResponseSerializer)
    def get(self, request, task_id):
        return settings.getEnvironmentInstallStatus(request, task_id)
