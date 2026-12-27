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
    """读写系统设置的 API 视图。"""

    request_serializer_classes = {"put": SettingsUpdateSerializer}
    response_serializer_classes = {
        "get": SettingsResponseSerializer,
        "put": SettingsResponseSerializer,
    }

    @extend_schema(responses=SettingsResponseSerializer)
    def get(self, request):
        """获取当前系统与插件设置。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含设置值的 DRF 响应。
        """
        return settings.getSetting(request)

    @extend_schema(request=SettingsUpdateSerializer, responses=SettingsResponseSerializer)
    def put(self, request):
        """更新系统与插件设置。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含更新后设置或错误详情的 DRF 响应。
        """
        return settings.editSetting(request)


class SettingsSchemaAPIView(SerializerAPIView):
    """返回系统设置 schema 与导航布局的 API 视图。"""

    response_serializer_class = SettingsSchemaResponseSerializer

    @extend_schema(responses=SettingsSchemaResponseSerializer)
    def get(self, request):
        """获取设置项 schema 及导航分组。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含 schema 与导航数据的 DRF 响应。
        """
        return settings.getSettingSchema(request)


class SettingsServerConfigAPIView(SerializerAPIView):
    """向前端提供最小公开启动配置的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(responses=SettingsServerConfigResponseSerializer)
    def get(self, request):
        """获取公开服务端启动配置。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含安装状态与前端启动标记的 DRF 响应。
        """
        return settings.getPageConfig(request)


class SettingsEnvironmentCheckAPIView(SerializerAPIView):
    """执行环境依赖健康检查的 API 视图。"""

    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(responses=SettingsServerConfigResponseSerializer)
    def get(self, request):
        """获取各环境组件的健康检查结果。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含组件检查结果的 DRF 响应。
        """
        return settings.checkEnvironment(request)


class SettingsEnvironmentInstallAPIView(SerializerAPIView):
    """处理环境组件安装请求的 API 视图。"""

    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(request=None, responses=SettingsServerConfigResponseSerializer)
    def post(self, request):
        """提交环境组件安装请求。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含任务信息或校验错误的 DRF 响应。
        """
        return settings.installEnvironment(request)


class SettingsEnvironmentInstallStatusAPIView(SerializerAPIView):
    """查询环境组件安装任务状态的 API 视图。"""

    response_serializer_class = SettingsServerConfigResponseSerializer

    @extend_schema(responses=SettingsServerConfigResponseSerializer)
    def get(self, request, task_id):
        """获取指定安装任务的执行状态。

        Args:
            request: 传入的 HTTP 请求对象。
            task_id: 安装任务标识。

        Returns:
            包含任务状态详情的 DRF 响应。
        """
        return settings.getEnvironmentInstallStatus(request, task_id)
