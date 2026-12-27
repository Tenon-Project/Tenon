from drf_spectacular.utils import extend_schema
from rest_framework.permissions import IsAuthenticated

from src.apps.auth.permissions import HasCapability
from src.util.drf_views import SerializerAPIView

from src.apps.screen.api import screen
from src.apps.screen.serializers import (
    ScreenConfigResponseSerializer,
    ScreenDataResponseSerializer,
    ScreenHooksResponseSerializer,
    ScreenLayoutSerializer,
    ScreenSaveResponseSerializer,
)
from src.apps.screen.hooks.api import get_screen_hooks

# 数据大屏权限码：与 manifest RouteSpec（api/screen/ → viewDataScreen）、
# 前端路由/菜单/按钮（v-permission="screen.read"）及 SSE 票据二次校验同口径。
# 历史口径仅 IsAuthenticated，导致任何登录用户可直接调用 API 绕过页面
# 权限读到整屏聚合数据（声明权限未实际校验）。IsAuthenticated 保留在最前：
# token 缺失/失效统一 401（P1-15 口径），无权限用户 403。
VIEW_DATA_SCREEN = "screen.read"


class ScreenDataAPIView(SerializerAPIView):
    """数据大屏聚合数据快照接口视图。"""

    permission_classes = [IsAuthenticated, HasCapability(VIEW_DATA_SCREEN)]
    response_serializer_class = ScreenDataResponseSerializer

    @extend_schema(responses=ScreenDataResponseSerializer)
    def get(self, request):
        """获取按当前用户可见范围过滤的大屏聚合数据。

        Args:
            request: 已认证的 GET 请求。

        Returns:
            包含大屏聚合数据的 API 响应。
        """
        return screen.view_data(request)


class ScreenConfigAPIView(SerializerAPIView):
    """数据大屏布局配置读取接口视图。"""

    permission_classes = [IsAuthenticated, HasCapability(VIEW_DATA_SCREEN)]
    response_serializer_class = ScreenConfigResponseSerializer

    @extend_schema(responses=ScreenConfigResponseSerializer)
    def get(self, request):
        """获取当前大屏布局配置与面板定义。

        Args:
            request: 已认证的 GET 请求。

        Returns:
            包含布局配置与定义的 API 响应。
        """
        return screen.get_screen_config(request)


class ScreenConfigSaveAPIView(SerializerAPIView):
    """数据大屏布局配置保存接口视图。"""

    permission_classes = [IsAuthenticated, HasCapability("screen.manage")]
    request_serializer_classes = {"put": ScreenLayoutSerializer}
    response_serializer_classes = {"put": ScreenSaveResponseSerializer}

    @extend_schema(request=ScreenLayoutSerializer, responses=ScreenSaveResponseSerializer)
    def put(self, request):
        """保存大屏布局配置。

        Args:
            request: 携带布局载荷的已认证 PUT 请求。

        Returns:
            表示保存结果的 API 响应。
        """
        return screen.save_screen_config(request)


class ScreenHooksAPIView(SerializerAPIView):
    """数据大屏插件 Hook 配置读取接口视图。"""

    permission_classes = [IsAuthenticated, HasCapability(VIEW_DATA_SCREEN)]
    response_serializer_class = ScreenHooksResponseSerializer

    @extend_schema(responses=ScreenHooksResponseSerializer)
    def get(self, request):
        """获取插件注入的大屏面板与统计卡片 Hook 配置。

        Args:
            request: 已认证的 GET 请求。

        Returns:
            包含 Hook 配置数据的 API 响应。
        """
        return get_screen_hooks(request)
