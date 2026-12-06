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
    permission_classes = [IsAuthenticated, HasCapability(VIEW_DATA_SCREEN)]
    response_serializer_class = ScreenDataResponseSerializer

    @extend_schema(responses=ScreenDataResponseSerializer)
    def get(self, request):
        return screen.view_data(request)


class ScreenConfigAPIView(SerializerAPIView):
    permission_classes = [IsAuthenticated, HasCapability(VIEW_DATA_SCREEN)]
    response_serializer_class = ScreenConfigResponseSerializer

    @extend_schema(responses=ScreenConfigResponseSerializer)
    def get(self, request):
        return screen.get_screen_config(request)


class ScreenConfigSaveAPIView(SerializerAPIView):
    permission_classes = [IsAuthenticated, HasCapability("screen.manage")]
    request_serializer_classes = {"put": ScreenLayoutSerializer}
    response_serializer_classes = {"put": ScreenSaveResponseSerializer}

    @extend_schema(request=ScreenLayoutSerializer, responses=ScreenSaveResponseSerializer)
    def put(self, request):
        return screen.save_screen_config(request)


class ScreenHooksAPIView(SerializerAPIView):
    permission_classes = [IsAuthenticated, HasCapability(VIEW_DATA_SCREEN)]
    response_serializer_class = ScreenHooksResponseSerializer

    @extend_schema(responses=ScreenHooksResponseSerializer)
    def get(self, request):
        return get_screen_hooks(request)
