"""数据大屏 URL 路由：SSE 数据流、数据查询、配置与 Hook 接口。"""

from django.urls import path
from src.apps.screen import views
from src.apps.screen.sse import ScreenStreamSSEView

urlpatterns = [
    path('stream', ScreenStreamSSEView.as_view(), name='screen-stream-sse'),
    path('data', views.ScreenDataAPIView.as_view(), name='screen-data'),
    path('config', views.ScreenConfigAPIView.as_view(), name='screen-config'),
    path('config/save', views.ScreenConfigSaveAPIView.as_view(), name='screen-config-save'),
    path('hooks', views.ScreenHooksAPIView.as_view(), name='screen-hooks'),
]
