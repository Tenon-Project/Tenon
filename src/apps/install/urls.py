"""安装向导模块的 URL 路由表：安装状态、环境检查、分步校验与完成接口。"""

from django.urls import path
from src.apps.install import views
from src.apps.install.event_stream import InstallProgressStreamSSEView

urlpatterns = [
    path('status', views.InstallStatusAPIView.as_view(), name='install-status'),
    # 前端调用 /api/install/state，与 status 指向同一视图，保留别名以免前端断链
    path('state', views.InstallStatusAPIView.as_view(), name='install-state'),
    path('stream/sse', InstallProgressStreamSSEView.as_view(), name='install-progress-stream-sse'),
    path('initial-data', views.InstallInitialDataAPIView.as_view(), name='install-initial-data'),
    path('check-env', views.InstallCheckEnvAPIView.as_view(), name='install-check-env'),
    path('validate/admin', views.InstallValidateAdminAPIView.as_view(), name='install-validate-admin'),
    path('validate/basic-config', views.InstallValidateBasicConfigAPIView.as_view(), name='install-validate-basic-config'),
    path('validate/database', views.InstallValidateDatabaseAPIView.as_view(), name='install-validate-database'),
    path('validate/redis', views.InstallValidateRedisAPIView.as_view(), name='install-validate-redis'),
    path('validate/security', views.InstallValidateSecurityAPIView.as_view(), name='install-validate-security'),
    path('test-email', views.InstallTestEmailAPIView.as_view(), name='install-test-email'),
    path('validate/external-services', views.InstallValidateExternalServicesAPIView.as_view(), name='install-validate-external'),
    path('complete', views.InstallCompleteAPIView.as_view(), name='install-complete'),
]
