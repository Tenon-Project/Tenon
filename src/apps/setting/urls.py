"""系统设置 URL 路由：设置读写、Schema、服务器配置与环境检查接口。"""

from django.urls import path
from src.apps.setting import views

urlpatterns = [
    path('', views.SettingsAPIView.as_view(), name='settings'),
    path('schema', views.SettingsSchemaAPIView.as_view(), name='settings-schema'),
    path('server-config', views.SettingsServerConfigAPIView.as_view(), name='settings-server-config'),
    # 环境检查与环境依赖安装
    path('environment/check', views.SettingsEnvironmentCheckAPIView.as_view(), name='settings-environment-check'),
    path('environment/install', views.SettingsEnvironmentInstallAPIView.as_view(), name='settings-environment-install'),
    path('environment/install-status/<str:task_id>', views.SettingsEnvironmentInstallStatusAPIView.as_view(), name='settings-environment-install-status'),
]
