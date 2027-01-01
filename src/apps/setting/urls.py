"""系统设置 URL 路由：设置读写、Schema、服务器配置与环境检查接口。"""

from django.urls import path
from src.apps.setting import views
from src.apps.setting.api import log_storage

urlpatterns = [
    path('', views.SettingsAPIView.as_view(), name='settings'),
    path('schema', views.SettingsSchemaAPIView.as_view(), name='settings-schema'),
    path('server-config', views.SettingsServerConfigAPIView.as_view(), name='settings-server-config'),
    # 环境检查与环境依赖安装
    path('environment/check', views.SettingsEnvironmentCheckAPIView.as_view(), name='settings-environment-check'),
    path('environment/install', views.SettingsEnvironmentInstallAPIView.as_view(), name='settings-environment-install'),
    path('environment/install-status/<str:task_id>', views.SettingsEnvironmentInstallStatusAPIView.as_view(), name='settings-environment-install-status'),
    # 业务日志多后端存储管理
    path('log-storage/config', log_storage.LogStorageConfigAPIView.as_view(), name='log-storage-config'),
    path('log-storage/health', log_storage.LogStorageHealthAPIView.as_view(), name='log-storage-health'),
    path('log-storage/profiles', log_storage.LogStorageProfilesAPIView.as_view(), name='log-storage-profiles'),
    path('log-storage/profiles/<uuid:profile_id>', log_storage.LogStorageProfileDetailAPIView.as_view(), name='log-storage-profile-detail'),
    path('log-storage/probes', log_storage.LogStorageProbesAPIView.as_view(), name='log-storage-probes'),
    path('log-storage/probes/<uuid:probe_id>', log_storage.LogStorageProbeDetailAPIView.as_view(), name='log-storage-probe-detail'),
    path('log-storage/switches', log_storage.LogStorageSwitchesAPIView.as_view(), name='log-storage-switches'),
    path('log-storage/migrations', log_storage.LogStorageMigrationsAPIView.as_view(), name='log-storage-migrations'),
    path('log-storage/migrations/<uuid:job_id>', log_storage.LogStorageMigrationDetailAPIView.as_view(), name='log-storage-migration-detail'),
    path('log-storage/migrations/<uuid:job_id>/pause', log_storage.LogStorageMigrationActionAPIView.as_view(action='pause'), name='log-storage-migration-pause'),
    path('log-storage/migrations/<uuid:job_id>/resume', log_storage.LogStorageMigrationActionAPIView.as_view(action='resume'), name='log-storage-migration-resume'),
    path('log-storage/migrations/<uuid:job_id>/cancel', log_storage.LogStorageMigrationActionAPIView.as_view(action='cancel'), name='log-storage-migration-cancel'),
    path('log-storage/migrations/<uuid:job_id>/retry', log_storage.LogStorageMigrationActionAPIView.as_view(action='retry'), name='log-storage-migration-retry'),
]
