from django.apps import AppConfig
from src.util.logger import Log


class DashboardConfig(AppConfig):
    """仪表盘应用的 Django AppConfig 配置类。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.dashboard'

    def ready(self):
        """初始化仪表盘注册表并注册 SSE 信号接收器。"""
        try:
            from src.apps.dashboard.modules.registry import initialize_dashboard_registry

            initialize_dashboard_registry()
        except Exception as exc:
            Log.warning(f"Dashboard: 初始化内置仪表盘注册表失败: {exc}")

        try:
            # 注册 Dashboard SSE 信号接收器（此前仅在 URL 导入时才加载）。
            from src.apps.dashboard import event_stream  # noqa: F401
        except Exception as exc:
            Log.warning(f"Dashboard: 注册 SSE 信号失败: {exc}")
