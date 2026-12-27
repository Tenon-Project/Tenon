from django.apps import AppConfig
from src.util.logger import Log


class AuditConfig(AppConfig):
    """审计模块的 Django 应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.audit'

    def __init__(self, app_name, app_module):
        """初始化审计应用配置。

        Args:
            app_name: 应用的完整 Python 点分路径。
            app_module: 已导入的应用模块对象。
        """
        super().__init__(app_name, app_module)

    def ready(self):
        """在应用启动时注册审计事件订阅与仪表盘组件。"""
        self._register_subscribers()
        self._register_dashboard()

    def _register_subscribers(self):
        """向核心事件总线注册审计落库订阅处理器。"""
        try:
            from src.apps.audit.subscribers import register_audit_subscribers
            register_audit_subscribers()
        except Exception as e:
            # 本进程会话期内审计订阅永久缺失且无重试路径，按失败未自愈处理
            Log.error(f"Audit: 注册事件订阅失败: {e}")

    def _register_dashboard(self):
        """注册内置的审计日志流仪表盘模块。"""
        try:
            from src.apps.audit.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Audit: 注册仪表盘组件失败: {e}")
