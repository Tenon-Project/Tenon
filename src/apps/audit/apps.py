from django.apps import AppConfig
from src.util.logger import Log


class AuditConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.audit'

    def __init__(self, app_name, app_module):
        super().__init__(app_name, app_module)

    def ready(self):
        self._register_subscribers()
        self._register_dashboard()

    def _register_subscribers(self):
        try:
            from src.apps.audit.subscribers import register_audit_subscribers
            register_audit_subscribers()
        except Exception as e:
            # 本进程会话期内审计订阅永久缺失且无重试路径，按失败未自愈处理
            Log.error(f"Audit: 注册事件订阅失败: {e}")

    def _register_dashboard(self):
        try:
            from src.apps.audit.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Audit: 注册仪表盘组件失败: {e}")
