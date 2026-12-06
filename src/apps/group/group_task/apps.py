from django.apps import AppConfig
from src.util.logger import Log


class GroupTaskConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.group_task'

    def ready(self):
        self._register_dashboard()
        self._register_dag_subscribers()

    def _register_dashboard(self):
        try:
            from src.apps.group.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Group Task: 注册仪表盘组件失败: {e}")

    def _register_dag_subscribers(self):
        try:
            from src.apps.group.group_task.subscribers import register_dag_subscribers
            register_dag_subscribers()
        except Exception as e:
            Log.warning(f"Group Task: 注册 DAG 事件订阅失败: {e}")
