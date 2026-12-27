"""定时集群任务应用的配置入口。"""
from django.apps import AppConfig
from src.util.logger import Log


class GroupTaskConfig(AppConfig):
    """定时集群任务应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.group_task'

    def ready(self):
        """应用就绪钩子：注册仪表盘组件与 DAG 事件订阅。"""
        self._register_dashboard()
        self._register_dag_subscribers()

    def _register_dashboard(self):
        """注册集群任务仪表盘组件，失败仅记录告警。"""
        try:
            from src.apps.group.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Group Task: 注册仪表盘组件失败: {e}")

    def _register_dag_subscribers(self):
        """注册 DAG 事件订阅器，失败仅记录告警。"""
        try:
            from src.apps.group.group_task.subscribers import register_dag_subscribers
            register_dag_subscribers()
        except Exception as e:
            Log.warning(f"Group Task: 注册 DAG 事件订阅失败: {e}")
