from django.apps import AppConfig
from src.util.logger import Log


class MessageConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.message'

    def ready(self):
        # 仅注册内存事件订阅与任务处理器，不触碰数据库、不启动线程，符合 ready() 约束
        self._register_subscribers()
        self._register_dashboard()
        self._register_worker_tasks()

    def _register_worker_tasks(self):
        try:
            from src.apps.message.tasks import register_message_worker_tasks
            register_message_worker_tasks()
        except Exception as e:
            Log.warning(f"Message: 注册异步分发任务失败: {e}")

    def _register_subscribers(self):
        try:
            from src.apps.message.subscribers import register_notification_subscribers
            register_notification_subscribers()
        except Exception as e:
            # 通知事件订阅缺失在本进程会话期内无重试路径，按失败未自愈处理
            Log.error(f"Message: 注册事件订阅失败: {e}")

    def _register_dashboard(self):
        try:
            from src.apps.message.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Message: 注册仪表盘组件失败: {e}")
