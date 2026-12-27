from django.apps import AppConfig
from src.util.logger import Log


class MessageConfig(AppConfig):
    """消息模块的 Django 应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.message'

    def ready(self):
        """注册内存态事件订阅、仪表盘组件与异步任务处理器。"""
        # 仅注册内存事件订阅与任务处理器，不触碰数据库、不启动线程，符合 ready() 约束
        self._register_subscribers()
        self._register_dashboard()
        self._register_worker_tasks()

    def _register_worker_tasks(self):
        """导入并注册消息模块的异步 Worker 任务处理器。"""
        try:
            from src.apps.message.tasks import register_message_worker_tasks
            register_message_worker_tasks()
        except Exception as e:
            Log.warning(f"Message: 注册异步分发任务失败: {e}")

    def _register_subscribers(self):
        """向域事件总线和插件事件总线注册通知订阅者。"""
        try:
            from src.apps.message.subscribers import register_notification_subscribers
            register_notification_subscribers()
        except Exception as e:
            # 通知事件订阅缺失在本进程会话期内无重试路径，按失败未自愈处理
            Log.error(f"Message: 注册事件订阅失败: {e}")

    def _register_dashboard(self):
        """注册内置的消息通知仪表盘组件。"""
        try:
            from src.apps.message.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Message: 注册仪表盘组件失败: {e}")
