"""集群命令执行应用的配置入口。"""
from django.apps import AppConfig
from src.util.logger import Log


class CommandExecutionConfig(AppConfig):
    """集群命令执行应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.commandExecution'

    def ready(self):
        """应用就绪钩子：注册内置集群动作 provider。"""
        try:
            from src.apps.core.modules.registry import default_module_registry
            from src.apps.group.commandExecution.providers.shell_provider import ShellActionProvider
            default_module_registry.register_cluster_action_provider(ShellActionProvider())
        except ValueError:
            # Django autoreload 与测试初始化可能多次调用 ready()，重复注册直接忽略。
            return
        except Exception as e:
            Log.warning(f"注册内置集群动作 provider 失败: {e}")
