from django.apps import AppConfig
from src.util.logger import Log


class CommandExecutionConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.commandExecution'

    def ready(self):
        try:
            from src.apps.core.modules.registry import default_module_registry
            from src.apps.group.commandExecution.providers.shell_provider import ShellActionProvider
            default_module_registry.register_cluster_action_provider(ShellActionProvider())
        except ValueError:
            # Django autoreload/test setup may call ready() more than once.
            return
        except Exception as e:
            Log.warning(f"注册内置集群动作 provider 失败: {e}")
