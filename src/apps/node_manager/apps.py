import os.path

from django.apps import AppConfig, apps
from src.util.logger import Log


class NodeManagerConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.node_manager'
    terminal_record_save_dir: str
    group_task_result_save_dir: str
    group_command_result_save_dir: str

    def __init__(self, app_name, app_module):
        super().__init__(app_name, app_module)
        data_save_base_path = os.path.join(os.getcwd(), "data")
        os.makedirs(data_save_base_path, exist_ok=True)

        def __create_dir(dir_name) -> str:
            target_dir = os.path.join(data_save_base_path, dir_name)
            os.makedirs(target_dir, exist_ok=True)
            return str(target_dir)

        self.terminal_record_save_dir = __create_dir('terminal_session_record')
        self.group_task_result_save_dir = __create_dir('group_task_run_result')
        self.group_command_result_save_dir = __create_dir('group_command_run_result')

    def ready(self):
        self._register_dashboard()

    def _register_dashboard(self):
        try:
            from src.apps.node_manager.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Node Manager: 注册仪表盘组件失败: {e}")
