"""节点管理应用配置：初始化数据目录并注册仪表盘、签名密钥与断连钩子。"""

import os.path

from django.apps import AppConfig, apps
from src.util.logger import Log


class _DbNodeSigningSecretProvider:
    """延迟读取节点签名密钥的适配器（ready 时不访问数据库）。"""

    def get_signing_secret(self, node_uuid: str) -> str:
        """按节点 UUID 查询节点签名密钥；节点不存在时返回空字符串。"""
        from src.apps.node_manager.models import Node
        from src.apps.node_manager.utils.nodeUtil import get_node_token_secret

        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            return ""
        return str(get_node_token_secret(node) or "")


class NodeManagerConfig(AppConfig):
    """节点管理应用配置：初始化终端录像与集群任务/命令结果数据目录。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.node_manager'
    terminal_record_save_dir: str
    group_task_result_save_dir: str
    group_command_result_save_dir: str

    def __init__(self, app_name, app_module):
        """初始化应用配置，创建终端录像与集群任务/命令运行结果数据目录。"""
        super().__init__(app_name, app_module)
        data_save_base_path = os.path.join(os.getcwd(), "data")
        os.makedirs(data_save_base_path, exist_ok=True)

        def __create_dir(dir_name) -> str:
            """在数据保存根目录下创建指定子目录并返回其路径。"""
            target_dir = os.path.join(data_save_base_path, dir_name)
            os.makedirs(target_dir, exist_ok=True)
            return str(target_dir)

        self.terminal_record_save_dir = __create_dir('terminal_session_record')
        self.group_task_result_save_dir = __create_dir('group_task_run_result')
        self.group_command_result_save_dir = __create_dir('group_command_run_result')

    def ready(self):
        """注册仪表盘组件、节点签名密钥提供器与证书吊销断连钩子。"""
        self._register_dashboard()
        self._register_signing_provider()
        self._register_gateway_disconnect_hook()

    def _register_dashboard(self):
        """注册节点管理仪表盘组件；失败时记录告警并跳过。"""
        try:
            from src.apps.node_manager.dashboard import register_dashboard
            register_dashboard()
        except Exception as e:
            Log.warning(f"Node Manager: 注册仪表盘组件失败: {e}")

    def _register_signing_provider(self):
        """向实时网关客户端注册节点签名密钥提供器；失败时记录告警并跳过。"""
        try:
            from src.apps.core.realtime.gateway_client import register_node_signing_secret_provider
            register_node_signing_secret_provider(_DbNodeSigningSecretProvider())
        except Exception as e:
            Log.warning(f"Node Manager: 注册节点签名密钥提供器失败: {e}")

    def _register_gateway_disconnect_hook(self):
        """注册证书吊销断连钩子；失败时记录告警并跳过。"""
        try:
            from src.apps.node_manager.pki.revocation import register_gateway_disconnect_hook

            def _disconnect(node_uuid: str, reason: str) -> None:
                """主动断开指定节点的实时网关连接。"""
                from src.apps.core.realtime.gateway_client import default_gateway_client

                default_gateway_client.disconnect_node_sync(node_uuid, reason=reason)

            register_gateway_disconnect_hook(_disconnect)
        except Exception as e:
            Log.warning(f"Node Manager: 注册证书吊销断连钩子失败: {e}")
