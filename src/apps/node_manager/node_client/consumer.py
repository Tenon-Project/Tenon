import asyncio

from src.apps.node_manager.entity.alarm_setting import AlarmSetting
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.node_client import commands, files, lifecycle, plugins, process, remote_desktop, runtime, telemetry, terminal
from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS
from src.apps.node_manager.services.node_session import NodeSession
from src.apps.setting.entity import Config
from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer


class node_client(AsyncBaseConsumer):
    __auth: bool = False
    __alarm: bool = False
    __alarm_setting: AlarmSetting
    __alarm_status: dict = None
    __get_process_list: bool = False
    __check_get_process_list_activity_task: asyncio.Task | None = None
    __check_node_timeout_task: asyncio.Task | None = None
    __config: Config
    __node_uuid: str
    __node: Node
    __node_base_info: Node_BaseInfo
    __node_terminal_record_dir: str
    __init_tty_queue: dict[str, str]
    __tty_uuid: dict[str, str]
    __terminal_record_fd: dict[str, object]
    __task: list | dict
    __file_manager_request_senders: dict[str, str]
    __docker_manager_request_senders: dict[str, dict]
    __loop: asyncio.AbstractEventLoop = None
    __closing: bool = False
    __session: NodeSession = None
    __name: str = None
    __ip: str = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.__init_tty_queue = {}
        self.__tty_uuid = {}
        self.__terminal_record_fd = {}
        self.__task = []
        self.__file_manager_request_senders = {}
        self.__docker_manager_request_senders = {}
        self.__closing = False
        self.__session = None
        self.__check_get_process_list_activity_task = None
        self.__check_node_timeout_task = None

    @property
    def session(self) -> NodeSession | None:
        return self.__session

    async def connect(self):
        await lifecycle.connect(self)

    async def disconnect(self, close_code):
        await lifecycle.disconnect(self, close_code)

    async def receive(self, *args, **kwargs):
        await lifecycle.receive(self, *args, **kwargs)


node_client.connect_terminal = terminal.connect_terminal
node_client.close_terminal = terminal.close_terminal
node_client.terminal_resize = terminal.terminal_resize
node_client.input_command = terminal.input_command
node_client.start_get_process_list = process.start_get_process_list
node_client.kill_process = process.kill_process
node_client.remote_desktop_prepare = remote_desktop.remote_desktop_prepare
node_client.remote_desktop_close = remote_desktop.remote_desktop_close
node_client.reload_alarm_setting = telemetry.reload_alarm_setting
node_client.file_manager_action = files.file_manager_action
node_client.docker_action = files.docker_action
node_client.plugin_uninstall = plugins.plugin_uninstall
node_client.group_task_change = commands.group_task_change
node_client.run_shell = commands.run_shell
node_client.download_files = commands.download_files
node_client.send_message = runtime.send_message
node_client.plugin_sync = plugins.plugin_sync
node_client.collect_drift_probe = commands.collect_drift_probe

node_client._node_client__sync_plugin_runtime_state = plugins.sync_plugin_runtime_state
node_client._node_client__refresh_node_info = telemetry.refresh_node_info_action
node_client._node_client__validate_running_data = staticmethod(telemetry.validate_running_data)
node_client._node_client__save_running_data = telemetry.save_running_data
node_client._node_client__upload_node_msg = telemetry.upload_node_msg
node_client._node_client__load_alarm_setting = telemetry.load_alarm_setting
node_client._node_client__clean_all_activity_alarm_events = telemetry.clean_all_activity_alarm_events
node_client._node_client__handle_alarm_event = telemetry.handle_alarm_event
node_client._node_client__general_send_alarm_event = telemetry.general_send_alarm_event
node_client._node_client__network_send_alarm_event = telemetry.network_send_alarm_event
node_client._node_client__disk_send_alarm_event = telemetry.disk_send_alarm_event
node_client._node_client__remote_desktop_ready = remote_desktop.remote_desktop_ready
node_client._node_client__remote_desktop_error = remote_desktop.remote_desktop_error
node_client._node_client__plugin_uninstall_result = plugins.plugin_uninstall_result
node_client._node_client__create_terminal_session = terminal.create_terminal_session
node_client._node_client__handle_terminal_login_failed = terminal.handle_terminal_login_failed
node_client._node_client__terminal_ready = terminal.terminal_ready
node_client._node_client__terminal_not_enabled = terminal.terminal_not_enabled
node_client._node_client__handle_terminal_output = terminal.handle_terminal_output
node_client._node_client__close_terminal_resources = terminal.close_terminal_resources
node_client._node_client__handle_ping = runtime.handle_ping
node_client._node_client__handle_heartbeat = runtime.handle_heartbeat
node_client._node_client__handle_handshake = runtime.handle_handshake
node_client._node_client__update_node_usage_update = runtime.update_node_usage_update
node_client._node_client__node_offline = runtime.node_offline
node_client._node_client__node_online = runtime.node_online
node_client._node_client__update_cache_timeout = runtime.update_cache_timeout
node_client._node_client__process_list = runtime.process_list
node_client._sanitize_process_list = staticmethod(runtime.sanitize_process_list)
node_client._node_client__cleanup_request_senders = staticmethod(runtime.cleanup_request_senders)
node_client._node_client__send_pending_overflow = runtime.send_pending_overflow
node_client._node_client__send_control_group = runtime.send_control_group
node_client._node_client__file_manager_result = files.file_manager_result
node_client._node_client__docker_manager_result = files.docker_manager_result
node_client._node_client__update_file_progress_status = files.update_file_progress_status
node_client._node_client__abort_file_distribution = files.abort_file_distribution
node_client._node_client__file_download_success = files.file_download_success
node_client._node_client__file_download_failure = files.file_download_failure
node_client._node_client__execute_start = commands.execute_start
node_client._node_client__execute_output = commands.execute_output
node_client._node_client__execute_stop = commands.execute_stop
node_client._node_client__task_process_start = commands.task_process_start
node_client._node_client__task_process_output = commands.task_process_output
node_client._node_client__task_process_stop = commands.task_process_stop
node_client._node_client__check_get_process_list_activity = runtime.check_get_process_list_activity
node_client._node_client__check_node_timeout = runtime.check_node_timeout
node_client._node_client__cancel_runtime_tasks = runtime.cancel_runtime_tasks

node_client.actions = WEBSOCKET_ACTIONS
