"""渲染节点客户端 config.toml：服务器连接、安全开关与插件运行时限额。"""
from __future__ import annotations

from urllib.parse import urlsplit
from uuid import UUID


def _quote_toml(value: str) -> str:
    """把字符串转义为 TOML 双引号字面量。"""
    return '"' + str(value or "").replace("\\", "\\\\").replace('"', '\\"') + '"'


def _split_website_url(website_url: str) -> tuple[str, int, bool]:
    """解析面板地址，返回主机、端口与是否启用 SSL。"""
    value = str(website_url or "").strip()
    if "://" not in value:
        value = f"http://{value or '127.0.0.1'}"
    parsed = urlsplit(value)
    enable_ssl = parsed.scheme == "https"
    default_port = 443 if enable_ssl else 80
    host = parsed.hostname or "127.0.0.1"
    return host, int(parsed.port or default_port), enable_ssl


# 新节点安全开关默认值。
# 基础只读/检视类功能默认开启（process_list 进程查看、file_manager 沙箱根内只读
# 浏览），让节点装完即可用节点控制面板的查看类面板；写类/交互类/危险类
# （终端、命令执行、Docker、远程桌面、系统管理等）保持默认关闭，按需开启。
_SAFE_DEFAULT_LINES: tuple[str, ...] = (
    "execute_command = false",
    "connect_terminal = false",
    'terminal_default_user = ""',
    "download_file = false",
    "process_list = true",
    "process_kill = false",
    "load_plugins = false",
    "file_manager = true",
    "file_manager_read = true",
    "file_manager_write = false",
    "file_manager_delete = false",
    "file_manager_chmod = false",
    "file_manager_upload = false",
    "remote_desktop = false",
    "docker_manager = false",
    "docker_image_manage = false",
    "docker_container_manage = false",
    "docker_network_manage = false",
    "docker_volume_manage = false",
    "docker_config_manage = false",
    "docker_compose_manage = false",
    "allow_docker_privileged = false",
    "allow_docker_host_mounts = false",
    "allow_unrestricted_docker_registries = false",
    'docker_allowed_registries = "docker.io,registry-1.docker.io,index.docker.io"',
    'file_manager_root = "data/file_manager"',
    "allow_custom_file_manager_root = false",
    "allow_file_manager_host_path = false",
    "allow_unknown_ssh_host = false",
    "allow_custom_download_path = false",
    "allow_custom_exec_path = false",
    "allow_insecure_trusted_download_http = false",
    "strict_command_policy = true",
    "node_upgrade = true",
)


def render_config_toml(
    *,
    website_url: str,
    node_name: str,
    node_uuid: str,
    node_token: str,
    enable_docker: bool = False,
    trusted_plugin_signing_keys: tuple[str, ...] = (),
    gateway_endpoint: str = "",
    panel_ca_file: str = "",
) -> str:
    """生成完整的节点 config.toml 文本内容。"""
    host, port, enable_ssl = _split_website_url(website_url)
    safe_lines = list(_SAFE_DEFAULT_LINES)
    if enable_docker:
        enabled_docker_keys = {
            "docker_manager",
            "docker_image_manage",
            "docker_container_manage",
        }
        safe_lines = [
            f"{key} = true"
            if (key := line.partition(" = ")[0]) in enabled_docker_keys
            else line
            for line in safe_lines
        ]
    return "\n".join([
        "[server]",
        f"server_host = {_quote_toml(host)}",
        f"server_port = {port}",
        f"enable_SSL = {'true' if enable_ssl else 'false'}",
        f"node_uuid = {_quote_toml(str(UUID(node_uuid)))}",
        f"client_name = {_quote_toml(node_name)}",
        f"client_token = {_quote_toml(node_token)}",
        *([f"gateway_grpc_endpoint = {_quote_toml(gateway_endpoint)}"] if gateway_endpoint else []),
        "require_mtls = true",
        *([f"panel_tls_ca_file = {_quote_toml(panel_ca_file)}"] if panel_ca_file else []),
        'tls_ca_file = ""',
        'tls_client_cert_file = ""',
        'tls_client_key_file = ""',
        "re_connect = true",
        "",
        "[safe]",
        *safe_lines,
        "",
        "[plugin_runtime]",
        "trusted_signing_keys = [" + ", ".join(_quote_toml(value) for value in trusted_plugin_signing_keys) + "]",
        "max_actions_per_plugin = 32",
        "max_channels_per_plugin = 3",
        "max_inflight_actions = 4",
        "max_messages_per_minute = 240",
        "max_messages_per_channel_per_minute = 120",
        "max_payload_bytes = 262144",
        "worker_restart_limit = 3",
        "worker_restart_window_seconds = 300",
        "worker_memory_limit_mb = 256",
        "worker_nofile_limit = 64",
        "worker_process_limit = 32",
        "worker_log_lines_per_minute = 120",
        "worker_log_line_bytes = 4096",
        'sandbox_user = "nobody"',
        "worker_require_os_sandbox = true",
        "",
    ])
