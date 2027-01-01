"""渲染节点客户端 config.toml：服务器连接、安全开关与插件运行时限额。"""
from __future__ import annotations

from collections.abc import Mapping
import json
from urllib.parse import urlsplit
from uuid import UUID

from src.apps.node_manager.services.node_installer.safe_config import normalize_safe_config


def _quote_toml(value: str) -> str:
    """把字符串转义为合法 TOML 基本字符串（完整转义控制字符，含 \\n/\\r/\\t/\\x7f）。"""
    return json.dumps(str(value or ""), ensure_ascii=False).replace("\x7f", "\\u007f")


def _format_toml_bool(value: bool) -> str:
    """把布尔值格式化为 TOML 字面量。"""
    return "true" if value else "false"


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


def _render_safe_lines(
    *,
    safe_config: Mapping[str, object] | None = None,
    enable_docker: bool = False,
) -> list[str]:
    """按固定顺序渲染 [safe] 段的全部配置项，确保键唯一且含基线安全约束。"""
    safe = normalize_safe_config(safe_config, enable_docker=enable_docker)
    return [
        f"system_operation = {_format_toml_bool(bool(safe['system_operation']))}",
        f"execute_command = {_format_toml_bool(bool(safe['execute_command']))}",
        f"connect_terminal = {_format_toml_bool(bool(safe['connect_terminal']))}",
        'terminal_default_user = ""',
        f"download_file = {_format_toml_bool(bool(safe['download_file']))}",
        f"process_list = {_format_toml_bool(bool(safe['process_list']))}",
        f"process_kill = {_format_toml_bool(bool(safe['process_kill']))}",
        f"load_plugins = {_format_toml_bool(bool(safe['load_plugins']))}",
        f"load_plugin_dependencies = {_format_toml_bool(bool(safe['load_plugin_dependencies']))}",
        f"allow_plugin_sandbox_disable = {_format_toml_bool(bool(safe['allow_plugin_sandbox_disable']))}",
        f"file_manager = {_format_toml_bool(bool(safe['file_manager']))}",
        f"file_manager_read = {_format_toml_bool(bool(safe['file_manager_read']))}",
        f"file_manager_write = {_format_toml_bool(bool(safe['file_manager_write']))}",
        f"file_manager_delete = {_format_toml_bool(bool(safe['file_manager_delete']))}",
        f"file_manager_chmod = {_format_toml_bool(bool(safe['file_manager_chmod']))}",
        f"file_manager_upload = {_format_toml_bool(bool(safe['file_manager_upload']))}",
        f"remote_desktop = {_format_toml_bool(bool(safe['remote_desktop']))}",
        f"docker_manager = {_format_toml_bool(bool(safe['docker_manager']))}",
        f"docker_image_manage = {_format_toml_bool(bool(safe['docker_image_manage']))}",
        f"docker_container_manage = {_format_toml_bool(bool(safe['docker_container_manage']))}",
        f"docker_network_manage = {_format_toml_bool(bool(safe['docker_network_manage']))}",
        f"docker_volume_manage = {_format_toml_bool(bool(safe['docker_volume_manage']))}",
        f"docker_config_manage = {_format_toml_bool(bool(safe['docker_config_manage']))}",
        f"docker_compose_manage = {_format_toml_bool(bool(safe['docker_compose_manage']))}",
        f"allow_docker_privileged = {_format_toml_bool(bool(safe['allow_docker_privileged']))}",
        f"allow_docker_host_mounts = {_format_toml_bool(bool(safe['allow_docker_host_mounts']))}",
        f"allow_unrestricted_docker_registries = {_format_toml_bool(bool(safe['allow_unrestricted_docker_registries']))}",
        'docker_allowed_registries = "docker.io,registry-1.docker.io,index.docker.io"',
        f"file_manager_root = {_quote_toml(str(safe['file_manager_root']))}",
        f"allow_custom_file_manager_root = {_format_toml_bool(bool(safe['allow_custom_file_manager_root']))}",
        f"allow_file_manager_host_path = {_format_toml_bool(bool(safe['allow_file_manager_host_path']))}",
        f"allow_unknown_ssh_host = {_format_toml_bool(bool(safe['allow_unknown_ssh_host']))}",
        f"allow_custom_download_path = {_format_toml_bool(bool(safe['allow_custom_download_path']))}",
        f"allow_custom_exec_path = {_format_toml_bool(bool(safe['allow_custom_exec_path']))}",
        "allow_insecure_trusted_download_http = false",
        "strict_command_policy = true",
        "node_upgrade = true",
    ]


def render_config_toml(
    *,
    website_url: str,
    node_name: str,
    node_uuid: str,
    node_token: str,
    enable_docker: bool = False,
    safe_config: Mapping[str, object] | None = None,
    trusted_plugin_signing_keys: tuple[str, ...] = (),
    gateway_endpoint: str = "",
    panel_ca_file: str = "",
) -> str:
    """生成完整的节点 config.toml 文本内容。"""
    host, port, enable_ssl = _split_website_url(website_url)
    from urllib.parse import urlsplit
    import os
    configured=os.environ.get("TENON_OS_REPO_PUBLIC_ORIGIN","").rstrip("/")
    # Trust only the independently bootstrapped same panel HTTPS origin, never a plugin or RPC-supplied origin.
    managed=bool(configured and enable_ssl and website_url.rstrip("/")==configured and not urlsplit(configured).username and not urlsplit(configured).path)
    safe_lines = _render_safe_lines(safe_config=safe_config, enable_docker=enable_docker)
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
        *([f"os_repo_origin = {_quote_toml(configured)}"] if managed else []),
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
