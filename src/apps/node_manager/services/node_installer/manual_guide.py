"""节点手动部署引导服务：统一生成权威 config.toml、CA 证书与受控安装命令。"""
from __future__ import annotations

import ntpath
import os
import posixpath
import re
import shlex
from collections.abc import Mapping
from urllib.parse import urlsplit

from src.apps.node_manager.models import Node
from src.apps.node_manager.pki.enrollment import resolve_gateway_grpc_endpoint
from src.apps.node_manager.services.node_installer.artifacts import (
    list_available_agent_releases,
    normalize_arch,
    normalize_os,
    require_ordinary_agent_release,
    resolve_artifacts,
    resolve_install_artifact_version,
)
from src.apps.node_manager.services.node_installer.config_writer import render_config_toml
from src.apps.node_manager.services.node_installer.contracts import panel_ca_path
from src.apps.node_manager.services.node_installer.panel_trust import download_ca, panel_trust_pem
from src.apps.node_manager.services.node_installer.safe_config import normalize_safe_config
from src.apps.node_manager.utils.nodeUtil import get_node_token_secret
from src.apps.plugin.core.node_bundle_signing import get_node_plugin_signing_public_key_descriptor
from src.util.ticketUtils import issue_ticket, peek_ticket

#: 节点新建后用于短时效重复渲染手动部署引导的票据类型。
NODE_DEPLOY_GUIDE_TICKET_KIND = "node_deploy_guide"
#: 部署引导票据有效期（秒）。
NODE_DEPLOY_GUIDE_TICKET_TTL_SECONDS = 600

_DEFAULT_LINUX_INSTALL_DIR = "/opt/node-client"
_DEFAULT_WINDOWS_INSTALL_DIR = "C:\\Program Files\\TenonNode"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


def issue_node_deploy_ticket(*, node_uuid: str, user_id: int) -> str:
    """为新建节点签发短时效部署引导票据，绑定创建者与目标节点 UUID。

    Args:
        node_uuid: 目标节点 UUID。
        user_id: 创建者用户 ID。

    Returns:
        不透明票据字符串。
    """
    return issue_ticket(
        NODE_DEPLOY_GUIDE_TICKET_KIND,
        {"node_uuid": str(node_uuid), "user_id": int(user_id)},
        NODE_DEPLOY_GUIDE_TICKET_TTL_SECONDS,
    )


def verify_node_deploy_ticket(ticket: str, *, node_uuid: str, user_id: int) -> bool:
    """校验部署引导票据是否有效且绑定到当前用户与目标节点（非破坏性读取，允许在有效期内切换平台）。

    Args:
        ticket: 票据字符串。
        node_uuid: 请求访问的节点 UUID。
        user_id: 当前登录用户 ID。

    Returns:
        校验通过返回 True，否则 False。
    """
    if not ticket or not user_id:
        return False
    payload = peek_ticket(NODE_DEPLOY_GUIDE_TICKET_KIND, ticket)
    if not isinstance(payload, dict):
        return False
    return (
        str(payload.get("node_uuid") or "") == str(node_uuid)
        and int(payload.get("user_id") or 0) == int(user_id)
    )


def _ps_quote(value: str) -> str:
    """把文本转义为 PowerShell 单引号字面量。"""
    return "'" + str(value or "").replace("'", "''") + "'"


_WINDOWS_ABS_DIR_RE = re.compile(r"^[A-Za-z]:\\")
_LINUX_RESERVED_DIRS = frozenset({"/", "/etc", "/usr", "/opt", "/bin", "/sbin", "/root", "/var", "/tmp"})
_WINDOWS_RESERVED_DIRS = frozenset({"c:", "c:\\", "c:\\windows", "c:\\windows\\system32"})


def _validate_install_dir(raw_dir: str, *, is_windows: bool) -> str:
    """校验自定义安装目录：要求绝对路径、拒绝路径穿越与系统保留目录。"""
    cleaned = str(raw_dir or "").strip()
    if not cleaned:
        return _DEFAULT_WINDOWS_INSTALL_DIR if is_windows else _DEFAULT_LINUX_INSTALL_DIR
    if len(cleaned) > 256 or any(ord(ch) < 32 or ch in "\x00\x7f" for ch in cleaned):
        raise ValueError("install_dir 包含非法字符或超长")
    parts = [part for part in re.split(r"[\\/]+", cleaned) if part]
    if ".." in parts:
        raise ValueError("install_dir 不能包含路径穿越片段")
    if is_windows:
        if not _WINDOWS_ABS_DIR_RE.match(cleaned):
            raise ValueError("Windows install_dir 必须为盘符绝对路径")
        normalized = ntpath.normpath(cleaned)
        if normalized.rstrip("\\/").lower() in _WINDOWS_RESERVED_DIRS or normalized.lower() in _WINDOWS_RESERVED_DIRS:
            raise ValueError("install_dir 不能为系统保留目录")
        return normalized.rstrip("\\")
    if not cleaned.startswith("/"):
        raise ValueError("Linux install_dir 必须为绝对路径")
    normalized = posixpath.normpath(cleaned)
    if normalized in _LINUX_RESERVED_DIRS:
        raise ValueError("install_dir 不能为系统保留目录")
    return normalized


def _resolve_server_connection(website_url: str) -> dict[str, object]:
    """解析对外站点地址为主机、端口与 SSL 标记。"""
    raw = str(website_url or "").strip()
    if "://" not in raw:
        raw = f"http://{raw or '127.0.0.1:8000'}"
    parsed = urlsplit(raw)
    enable_ssl = parsed.scheme == "https"
    port = int(parsed.port or (443 if enable_ssl else 80))
    host = parsed.hostname or "127.0.0.1"
    return {
        "server_host": host,
        "server_port": port,
        "enable_SSL": enable_ssl,
        "origin": f"{parsed.scheme}://{parsed.netloc}",
    }


def _collect_available_targets() -> list[dict[str, str]]:
    """收集当前面板可用的最新客户端平台矩阵。"""
    releases = list_available_agent_releases()
    if not releases:
        return []
    latest = releases[0]
    version = str(latest.get("version") or "")
    raw_targets = latest.get("targets")
    if not isinstance(raw_targets, list):
        return []
    result: list[dict[str, str]] = []
    for item in raw_targets:
        if isinstance(item, dict):
            result.append({
                "os": str(item.get("os") or ""),
                "arch": str(item.get("arch") or ""),
                "version": version,
            })
    return result


def _build_linux_commands(
    *,
    install_dir: str,
    panel_ca_file: str,
    website_url: str,
    artifacts_available: bool,
    source_url: str,
    source_sha256: str,
    requirements_url: str,
    requirements_sha256: str,
    script_url: str,
    script_sha256: str,
    service_template_url: str,
    service_template_sha256: str,
    wheelhouse_url: str,
    wheelhouse_sha256: str,
    enable_docker: bool,
    python_version: str,
) -> dict[str, str]:
    """生成不含明文 Token 参数的 Linux 手动部署三步命令。"""
    q = shlex.quote
    ca_step = (
        f" && sudo install -m 644 ./panel-ca.pem {q(panel_ca_file)}"
        if panel_ca_file
        else ""
    )
    write_config = (
        f"sudo mkdir -p {q(install_dir)} && "
        f"sudo install -m 600 ./config.toml {q(f'{install_dir}/config.toml')}"
        f"{ca_step}"
    )

    if not artifacts_available:
        return {
            "write_config": write_config,
            "install": "",
            "verify": "sudo systemctl status node-client --no-pager",
        }

    def _curl(url: str, dest: str) -> str:
        """构造带可选面板 CA 校验的 curl 下载指令。"""
        ca = download_ca(url, website_url, panel_ca_file)
        trust = f" --cacert {q(ca)} --proto '=https'" if ca else ""
        return f"curl -fsSL{trust} {q(url)} -o {q(dest)}"

    script_tmp = "/tmp/tenon-node-install.sh"
    req_tmp = "/tmp/tenon-node-requirements.txt"
    svc_tmp = "/tmp/tenon-node-client.service"

    lines = [
        "set -euo pipefail",
        _curl(script_url, script_tmp),
        f"printf '%s  %s\\n' {q(script_sha256)} {q(script_tmp)} | sha256sum -c -",
        f"chmod 0755 {q(script_tmp)}",
        _curl(requirements_url, req_tmp),
        f"printf '%s  %s\\n' {q(requirements_sha256)} {q(req_tmp)} | sha256sum -c -",
    ]
    if service_template_url and service_template_sha256:
        lines.append(_curl(service_template_url, svc_tmp))
        lines.append(f"printf '%s  %s\\n' {q(service_template_sha256)} {q(svc_tmp)} | sha256sum -c -")

    install_parts = [
        "bash",
        script_tmp,
        "--install-dir", install_dir,
        "--venv-dir", f"{install_dir}/venv",
        "--python-version", python_version or "3.11",
        "--service-name", "node-client",
        "--config-name", "config.toml",
        "--entrypoint", "-m node_agent",
        "--source-url", source_url,
        "--source-sha256", source_sha256,
        "--requirements-url", requirements_url,
        "--requirements-sha256", requirements_sha256,
    ]
    if enable_docker:
        install_parts.extend(["--install-docker", "auto"])
    if wheelhouse_url and wheelhouse_sha256:
        install_parts.extend(["--wheelhouse-url", wheelhouse_url, "--wheelhouse-sha256", wheelhouse_sha256])
    if service_template_url and service_template_sha256:
        install_parts.extend(["--service-template", svc_tmp])
    pip_index = os.getenv("TENON_PIP_PROXY_INDEX_URL", "").strip()
    if pip_index:
        install_parts.extend(["--pip-index-url", pip_index])

    ca_envs: list[str] = []
    for key, url in (("SOURCE", source_url), ("REQUIREMENTS", requirements_url), ("WHEELHOUSE", wheelhouse_url)):
        if url and download_ca(url, website_url, panel_ca_file):
            ca_envs.append(f"TENON_{key}_CA={q(panel_ca_file)}")
    env_prefix = ("env " + " ".join(ca_envs) + " ") if ca_envs else ""
    lines.append("sudo " + env_prefix + " ".join(q(part) for part in install_parts))

    return {
        "write_config": write_config,
        "install": "\n".join(lines),
        "verify": "sudo systemctl status node-client --no-pager",
    }


def _build_windows_commands(
    *,
    install_dir: str,
    panel_ca_file: str,
    website_url: str,
    artifacts_available: bool,
    binary_url: str,
    binary_sha256: str,
    script_url: str,
    script_sha256: str,
) -> dict[str, str]:
    """生成不含明文 Token 参数的 Windows PowerShell 手动部署三步命令。"""
    ca_copy = (
        f"\nCopy-Item -LiteralPath '.\\panel-ca.pem' -Destination {_ps_quote(panel_ca_file)} -Force"
        if panel_ca_file
        else ""
    )
    clean_dir = install_dir.rstrip("\\/")
    config_path = clean_dir + "\\config.toml"
    write_config = (
        f"New-Item -ItemType Directory -Force -Path {_ps_quote(clean_dir)} | Out-Null\n"
        f"Copy-Item -LiteralPath '.\\config.toml' -Destination {_ps_quote(config_path)} -Force"
        f"{ca_copy}"
    )

    if not artifacts_available:
        return {
            "write_config": write_config,
            "install": "",
            "verify": "Get-Service -Name 'TenonNode'",
        }

    def _dl(url: str, dest: str) -> str:
        """构造 Windows 下载指令（同源 HTTPS+CA 走 curl.exe）。"""
        ca = download_ca(url, website_url, panel_ca_file)
        if ca:
            return f"& curl.exe -fsSL --proto '=https' --cacert {_ps_quote(ca)} --output {_ps_quote(dest)} -- {_ps_quote(url)}"
        return f"Invoke-WebRequest -Uri {_ps_quote(url)} -OutFile {_ps_quote(dest)}"

    binary_path = f"{install_dir}\\main.exe"
    script_path = f"{install_dir}\\tenon-node-install.ps1"
    lines = [
        "$ErrorActionPreference = 'Stop'",
        _dl(binary_url, binary_path),
        f"if ((Get-FileHash -Algorithm SHA256 -LiteralPath {_ps_quote(binary_path)}).Hash.ToLower() -ne {_ps_quote(binary_sha256.lower())}) {{ throw 'binary sha256 mismatch' }}",
        _dl(script_url, script_path),
        f"if ((Get-FileHash -Algorithm SHA256 -LiteralPath {_ps_quote(script_path)}).Hash.ToLower() -ne {_ps_quote(script_sha256.lower())}) {{ throw 'script sha256 mismatch' }}",
        f"& powershell -NoProfile -ExecutionPolicy Bypass -File {_ps_quote(script_path)} -InstallDir {_ps_quote(install_dir)}",
    ]

    return {
        "write_config": write_config,
        "install": "\n".join(lines),
        "verify": "Get-Service -Name 'TenonNode'",
    }


def render_node_config_for_manual_deploy(
    *,
    website_url: str,
    node_uuid: str,
    node_name: str,
    node_token: str,
    safe_config: Mapping[str, object] | None = None,
    enable_docker: bool = False,
    install_dir: str = "",
    is_windows: bool = False,
) -> tuple[str, str]:
    """使用后端权威渲染器生成完整 config.toml 与可选面板 CA 证书 PEM。

    Returns:
        (config_toml, panel_ca_pem) 二元组。
    """
    resolved_dir = _validate_install_dir(install_dir, is_windows=is_windows)
    trust_pem = panel_trust_pem(website_url)
    ca_file = panel_ca_path(resolved_dir, is_windows) if trust_pem else ""
    config_toml = render_config_toml(
        website_url=website_url,
        node_name=node_name,
        node_uuid=node_uuid,
        node_token=node_token,
        enable_docker=enable_docker,
        safe_config=safe_config,
        trusted_plugin_signing_keys=(get_node_plugin_signing_public_key_descriptor(),),
        gateway_endpoint=resolve_gateway_grpc_endpoint(),
        panel_ca_file=ca_file,
    )
    return config_toml, trust_pem


def build_manual_deploy_guide(
    node: Node,
    *,
    website_url: str,
    target_os: str = "linux",
    target_arch: str = "x86_64",
    safe_config: Mapping[str, object] | None = None,
    enable_docker: bool = False,
    install_dir: str = "",
    target_version: str = "",
    python_version: str = "3.11",
) -> dict[str, object]:
    """为指定节点构建完整的手动部署引导数据（配置、CA、命令与平台告警）。"""
    normalized_os = normalize_os(target_os)
    normalized_arch = normalize_arch(target_arch)
    is_windows = normalized_os == "windows"
    resolved_dir = _validate_install_dir(install_dir, is_windows=is_windows)
    normalized_safe = normalize_safe_config(safe_config, enable_docker=enable_docker)

    node_token = get_node_token_secret(node)
    if not node_token:
        raise ValueError("节点注册令牌不可用，请先重置节点 Token")

    config_toml, trust_pem = render_node_config_for_manual_deploy(
        website_url=website_url,
        node_uuid=str(node.uuid),
        node_name=node.name,
        node_token=node_token,
        safe_config=normalized_safe,
        enable_docker=enable_docker,
        install_dir=resolved_dir,
        is_windows=is_windows,
    )
    ca_file = panel_ca_path(resolved_dir, is_windows) if trust_pem else ""
    server_conn = _resolve_server_connection(website_url)
    warnings: list[str] = []
    if str(server_conn["server_host"]).lower() in _LOOPBACK_HOSTS:
        warnings.append("panel_url_loopback")

    available_targets = _collect_available_targets()
    artifacts_available = False
    resolved_version = ""
    commands: dict[str, str]

    try:
        resolved_version = resolve_install_artifact_version(target_version or None)
        require_ordinary_agent_release(resolved_version)
        bundle = resolve_artifacts(normalized_os, normalized_arch, version=resolved_version)
        artifacts_available = True
        if is_windows:
            if not bundle.binary or not bundle.install_script:
                raise FileNotFoundError("Windows 安装制品不完整")
            commands = _build_windows_commands(
                install_dir=resolved_dir,
                panel_ca_file=ca_file,
                website_url=website_url,
                artifacts_available=True,
                binary_url=bundle.binary.url,
                binary_sha256=bundle.binary.sha256,
                script_url=bundle.install_script.url,
                script_sha256=bundle.install_script.sha256,
            )
        else:
            if not bundle.install_script or not bundle.source or not bundle.requirements:
                raise FileNotFoundError("Linux 安装制品不完整")
            commands = _build_linux_commands(
                install_dir=resolved_dir,
                panel_ca_file=ca_file,
                website_url=website_url,
                artifacts_available=True,
                source_url=bundle.source.url,
                source_sha256=bundle.source.sha256,
                requirements_url=bundle.requirements.url,
                requirements_sha256=bundle.requirements.sha256,
                script_url=bundle.install_script.url,
                script_sha256=bundle.install_script.sha256,
                service_template_url=bundle.service_template.url if bundle.service_template else "",
                service_template_sha256=bundle.service_template.sha256 if bundle.service_template else "",
                wheelhouse_url=bundle.wheelhouse.url if bundle.wheelhouse else "",
                wheelhouse_sha256=bundle.wheelhouse.sha256 if bundle.wheelhouse else "",
                enable_docker=bool(enable_docker or normalized_safe.get("docker_manager")),
                python_version=python_version,
            )
    except (FileNotFoundError, RuntimeError):
        artifacts_available = False
        warnings.append("artifacts_missing")
        if is_windows:
            commands = _build_windows_commands(
                install_dir=resolved_dir,
                panel_ca_file=ca_file,
                website_url=website_url,
                artifacts_available=False,
                binary_url="",
                binary_sha256="",
                script_url="",
                script_sha256="",
            )
        else:
            commands = _build_linux_commands(
                install_dir=resolved_dir,
                panel_ca_file=ca_file,
                website_url=website_url,
                artifacts_available=False,
                source_url="",
                source_sha256="",
                requirements_url="",
                requirements_sha256="",
                script_url="",
                script_sha256="",
                service_template_url="",
                service_template_sha256="",
                wheelhouse_url="",
                wheelhouse_sha256="",
                enable_docker=bool(enable_docker or normalized_safe.get("docker_manager")),
                python_version=python_version,
            )

    return {
        "node_uuid": str(node.uuid),
        "node_name": node.name,
        "target_os": normalized_os,
        "target_arch": normalized_arch,
        "install_dir": resolved_dir,
        "server_connection": server_conn,
        "safe_config": normalized_safe,
        "config_toml": config_toml,
        "panel_ca_pem": trust_pem,
        "artifacts_available": artifacts_available,
        "artifact_version": resolved_version,
        "available_targets": available_targets,
        "commands": commands,
        "warnings": warnings,
    }


__all__ = [
    "NODE_DEPLOY_GUIDE_TICKET_KIND",
    "NODE_DEPLOY_GUIDE_TICKET_TTL_SECONDS",
    "build_manual_deploy_guide",
    "issue_node_deploy_ticket",
    "render_node_config_for_manual_deploy",
    "verify_node_deploy_ticket",
]
