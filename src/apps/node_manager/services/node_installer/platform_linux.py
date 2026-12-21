from __future__ import annotations

import os
import re
import shlex
from collections.abc import Awaitable, Callable

from src.apps.node_manager.services.node_installer.contracts import InstallPlan, InstallStepResult
from src.apps.node_manager.services.node_installer.panel_trust import download_ca
from src.apps.node_manager.services.node_installer.ssh_executor import SshSession


def _resolve_managed_pip_index() -> str:
    return os.getenv("TENON_PIP_PROXY_INDEX_URL", "").strip()


def _remote_quote(value: str) -> str:
    return shlex.quote(str(value or ""))


def _remote_sha256_command(path: str, expected: str) -> str:
    return f"printf '%s  %s\\n' {_remote_quote(expected)} {_remote_quote(path)} | sha256sum -c -"


def _remote_download_command(url: str, destination: str, ca_path: str = "") -> str:
    trust = f" --cacert {_remote_quote(ca_path)} --proto '=https'" if ca_path else ""
    return f"curl -fsSL{trust} {_remote_quote(url)} -o {_remote_quote(destination)}"


async def _emit_or_raise(result: InstallStepResult, emit: Callable[[InstallStepResult], Awaitable[None]]) -> None:
    await emit(result)
    if not result.success:
        raise RuntimeError(result.log or result.step)


async def _deploy_text_file(
    emit: Callable[[InstallStepResult], Awaitable[None]],
    session: SshSession,
    *,
    step: str,
    tmp_path: str,
    final_path: str,
    content: str,
    mode: str,
) -> None:
    """把文件内容部署到系统路径。

    常规权限直接 SFTP 写入；提权模式下 SSH 用户对系统目录没有写权限，
    先 SFTP 到用户可写的临时路径，再经 ``install`` 以目标权限原子移入
    系统目录（session.elevated 已置位，该命令以 root 执行）。
    """
    if not re.fullmatch(r"[0-7]{3,4}", str(mode)):
        raise ValueError(f"非法文件权限模式: {mode!r}（应为八进制，如 600/644）")
    if not session.elevated:
        await emit(await session.put_text(final_path, content, mode=int(mode, 8)))
        return
    await emit(await session.put_text(tmp_path, content, mode=int(mode, 8)))
    await emit(await session.run(
        step,
        f"install -m {mode} {_remote_quote(tmp_path)} {_remote_quote(final_path)} && rm -f {_remote_quote(tmp_path)}",
        timeout=30,
    ))


async def _check_quota_mount(session: SshSession, service_name: str) -> InstallStepResult:
    command = (
        f"pid=$(systemctl show --property=MainPID --value {_remote_quote(service_name)}) && "
        "case $pid in ''|0|*[!0-9]*) exit 1;; esac && "
        "awk '/^CapEff:/ {print $2}' /proc/$pid/status"
    )
    try:
        result = await session.run("check_quota_mount", command, timeout=10)
        if result.success and result.log.strip():
            if int(result.log.strip(), 16) & (1 << 21):
                return InstallStepResult("check_quota_mount", True, "节点服务具备挂载权限")
            return InstallStepResult("quota_mount_warning", True,
                                     "节点服务缺少 CAP_SYS_ADMIN，无法挂载磁盘配额卷。请为工作目录配置文件系统项目配额，或改选节点。")
    except (OSError, ValueError, RuntimeError):
        pass
    return InstallStepResult("quota_mount_warning", True, "未能确认节点服务的磁盘配额卷挂载权限，请检查节点运行环境。")


async def install(
    plan: InstallPlan,
    session: SshSession,
    emit: Callable[[InstallStepResult], Awaitable[None]],
) -> list[InstallStepResult]:
    results: list[InstallStepResult] = []

    async def _emit(result: InstallStepResult) -> None:
        results.append(result)
        await _emit_or_raise(result, emit)

    config_path = f"{plan.install_dir}/config.toml"
    script_path = f"/tmp/tenon-{plan.task_id}-install.sh"
    service_template_path = f"/tmp/tenon-{plan.task_id}-node-client.service"
    requirements_path = f"/tmp/tenon-{plan.task_id}-requirements.txt"

    if int(plan.action) == 2:
        stop_cmd = (
            f"if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then "
            f"systemctl stop {_remote_quote(plan.service_name)} 2>/dev/null || true; "
            f"elif command -v rc-service >/dev/null 2>&1; then "
            f"rc-service {_remote_quote(plan.service_name)} stop 2>/dev/null || true; "
            f"fi"
        )
        await _emit(await session.run("stop_existing_service", stop_cmd, timeout=60))

    await _emit(await session.run("prepare_install_dir", f"mkdir -p {_remote_quote(plan.install_dir)}", timeout=60))
    if plan.panel_ca_pem:
        await _deploy_text_file(
            _emit,
            session,
            step="install_panel_ca",
            tmp_path=f"/tmp/.tenon-{plan.task_id}-panel-ca.pem",
            final_path=plan.panel_ca_path,
            content=plan.panel_ca_pem,
            mode="644",
        )
    await _deploy_text_file(
        _emit,
        session,
        step="install_config",
        tmp_path=f"/tmp/.tenon-{plan.task_id}-config.toml",
        final_path=config_path,
        content=plan.config_toml,
        mode="600",
    )
    if not plan.artifacts.install_script or not plan.artifacts.source or not plan.artifacts.requirements:
        raise RuntimeError("Linux 安装制品不完整")
    await _emit(await session.run("download_install_script", _remote_download_command(plan.artifacts.install_script.url, script_path, download_ca(plan.artifacts.install_script.url, plan.website_url, plan.panel_ca_path)), timeout=120))
    await _emit(await session.run("verify_install_script", _remote_sha256_command(script_path, plan.artifacts.install_script.sha256), timeout=30))
    await _emit(await session.run("chmod_install_script", f"chmod 0755 {_remote_quote(script_path)}", timeout=30))
    if plan.artifacts.service_template:
        await _emit(await session.run("download_service_template", _remote_download_command(plan.artifacts.service_template.url, service_template_path, download_ca(plan.artifacts.service_template.url, plan.website_url, plan.panel_ca_path)), timeout=120))
        await _emit(await session.run("verify_service_template", _remote_sha256_command(service_template_path, plan.artifacts.service_template.sha256), timeout=30))
    await _emit(await session.run("download_requirements", _remote_download_command(plan.artifacts.requirements.url, requirements_path, download_ca(plan.artifacts.requirements.url, plan.website_url, plan.panel_ca_path)), timeout=120))
    await _emit(await session.run("verify_requirements", _remote_sha256_command(requirements_path, plan.artifacts.requirements.sha256), timeout=30))

    install_cmd_parts = [
        "bash",
        script_path,
        "--install-dir", plan.install_dir,
        "--venv-dir", plan.venv_dir,
        "--python-version", plan.python_version,
        "--service-name", plan.service_name,
        "--config-name", "config.toml",
        "--entrypoint", plan.entrypoint,
        "--source-url", plan.artifacts.source.url,
        "--source-sha256", plan.artifacts.source.sha256,
        "--requirements-url", plan.artifacts.requirements.url,
        "--requirements-sha256", plan.artifacts.requirements.sha256,
    ]
    if plan.enable_docker:
        install_cmd_parts.extend(["--install-docker", "auto"])
    if plan.artifacts.wheelhouse:
        install_cmd_parts.extend(["--wheelhouse-url", plan.artifacts.wheelhouse.url, "--wheelhouse-sha256", plan.artifacts.wheelhouse.sha256])
    if plan.artifacts.service_template:
        install_cmd_parts.extend(["--service-template", service_template_path])
    pip_index_url = plan.pip_index_url or _resolve_managed_pip_index()
    if pip_index_url:
        install_cmd_parts.extend(["--pip-index-url", pip_index_url])
    command = " ".join(_remote_quote(part) for part in install_cmd_parts)
    ca_envs: list[str] = []
    for key, artifact in (("SOURCE", plan.artifacts.source), ("REQUIREMENTS", plan.artifacts.requirements), ("WHEELHOUSE", plan.artifacts.wheelhouse)):
        if artifact and download_ca(artifact.url, plan.website_url, plan.panel_ca_path):
            ca_envs.append(f"TENON_{key}_CA={_remote_quote(plan.panel_ca_path)}")
    if plan.pip_netrc_path:
        ca_envs.extend([
            f"NETRC={_remote_quote(plan.pip_netrc_path)}", "PIP_CONFIG_FILE=/dev/null",
            "PIP_EXTRA_INDEX_URL=", "PIP_FIND_LINKS=", "PIP_NO_INDEX=0", "PIP_TRUSTED_HOST=",
            "PIP_NO_INPUT=1", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_TIMEOUT=300",
        ])
        if plan.panel_ca_path:
            ca_envs.append(f"PIP_CERT={_remote_quote(plan.panel_ca_path)}")
    if ca_envs:
        # 统一经 env 注入 CA 变量：提权模式下命令会被加 sudo -n 前缀，
        # ``sudo VAR=x cmd`` 无法注入环境变量，而 ``sudo env VAR=x cmd`` 有效
        command = "env " + " ".join(ca_envs) + " " + command
    await _emit(await session.run("run_install_script", command, timeout=1800))
    await _emit(await session.run("check_service", f"systemctl is-active {_remote_quote(plan.service_name)}", timeout=30))
    await _emit(await _check_quota_mount(session, plan.service_name))
    return results


async def uninstall(
    plan: InstallPlan,
    session: SshSession,
    emit: Callable[[InstallStepResult], Awaitable[None]],
) -> list[InstallStepResult]:
    """Linux 保守卸载：停并移除系统服务及程序/虚拟环境，保留 config.toml 与 data/。"""
    results: list[InstallStepResult] = []

    async def _emit(result: InstallStepResult) -> None:
        results.append(result)
        await _emit_or_raise(result, emit)

    install_dir = str(plan.install_dir or "").strip()
    service_name = str(plan.service_name or "").strip()
    if not install_dir or install_dir in {"/", "/opt", "/usr", "/etc"}:
        raise RuntimeError(f"非法安装目录，拒绝卸载: {install_dir!r}")
    if not service_name:
        raise RuntimeError("服务名不能为空")

    stop_service_cmd = (
        f"if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then "
        f"systemctl stop {_remote_quote(service_name)} 2>/dev/null || true; "
        f"systemctl disable {_remote_quote(service_name)} 2>/dev/null || true; "
        f"rm -f /etc/systemd/system/{_remote_quote(service_name)}.service /lib/systemd/system/{_remote_quote(service_name)}.service; "
        f"systemctl daemon-reload 2>/dev/null || true; "
        f"systemctl reset-failed {_remote_quote(service_name)} 2>/dev/null || true; "
        f"elif command -v rc-service >/dev/null 2>&1; then "
        f"rc-service {_remote_quote(service_name)} stop 2>/dev/null || true; "
        f"rc-update del {_remote_quote(service_name)} default 2>/dev/null || true; "
        f"rm -f /etc/init.d/{_remote_quote(service_name)}; "
        f"fi"
    )
    await _emit(await session.run("stop_service", stop_service_cmd, timeout=90))

    cleanup_cmd = (
        f"if [ -d {_remote_quote(install_dir)} ]; then "
        f"find {_remote_quote(install_dir)} -mindepth 1 -maxdepth 1 "
        f"! -name 'config.toml' ! -name 'data' -exec rm -rf -- {{}} + ; "
        f"fi"
    )
    await _emit(await session.run("cleanup_program_files", cleanup_cmd, timeout=180))
    return results
