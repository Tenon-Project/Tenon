from __future__ import annotations

import shlex
from collections.abc import Awaitable, Callable

from src.apps.node_manager.services.node_installer.contracts import InstallPlan, InstallStepResult
from src.apps.node_manager.services.node_installer.ssh_executor import SshSession


def _remote_quote(value: str) -> str:
    return shlex.quote(str(value or ""))


def _remote_sha256_command(path: str, expected: str) -> str:
    return f"printf '%s  %s\\n' {_remote_quote(expected)} {_remote_quote(path)} | sha256sum -c -"


def _remote_download_command(url: str, destination: str) -> str:
    return f"curl -fsSL {_remote_quote(url)} -o {_remote_quote(destination)}"


async def _emit_or_raise(result: InstallStepResult, emit: Callable[[InstallStepResult], Awaitable[None]]) -> None:
    await emit(result)
    if not result.success:
        raise RuntimeError(result.log or result.step)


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
    script_path = "/tmp/tenon-node-install.sh"
    service_template_path = "/tmp/node-client.service"
    requirements_path = "/tmp/requirements.txt"

    await _emit(await session.run("prepare_install_dir", f"mkdir -p {_remote_quote(plan.install_dir)}", timeout=60))
    await _emit(await session.put_text(config_path, plan.config_toml, mode=0o600))
    if not plan.artifacts.install_script or not plan.artifacts.source or not plan.artifacts.requirements:
        raise RuntimeError("Linux 安装制品不完整")
    await _emit(await session.run("download_install_script", _remote_download_command(plan.artifacts.install_script.url, script_path), timeout=120))
    await _emit(await session.run("chmod_install_script", f"chmod 0755 {_remote_quote(script_path)}", timeout=30))
    if plan.artifacts.service_template:
        await _emit(await session.run("download_service_template", _remote_download_command(plan.artifacts.service_template.url, service_template_path), timeout=120))
    await _emit(await session.run("download_requirements", _remote_download_command(plan.artifacts.requirements.url, requirements_path), timeout=120))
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
        install_cmd_parts.append("--install-docker")
    if plan.artifacts.wheelhouse:
        install_cmd_parts.extend(["--wheelhouse-url", plan.artifacts.wheelhouse.url, "--wheelhouse-sha256", plan.artifacts.wheelhouse.sha256])
    if plan.artifacts.service_template:
        install_cmd_parts.extend(["--service-template", service_template_path])
    command = " ".join(_remote_quote(part) for part in install_cmd_parts)
    await _emit(await session.run("run_install_script", command, timeout=1800))
    await _emit(await session.run("check_service", f"systemctl is-active {_remote_quote(plan.service_name)}", timeout=30))
    await _emit(await _check_quota_mount(session, plan.service_name))
    return results
