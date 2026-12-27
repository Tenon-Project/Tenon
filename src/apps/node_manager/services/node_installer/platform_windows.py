"""Windows 节点安装/卸载执行器：经 SSH 下发 PowerShell 命令。"""
from __future__ import annotations

from collections.abc import Awaitable, Callable

from src.apps.node_manager.services.node_installer.contracts import InstallPlan, InstallStepResult
from src.apps.node_manager.services.node_installer.panel_trust import download_ca
from src.apps.node_manager.services.node_installer.ssh_executor import SshSession


def _ps_quote(value: str) -> str:
    """把值包装为 PowerShell 单引号字符串（内部单引号翻倍转义）。"""
    return "'" + str(value or "").replace("'", "''") + "'"


def windows_download_command(url: str, destination: str, ca_path: str = "") -> str:
    """构造 Windows 下载命令：有 CA 时用 curl 指定证书，否则用 Invoke-WebRequest。"""
    if ca_path:
        return (
            'powershell -NoProfile -ExecutionPolicy Bypass -Command "'
            f"& curl.exe -fsSL --proto '=https' --cacert {_ps_quote(ca_path)} "
            f"--output {_ps_quote(destination)} -- {_ps_quote(url)}; exit $LASTEXITCODE\""
        )
    return f'powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri {_ps_quote(url)} -OutFile {_ps_quote(destination)}"'


def windows_sha256_command(path: str, expected: str) -> str:
    """构造 PowerShell SHA-256 校验命令，摘要不匹配时抛出异常。"""
    return (
        'powershell -NoProfile -ExecutionPolicy Bypass -Command '
        f'"$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath {_ps_quote(path)}).Hash.ToLower(); '
        f"if ($actual -ne '{str(expected).lower()}') {{ throw 'sha256 mismatch' }}\""
    )


async def _emit_or_raise(result: InstallStepResult, emit: Callable[[InstallStepResult], Awaitable[None]]) -> None:
    """上报步骤结果；步骤失败时抛出 RuntimeError 中断流程。"""
    await emit(result)
    if not result.success:
        raise RuntimeError(result.log or result.step)


async def install(
    plan: InstallPlan,
    session: SshSession,
    emit: Callable[[InstallStepResult], Awaitable[None]],
) -> list[InstallStepResult]:
    """Windows 安装主流程：停旧服务、下发配置与制品、校验、执行安装脚本并检查服务状态。"""
    results: list[InstallStepResult] = []

    async def _emit(result: InstallStepResult) -> None:
        """收集步骤结果并上报，失败即中断。"""
        results.append(result)
        await _emit_or_raise(result, emit)

    config_path = f"{plan.install_dir}\\config.toml"
    script_path = f"{plan.install_dir}\\tenon-node-install.ps1"
    binary_path = f"{plan.install_dir}\\{plan.binary_name}"

    if int(plan.action) == 2:
        stop_cmd = (
            'powershell -NoProfile -ExecutionPolicy Bypass -Command "'
            f"$svc = Get-Service -Name {_ps_quote(plan.service_name)} -ErrorAction SilentlyContinue; "
            f"if ($null -ne $svc -and $svc.Status -ne 'Stopped') {{ Stop-Service -Name {_ps_quote(plan.service_name)} -Force -ErrorAction SilentlyContinue }}\""
        )
        await _emit(await session.run("stop_existing_service", stop_cmd, timeout=60))

    await _emit(await session.run("prepare_install_dir", f'powershell -NoProfile -ExecutionPolicy Bypass -Command "New-Item -ItemType Directory -Force -Path {_ps_quote(plan.install_dir)} | Out-Null"', timeout=60))
    if plan.panel_ca_pem:
        await _emit(await session.put_text(plan.panel_ca_path, plan.panel_ca_pem))
    await _emit(await session.put_text(config_path, plan.config_toml))
    if not plan.artifacts.binary or not plan.artifacts.install_script:
        raise RuntimeError("Windows 安装制品不完整")
    await _emit(await session.run("download_binary", windows_download_command(plan.artifacts.binary.url, binary_path, download_ca(plan.artifacts.binary.url, plan.website_url, plan.panel_ca_path)), timeout=300))
    await _emit(await session.run("verify_binary", windows_sha256_command(binary_path, plan.artifacts.binary.sha256), timeout=60))
    await _emit(await session.run("download_install_script", windows_download_command(plan.artifacts.install_script.url, script_path, download_ca(plan.artifacts.install_script.url, plan.website_url, plan.panel_ca_path)), timeout=120))
    await _emit(await session.run("verify_install_script", windows_sha256_command(script_path, plan.artifacts.install_script.sha256), timeout=60))
    await _emit(await session.run("run_install_script", f'powershell -NoProfile -ExecutionPolicy Bypass -File "{script_path}" -InstallDir "{plan.install_dir}"', timeout=1200))
    await _emit(await session.run("check_service", f'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-Service -Name {_ps_quote(plan.service_name)} | Select-Object -ExpandProperty Status"', timeout=30))
    return results


async def uninstall(
    plan: InstallPlan,
    session: SshSession,
    emit: Callable[[InstallStepResult], Awaitable[None]],
) -> list[InstallStepResult]:
    """Windows 保守卸载：停并删除服务及程序文件，保留 config.toml 与 data\\。"""
    results: list[InstallStepResult] = []

    async def _emit(result: InstallStepResult) -> None:
        """收集步骤结果并上报，失败即中断。"""
        results.append(result)
        await _emit_or_raise(result, emit)

    install_dir = str(plan.install_dir or "").strip()
    service_name = str(plan.service_name or "").strip()
    if not install_dir or len(install_dir) <= 3:
        raise RuntimeError(f"非法安装目录，拒绝卸载: {install_dir!r}")
    if not service_name:
        raise RuntimeError("服务名不能为空")

    stop_cmd = (
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "'
        f"$svc = Get-Service -Name {_ps_quote(service_name)} -ErrorAction SilentlyContinue; "
        f"if ($null -ne $svc) {{ "
        f"if ($svc.Status -ne 'Stopped') {{ Stop-Service -Name {_ps_quote(service_name)} -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }}; "
        f"& sc.exe delete {_ps_quote(service_name)} | Out-Null }}\""
    )
    await _emit(await session.run("stop_service", stop_cmd, timeout=90))

    cleanup_cmd = (
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "'
        f"if (Test-Path -LiteralPath {_ps_quote(install_dir)}) {{ "
        "$keep = @('config.toml', 'data'); "
        f"Get-ChildItem -LiteralPath {_ps_quote(install_dir)} -Force | ForEach-Object {{ "
        "if ($keep -notcontains $_.Name.ToLower()) { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue } "
        "} }\""
    )
    await _emit(await session.run("cleanup_program_files", cleanup_cmd, timeout=180))
    return results
