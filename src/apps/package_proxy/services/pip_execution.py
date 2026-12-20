"""宿主受控 pip 执行器：插件安装与升级的统一子进程构造（T13）。

按子进程构造环境：移除继承的源配置（PIP_INDEX_URL 等全部剥离后只
注入受控入口）、用目标 OS 的空设备禁用 pip 配置文件、隔离用户缓存、
不修改全局 ``os.environ``。依赖构建子进程与直接链接同样受控——
仅改 ``--index-url`` 不能保证全部网络请求受控，因此环境级剥离 +
入口注入双管齐下。
"""

from __future__ import annotations

import dataclasses
import os
import subprocess
import sys
import tempfile

_PIP_SOURCE_ENV_KEYS = (
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "PIP_TRUSTED_HOST",
    "PIP_NO_INDEX",
    "PIP_CONFIG_FILE",
    "PIP_REQUIRE_VIRTUALENV",
    "PIP_USER",
    "PIP_PREFIX",
    "PIP_TARGET",
)
"""必须从子进程环境剥离的 pip 源与行为变量。"""


class PipExecutionError(RuntimeError):
    """受控 pip 执行失败：环境构造或进程退出非零。"""

    def __init__(self, reason: str, stderr_tail: str = "") -> None:
        """构造稳定业务错误（stderr 只保留尾部摘要）。"""
        super().__init__(f"{reason}" + (f"：{stderr_tail[-300:]}" if stderr_tail else ""))
        self.reason = reason
        self.stderr_tail = stderr_tail[-300:]


@dataclasses.dataclass(frozen=True)
class PipExecutionResult:
    """一次受控 pip 执行的结论。"""

    returncode: int
    stdout: str
    stderr: str


def build_pip_environment(
    *,
    index_url: str,
    extra_env: dict[str, str] | None = None,
    home_dir: str | None = None,
) -> dict[str, str]:
    """构造受控 pip 子进程环境（不修改全局 os.environ）。

    Args:
        index_url: 受控索引入口（中央代理或获准镜像）。
        extra_env: 追加的环境变量（如 PIP_NO_INPUT）。
        home_dir: 隔离 HOME（禁用用户级 pip.conf 与缓存复用）。

    Returns:
        全新环境字典：继承安全变量（PATH/LANG 等）、剥离全部 pip 源
        配置、注入受控入口与空配置文件。
    """
    env: dict[str, str] = {}
    for key in ("PATH", "LANG", "LC_ALL", "TMPDIR", "TZ", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    # 剥离继承的源配置（存在也删，防止上游容器注入）
    for key in _PIP_SOURCE_ENV_KEYS:
        env.pop(key, None)
    env["PIP_INDEX_URL"] = index_url
    env["PIP_NO_INPUT"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["PIP_NO_CACHE_DIR"] = "1"  # 缓存由中央代理承载，本地不落
    if home_dir is not None:
        env["HOME"] = home_dir
        # 用户级配置显式指向空文件：既不读宿主 ~/.pip/pip.conf，
        # 也不依赖 HOME 语义差异
        env["PIP_CONFIG_FILE"] = os.devnull
    if extra_env:
        env.update(extra_env)
    return env


def run_pip(
    args: list[str],
    *,
    index_url: str,
    timeout: int = 600,
    cwd: str | None = None,
) -> PipExecutionResult:
    """在受控环境中执行一次 pip 命令。

    Args:
        args: pip 参数（不含 pip 可执行名；以当前解释器 -m pip 运行）。
        index_url: 受控索引入口。
        timeout: 进程超时秒。
        cwd: 工作目录。

    Returns:
        执行结论（含 stdout/stderr 全文，调用方按需截断）。

    Raises:
        PipExecutionError: 进程失败或超时（含尾部摘要）。
    """
    with tempfile.TemporaryDirectory(prefix="pip-exec-home-") as home:
        env = build_pip_environment(index_url=index_url, home_dir=home)
        cmd = [sys.executable, "-m", "pip", *args]
        try:
            completed = subprocess.run(  # noqa: S603 - 参数受控拼装
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=cwd,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PipExecutionError(f"pip 执行超时（{timeout}s）") from exc
        if completed.returncode != 0:
            raise PipExecutionError(
                "pip 执行失败", completed.stderr or completed.stdout
            )
        return PipExecutionResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )


def resolve_index_url(plugin_id: str = "") -> str:
    """解析本面板的受控索引入口。

    中央代理网关可用时返回其 simple 基址；否则回落镜像源组健康
    选择。T13 阶段先返回环境契约入口（S3_PUBLIC_BASE 形态后续
    接入网关路由时切换），保证行为可预测、不静默直连公网。
    """
    # 入口由部署层显式配置：未配置时明确报错而非回落 pypi.org
    index_url = os.environ.get("TENON_PIP_PROXY_INDEX_URL", "").strip()
    if index_url:
        return index_url
    # 回落：镜像源组健康选择（由 T05 健康结论驱动）
    from src.apps.package_proxy.models import SourceGroup
    from src.apps.package_proxy.services.health import select_mirror

    group = SourceGroup.objects.filter(is_default=True, enabled=True).first()
    if group is not None:
        mirror = select_mirror(group)
        if mirror is not None:
            return mirror.index_url
    raise PipExecutionError(
        "无可用的 pip 索引入口：请配置 TENON_PIP_PROXY_INDEX_URL 或初始化默认源组"
    )


def install_requirements_controlled(
    requirements_path: str,
    *,
    plugin_id: str = "",
    timeout: int = 600,
) -> PipExecutionResult:
    """受控安装 requirements 清单（经中央代理/获准镜像）。

    清单内容已由 venv_manager 的既有安全校验拦截危险形态；本层
    负责执行环境受控（源配置剥离 + 入口注入）。
    """
    index_url = resolve_index_url(plugin_id)
    return run_pip(
        ["install", "-r", requirements_path],
        index_url=index_url,
        timeout=timeout,
    )


def upgrade_pip_controlled(venv_pip_path: str, *, timeout: int = 120) -> PipExecutionResult:
    """受控升级目标 venv 内的 pip（经中央代理/获准镜像）。

    Args:
        venv_pip_path: 目标 venv 的 pip 可执行路径（离线安装不隐式
            升级；仅在明确需要升级时调用本函数）。
    """
    index_url = resolve_index_url()
    import subprocess as _sp

    with tempfile.TemporaryDirectory(prefix="pip-exec-home-") as home:
        env = build_pip_environment(index_url=index_url, home_dir=home)
        try:
            completed = _sp.run(  # noqa: S603 - venv pip 路径受控
                [venv_pip_path, "install", "--upgrade", "pip"],
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
            )
        except _sp.TimeoutExpired as exc:
            raise PipExecutionError(f"pip 自升级超时（{timeout}s）") from exc
        if completed.returncode != 0:
            raise PipExecutionError("pip 自升级失败", completed.stderr)
        return PipExecutionResult(
            returncode=completed.returncode, stdout=completed.stdout, stderr=completed.stderr
        )
