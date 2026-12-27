"""宿主受控 pip 执行器：插件安装与升级的统一子进程构造（T13）。

按子进程构造环境：移除继承的源配置（PIP_INDEX_URL 等全部剥离后只
注入受控入口）、用目标 OS 的空设备禁用 pip 配置文件、隔离用户缓存、
不修改全局 ``os.environ``。依赖构建子进程与直接链接同样受控——
仅改 ``--index-url`` 不能保证全部网络请求受控，因此环境级剥离 +
入口注入双管齐下。
"""

from __future__ import annotations

import dataclasses
from contextlib import contextmanager
from uuid import uuid4
import os
import subprocess
import sys
import tempfile
from pathlib import Path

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
    if index_url == "http://node_gateway:8091/pip/simple/":
        env["PIP_TRUSTED_HOST"] = "node_gateway:8091"
    env["PIP_TIMEOUT"] = "300"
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
    pip_executable: str = "",
) -> PipExecutionResult:
    """在受控环境中执行一次 pip 命令。

    Args:
        args: pip 参数（不含 pip 可执行名；以当前解释器 -m pip 运行）。
        index_url: 受控索引入口。
        timeout: 进程超时秒。
        cwd: 工作目录。
        pip_executable: 目标 venv 的 pip 可执行路径。插件依赖必须装进
            插件自己的虚拟环境——留空才回退当前解释器 ``-m pip``。

    Returns:
        执行结论（含 stdout/stderr 全文，调用方按需截断）。

    Raises:
        PipExecutionError: 进程失败或超时（含尾部摘要）。
    """
    with tempfile.TemporaryDirectory(prefix="pip-exec-home-") as home:
        env = build_pip_environment(index_url=index_url, home_dir=home)
        cmd = [pip_executable, *args] if pip_executable else [sys.executable, "-m", "pip", *args]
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


@contextmanager
def managed_environment(index_url, task_id, actor_id, group_id, project_id=None, *, node_id=None):
    """签发任务会话并构造受控 pip 环境（含租约续租线程）。

    会话凭证写入任务专用临时 HOME 的 netrc；续租线程按租约周期
    维持会话，退出（含异常）时撤销会话、停止线程并关闭数据库连接。

    Yields:
        受控环境变量字典（NETRC 指向任务专用 netrc）。
    """
    import threading
    from django.db import connections
    from . import sessions as sessions_svc

    issued = sessions_svc.issue_session(sessions_svc.SessionSpec(
        actor_id=actor_id, task_id=task_id, group_id=group_id, project_id=project_id, node_id=node_id,
        plugin_id=actor_id.removeprefix("plugin:") if actor_id.startswith("plugin:") else None,
    ))
    stop = threading.Event()

    def renew():
        """维持会话租约直至停止信号；退出时关闭全部数据库连接。"""
        try:
            while not stop.wait(max(0.2, issued.lease_seconds / 3)):
                if not sessions_svc.renew_session(issued.token):
                    break
        finally:
            connections.close_all()

    thread = threading.Thread(target=renew, daemon=True, name="pip-renew")
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="pip-exec-home-") as home:
            env = build_pip_environment(index_url=index_url, home_dir=home)
            _write_session_netrc(home, index_url, issued.token)
            env["NETRC"] = os.path.join(home, ".netrc")
            yield env
    finally:
        stop.set()
        thread.join(timeout=5)
        sessions_svc.revoke_session(task_id)


def run_pip_with_session(
    args: list[str],
    *,
    task_id: str,
    actor_id: str,
    group_id: str,
    timeout: int = 600,
    cwd: str | None = None,
    pip_executable: str = "",
    project_id: str | None = None,
) -> PipExecutionResult:
    """经中央代理网关执行一次带任务会话的 pip 命令（T04/T13 接入）。

    会话全生命周期在本函数内闭环：签发短期凭证 → 写入任务专用临时
    HOME 的 netrc（仅用户可读，凭证不进 URL/argv/全局 HOME）→ 执行
    期间由常驻续租线程维持租约 → 结束（含异常）即撤销并清理 netrc。

    Args:
        args: pip 参数。
        task_id: 绑定任务标识（撤销锚点；同一任务重复执行幂等续签）。
        actor_id: 发起者身份（已由调用方从认证上下文推导，不信任参数）。
        group_id: 绑定源组。
        timeout: 进程超时秒。
        pip_executable: 目标 venv 的 pip 路径（同 run_pip 语义）。
        project_id: 会话限定项目（可选）。

    Returns:
        执行结论。

    Raises:
        PipExecutionError: 网关入口未配置、会话签发失败或 pip 失败。
    """
    index_url = resolve_index_url(managed_task=True)
    if "/pip/" not in index_url:
        raise PipExecutionError("受管安装要求中央代理网关入口")
    with managed_environment(index_url, task_id, actor_id, group_id, project_id) as env:
        cmd = [pip_executable, *args] if pip_executable else [sys.executable, "-m", "pip", *args]
        try:
            completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                       cwd=cwd, env=env, check=False)
        except subprocess.TimeoutExpired as exc:
            raise PipExecutionError(f"pip 执行超时（{timeout}s）") from exc
        if completed.returncode:
            raise PipExecutionError("pip 执行失败", completed.stderr or completed.stdout)
        return PipExecutionResult(completed.returncode, completed.stdout, completed.stderr)


def _write_session_netrc(home_dir: str, index_url: str, token: str) -> None:
    """把会话令牌写进任务专用 HOME 的 netrc（仅用户可读）。

    pip 对 netrc 的消费按 host 匹配：凭证只发给网关 host，跨域跳转
    （上游镜像/对象存储）不携带。文件随临时 HOME 一起销毁。
    """
    from urllib.parse import urlsplit

    netrc_path = Path(home_dir) / ".netrc"
    host = urlsplit(index_url).hostname or ""
    if not host:
        raise PipExecutionError("网关入口缺少 host，无法构造会话凭证")
    netrc_path.write_text(
        f"machine {host}\nlogin pip\npassword {token}\n", encoding="utf-8"
    )
    os.chmod(netrc_path, 0o600)


def resolve_index_url(plugin_id: str = "", *, managed_task: bool = False) -> str:
    """解析本面板的受控索引入口。

    中央代理网关可用时返回其 simple 基址；未配置网关入口时回落镜像
    源组健康选择（镜像仍是 Panel 登记并经健康管理的受控源，不是
    主机任意源）。``managed_task`` 为真的受管任务链路（T15 节点托管
    安装、会话化执行）不回落镜像：网关入口缺失即明确失败，绝不
    静默直连镜像或主机源。
    """
    # 入口由部署层显式配置：未配置时明确报错而非回落 pypi.org
    index_url = os.environ.get("TENON_PIP_PROXY_INDEX_URL", "").strip()
    if index_url:
        return index_url
    if managed_task:
        raise PipExecutionError(
            "受管任务要求中央代理网关入口：请配置 TENON_PIP_PROXY_INDEX_URL"
        )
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
    pip_executable: str = "",
) -> PipExecutionResult:
    """受控安装 requirements 清单（经中央代理/获准镜像）。

    清单内容已由 venv_manager 的既有安全校验拦截危险形态；本层
    负责执行环境受控（源配置剥离 + 入口注入）与目标解释器选择：
    传 ``pip_executable`` 时依赖装进该 venv，缺省才用当前解释器。
    """
    with prepared_requirements(requirements_path) as (path, group_id):
        return run_pip_with_session(
            ["install", "-r", path], task_id=uuid4().hex,
            actor_id=f"plugin:{plugin_id}"[:64], group_id=group_id,
            timeout=timeout, pip_executable=pip_executable,
        )


@contextmanager
def prepared_requirements(path):
    """把 requirements 清单改写为受控直链形态（写入临时文件）。

    直链须已在唯一源组登记；校验源组一致性后把直链替换为中央
    代理网关地址（附 sha256 片段），供会话化执行消费。

    Yields:
        （临时清单路径, 源组标识）二元组。

    Raises:
        PipExecutionError: 源组缺失/冲突、直链未授权或文件名无效。
    """
    import hashlib
    from urllib.parse import unquote, urlsplit, quote
    from ..models import AllowedFileOrigin, Artifact
    from . import catalog, policy, requirements

    index = resolve_index_url(managed_task=True)
    parsed = requirements.parse_requirements_text(Path(path).read_text(encoding="utf-8"))
    resolved = policy.check_parsed_requirements_scope(parsed)
    groups = {r.group.group_id for r in resolved.values()}
    groups.update(policy.resolve_group_for_url(url).group.group_id
                  for url in parsed.extra_index_urls + parsed.index_urls + parsed.find_links_urls)
    if len(groups) != 1:
        raise PipExecutionError("依赖清单缺少可用源组或包含冲突的源组")
    group_id = groups.pop()
    lines = []
    for item in parsed.requirements:
        line = item.raw_line
        if item.direct_url:
            origin = AllowedFileOrigin.objects.get(group__group_id=group_id, enabled=True, url=item.direct_url)
            filename = unquote(urlsplit(origin.url).path.split("/")[-1])
            if not filename or "/" in filename or "\\" in filename:
                raise PipExecutionError("文件名无效")
            snapshot = catalog.ensure_snapshot(origin.group, item.canonical)
            artifact = catalog.ensure_artifact(
                snapshot, kind=Artifact.KIND_WHEEL if filename.endswith(".whl") else Artifact.KIND_SDIST,
                original_filename=filename, source_url=origin.url, sha256=origin.sha256,
            )
            if artifact.source_url != origin.url:
                raise PipExecutionError("指定安装包与已有来源冲突")
            opaque = hashlib.sha256((item.canonical + "\x00" + filename).encode()).hexdigest()[:32]
            link = index.rstrip("/").removesuffix("/simple") + f"/files/{opaque}/{quote(filename)}"
            line = line.replace(item.direct_url, link + ("#sha256=" + origin.sha256 if origin.sha256 else ""))
        lines.append(line)
    with tempfile.TemporaryDirectory(prefix="pip-manifest-") as folder:
        output = Path(folder) / "requirements.txt"
        output.write_text("\n".join(lines) + "\n", encoding="utf-8")
        yield str(output), group_id


def upgrade_pip_controlled(venv_pip_path: str, *, timeout: int = 120) -> PipExecutionResult:
    """受控升级目标 venv 内的 pip（经中央代理/获准镜像）。

    Args:
        venv_pip_path: 目标 venv 的 pip 可执行路径（离线安装不隐式
            升级；仅在明确需要升级时调用本函数）。
    """
    from .policy import resolve_group_for_package

    return run_pip_with_session(
        ["install", "--upgrade", "pip"], task_id=uuid4().hex, actor_id="system",
        group_id=resolve_group_for_package("pip").group.group_id,
        pip_executable=venv_pip_path, timeout=timeout,
    )
