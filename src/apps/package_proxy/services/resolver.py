"""Worker 侧预热解析：按目标标签解析完整依赖（T10）。

复用 ``pip download`` 作为解析器（不手写"取最大版本"）；跨架构
marker 引导与平台标签归一复用 ``packages_capability`` 的纯函数。
``pip download`` 的产物就是最终缓存对象本体——解析阶段直接保留
落盘文件与真实 SHA-256/大小（下载阶段从本地文件发布，不再二次
请求上游），杜绝把镜像索引地址当成安装包地址下载。

仅源码且必须运行不受信构建代码时，由调用方标记无法安全预热，
不得把不完整环境标为离线可用。
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from src.apps.package_proxy.models import PreheatJob, SourceGroup
from src.apps.package_proxy.services.health import select_mirror
from src.apps.package_proxy.services.preheats import PreheatError, attempt_active, update_progress
from src.apps.package_proxy.services.requirements import (
    ParsedRequirements,
    parse_requirements_text,
)
from src.apps.package_proxy.services.target_platform import preheat_platform_tags
from src.apps.plugin.core.packages_capability import _target_marker_overrides

DOWNLOAD_TIMEOUT_SECONDS = 3600
"""pip download 解析超时（与现有 wheelhouse 构建预算一致）。"""


@dataclasses.dataclass(frozen=True)
class ResolvedFile:
    """单个解析产物：落盘文件与真实摘要（发布依据，不回源）。"""

    canonical_name: str
    filename: str
    index_url: str
    local_path: str = ""
    sha256: str = ""
    size_bytes: int = 0


@dataclasses.dataclass(frozen=True)
class ResolveOutcome:
    """一次预热解析的结论：产物目录由调用方负责清理。"""

    files: tuple[ResolvedFile, ...]
    selected_mirror_url: str
    work_dir: str
    warnings: tuple[str, ...]


def resolve_job_requirements(job: PreheatJob) -> tuple[ParsedRequirements, SourceGroup]:
    """解析任务清单原文并确定目标源组。

    Raises:
        PreheatError: 清单非法或无可用源组。
    """
    try:
        parsed = parse_requirements_text(job.requirements_text)
    except ValueError as exc:
        raise PreheatError("预热清单解析失败", str(exc)) from exc
    if not parsed.requirements:
        raise PreheatError("预热清单为空")

    from . import policy
    target = job.target or {}
    environment = policy.Target(
        platform=target.get("platform", "linux"), architecture=target.get("architecture", ""),
        python_version=target.get("python_version", "3.11"), implementation=target.get("implementation", "cp"),
        abi=target.get("abi", ""), accelerator=target.get("accelerator"),
    )
    try:
        groups = {policy.resolve_group_for_url(url).group for url in (
            parsed.index_urls + parsed.extra_index_urls + parsed.find_links_urls
        )}
        if job.group_id:
            groups.add(job.group)
        if not job.group_id and not parsed.index_urls:
            groups.update(policy.resolve_group_for_package(item.name, environment).group for item in parsed.requirements)
    except policy.PolicyError as exc:
        raise PreheatError(exc.reason) from exc
    if len(groups) != 1:
        raise PreheatError("预热清单包含冲突的源组")
    group = groups.pop()
    if not group.enabled:
        raise PreheatError("预热源组已禁用")
    return parsed, group


def resolve_target_files(
    job: PreheatJob,
    parsed: ParsedRequirements,
    group: SourceGroup,
) -> ResolveOutcome:
    """按目标环境用 pip download 解析完整依赖并收集产物文件。

    Worker 自己请求镜像（不经网关）；镜像按健康结论选择。
    解析用的临时目录由调用方负责清理。

    Raises:
        PreheatError: 目标架构不支持、镜像不可用或 pip 解析失败。
    """
    target = job.target or {}
    platform = str(target.get("platform") or "linux").lower()
    architecture = str(target.get("architecture") or "").lower()
    python_version = str(target.get("python_version") or "3.11")

    try:
        platform_tags = preheat_platform_tags(platform, architecture, target.get("glibc_version"))
    except ValueError as exc:
        raise PreheatError("目标平台配置不受支持，无法预热", str(exc)) from exc

    update_progress(job, stage="resolver", group=group.name)
    mirror = select_mirror(group)
    if mirror is None:
        raise PreheatError("源组内无可用镜像（健康结论全降级或冷却中）")

    update_progress(job, stage="resolver", source=mirror.index_url, group=group.name)
    direct = [item for item in parsed.requirements if item.direct_url]
    overrides = _target_marker_overrides(platform, architecture, python_version)

    # 产物目录由调用方（run_preheat_job）在发布完成后清理：pip download
    # 的落盘文件就是缓存对象本体，保留到下载阶段直接发布
    work_dir = tempfile.mkdtemp(prefix="pip-preheat-resolve-")
    tmp = work_dir
    req_path = Path(tmp) / "requirements.txt"
    cmd = [
        sys.executable,
        "-c",
        _MARKER_BOOTSTRAP,
        _json_overrides(overrides),
        "download",
        "-r",
        str(req_path),
        "-d",
        tmp,
        "--only-binary=:all:",
        "--no-cache-dir",
        "--disable-pip-version-check",
        "--quiet",
        "--index-url",
        mirror.index_url,
        "--python-version",
        python_version,
    ]
    for tag in platform_tags:
        cmd.extend(("--platform", tag))
    try:
        from .preheat_index import local_index
        from .pip_execution import build_pip_environment

        with local_index(job, mirror, direct) as (index, links):
            lines = [
                item.raw_line.replace(item.direct_url, links[item.direct_url]) if item.direct_url else item.raw_line
                for item in parsed.requirements
            ]
            req_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            cmd[cmd.index("--index-url") + 1] = index
            cmd.extend(["--timeout", "3600", "--retries", "0"])
            completed = run_owned_pip(job, cmd, env=build_pip_environment(index_url=index, home_dir=tmp))
    except subprocess.TimeoutExpired as exc:
        _cleanup_work_dir(work_dir)
        raise PreheatError(f"pip 解析超时（{DOWNLOAD_TIMEOUT_SECONDS}s）") from exc
    except Exception:
        _cleanup_work_dir(work_dir)
        raise
    if completed.returncode != 0:
        _cleanup_work_dir(work_dir)
        from .preheat_diagnostics import resolver_diagnostic
        update_progress(job, stage="resolver", group=group.name)
        raise PreheatError(
            "pip 解析失败（不完整环境不得标记离线可用）",
            (completed.stderr or completed.stdout)[-300:],
            diagnostic=resolver_diagnostic((completed.stdout or "")[-16000:] + "\n" + (completed.stderr or "")[-16000:], completed.returncode),
        )

    warnings: list[str] = []
    files: list[ResolvedFile] = []
    try:
        for path in sorted(Path(tmp).iterdir()):
            if path.is_file() and path.name != req_path.name:
                filename = path.name
                canonical = _canonical_from_filename(filename)
                update_progress(job, stage="verify_file", package=canonical, filename=filename,
                                source=mirror.index_url, group=group.name)
                sha256, size_bytes = _digest_file(path, cancelled=lambda: not attempt_active(job))
                files.append(ResolvedFile(canonical_name=canonical, filename=filename,
                    index_url=mirror.index_url, local_path=str(path), sha256=sha256, size_bytes=size_bytes))
        if not files:
            raise PreheatError("pip 解析未产出任何文件")
    except Exception:
        _cleanup_work_dir(work_dir)
        raise
    return ResolveOutcome(
        files=tuple(files),
        selected_mirror_url=mirror.index_url,
        work_dir=work_dir,
        warnings=tuple(warnings),
    )


def run_owned_pip(job: PreheatJob, cmd: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess:
    """运行本任务独立的 pip 子进程；取消时仅终止该进程组。"""
    deadline = time.monotonic() + DOWNLOAD_TIMEOUT_SECONDS
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env=env, start_new_session=(os.name == "posix"))
    try:
        while True:
            if not attempt_active(job):
                raise PreheatError("预热已取消")
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(cmd, DOWNLOAD_TIMEOUT_SECONDS)
            try:
                stdout, stderr = proc.communicate(timeout=0.5)
                return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                continue
    finally:
        if proc.poll() is None:
            # 子进程使用独立 session，不触及共享下载 Worker。
            try:
                if os.name == "posix":
                    os.killpg(proc.pid, signal.SIGTERM)
                else:
                    proc.terminate()
            except ProcessLookupError:
                pass
            try:
                proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    if os.name == "posix":
                        os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()
                except ProcessLookupError:
                    pass
                proc.communicate()


def _digest_file(path: Path, *, cancelled=None) -> tuple[str, int]:
    """流式计算文件 SHA-256 与字节数（大文件不整载内存）。"""
    digest = hashlib.sha256()
    size = 0
    check = 0.0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            now = time.monotonic()
            if now >= check and cancelled is not None:
                if cancelled():
                    raise PreheatError("预热已取消")
                check = now + 0.5
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _cleanup_work_dir(work_dir: str) -> None:
    """清理解析产物目录（发布完成或失败收尾时调用）。"""
    import shutil

    try:
        shutil.rmtree(work_dir, ignore_errors=True)
    except Exception:
        pass


def _canonical_from_filename(filename: str) -> str:
    """从 wheel/sdist 文件名推导规范包名（归一化首段）。"""
    head = filename.split("-", 1)[0]
    import re

    return re.sub(r"[-_.]+", "-", head).lower()


def _json_overrides(overrides: dict[str, str]) -> str:
    """marker 覆盖值序列化（子进程 argv 传递）。"""
    import json

    return json.dumps(overrides)


_MARKER_BOOTSTRAP = r"""
import importlib
import json
import sys

overrides = json.loads(sys.argv[1])


def _patched_environment(original):
    def environment():
        values = original()
        values.update(overrides)
        return values
    return environment


for module_name in ("pip._vendor.packaging.markers", "packaging.markers"):
    try:
        module = importlib.import_module(module_name)
    except ImportError:
        continue
    original = module.default_environment
    if callable(original):
        module.default_environment = _patched_environment(original)

from pip._internal.cli.main import main

sys.argv = ["pip", *sys.argv[2:]]
sys.exit(main())
"""
