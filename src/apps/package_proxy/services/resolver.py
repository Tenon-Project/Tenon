"""Worker 侧预热解析：按目标标签解析完整依赖（T10）。

复用 ``pip download`` 作为解析器（不手写"取最大版本"）；跨架构
marker 引导与平台标签归一复用 ``packages_capability`` 的纯函数。
解析产物是逐文件清单（文件名 + 来源镜像），下载由
``preheat_download`` 申领 Artifact 后执行。

仅源码且必须运行不受信构建代码时，由调用方标记无法安全预热，
不得把不完整环境标为离线可用。
"""

from __future__ import annotations

import dataclasses
import subprocess
import sys
import tempfile
from pathlib import Path

from src.apps.package_proxy.models import PreheatJob, SourceGroup
from src.apps.package_proxy.services.health import select_mirror
from src.apps.package_proxy.services.preheats import PreheatError
from src.apps.package_proxy.services.requirements import (
    ParsedRequirements,
    parse_requirements_text,
)
from src.apps.plugin.core.packages_capability import (
    _pip_platform_tag,
    _target_marker_overrides,
)

DOWNLOAD_TIMEOUT_SECONDS = 3600
"""pip download 解析超时（与现有 wheelhouse 构建预算一致）。"""


@dataclasses.dataclass(frozen=True)
class ResolvedFile:
    """单个解析产物：文件名与来源镜像（下载申领依据）。"""

    canonical_name: str
    filename: str
    index_url: str


@dataclasses.dataclass(frozen=True)
class ResolveOutcome:
    """一次预热解析的结论。"""

    files: tuple[ResolvedFile, ...]
    selected_mirror_url: str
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

    group = job.group
    if group is None:
        group = SourceGroup.objects.filter(is_default=True, enabled=True).first()
    if group is None:
        raise PreheatError("无可用的默认源组")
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
        platform_tag = _pip_platform_tag(platform, architecture)
    except ValueError as exc:
        raise PreheatError("目标架构不支持，无法安全预热", str(exc)) from exc

    mirror = select_mirror(group)
    if mirror is None:
        raise PreheatError("源组内无可用镜像（健康结论全降级或冷却中）")

    # 重写清单：剥离源配置（解析只用选中的镜像），保留约束/markers/哈希
    lines = [
        f"{entry.name}{'[' + ','.join(entry.extras) + ']' if entry.extras else ''}"
        f"{' ' + entry.raw_tail if entry.raw_tail else ''}"
        for entry in parsed.requirements
        if entry.direct_url is None
    ]
    for entry in parsed.requirements:
        if entry.direct_url is not None:
            raise PreheatError(
                "预热清单含直接 URL 引用，请管理员先登记直链", entry.direct_url
            )

    overrides = _target_marker_overrides(platform, architecture, python_version)

    with tempfile.TemporaryDirectory(prefix="pip-preheat-resolve-") as tmp:
        req_path = Path(tmp) / "requirements.txt"
        req_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        cmd = [
            sys.executable,
            "-c",
            _MARKER_BOOTSTRAP,
            _json_overrides(overrides),
            "--",
            "-m",
            "pip",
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
            "--platform",
            platform_tag,
            "--python-version",
            python_version,
        ]
        try:
            completed = subprocess.run(  # noqa: S603 - 参数全部受控拼装
                cmd,
                capture_output=True,
                text=True,
                timeout=DOWNLOAD_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PreheatError(f"pip 解析超时（{DOWNLOAD_TIMEOUT_SECONDS}s）") from exc
        if completed.returncode != 0:
            raise PreheatError(
                "pip 解析失败（不完整环境不得标记离线可用）",
                (completed.stderr or completed.stdout)[-300:],
            )

        warnings: list[str] = []
        files: list[ResolvedFile] = []
        for path in sorted(Path(tmp).iterdir()):
            if path.is_file() and path.name != req_path.name:
                filename = path.name
                canonical = _canonical_from_filename(filename)
                files.append(
                    ResolvedFile(
                        canonical_name=canonical,
                        filename=filename,
                        index_url=mirror.index_url,
                    )
                )
        if not files:
            raise PreheatError("pip 解析未产出任何文件")
        return ResolveOutcome(
            files=tuple(files),
            selected_mirror_url=mirror.index_url,
            warnings=tuple(warnings),
        )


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
    return _patched_environment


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
