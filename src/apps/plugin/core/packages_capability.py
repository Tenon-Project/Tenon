"""宿主 packages 能力：受控 pip wheelhouse 构建。

SDK 契约 ``ctx.packages.build_wheelhouse``（src.plugin_sdk.context）由
宿主 sdk_adapter 路由到本模块。调用方插件传入位于**自身插件数据目录**内的
requirements 与 wheel 输出目录；宿主以 ``pip download --only-binary=:all:``
子进程执行并返回结构化结果。

安全边界：
- 调用插件必须在 manifest 中声明 ``package.install`` 权限；
- requirements_path 与 wheel_dir resolve 后必须位于调用插件数据目录内；
- 子进程使用参数列表（不经 shell）、输出截断、超时受上限约束。

构建进度回传：
调用方可传 ``on_output`` 回调（宿主同一线程内逐块回调，不额外起线程）。
回调收到已解码的增量文本，用于把 pip 输出实时推给浏览器；未传回调时
行为与一次性收尾完全一致。
"""
from __future__ import annotations

import codecs
import os
import select
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Optional

from src.util.logger import Log

_OPERATION = "packages.build_wheelhouse"
_PERMISSION = "package.install"
_MAX_TIMEOUT_SECONDS = 3600
_MIN_TIMEOUT_SECONDS = 60
_MAX_OUTPUT_CHARS = 8000
_PYTHON_VERSION_RE = __import__("re").compile(r"^3\.\d{1,2}$")
_READ_CHUNK_BYTES = 8192
_SELECT_SLICE_SECONDS = 0.5

# 目标架构 → manylinux 平台标签。跨架构构建时必须给出平台标签，否则 pip
# 只会下载宿主架构的二进制轮子，异构节点安装时必然失败。
_ARCH_PLATFORM_TAGS = {
    "x86_64": "manylinux2014_x86_64",
    "amd64": "manylinux2014_x86_64",
    "aarch64": "manylinux2014_aarch64",
    "arm64": "manylinux2014_aarch64",
    "loongarch64": "manylinux2014_loongarch64",
}
_MACOS_ARCH_TAGS = {
    "x86_64": "macosx_11_0_x86_64",
    "arm64": "macosx_11_0_arm64",
    "aarch64": "macosx_11_0_arm64",
}


def _pip_platform_tag(platform: str, architecture: str) -> str:
    """把平台与架构归一为 pip ``--platform`` 标签。

    未知架构直接报错而不是静默回退宿主架构：静默回退正是跨架构 wheelhouse
    被误用的根因，错在构建期比错在节点安装期更容易定位。
    """

    if platform in {"darwin", "macos", "macosx"}:
        tag = _MACOS_ARCH_TAGS.get(architecture)
        if tag is None:
            raise ValueError(f"不支持的目标架构: {architecture!r}")
        return tag
    tag = _ARCH_PLATFORM_TAGS.get(architecture)
    if tag is None:
        raise ValueError(f"不支持的目标架构: {architecture!r}")
    return tag


def _is_inside(parent: Path, child: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
    except ValueError:
        return False
    return True


class PackagesBuildWheelhouseHandler:
    """``packages.build_wheelhouse`` 宿主能力的参数校验与子进程执行。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        permissions: frozenset[str] | set[str],
        data_dir: str,
        sandbox_permissions: frozenset[str] | set[str] | None = None,
    ) -> None:
        self._plugin_id = str(plugin_id)
        self._permissions = frozenset(str(item) for item in (permissions or ()))
        self._data_dir = Path(data_dir)
        # 回调在插件沙箱帧内执行时的有效权限集：应传入插件的完整运行时权限，
        # 而非仅本次 capability 校验所需的 ``package.install``。
        self._sandbox_permissions = frozenset(
            str(item)
            for item in (
                permissions if sandbox_permissions is None else sandbox_permissions
            )
            or ()
        )

    def run(
        self,
        *,
        requirements_path: str = "",
        wheel_dir: str = "",
        python_version: str = "",
        timeout_seconds: int = 3600,
        on_output: Optional[Callable[[str, str], None]] = None,
        target_platform: str = "",
        target_architecture: str = "",
    ) -> dict[str, object]:
        """执行受控 pip download；失败以 ok=False 表达而非抛出裸异常。

        ``on_output`` 可选；收到 ``(stream, text)`` 增量回调，``stream`` 为
        ``stdout`` 或 ``stderr``。回调异常被吞掉，不影响构建本身。

        ``target_platform`` / ``target_architecture`` 用于跨架构构建：不传时
        下载的是本机架构的轮子，异构节点会因二进制不兼容而安装失败。
        """
        if _PERMISSION not in self._permissions:
            raise PermissionError(
                f"插件 {self._plugin_id} 调用 {_OPERATION} 需要在 manifest 中声明并获批 {_PERMISSION} 权限"
            )
        requirements = Path(str(requirements_path or ""))
        wheel_output = Path(str(wheel_dir or ""))
        if not requirements.is_file():
            raise FileNotFoundError(f"requirements 文件不存在: {requirements}")
        if not _is_inside(self._data_dir, requirements) or not _is_inside(self._data_dir, wheel_output):
            raise PermissionError(
                f"插件 {self._plugin_id} 的 {_OPERATION} 路径必须位于插件数据目录内"
            )
        version = str(python_version or "").strip()
        if not _PYTHON_VERSION_RE.fullmatch(version):
            raise ValueError(f"python_version 格式非法: {version!r}")
        timeout = min(max(int(timeout_seconds or 3600), _MIN_TIMEOUT_SECONDS), _MAX_TIMEOUT_SECONDS)
        wheel_output.mkdir(parents=True, exist_ok=True)

        cmd = [
            sys.executable, "-m", "pip", "download",
            "--only-binary=:all:",
            "--no-cache-dir",
            "--disable-pip-version-check",
            "-r", str(requirements),
            "-d", str(wheel_output),
        ]
        # 弱网/离线部署可经环境变量提供本地轮子目录（分号分隔）；
        # pip 会优先从 find-links 命中已下载的 wheel，缺失项才走 index。
        find_links = [
            Path(item.strip())
            for item in os.environ.get("PLUGIN_PIP_FIND_LINKS", "").split(";")
            if item.strip()
        ]
        for directory in find_links:
            if directory.is_dir():
                cmd += ["--find-links", str(directory)]
        host_version = f"{sys.version_info.major}.{sys.version_info.minor}"
        if version != host_version:
            # 跨解释器版本下载：显式目标 tag（节点解释器与宿主不同时轮子标签仍匹配目标版本）。
            cmd += ["--python-version", version, "--implementation", "cp", "--abi", f"cp{version.split('.', 1)[0]}{version.split('.', 1)[1]}"]

        guard = None if on_output is None else self._guard_callback(on_output)

        arch = str(target_architecture or "").strip().lower()
        if arch:
            platform_tag = _pip_platform_tag(str(target_platform or "linux").strip().lower(), arch)
            # 指定目标平台后 pip 只接受该平台的二进制轮子；纯 Python 轮子
            # （py3-none-any）本来就跨平台，不受影响。
            cmd += [
                "--platform", platform_tag,
                "--only-binary=:all:",
            ]
            Log.info(
                f"[packages] 跨架构构建：target_platform={platform_tag} "
                f"(python={version})"
            )
            result = self._execute(cmd, timeout=timeout, on_output=guard)
            if result.get("ok"):
                warning = self._cross_platform_marker_warning(platform_tag, wheel_output)
                if warning:
                    Log.warning(f"[packages] {warning}")
            return result

        Log.info(f"[packages] 插件 {self._plugin_id} 触发 wheelhouse 构建 python={version}")
        return self._execute(cmd, timeout=timeout, on_output=guard)

    @staticmethod
    def _cross_platform_marker_warning(platform_tag: str, wheel_output: Path) -> str:
        """检查跨平台构建是否漏掉了只在目标平台上生效的依赖。

        ``pip download --platform`` 只影响 wheel 兼容性标签，**不会**按目标
        平台重算 environment markers。因此像 ``torch`` 这类在
        ``platform_system == "Linux"`` 下才声明 CUDA 子依赖的包，在 macOS 上
        构建时不会把 ``nvidia-*`` 打进 wheelhouse；节点侧 pip 安装会以
        ``No matching distribution found`` 失败，而失败现场只剩一句
        ``package install failed: 1``。

        这里做一次静态自检：若产物里出现 torch 却没有任一 nvidia/cuda 子包，
        就明确告警，让运维知道该 wheelhouse 必须在目标平台重建。
        """

        try:
            names = {
                path.name.lower()
                for path in Path(wheel_output).glob("*.whl")
            }
        except OSError:
            return ""
        if not names:
            return ""
        has_torch = any(name.startswith("torch-") for name in names)
        has_cuda = any(
            name.startswith(("nvidia_", "nvidia-", "cuda_", "cuda-", "triton-"))
            for name in names
        )
        if has_torch and not has_cuda:
            return (
                f"wheelhouse 目标平台 {platform_tag} 含 torch 但缺少 CUDA 子依赖，"
                "pip 的 environment markers 不随 --platform 切换；"
                "该缓存必须在目标平台（Linux x86_64）上重新构建"
            )
        return ""

    def _guard_callback(
        self, on_output: Callable[[str, str], None],
    ) -> Callable[[str, str], None]:
        """把调用方回调包回其自身插件沙箱帧内执行。

        宿主能力经由 ``host_runtime_context()`` 调用，该上下文会关闭
        ``_runtime_guard_active`` 以隔离宿主自身语句。若在此期间直接调用
        调用方传入的回调，回调里的插件代码将不受文件/进程守卫约束。
        这里重新进入调用方的 plugin context 并开启 runtime guard，确保
        回调只能访问该插件数据目录内被授权的内容。
        """
        from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, runtime_guard

        plugin_id = self._plugin_id
        permissions = sorted(self._sandbox_permissions)
        # 沙箱的 plugin_dir 是插件根目录（内部再拼 /data 得到数据目录），
        # 因此这里传 data_dir 的父目录，保持与运行时上下文一致。
        plugin_dir = str(self._data_dir.parent)

        def guarded(stream: str, text: str) -> None:
            token = enter_plugin_context(plugin_id, permissions, plugin_dir)
            try:
                with runtime_guard():
                    on_output(stream, text)
            finally:
                exit_plugin_context(token)

        return guarded

    def _execute(
        self,
        cmd: list[str],
        *,
        timeout: int,
        on_output: Optional[Callable[[str, str], None]],
    ) -> dict[str, object]:
        """以 Popen 执行并可增量读取输出；无回调时退回一次性收集。"""
        env = {**os.environ, "PIP_NO_INPUT": "1", "PYTHONUNBUFFERED": "1"}
        if on_output is None:
            return self._execute_captured(cmd, timeout=timeout, env=env)
        return self._execute_streaming(cmd, timeout=timeout, env=env, on_output=on_output)

    @staticmethod
    def _execute_captured(cmd: list[str], *, timeout: int, env: dict[str, str]) -> dict[str, object]:
        """一次性收集输出的兼容路径（无 on_output 回调时使用）。"""
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout
            return {
                "ok": False,
                "returncode": -1,
                "stdout": (stdout or b"").decode("utf-8", errors="replace")[:_MAX_OUTPUT_CHARS]
                if isinstance(stdout, bytes) else str(stdout or "")[:_MAX_OUTPUT_CHARS],
                "stderr": f"pip download 超时（{timeout}s）",
            }
        return {
            "ok": completed.returncode == 0,
            "returncode": int(completed.returncode),
            "stdout": (completed.stdout or "")[:_MAX_OUTPUT_CHARS],
            "stderr": (completed.stderr or "")[:_MAX_OUTPUT_CHARS],
        }

    def _execute_streaming(
        self,
        cmd: list[str],
        *,
        timeout: int,
        env: dict[str, str],
        on_output: Callable[[str, str], None],
    ) -> dict[str, object]:
        """流式读取 stdout/stderr 并逐块回调，超时后终止整个进程组。"""
        buffers: dict[str, list[str]] = {"stdout": [], "stderr": []}
        sizes: dict[str, int] = {"stdout": 0, "stderr": 0}
        decoders = {
            stream: codecs.getincrementaldecoder("utf-8")(errors="replace")
            for stream in ("stdout", "stderr")
        }

        def emit(stream: str, chunk: bytes, *, final: bool = False) -> None:
            if not chunk and not final:
                return
            text = decoders[stream].decode(chunk, final=final)
            if not text:
                return
            # 完整输出按字符上限截断保存（用于返回值），回调侧不受此限制。
            if sizes[stream] < _MAX_OUTPUT_CHARS:
                buffers[stream].append(text[: _MAX_OUTPUT_CHARS - sizes[stream]])
                sizes[stream] += len(buffers[stream][-1])
            try:
                on_output(stream, text)
            except Exception as exc:  # 回调失败不得影响构建
                Log.debug(f"[packages] wheelhouse on_output 回调失败: {type(exc).__name__}: {exc}")

        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            bufsize=0,
            env=env,
            start_new_session=True,
        )
        streams = {"stdout": process.stdout, "stderr": process.stderr}
        open_streams = {name: handle for name, handle in streams.items() if handle is not None}
        deadline = time.monotonic() + timeout
        timed_out = False
        try:
            for name, handle in open_streams.items():
                os.set_blocking(handle.fileno(), False)
            while open_streams:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                readable, _, _ = select.select(
                    list(open_streams.values()), [], [], min(_SELECT_SLICE_SECONDS, remaining),
                )
                if not readable:
                    if process.poll() is not None:
                        # 进程已退出：把残留数据读干净再收尾。
                        for name, handle in list(open_streams.items()):
                            drained = handle.read() or b""
                            emit(name, drained)
                            if not drained:
                                open_streams.pop(name, None)
                        break
                    continue
                for handle in readable:
                    name = next(key for key, value in open_streams.items() if value is handle)
                    chunk = handle.read(_READ_CHUNK_BYTES)
                    if chunk:
                        emit(name, chunk)
                    else:
                        open_streams.pop(name, None)
            while True:
                if process.poll() is not None:
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                time.sleep(0.05)
        finally:
            if timed_out and process.poll() is None:
                self._terminate_process_group(process)
            for handle in streams.values():
                if handle is not None:
                    try:
                        handle.close()
                    except Exception:
                        pass
            for stream in ("stdout", "stderr"):
                emit(stream, b"", final=True)

        for name, handle in open_streams.items():
            try:
                handle.close()
            except Exception:
                pass

        returncode = process.poll()
        if timed_out:
            return {
                "ok": False,
                "returncode": -1,
                "stdout": "".join(buffers["stdout"])[:_MAX_OUTPUT_CHARS],
                "stderr": f"pip download 超时（{timeout}s）",
            }
        return {
            "ok": returncode == 0,
            "returncode": int(returncode if returncode is not None else -1),
            "stdout": "".join(buffers["stdout"])[:_MAX_OUTPUT_CHARS],
            "stderr": "".join(buffers["stderr"])[:_MAX_OUTPUT_CHARS],
        }

    @staticmethod
    def _terminate_process_group(process: subprocess.Popen) -> None:
        """终止 pip 及其子进程组，避免超时后残留。"""
        import signal

        try:
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            try:
                process.terminate()
            except ProcessLookupError:
                return
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                try:
                    process.kill()
                except ProcessLookupError:
                    pass


__all__ = ["PackagesBuildWheelhouseHandler"]
