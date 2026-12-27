"""宿主侧托管子进程业务服务、运行态缓存与执行前安全校验。"""
from __future__ import annotations

import grp
import hmac
import io
import os
import pwd
import shutil
import signal
import socket
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import BinaryIO, Callable, Mapping

from django.core.cache import cache
from django.db import transaction

from src.util.cache_keys import (
    CACHE_PREFIX_HOST_PROCESS_STATE,
    CACHE_TTL_HOST_PROCESS_STATE,
)
from src.util.logger import Log

from .archive import (
    canonical_manifest_sha256,
    compute_file_sha256,
    load_manifest_json_file,
    resolve_source_file_within_roots,
    verify_and_extract_runtime_package,
)
from .config import (
    MAX_LOG_TAIL_LINES,
    MAX_PROCESSES_PER_PLUGIN,
    configured_run_as_user,
    default_host_runtime_root,
)
from .contracts import (
    ALLOWED_LOG_STREAMS,
    PACKAGE_ARCH_RE,
    PACKAGE_NAME_RE,
    PACKAGE_VERSION_RE,
    PLUGIN_ID_RE,
    PROCESS_NAME_RE,
    HostIpmiPowerSpec,
    HostLoopbackTcpExchangeResult,
    HostLoopbackTcpExchangeSpec,
    HostManagedProcessExecResult,
    HostManagedProcessExecSpec,
    HostWolSendSpec,
    ManagedProcessLogsSnapshot,
    ManagedProcessSnapshot,
    RegisterRuntimePackageSpec,
    RuntimePackageSnapshot,
    StartManagedProcessSpec,
    clamp_tail_lines,
    validate_env_entries,
    validate_env_whitelist,
    validate_ipv4_address,
    validate_relative_path,
    validate_run_as_user,
    validate_slug,
    validate_wol_mac_address,
)
from .models import DesiredProcessState, HostManagedProcess, HostRuntimePackage


def host_process_state_cache_key(plugin_id: str, process_name: str) -> str:
    """构造托管子进程实时运行态 Redis 缓存键。"""
    return f"{CACHE_PREFIX_HOST_PROCESS_STATE}{plugin_id}:{process_name}"


def read_live_process_state(plugin_id: str, process_name: str) -> dict[str, object] | None:
    """从 Redis 读取托管子进程实时观测状态。"""
    try:
        value = cache.get(host_process_state_cache_key(plugin_id, process_name))
    except Exception as exc:
        Log.warning(f"[host_process] 读取 Redis 状态失败 {plugin_id}/{process_name}: {exc}")
        return None
    return dict(value) if isinstance(value, dict) else None


def write_live_process_state(plugin_id: str, process_name: str, state: Mapping[str, object]) -> None:
    """将托管子进程实时观测状态写入 Redis。"""
    try:
        cache.set(
            host_process_state_cache_key(plugin_id, process_name),
            dict(state),
            timeout=CACHE_TTL_HOST_PROCESS_STATE,
        )
    except Exception as exc:
        Log.warning(f"[host_process] 写入 Redis 状态失败 {plugin_id}/{process_name}: {exc}")


def clear_live_process_state(plugin_id: str, process_name: str) -> None:
    """清理 Redis 中的进程实时状态。"""
    try:
        cache.delete(host_process_state_cache_key(plugin_id, process_name))
    except Exception:
        pass


def plugin_runtime_root(plugin_id: str, *, runtime_root: Path | None = None) -> Path:
    """解析并校验单个插件在宿主机上的受控运行时目录。"""
    safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
    base_root = (runtime_root or default_host_runtime_root()).resolve()
    plugin_dir = (base_root / safe_plugin_id).resolve()
    try:
        plugin_dir.relative_to(base_root)
    except ValueError as exc:
        raise PermissionError("插件运行时根目录越界") from exc
    return plugin_dir


def resolve_plugin_working_dir(
    plugin_id: str,
    process_name: str,
    working_subdir: str = "",
    *,
    runtime_root: Path | None = None,
) -> Path:
    """解析并确认进程工作目录位于插件运行时目录内。"""
    plugin_root = plugin_runtime_root(plugin_id, runtime_root=runtime_root)
    safe_process = validate_slug(process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
    if working_subdir:
        rel = validate_relative_path(working_subdir, field_name="working_subdir")
        candidate = plugin_root / rel
    else:
        candidate = plugin_root / "_work" / safe_process
    resolved = candidate.resolve()
    try:
        resolved.relative_to(plugin_root)
    except ValueError as exc:
        raise PermissionError("托管子进程工作目录越界") from exc
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def process_log_paths(
    plugin_id: str,
    process_name: str,
    *,
    runtime_root: Path | None = None,
) -> tuple[Path, Path]:
    """返回托管子进程 stdout/stderr 日志文件路径（位于插件运行时目录内）。"""
    plugin_root = plugin_runtime_root(plugin_id, runtime_root=runtime_root)
    safe_process = validate_slug(process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
    log_dir = (plugin_root / "_logs" / safe_process).resolve()
    try:
        log_dir.relative_to(plugin_root)
    except ValueError as exc:
        raise PermissionError("日志目录越界") from exc
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir / "stdout.log", log_dir / "stderr.log"


def verify_executable_integrity(
    package: HostRuntimePackage,
    executable_relpath: str,
    *,
    expected_sha256: str = "",
    runtime_root: Path | None = None,
) -> Path:
    """在执行前复核包归属、路径边界、非符号链接及 SHA-256 摘要。"""
    if not package.verified:
        raise PermissionError("运行时包未通过完整性校验，拒绝执行")

    plugin_root = plugin_runtime_root(package.plugin_id, runtime_root=runtime_root)
    install_dir = Path(package.install_dir)
    if not install_dir.is_absolute():
        raise PermissionError("运行时包安装路径非法")
    resolved_install_dir = install_dir.resolve()
    try:
        resolved_install_dir.relative_to(plugin_root)
    except ValueError as exc:
        raise PermissionError("运行时包目录不在所属插件运行时根内") from exc

    rel_exe = validate_relative_path(executable_relpath, field_name="executable")
    declared_execs = set(package.executables or ())
    if rel_exe not in declared_execs:
        raise PermissionError(f"可执行文件未在运行时包 manifest 中声明: {rel_exe}")

    file_hashes = package.file_hashes if isinstance(package.file_hashes, dict) else {}
    recorded_sha256 = str(file_hashes.get(rel_exe) or "").strip().lower()
    if not recorded_sha256:
        raise PermissionError(f"运行时包缺少可执行文件摘要记录: {rel_exe}")
    if expected_sha256 and not hmac.compare_digest(recorded_sha256, expected_sha256.lower()):
        raise PermissionError("进程绑定可执行文件摘要与运行时包记录不一致")

    # 逐段检查路径上不存在符号链接逃逸
    cursor = resolved_install_dir
    for part in rel_exe.split("/"):
        cursor = cursor / part
        if cursor.is_symlink():
            raise PermissionError(f"拒绝执行包含符号链接的路径: {rel_exe}")
    resolved_exe = cursor.resolve()
    try:
        resolved_exe.relative_to(resolved_install_dir)
    except ValueError as exc:
        raise PermissionError("可执行文件路径越界") from exc
    if not resolved_exe.is_file():
        raise FileNotFoundError(f"可执行文件不存在: {rel_exe}")

    actual_sha256, _ = compute_file_sha256(resolved_exe)
    if not hmac.compare_digest(actual_sha256, recorded_sha256):
        raise PermissionError(f"可执行文件 SHA-256 已被篡改: {rel_exe}")
    return resolved_exe


def build_sanitized_environment(
    *,
    install_dir: Path,
    working_dir: Path,
    env: Mapping[str, str] | tuple[tuple[str, str], ...],
    env_whitelist: tuple[str, ...] = (),
) -> dict[str, str]:
    """构造不继承宿主环境、仅包含白名单键的子进程最小环境变量。"""
    whitelist = validate_env_whitelist(env_whitelist)
    validated_entries = validate_env_entries(env, env_whitelist=whitelist)

    bin_dirs = [
        str((install_dir / sub).resolve())
        for sub in ("bin", "sbin")
        if (install_dir / sub).is_dir()
    ]
    path_parts = [*bin_dirs, "/usr/local/bin", "/usr/bin", "/bin"]
    result: dict[str, str] = {
        "PATH": ":".join(path_parts),
        "HOME": str(working_dir),
        "TMPDIR": str(working_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    lib_dir = (install_dir / "lib").resolve()
    if lib_dir.is_dir():
        result["LD_LIBRARY_PATH"] = str(lib_dir)
    for key, val in validated_entries:
        result[key] = val
    return result


def resolve_drop_privileges(run_as_user: str = "") -> tuple[int, int] | None:
    """在当前进程为 root 时解析目标非 root uid/gid；非 root 进程保持不变。"""
    configured = validate_run_as_user(run_as_user)
    if os.geteuid() != 0:
        return None

    target_spec = configured or configured_run_as_user()
    if not target_spec:
        return None
    user_part, has_colon, group_part = target_spec.partition(":")

    def _lookup_uid(token: str) -> tuple[int, int]:
        """将用户名或数字 ID 解析为 (uid, gid)；数字 ID 无 passwd 记录时用自身作 gid。"""
        if token.isdigit():
            uid = int(token)
            try:
                return uid, pwd.getpwuid(uid).pw_gid
            except KeyError:
                return uid, uid
        pw = pwd.getpwnam(token)
        return int(pw.pw_uid), int(pw.pw_gid)

    def _lookup_gid(token: str) -> int:
        """将组名或数字 ID 解析为 gid。"""
        if token.isdigit():
            return int(token)
        return int(grp.getgrnam(token).gr_gid)

    try:
        uid, default_gid = _lookup_uid(user_part)
        gid = _lookup_gid(group_part) if has_colon and group_part else default_gid
    except KeyError as exc:
        if configured:
            raise ValueError(f"指定的降权用户或组不存在: {target_spec}") from exc
        Log.warning(f"[host_process] 默认降权用户 {target_spec!r} 不存在，保持当前进程身份")
        return None

    if uid == 0 or gid == 0:
        raise PermissionError("禁止将托管子进程降权目标设为 root (uid/gid 0)")
    return uid, gid


def _read_tail_lines(path: Path, tail_lines: int) -> tuple[str, bool]:
    """有界读取日志文件最后 N 行，避免大文件占满内存。"""
    if not path.is_file():
        return "", False
    max_lines = min(max(1, int(tail_lines)), MAX_LOG_TAIL_LINES)
    buffer: deque[str] = deque(maxlen=max_lines)
    truncated = False
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            if index >= max_lines:
                truncated = True
            buffer.append(line)
    return "".join(buffer), truncated


def _read_bounded_stream(pipe: BinaryIO | None, limit: int, target: bytearray) -> None:
    """有界读取子进程管道输出，超出上限后继续排空以避免写端阻塞。"""
    if pipe is None:
        return
    try:
        while True:
            chunk = pipe.read1(8192) if isinstance(pipe, io.BufferedReader) else pipe.read(8192)
            if not chunk:
                break
            remaining = limit - len(target)
            if remaining > 0:
                target.extend(chunk[:remaining])
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _kill_process_group(child: subprocess.Popen[bytes], pgid: int) -> None:
    """强杀子进程所属进程组并回收退出状态，防止孤儿与僵尸进程残留。"""
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            child.kill()
        except ProcessLookupError:
            pass
    try:
        child.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _resolve_owned_runtime_package(
    plugin_id: str,
    runtime_name: str,
    runtime_version: str,
    runtime_arch: str,
    *,
    for_update: bool = False,
) -> HostRuntimePackage:
    """按插件归属查询运行时包，跨插件访问明确拒绝。"""
    qs = HostRuntimePackage.objects
    if for_update:
        qs = qs.select_for_update()
    package = qs.filter(
        plugin_id=plugin_id,
        name=runtime_name,
        version=runtime_version,
        arch=runtime_arch,
    ).first()
    if package is None:
        foreign_exists = HostRuntimePackage.objects.filter(
            name=runtime_name,
            version=runtime_version,
            arch=runtime_arch,
        ).exists()
        if foreign_exists:
            raise PermissionError("无权访问其他插件注册的运行时包")
        raise FileNotFoundError(
            f"运行时包不存在: {runtime_name}/{runtime_version}/{runtime_arch}"
        )
    return package


_WOL_PACKET_LENGTH = 102
_wol_socket_factory: Callable[[], object] | None = None
_wol_sender: Callable[[bytes, str, int, str], int | None] | None = None
_ipmi_command_factory: Callable[..., object] | None = None


def _redact_secret(text: str, secret: str) -> str:
    """从日志和错误文本中剥离凭据明文。"""
    if not secret:
        return text
    return text.replace(secret, "***")


def _extract_ipmi_power_state(raw: object) -> str:
    """从 pyghmi Command 返回值提取标准化电源状态。"""
    if isinstance(raw, Mapping):
        for key in ("powerstate", "power_state", "pendingpowerstate"):
            value = raw.get(key)
            if type(value) is str and value.strip():
                return value.strip().lower()
    elif type(raw) is str and raw.strip():
        return raw.strip().lower()
    return "unknown"


class HostProcessService:
    """宿主侧托管子进程与运行时包管理服务。

    HTTP / WS / 插件调用路径只通过本服务校验和落库期望状态，
    绝不在此路径直接创建子进程。
    """

    def __init__(
        self,
        *,
        runtime_root: Path | None = None,
        wol_socket_factory: Callable[[], object] | None = None,
        wol_sender: Callable[[bytes, str, int, str], int | None] | None = None,
        ipmi_command_factory: Callable[..., object] | None = None,
    ) -> None:
        """初始化服务：解析运行时根目录并保存可注入的测试钩子。"""
        self._runtime_root = (runtime_root or default_host_runtime_root()).resolve()
        self._wol_socket_factory = wol_socket_factory
        self._wol_sender = wol_sender
        self._ipmi_command_factory = ipmi_command_factory

    @property
    def runtime_root(self) -> Path:
        """返回宿主运行时根目录。"""
        return self._runtime_root

    def register_runtime_package(
        self,
        spec: RegisterRuntimePackageSpec,
        *,
        allowed_source_roots: tuple[Path, ...],
    ) -> RuntimePackageSnapshot:
        """校验并注册插件提交的 tar.gz + manifest.json 运行时包。"""
        if type(spec) is not RegisterRuntimePackageSpec:
            raise TypeError("spec 必须是 RegisterRuntimePackageSpec")

        archive_file = resolve_source_file_within_roots(
            spec.archive_path,
            allowed_source_roots,
            field_name="archive_path",
        )
        if spec.manifest_path.strip():
            manifest_file = resolve_source_file_within_roots(
                spec.manifest_path,
                allowed_source_roots,
                field_name="manifest_path",
            )
            raw_manifest, manifest_sha256 = load_manifest_json_file(manifest_file)
        elif spec.manifest_data is not None:
            raw_manifest = dict(spec.manifest_data)
            manifest_sha256 = canonical_manifest_sha256(raw_manifest)
        else:
            raise ValueError("manifest_path 与 manifest_data 不能同时为空")

        extracted = verify_and_extract_runtime_package(
            runtime_root=self._runtime_root,
            plugin_id=spec.plugin_id,
            name=spec.name,
            version=spec.version,
            arch=spec.arch,
            archive_path=archive_file,
            raw_manifest=raw_manifest,
            manifest_sha256=manifest_sha256,
            expected_archive_sha256=spec.expected_archive_sha256,
        )

        with transaction.atomic():
            package, _created = HostRuntimePackage.objects.update_or_create(
                plugin_id=spec.plugin_id,
                name=spec.name,
                version=spec.version,
                arch=spec.arch,
                defaults={
                    "install_dir": str(extracted.install_dir),
                    "archive_sha256": extracted.archive_sha256,
                    "manifest_sha256": extracted.manifest_sha256,
                    "file_hashes": dict(extracted.file_hashes),
                    "executables": list(extracted.executables),
                    "verified": True,
                },
            )
            # 若同一运行时包更新，同步刷新绑定到该包的托管进程执行摘要并校验可执行文件仍在列表内
            bound_processes = HostManagedProcess.objects.select_for_update().filter(
                runtime_package=package,
            )
            for proc in bound_processes:
                new_sha = extracted.file_hashes.get(proc.executable_relpath)
                if not new_sha or proc.executable_relpath not in extracted.executables:
                    proc.enabled = False
                    proc.desired_state = DesiredProcessState.STOPPED
                    proc.desired_generation += 1
                    proc.save(update_fields=["enabled", "desired_state", "desired_generation", "updated_at"])
                elif proc.executable_sha256 != new_sha:
                    proc.executable_sha256 = new_sha
                    proc.desired_generation += 1
                    proc.save(update_fields=["executable_sha256", "desired_generation", "updated_at"])

        return self._package_snapshot(package)

    def list_runtime_packages(self, plugin_id: str, *, name: str = "") -> tuple[RuntimePackageSnapshot, ...]:
        """列出归属于指定插件的已注册运行时包。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        qs = HostRuntimePackage.objects.filter(plugin_id=safe_plugin_id).order_by("name", "version", "arch")
        if name:
            safe_name = validate_slug(name, field_name="name", pattern=PACKAGE_NAME_RE)
            qs = qs.filter(name=safe_name)
        return tuple(self._package_snapshot(item) for item in qs)

    def start_process(self, spec: StartManagedProcessSpec) -> ManagedProcessSnapshot:
        """校验目标运行时包二进制并写入期望运行状态（不直接创建进程）。"""
        if type(spec) is not StartManagedProcessSpec:
            raise TypeError("spec 必须是 StartManagedProcessSpec")

        with transaction.atomic():
            package = _resolve_owned_runtime_package(
                spec.plugin_id,
                spec.runtime_name,
                spec.runtime_version,
                spec.runtime_arch,
                for_update=True,
            )

            exe_path = verify_executable_integrity(
                package,
                spec.executable,
                runtime_root=self._runtime_root,
            )
            exe_sha256 = str(package.file_hashes[spec.executable])
            # 确认工作目录合法（不越界）
            resolve_plugin_working_dir(
                spec.plugin_id,
                spec.process_name,
                spec.working_subdir,
                runtime_root=self._runtime_root,
            )
            _ = exe_path

            existing = (
                HostManagedProcess.objects.select_for_update()
                .filter(plugin_id=spec.plugin_id, process_name=spec.process_name)
                .first()
            )
            if existing is None:
                existing_count = HostManagedProcess.objects.filter(plugin_id=spec.plugin_id).count()
                if existing_count >= MAX_PROCESSES_PER_PLUGIN:
                    raise ValueError(f"插件托管进程数量已达上限 {MAX_PROCESSES_PER_PLUGIN}")
                proc = HostManagedProcess.objects.create(
                    plugin_id=spec.plugin_id,
                    process_name=spec.process_name,
                    runtime_package=package,
                    executable_relpath=spec.executable,
                    executable_sha256=exe_sha256,
                    args=list(spec.args),
                    env=dict(spec.env),
                    env_whitelist=list(spec.env_whitelist),
                    working_subdir=spec.working_subdir,
                    run_as_user=spec.run_as_user,
                    desired_state=DesiredProcessState.RUNNING,
                    desired_generation=1,
                    restart_policy=spec.restart_policy,
                    max_restarts=spec.max_restarts,
                    backoff_initial_seconds=float(spec.backoff_initial_seconds),
                    backoff_max_seconds=float(spec.backoff_max_seconds),
                    stop_timeout_seconds=float(spec.stop_timeout_seconds),
                    enabled=True,
                )
            else:
                spec_changed = (
                    existing.runtime_package_id != package.id
                    or existing.executable_relpath != spec.executable
                    or existing.executable_sha256 != exe_sha256
                    or list(existing.args) != list(spec.args)
                    or dict(existing.env) != dict(spec.env)
                    or list(existing.env_whitelist) != list(spec.env_whitelist)
                    or existing.working_subdir != spec.working_subdir
                    or existing.run_as_user != spec.run_as_user
                    or existing.restart_policy != spec.restart_policy
                    or existing.max_restarts != spec.max_restarts
                    or float(existing.backoff_initial_seconds) != float(spec.backoff_initial_seconds)
                    or float(existing.backoff_max_seconds) != float(spec.backoff_max_seconds)
                    or float(existing.stop_timeout_seconds) != float(spec.stop_timeout_seconds)
                    or not existing.enabled
                )
                was_stopped = existing.desired_state != DesiredProcessState.RUNNING
                existing.runtime_package = package
                existing.executable_relpath = spec.executable
                existing.executable_sha256 = exe_sha256
                existing.args = list(spec.args)
                existing.env = dict(spec.env)
                existing.env_whitelist = list(spec.env_whitelist)
                existing.working_subdir = spec.working_subdir
                existing.run_as_user = spec.run_as_user
                existing.desired_state = DesiredProcessState.RUNNING
                existing.restart_policy = spec.restart_policy
                existing.max_restarts = spec.max_restarts
                existing.backoff_initial_seconds = float(spec.backoff_initial_seconds)
                existing.backoff_max_seconds = float(spec.backoff_max_seconds)
                existing.stop_timeout_seconds = float(spec.stop_timeout_seconds)
                existing.enabled = True
                if spec_changed or was_stopped or spec.reset_backoff:
                    existing.desired_generation += 1
                existing.save()
                proc = existing

        return self._process_snapshot(proc)

    def stop_process(self, plugin_id: str, process_name: str) -> ManagedProcessSnapshot:
        """将托管子进程期望状态设为 stopped（由 supervisor 终止进程组）。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        safe_process = validate_slug(process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
        with transaction.atomic():
            proc = (
                HostManagedProcess.objects.select_for_update()
                .select_related("runtime_package")
                .filter(plugin_id=safe_plugin_id, process_name=safe_process)
                .first()
            )
            if proc is None:
                raise FileNotFoundError(f"托管进程不存在: {safe_process}")
            if proc.desired_state != DesiredProcessState.STOPPED:
                proc.desired_state = DesiredProcessState.STOPPED
                proc.desired_generation += 1
                proc.save(update_fields=["desired_state", "desired_generation", "updated_at"])
        return self._process_snapshot(proc)

    def restart_process(self, plugin_id: str, process_name: str) -> ManagedProcessSnapshot:
        """递增期望代次以触发 supervisor 对托管子进程的受控重启。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        safe_process = validate_slug(process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
        with transaction.atomic():
            proc = (
                HostManagedProcess.objects.select_for_update()
                .select_related("runtime_package")
                .filter(plugin_id=safe_plugin_id, process_name=safe_process)
                .first()
            )
            if proc is None:
                raise FileNotFoundError(f"托管进程不存在: {safe_process}")
            verify_executable_integrity(
                proc.runtime_package,
                proc.executable_relpath,
                expected_sha256=proc.executable_sha256,
                runtime_root=self._runtime_root,
            )
            proc.enabled = True
            proc.desired_state = DesiredProcessState.RUNNING
            proc.desired_generation += 1
            proc.save(update_fields=["enabled", "desired_state", "desired_generation", "updated_at"])
        return self._process_snapshot(proc)

    def get_process_status(self, plugin_id: str, process_name: str) -> ManagedProcessSnapshot:
        """查询单个托管子进程的期望状态与 Redis 实时观测状态。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        safe_process = validate_slug(process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
        proc = (
            HostManagedProcess.objects.select_related("runtime_package")
            .filter(plugin_id=safe_plugin_id, process_name=safe_process)
            .first()
        )
        if proc is None:
            raise FileNotFoundError(f"托管进程不存在: {safe_process}")
        return self._process_snapshot(proc)

    def list_processes(
        self,
        plugin_id: str,
        *,
        runtime_name: str = "",
    ) -> tuple[ManagedProcessSnapshot, ...]:
        """列出归属于调用插件的全部托管子进程。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        qs = (
            HostManagedProcess.objects.select_related("runtime_package")
            .filter(plugin_id=safe_plugin_id)
            .order_by("process_name")
        )
        if runtime_name:
            safe_runtime = validate_slug(runtime_name, field_name="runtime_name", pattern=PACKAGE_NAME_RE)
            qs = qs.filter(runtime_package__name=safe_runtime)
        return tuple(self._process_snapshot(item) for item in qs)

    def read_process_logs(
        self,
        plugin_id: str,
        process_name: str,
        *,
        stream: str = "all",
        tail_lines: int = 100,
    ) -> ManagedProcessLogsSnapshot:
        """读取所属托管子进程的有界 stdout/stderr 日志尾部。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        safe_process = validate_slug(process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
        if type(stream) is not str or stream not in ALLOWED_LOG_STREAMS:
            raise ValueError(f"stream 非法: {stream!r}")
        lines_limit = clamp_tail_lines(tail_lines)

        exists = HostManagedProcess.objects.filter(
            plugin_id=safe_plugin_id,
            process_name=safe_process,
        ).exists()
        if not exists:
            raise FileNotFoundError(f"托管进程不存在: {safe_process}")

        stdout_path, stderr_path = process_log_paths(
            safe_plugin_id,
            safe_process,
            runtime_root=self._runtime_root,
        )
        stdout_text = ""
        stderr_text = ""
        truncated = False
        if stream in {"stdout", "all"}:
            stdout_text, out_trunc = _read_tail_lines(stdout_path, lines_limit)
            truncated = truncated or out_trunc
        if stream in {"stderr", "all"}:
            stderr_text, err_trunc = _read_tail_lines(stderr_path, lines_limit)
            truncated = truncated or err_trunc

        return ManagedProcessLogsSnapshot(
            plugin_id=safe_plugin_id,
            process_name=safe_process,
            stream=stream,
            stdout=stdout_text,
            stderr=stderr_text,
            truncated=truncated,
        )

    def remove_process(self, plugin_id: str, process_name: str) -> dict[str, object]:
        """移除已停止的托管子进程记录。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        safe_process = validate_slug(process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
        with transaction.atomic():
            proc = (
                HostManagedProcess.objects.select_for_update()
                .filter(plugin_id=safe_plugin_id, process_name=safe_process)
                .first()
            )
            if proc is None:
                return {"plugin_id": safe_plugin_id, "process_name": safe_process, "removed": False}
            live = read_live_process_state(safe_plugin_id, safe_process)
            if proc.desired_state == DesiredProcessState.RUNNING or (
                live is not None and live.get("observed_state") == "running"
            ):
                raise RuntimeError("请先停止托管子进程后再移除")
            proc.delete()
        clear_live_process_state(safe_plugin_id, safe_process)
        return {"plugin_id": safe_plugin_id, "process_name": safe_process, "removed": True}

    def stop_all_for_plugin(self, plugin_id: str) -> int:
        """在插件禁用或卸载时将全部托管子进程期望状态置为 stopped。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        with transaction.atomic():
            procs = list(
                HostManagedProcess.objects.select_for_update().filter(
                    plugin_id=safe_plugin_id,
                    desired_state=DesiredProcessState.RUNNING,
                )
            )
            for proc in procs:
                proc.desired_state = DesiredProcessState.STOPPED
                proc.desired_generation += 1
                proc.save(update_fields=["desired_state", "desired_generation", "updated_at"])
        return len(procs)

    def purge_plugin_runtime(self, plugin_id: str) -> None:
        """在插件彻底卸载时清理其运行时包、托管进程记录及本地运行时目录。"""
        safe_plugin_id = validate_slug(plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        with transaction.atomic():
            process_names = list(
                HostManagedProcess.objects.filter(plugin_id=safe_plugin_id).values_list(
                    "process_name", flat=True
                )
            )
            HostManagedProcess.objects.filter(plugin_id=safe_plugin_id).delete()
            HostRuntimePackage.objects.filter(plugin_id=safe_plugin_id).delete()

        for name in process_names:
            clear_live_process_state(safe_plugin_id, name)

        plugin_root = plugin_runtime_root(safe_plugin_id, runtime_root=self._runtime_root)
        if plugin_root.exists():
            shutil.rmtree(plugin_root, ignore_errors=True)

    def loopback_tcp_exchange(
        self,
        spec: HostLoopbackTcpExchangeSpec,
    ) -> HostLoopbackTcpExchangeResult:
        """向本机回环地址 127.0.0.1 指定端口顺序发送命令行并读取单行或块状响应。"""
        if type(spec) is not HostLoopbackTcpExchangeSpec:
            raise TypeError("spec 必须是 HostLoopbackTcpExchangeSpec")

        timeout = float(spec.timeout_seconds)
        deadline = time.monotonic() + timeout
        responses: list[tuple[str, ...]] = []
        total_lines = 0
        buffer = bytearray()

        with socket.create_connection(("127.0.0.1", spec.port), timeout=timeout) as sock:
            def _remaining_timeout() -> float:
                """计算距总截止时间的剩余秒数，超时即抛 TimeoutError。"""
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("回环 TCP 交互超时")
                return remaining

            def _consume_line(raw_line: bytes) -> str:
                """校验单行与总行数上限并返回解码后的行文本。"""
                nonlocal total_lines
                if raw_line.endswith(b"\r"):
                    raw_line = raw_line[:-1]
                if len(raw_line) > spec.max_line_bytes:
                    raise ValueError(f"响应单行字节数超过上限 {spec.max_line_bytes}")
                total_lines += 1
                if total_lines > spec.max_lines:
                    raise ValueError(f"响应总行数超过上限 {spec.max_lines}")
                return raw_line.decode("utf-8", errors="replace")

            def _read_line() -> str:
                """从缓冲区按行读取响应，必要时继续 recv 并检查行长度上限。"""
                while True:
                    newline_idx = buffer.find(b"\n")
                    if newline_idx != -1:
                        raw_line = bytes(buffer[:newline_idx])
                        del buffer[: newline_idx + 1]
                        return _consume_line(raw_line)

                    limit_with_cr = spec.max_line_bytes + (1 if buffer.endswith(b"\r") else 0)
                    if len(buffer) > limit_with_cr:
                        raise ValueError(f"响应单行字节数超过上限 {spec.max_line_bytes}")

                    sock.settimeout(_remaining_timeout())
                    chunk = sock.recv(4096)
                    if not chunk:
                        if not buffer:
                            raise EOFError("回环 TCP 连接意外关闭")
                        raw_line = bytes(buffer)
                        buffer.clear()
                        return _consume_line(raw_line)
                    buffer.extend(chunk)
                    if b"\n" not in buffer:
                        limit_with_cr = spec.max_line_bytes + (1 if buffer.endswith(b"\r") else 0)
                        if len(buffer) > limit_with_cr:
                            raise ValueError(f"响应单行字节数超过上限 {spec.max_line_bytes}")

            for cmd in spec.commands:
                sock.settimeout(_remaining_timeout())
                sock.sendall(f"{cmd}\n".encode("utf-8"))
                first_line = _read_line()
                lines = [first_line]
                if first_line.startswith(spec.block_start_prefix):
                    while True:
                        next_line = _read_line()
                        lines.append(next_line)
                        if next_line.startswith(spec.block_end_prefix):
                            break
                responses.append(tuple(lines))

        return HostLoopbackTcpExchangeResult(responses=tuple(responses))

    def exec_once(
        self,
        spec: HostManagedProcessExecSpec,
    ) -> HostManagedProcessExecResult:
        """经完整完整性与环境安全校验后，在新进程组中一次性执行运行时包内二进制。"""
        if type(spec) is not HostManagedProcessExecSpec:
            raise TypeError("spec 必须是 HostManagedProcessExecSpec")

        package = _resolve_owned_runtime_package(
            spec.plugin_id,
            spec.runtime_name,
            spec.runtime_version,
            spec.runtime_arch,
        )
        exe_path = verify_executable_integrity(
            package,
            spec.executable,
            runtime_root=self._runtime_root,
        )
        working_dir = resolve_plugin_working_dir(
            spec.plugin_id,
            "exec-once",
            spec.working_subdir,
            runtime_root=self._runtime_root,
        )
        install_dir = Path(package.install_dir).resolve()
        env = build_sanitized_environment(
            install_dir=install_dir,
            working_dir=working_dir,
            env=spec.env,
            env_whitelist=spec.env_whitelist,
        )
        drop_privs = resolve_drop_privileges("")

        cmd = [str(exe_path), *(str(item) for item in spec.args)]
        popen_kwargs: dict[str, object] = {
            "cwd": str(working_dir),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
            "shell": False,
            "start_new_session": True,
        }
        if drop_privs is not None:
            uid, gid = drop_privs
            popen_kwargs["user"] = uid
            popen_kwargs["group"] = gid

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        child = subprocess.Popen(cmd, **popen_kwargs)
        try:
            pgid = os.getpgid(child.pid)
        except OSError:
            pgid = int(child.pid)

        out_thread = threading.Thread(
            target=_read_bounded_stream,
            args=(child.stdout, spec.max_output_bytes, stdout_buf),
            name=f"hp-exec-out-{spec.plugin_id}",
            daemon=True,
        )
        err_thread = threading.Thread(
            target=_read_bounded_stream,
            args=(child.stderr, spec.max_output_bytes, stderr_buf),
            name=f"hp-exec-err-{spec.plugin_id}",
            daemon=True,
        )
        out_thread.start()
        err_thread.start()

        timed_out = False
        try:
            child.wait(timeout=float(spec.timeout_seconds))
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(child, pgid)
        finally:
            if child.poll() is None:
                _kill_process_group(child, pgid)
            out_thread.join(timeout=1.0)
            err_thread.join(timeout=1.0)

        exit_code = int(child.returncode if child.returncode is not None else -1)
        return HostManagedProcessExecResult(
            exit_code=exit_code,
            stdout=bytes(stdout_buf).decode("utf-8", errors="replace"),
            stderr=bytes(stderr_buf).decode("utf-8", errors="replace"),
            timed_out=timed_out,
        )

    def send_wol(self, spec: HostWolSendSpec) -> dict[str, object]:
        """在宿主机发送标准 102 字节网络唤醒 UDP 魔术包。"""
        if type(spec) is not HostWolSendSpec:
            raise TypeError("spec 必须是 HostWolSendSpec")

        normalized_mac, mac_bytes = validate_wol_mac_address(spec.mac_address)
        target_ip = validate_ipv4_address(spec.broadcast_address, field_name="broadcast_address")
        interface_ip = validate_ipv4_address(
            spec.interface_ip,
            field_name="interface_ip",
            allow_empty=True,
        )
        packet = b"\xff" * 6 + mac_bytes * 16

        sender = self._wol_sender or _wol_sender
        if sender is not None:
            sent_result = sender(packet, target_ip, spec.port, interface_ip)
            bytes_sent = len(packet) if sent_result is None else int(sent_result)
        else:
            socket_factory = (
                self._wol_socket_factory
                or _wol_socket_factory
                or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            )
            sock = socket_factory()
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.settimeout(3)
                if interface_ip:
                    sock.bind((interface_ip, 0))
                bytes_sent = int(sock.sendto(packet, (target_ip, spec.port)))
            finally:
                sock.close()

        if bytes_sent != _WOL_PACKET_LENGTH:
            raise OSError(f"WoL 魔术包发送长度异常: {bytes_sent} != {_WOL_PACKET_LENGTH}")
        return {
            "ok": True,
            "mac_address": normalized_mac,
            "broadcast_address": target_ip,
            "port": spec.port,
            "bytes_sent": bytes_sent,
        }

    def ipmi_power(self, spec: HostIpmiPowerSpec) -> dict[str, object]:
        """在 worker / 后台任务路径执行受控 IPMI 电源查询或开机。"""
        if type(spec) is not HostIpmiPowerSpec:
            raise TypeError("spec 必须是 HostIpmiPowerSpec")

        action = spec.action.strip()
        command_factory = self._ipmi_command_factory or _ipmi_command_factory
        if command_factory is None:
            from .ipmi_runtime import run_ipmi
            return {**run_ipmi(spec), "action": action}

        try:
            cmd = command_factory(
                bmc=spec.bmc_host,
                userid=spec.username,
                password=spec.password,
                port=spec.port,
                keepalive=False,
            )
            if action == "status":
                raw_result = cmd.get_power()
            else:
                raw_result = cmd.set_power("on", wait=False)
            state = _extract_ipmi_power_state(raw_result)
        except Exception as exc:
            safe_error = _redact_secret(str(exc), spec.password)
            error_code = "ipmi_timeout" if isinstance(exc, TimeoutError) else "ipmi_error"
            Log.warning(
                f"[host_process] IPMI 操作失败 plugin={spec.plugin_id} "
                f"bmc={spec.bmc_host}:{spec.port} action={action}: {safe_error}"
            )
            return {
                "ok": False,
                "available": True,
                "action": action,
                "error_code": error_code,
                "power_state": "unknown",
                "error_message": safe_error or "IPMI 操作失败",
            }
        return {
            "ok": True,
            "available": True,
            "action": action,
            "power_state": state,
        }

    @staticmethod
    def _package_snapshot(package: HostRuntimePackage) -> RuntimePackageSnapshot:
        """将运行时包 ORM 模型转换为对外快照 DTO。"""
        return RuntimePackageSnapshot(
            id=str(package.id),
            plugin_id=package.plugin_id,
            name=package.name,
            version=package.version,
            arch=package.arch,
            install_dir=package.install_dir,
            archive_sha256=package.archive_sha256,
            manifest_sha256=package.manifest_sha256,
            executables=tuple(str(item) for item in (package.executables or ())),
            file_count=len(package.file_hashes or {}),
            verified=bool(package.verified),
            created_at=package.created_at.isoformat() if package.created_at else "",
            updated_at=package.updated_at.isoformat() if package.updated_at else "",
        )

    @staticmethod
    def _process_snapshot(proc: HostManagedProcess) -> ManagedProcessSnapshot:
        """合并托管进程期望状态与 Redis 实时观测状态为对外快照 DTO。"""
        live = read_live_process_state(proc.plugin_id, proc.process_name) or {}
        package = proc.runtime_package
        return ManagedProcessSnapshot(
            id=str(proc.id),
            plugin_id=proc.plugin_id,
            process_name=proc.process_name,
            runtime_package_id=str(package.id),
            runtime_name=package.name,
            runtime_version=package.version,
            runtime_arch=package.arch,
            executable=proc.executable_relpath,
            executable_sha256=proc.executable_sha256,
            args=tuple(str(item) for item in (proc.args or ())),
            desired_state=proc.desired_state,
            desired_generation=int(proc.desired_generation),
            observed_state=str(live.get("observed_state") or "unknown"),
            observed_generation=int(live.get("observed_generation") or 0),
            pid=live.get("pid") if isinstance(live.get("pid"), int) else None,
            pgid=live.get("pgid") if isinstance(live.get("pgid"), int) else None,
            crash_count=int(live.get("crash_count") or 0),
            last_exit_code=live.get("last_exit_code") if isinstance(live.get("last_exit_code"), int) else None,
            next_restart_at=float(live["next_restart_at"]) if isinstance(live.get("next_restart_at"), (int, float)) else None,
            started_at=float(live["started_at"]) if isinstance(live.get("started_at"), (int, float)) else None,
            updated_at=float(live["updated_at"]) if isinstance(live.get("updated_at"), (int, float)) else None,
            error=str(live.get("error") or ""),
            enabled=bool(proc.enabled),
            supervisor_active=bool(live.get("supervisor_active", False)),
        )


__all__ = [
    "HostProcessService",
    "build_sanitized_environment",
    "clear_live_process_state",
    "host_process_state_cache_key",
    "plugin_runtime_root",
    "process_log_paths",
    "read_live_process_state",
    "resolve_drop_privileges",
    "resolve_plugin_working_dir",
    "verify_executable_integrity",
    "write_live_process_state",
]
