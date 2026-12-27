"""自动托管 SFTPGo：配置生成、子进程监管与运行状态发布。

Panel 的 ASGI 进程在启动时调用 :func:`start_sftpgo_supervisor_if_needed`。后台线程
通过 Redis 单实例锁选出唯一持有者，生成 SFTPGo 配置并拉起 ``sftpgo serve``；
进程异常退出按指数退避重启，丢锁时停止本机进程，锁键被清空时原子夺回。
HTTP/WS 请求路径永远不会创建子进程。
"""
from __future__ import annotations

import atexit
import json
import os
import signal
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from django.core.cache import cache

from src.apps.scheduler.locks import SchedulerLock
from src.util.cache_keys import CACHE_PREFIX_SFTPGO_STATUS, CACHE_TTL_SFTPGO_STATUS
from src.util.logger import Log

from .config import (
    SFTP_HOOK_HEADER,
    data_dir,
    ensure_private_dir,
    load_hook_secret,
    panel_hook_url,
    runtime_assets_dir,
    sftpgo_settings,
)
from .provisioning import SftpGoUnavailable, ensure_runtime_assets, resolve_binary

#: 单实例锁名称与 TTL。
_SUPERVISOR_LOCK_NAME = "sftpgo_embedded"
_LOCK_TTL_SECONDS = 60
_LOCK_REFRESH_INTERVAL = 20.0
_RECONCILE_INTERVAL = 5.0
#: 进程退出后的重启退避上限。
_MAX_BACKOFF_SECONDS = 60.0
#: 有界日志单文件上限与备份数量。
_MAX_LOG_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class SftpGoRuntimeStatus:
    """记录 SFTPGo 运行态的快照。"""

    state: str
    mode: str
    port: int
    pid: int = 0
    reason: str = ""
    updated_at: int = 0

    @property
    def available(self) -> bool:
        """是否可接受新的 SFTP 上传签发。"""
        return self.state == "running"

    def to_payload(self) -> dict[str, object]:
        """序列化为缓存值。"""
        return {
            "state": self.state,
            "mode": self.mode,
            "port": self.port,
            "pid": self.pid,
            "reason": self.reason,
            "updated_at": self.updated_at,
        }


def read_runtime_status() -> SftpGoRuntimeStatus | None:
    """从 Redis 读取 supervisor 最近发布的状态。"""
    try:
        value = cache.get(CACHE_PREFIX_SFTPGO_STATUS)
    except Exception as exc:
        Log.warning(f"[sftpgo] 读取运行状态失败: {type(exc).__name__}")
        return None
    if type(value) is not dict:
        return None
    state = value.get("state")
    mode = value.get("mode")
    port = value.get("port")
    pid = value.get("pid", 0)
    reason = value.get("reason", "")
    updated_at = value.get("updated_at", 0)
    if not all(isinstance(item, str) for item in (state, mode, reason)):
        return None
    if type(port) is not int or type(pid) is not int or type(updated_at) is not int:
        return None
    return SftpGoRuntimeStatus(
        state=state,
        mode=mode,
        port=port,
        pid=pid,
        reason=reason,
        updated_at=updated_at,
    )


def _write_runtime_status(status: SftpGoRuntimeStatus) -> None:
    """发布运行状态；缓存失败只告警，不影响进程监管。"""
    try:
        cache.set(CACHE_PREFIX_SFTPGO_STATUS, status.to_payload(), timeout=CACHE_TTL_SFTPGO_STATUS)
    except Exception as exc:
        Log.warning(f"[sftpgo] 发布运行状态失败: {type(exc).__name__}")


class _BoundedLogWriter:
    """把子进程输出按大小滚动到两个文件中，防止日志无限增长。"""

    def __init__(self, path: Path, max_bytes: int = _MAX_LOG_BYTES) -> None:
        """初始化日志写入器：记录路径、备份路径、大小上限、锁与当前大小。"""
        self._path = path
        self._backup = path.with_name(f"{path.name}.1")
        self._max_bytes = max(64 * 1024, int(max_bytes))
        self._lock = threading.Lock()
        self._size = path.stat().st_size if path.is_file() else 0

    def write(self, chunk: bytes) -> None:
        """写入一块输出，超出上限时轮转。"""
        if not chunk:
            return
        with self._lock:
            if self._size + len(chunk) > self._max_bytes:
                try:
                    if self._backup.exists():
                        self._backup.unlink()
                    if self._path.exists():
                        self._path.rename(self._backup)
                except OSError:
                    pass
                self._size = 0
            with self._path.open("ab") as handle:
                handle.write(chunk)
            self._size += len(chunk)


def _pump_output(pipe: BinaryIO | None, writer: _BoundedLogWriter) -> None:
    """持续读取子进程 stdout/stderr 直到 EOF。"""
    if pipe is None:
        return
    try:
        while True:
            chunk = pipe.read(8192)
            if not chunk:
                break
            writer.write(chunk)
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _child_environment() -> dict[str, str]:
    """构造 SFTPGo 子进程的最小环境，避免继承 Django 密钥。"""
    root = data_dir()
    temp_dir = ensure_private_dir(root / "tmp")
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(root),
        "TMPDIR": str(temp_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def build_config() -> dict[str, object]:
    """生成 SFTPGo 2.7+ 配置字典。

    Returns:
        可直接 json.dump 的配置；Hook 密钥只写入 0600 配置文件。
    """
    settings = sftpgo_settings()
    root = data_dir()
    ensure_private_dir(root)
    ensure_private_dir(root / "logs")
    secret = load_hook_secret()
    port = int(settings.get("SFTP_PORT") or 2022)
    bind_address = str(settings.get("BIND_ADDRESS") or "0.0.0.0")
    hook_url = panel_hook_url()
    assets = runtime_assets_dir()
    config: dict[str, object] = {
        "common": {
            "idle_timeout": 15,
            "setstat_mode": 1,
            "upload_mode": 0,
        },
        "sftpd": {
            "bindings": [{"address": bind_address, "port": port}],
            "host_keys": [],
        },
        "data_provider": {
            "driver": "sqlite",
            "name": str(root / "sftpgo.db"),
            "external_auth_hook": hook_url,
            "external_auth_scope": 1,
            "create_default_admin": False,
        },
        "http": {
            "timeout": 10,
            "headers": [
                {
                    "key": SFTP_HOOK_HEADER,
                    "value": secret,
                    "url": hook_url,
                }
            ],
        },
        "httpd": {
            "bindings": [{"address": "127.0.0.1", "port": 0}],
            "templates_path": str(assets / "templates"),
            "static_files_path": str(assets / "static"),
            "openapi_path": str(assets / "openapi"),
        },
        "smtp": {"templates_path": str(assets / "templates")},
        "telemetry": {"bind_port": 0},
    }
    return config


def _write_config(config: dict[str, object], path: Path) -> None:
    """原子写入 0600 配置文件。"""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temp_name = tempfile.mkstemp(prefix="sftpgo-", suffix=".json", dir=str(path.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(config, handle, ensure_ascii=False, indent=2, sort_keys=True)
        temp_path.chmod(0o600)
        os.replace(temp_path, path)
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise


class SftpGoSupervisor:
    """在后台线程中协调 SFTPGo 子进程与 Redis 单实例锁。"""

    def __init__(self, *, run_forever: bool = True) -> None:
        """初始化监管器的停止事件、后台线程、进程句柄与单实例锁。"""
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._process: subprocess.Popen[bytes] | None = None
        self._port_ready = False
        self._terminal_status: SftpGoRuntimeStatus | None = None
        self._lock = SchedulerLock(_SUPERVISOR_LOCK_NAME, ttl=_LOCK_TTL_SECONDS)
        self._run_forever = run_forever

    @property
    def process(self) -> subprocess.Popen[bytes] | None:
        """当前子进程句柄（测试可读）。"""
        return self._process

    def start(self) -> bool:
        """启动后台监管线程；已启动时返回 False。"""
        if self._thread is not None and self._thread.is_alive():
            return False
        self._stop.clear()
        self._terminal_status = None
        self._thread = threading.Thread(target=self._run, name="sftpgo-supervisor", daemon=True)
        self._thread.start()
        return True

    def stop(self, timeout: float = 10.0) -> None:
        """停止监管线程并回收子进程。"""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        self._terminate_process()

    _MAX_CONSECUTIVE_DOWNLOAD_FAILURES = 3
    _DOWNLOAD_FAILURE_REASONS = frozenset({
        "download_timeout", "download_failed", "checksum_mismatch",
    })

    def _run(self) -> None:
        """监管主循环：抢锁 → 准备二进制 → 启动 → 监控 → 丢锁停止。"""
        backoff = 1.0
        consecutive_download_failures = 0
        while not self._stop.is_set():
            if not self._lock.acquire():
                self._stop.wait(_RECONCILE_INTERVAL)
                continue
            latched_terminal: SftpGoRuntimeStatus | None = None
            try:
                self._run_with_lock()
                consecutive_download_failures = 0
            except SftpGoUnavailable as exc:
                terminal = self._status("unavailable", reason=exc.reason)
                if not self._stop.is_set() and (
                    self._lock.refresh() or exc.reason in self._DOWNLOAD_FAILURE_REASONS
                ):
                    _write_runtime_status(terminal)
                Log.warning(f"[sftpgo] 运行时不可用: {exc}")
                if exc.reason in self._DOWNLOAD_FAILURE_REASONS:
                    consecutive_download_failures += 1
                    if consecutive_download_failures >= self._MAX_CONSECUTIVE_DOWNLOAD_FAILURES:
                        self._terminal_status = terminal
                        latched_terminal = terminal
                        Log.error(
                            f"[sftpgo] 连续 {consecutive_download_failures} 次下载/准备失败"
                            f"（reason={exc.reason}），停止自动重试并保持 unavailable 状态"
                        )
                else:
                    consecutive_download_failures = 0
            except Exception as exc:
                _write_runtime_status(self._status("unavailable", reason="supervisor_error"))
                Log.error(f"[sftpgo] supervisor 异常: {type(exc).__name__}: {exc}")
            finally:
                self._terminate_process()
                if latched_terminal is None:
                    self._lock.release()
            if latched_terminal is not None:
                try:
                    if not self._run_forever:
                        return
                    # 保持不可用状态刷新，避免 Redis TTL 到期后回落为 starting。
                    while not self._stop.is_set():
                        self._stop.wait(_LOCK_REFRESH_INTERVAL)
                        if self._stop.is_set():
                            break
                        if self._lock.refresh():
                            _write_runtime_status(latched_terminal)
                        else:
                            return
                finally:
                    self._lock.release()
                return
            if self._stop.is_set():
                break
            self._stop.wait(backoff)
            backoff = min(backoff * 2, _MAX_BACKOFF_SECONDS)
            if not self._run_forever:
                break

    def _run_with_lock(self) -> None:
        """持锁阶段：准备二进制/配置，启动并监控进程直到丢锁或停止。"""
        last_refresh = time.monotonic()

        def provision_heartbeat() -> None:
            """准备阶段的锁续期心跳：检查停止信号并按需刷新单实例锁。"""
            nonlocal last_refresh
            if self._stop.is_set():
                raise SftpGoUnavailable("stopped", "SFTPGo 已停止")
            if time.monotonic() - last_refresh >= _LOCK_REFRESH_INTERVAL:
                if not self._lock.refresh():
                    raise SftpGoUnavailable("lock_held", "SFTPGo 监管锁已失效")
                last_refresh = time.monotonic()
                _write_runtime_status(self._status("starting", reason="preparing_assets"))

        _write_runtime_status(self._status("starting", reason="preparing_assets"))
        binary = resolve_binary(allow_download=True, heartbeat=provision_heartbeat)
        ensure_runtime_assets(binary, heartbeat=provision_heartbeat)
        if self._stop.is_set() or not self._lock.refresh():
            return
        config_path = data_dir() / "sftpgo.json"
        _write_config(build_config(), config_path)
        backoff = 1.0
        last_refresh = time.monotonic()
        while not self._stop.is_set():
            if time.monotonic() - last_refresh >= _LOCK_REFRESH_INTERVAL:
                if not self._lock.refresh():
                    Log.warning("[sftpgo] 单实例锁已丢失，停止本机 SFTPGo")
                    return
                last_refresh = time.monotonic()
            if self._process is None or self._process.poll() is not None:
                exit_code = self._process.returncode if self._process is not None else None
                self._process = None
                if exit_code is not None:
                    Log.warning(f"[sftpgo] 进程退出 code={exit_code}，{backoff:.0f}s 后重启")
                    if self._stop.wait(backoff):
                        return
                    backoff = min(backoff * 2, _MAX_BACKOFF_SECONDS)
                self._start_process(binary, config_path)
                self._port_ready = False
                if self._wait_port_open():
                    self._port_ready = True
                    backoff = 1.0
                    _write_runtime_status(self._status("running", pid=self._process.pid if self._process else 0))
                else:
                    _write_runtime_status(self._status("starting", reason="waiting_port"))
            if self._process is not None and self._process.poll() is None:
                if not self._port_ready:
                    self._port_ready = self._wait_port_open(timeout=1.0)
                if self._port_ready:
                    # 状态键 TTL 短于进程生命期，必须周期性续写，否则健康实例会被误判为启动中。
                    _write_runtime_status(self._status("running", pid=self._process.pid))
                else:
                    _write_runtime_status(self._status("starting", reason="waiting_port"))
            self._stop.wait(_RECONCILE_INTERVAL)
        self._terminate_process()

    def _status(self, state: str, *, pid: int = 0, reason: str = "") -> SftpGoRuntimeStatus:
        """构造状态快照。"""
        return SftpGoRuntimeStatus(
            state=state,
            mode=str(sftpgo_settings().get("MODE") or "embedded"),
            port=int(sftpgo_settings().get("SFTP_PORT") or 2022),
            pid=pid or (self._process.pid if self._process is not None else 0),
            reason=reason,
            updated_at=int(time.time()),
        )

    def _start_process(self, binary: Path, config_path: Path) -> None:
        """拉起 SFTPGo 并启动日志泵。"""
        log_path = ensure_private_dir(data_dir() / "logs") / "sftpgo.log"
        writer = _BoundedLogWriter(log_path)
        self._process = subprocess.Popen(
            [str(binary), "serve", "--config-file", str(config_path)],
            cwd=str(data_dir()),
            env=_child_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            shell=False,
        )
        thread = threading.Thread(
            target=_pump_output,
            args=(self._process.stdout, writer),
            name="sftpgo-log-pump",
            daemon=True,
        )
        thread.start()
        Log.info(f"[sftpgo] 已启动 pid={self._process.pid} path={binary} port={sftpgo_settings().get('SFTP_PORT')}")

    def _wait_port_open(self, timeout: float = 10.0) -> bool:
        """等待 SFTP 端口可连接，确认进程真正提供 SSH 服务。"""
        if self._process is None:
            return False
        deadline = time.monotonic() + timeout
        port = int(sftpgo_settings().get("SFTP_PORT") or 2022)
        while time.monotonic() < deadline:
            if self._process.poll() is not None:
                return False
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return True
            except OSError:
                time.sleep(0.2)
        return False

    def _terminate_process(self) -> None:
        """终止整个进程组，超时后 SIGKILL。"""
        process = self._process
        self._process = None
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        except OSError:
            try:
                process.terminate()
            except OSError:
                pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except OSError:
                try:
                    process.kill()
                except OSError:
                    pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                Log.error(f"[sftpgo] 进程无法回收 pid={process.pid}")


_SUPERVISOR: SftpGoSupervisor | None = None
_SUPERVISOR_LOCK = threading.Lock()


def start_sftpgo_supervisor_if_needed() -> SftpGoSupervisor | None:
    """按配置启动 embedded SFTPGo supervisor；external/disabled 模式直接返回 None。"""
    global _SUPERVISOR
    settings = sftpgo_settings()
    mode = str(settings.get("MODE") or "embedded")
    if not bool(settings.get("ENABLED")):
        Log.info("[sftpgo] SFTPGO_ENABLED=false，跳过 supervisor")
        return None
    if mode != "embedded":
        Log.info(f"[sftpgo] mode={mode}，跳过 embedded supervisor")
        return None
    with _SUPERVISOR_LOCK:
        if _SUPERVISOR is not None:
            return _SUPERVISOR
        supervisor = SftpGoSupervisor()
        supervisor.start()
        _SUPERVISOR = supervisor
        atexit.register(stop_sftpgo_supervisor)
        Log.info("[sftpgo] embedded supervisor 已启动")
        return supervisor


def stop_sftpgo_supervisor() -> None:
    """停止并清理全局 supervisor（atexit/测试使用）。"""
    global _SUPERVISOR
    with _SUPERVISOR_LOCK:
        supervisor = _SUPERVISOR
        _SUPERVISOR = None
    if supervisor is not None:
        supervisor.stop()


def status_snapshot() -> dict[str, object]:
    """返回插件状态接口所需的 SFTP 能力快照。

    Returns:
        含 ``available``/``mode``/``port``/``reason`` 的字典；不包含主机地址，
        主机名由调用方结合请求 Host 或显式配置补齐。
    """
    from .config import s3_status

    settings = sftpgo_settings()
    mode = str(settings.get("MODE") or "embedded")
    port = int(settings.get("PUBLIC_PORT") or settings.get("SFTP_PORT") or 2022)
    if not bool(settings.get("ENABLED")):
        return {"available": False, "mode": mode, "port": port, "reason": "disabled"}
    s3_available, s3_reason = s3_status()
    if not s3_available:
        return {"available": False, "mode": mode, "port": port, "reason": s3_reason}
    if mode == "external":
        return {"available": True, "mode": mode, "port": port, "reason": ""}
    if mode == "disabled":
        return {"available": False, "mode": mode, "port": port, "reason": "disabled"}
    status = read_runtime_status()
    if status is None and _SUPERVISOR is not None and _SUPERVISOR._terminal_status is not None:
        status = _SUPERVISOR._terminal_status
    if status is None:
        return {"available": False, "mode": mode, "port": port, "reason": "starting"}
    return {
        "available": status.state == "running",
        "mode": mode,
        "port": port,
        "reason": "" if status.state == "running" else (status.reason or status.state),
    }


__all__ = [
    "SftpGoRuntimeStatus",
    "SftpGoSupervisor",
    "build_config",
    "read_runtime_status",
    "start_sftpgo_supervisor_if_needed",
    "status_snapshot",
    "stop_sftpgo_supervisor",
]
