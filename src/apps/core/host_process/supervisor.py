"""宿主侧托管子进程监管器（仅在 run_worker 且具备环境变量与 leader 锁时启动）。"""
from __future__ import annotations

import io
import os
import signal
import socket
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable

from django.db import close_old_connections

from src.apps.scheduler.locks import SchedulerLock
from src.util.logger import Log

from .config import (
    HOST_PROCESS_LEADER_LOCK_NAME,
    HOST_PROCESS_LEADER_LOCK_TTL,
    HOST_PROCESS_LOCK_REFRESH_INTERVAL,
    HOST_PROCESS_RECONCILE_INTERVAL,
    MAX_LOG_FILE_BYTES,
    default_host_runtime_root,
    is_host_device_agent_enabled,
)
from .models import DesiredProcessState, HostManagedProcess, RestartPolicy
from .services import (
    build_sanitized_environment,
    process_log_paths,
    resolve_drop_privileges,
    resolve_plugin_working_dir,
    verify_executable_integrity,
    write_live_process_state,
)


class _BoundedLogWriter:
    """将子进程管道输出按字节上限滚动落盘，防止磁盘被刷爆。"""

    def __init__(self, path: Path, max_bytes: int = MAX_LOG_FILE_BYTES) -> None:
        """初始化日志写入器，记录目标路径、字节上限与当前文件大小。"""
        self._path = path
        self._backup_path = path.with_name(f"{path.name}.1")
        self._max_bytes = max(4096, int(max_bytes))
        self._lock = threading.Lock()
        self._current_bytes = path.stat().st_size if path.is_file() else 0

    def write(self, chunk: bytes) -> None:
        """写入一块数据；超过字节上限时先把当前文件滚动为 .1 备份。"""
        if not chunk:
            return
        with self._lock:
            if self._current_bytes + len(chunk) > self._max_bytes:
                try:
                    if self._backup_path.exists():
                        self._backup_path.unlink()
                    if self._path.exists():
                        self._path.rename(self._backup_path)
                except OSError:
                    pass
                self._current_bytes = 0
            with open(self._path, "ab") as handle:
                handle.write(chunk)
            self._current_bytes += len(chunk)


def _pump_stream(pipe: BinaryIO | None, writer: _BoundedLogWriter) -> None:
    """持续读取子进程管道并写入日志写入器，结束后关闭管道（IO 错误吞掉）。"""
    if pipe is None:
        return
    try:
        while True:
            chunk = pipe.read1(8192) if isinstance(pipe, io.BufferedReader) else pipe.read(8192)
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


@dataclass
class _SupervisedRuntime:
    """supervisor 内存持有的单个托管子进程运行时状态。"""

    plugin_id: str
    process_name: str
    process: subprocess.Popen[bytes] | None = None
    pgid: int | None = None
    observed_generation: int = 0
    observed_state: str = "stopped"
    crash_count: int = 0
    last_exit_code: int | None = None
    next_restart_at: float | None = None
    started_at: float | None = None
    error: str = ""
    stop_timeout_seconds: float = 5.0
    pump_threads: list[threading.Thread] = field(default_factory=list)
    prebound_socket: socket.socket | None = None
    gateway_instance_id: str = ""
    gateway_binding_ref: str = ""


class HostProcessSupervisor:
    """协调 DB 期望状态与宿主机实际运行子进程的守护器。"""

    def __init__(
        self,
        *,
        runtime_root: Path | None = None,
        leader_lock: SchedulerLock | None = None,
        popen_factory: Callable[..., subprocess.Popen[bytes]] | None = None,
        reconcile_interval: float = HOST_PROCESS_RECONCILE_INTERVAL,
        lock_refresh_interval: float = HOST_PROCESS_LOCK_REFRESH_INTERVAL,
        leader_retry_interval: float = 5.0,
        clock: Callable[[], float] | None = None,
        require_env_flag: bool = True,
        endpoint_binder: Callable[[object], object] | None = None,
        endpoint_invalidator: Callable[[str, int], object] | None = None,
    ) -> None:
        """初始化监管器，注入运行时根目录、leader 锁、进程工厂与各类间隔。

        Args:
            runtime_root: 宿主运行时根目录，缺省取系统默认位置。
            leader_lock: 分布式 leader 锁，缺省按宿主进程锁名创建。
            popen_factory: 子进程创建工厂，缺省 subprocess.Popen。
            reconcile_interval: 协调循环最小间隔（秒）。
            lock_refresh_interval: leader 锁续期间隔（秒）。
            leader_retry_interval: 未取得/续期失败 leader 锁后的重试间隔（秒）。
            clock: 单调时钟工厂，缺省 time.monotonic。
            require_env_flag: 是否要求 TENON_HOST_DEVICE_AGENT 环境开关。
        """
        self._runtime_root = (runtime_root or default_host_runtime_root()).resolve()
        self._lock = leader_lock or SchedulerLock(
            HOST_PROCESS_LEADER_LOCK_NAME,
            ttl=HOST_PROCESS_LEADER_LOCK_TTL,
        )
        self._popen_factory = popen_factory or subprocess.Popen
        self._reconcile_interval = max(0.1, float(reconcile_interval))
        self._lock_refresh_interval = max(1.0, float(lock_refresh_interval))
        self._leader_retry_interval = min(60.0, max(0.1, float(leader_retry_interval)))
        self._clock = clock or time.monotonic
        self._require_env_flag = bool(require_env_flag)
        self._endpoint_binder = endpoint_binder
        self._endpoint_invalidator = endpoint_invalidator

        self._runtimes: dict[tuple[str, str], _SupervisedRuntime] = {}
        self._state_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._leader_acquired = False
        self._last_lock_refresh = 0.0

    @property
    def is_leader(self) -> bool:
        """当前实例是否持有 leader 锁。"""
        return self._leader_acquired

    def start(self) -> bool:
        """启动监管线程，未取得 leader 锁时保持待命。"""
        if self._require_env_flag and not is_host_device_agent_enabled():
            Log.info("[host_process] TENON_HOST_DEVICE_AGENT 未设为 1，跳过启动 supervisor")
            return False

        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return not self._stop_event.is_set()
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="host-process-supervisor",
                daemon=True,
            )
            self._thread.start()
            Log.info("[host_process] HostProcessSupervisor 已启动，等待取得 leader 锁")
            return True

    def stop(self, *, join: bool = True, timeout: float = 10.0) -> None:
        """停止监管循环、终止所有受管进程组并释放 leader 锁。"""
        self._stop_event.set()
        thread = self._thread
        if join and thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        if thread is None:
            self._finish_leadership(release=True)
        if thread is None or not thread.is_alive():
            Log.info("[host_process] HostProcessSupervisor 已停止")

    def _finish_leadership(self, *, release: bool) -> None:
        """清理领导权状态：终止全部受管进程组，并按需释放 leader 锁。

        Args:
            release: 是否释放 leader 锁。
        """
        with self._state_lock:
            owned = self._leader_acquired
            self._leader_acquired = False
            self._terminate_all_runtimes()
            if owned and release:
                try:
                    self._lock.release()
                except Exception as exc:
                    Log.warning(f"[host_process] 释放 leader 锁失败: {exc}")

    def _run_loop(self) -> None:
        """在同一线程中竞选、续期并协调托管进程。"""
        try:
            while not self._stop_event.is_set():
                if self._require_env_flag and not is_host_device_agent_enabled():
                    self._finish_leadership(release=True)
                    self._stop_event.wait(self._leader_retry_interval)
                    continue
                if not self._leader_acquired:
                    try:
                        acquired = self._lock.acquire()
                    except Exception as exc:
                        acquired = False
                        Log.warning(f"[host_process] 竞争 leader 锁失败: {exc}")
                    if not acquired:
                        self._stop_event.wait(self._leader_retry_interval)
                        continue
                    self._leader_acquired = True
                    self._last_lock_refresh = self._clock()
                    Log.info("[host_process] 已取得 leader 锁，开始监管托管子进程")
                    if self._stop_event.is_set():
                        break
                now = self._clock()
                if now - self._last_lock_refresh >= self._lock_refresh_interval:
                    try:
                        refreshed = self._lock.refresh()
                    except Exception as exc:
                        refreshed = False
                        Log.warning(f"[host_process] leader 锁续期异常: {exc}")
                    if not refreshed:
                        Log.warning("[host_process] leader 锁续期失败，停止托管子进程并重新待命")
                        self._finish_leadership(release=False)
                        self._stop_event.wait(self._leader_retry_interval)
                        continue
                    self._last_lock_refresh = now
                try:
                    close_old_connections()
                    self.reconcile_once()
                except Exception as exc:
                    Log.error(f"[host_process] 协调循环异常: {exc}")
                self._stop_event.wait(self._reconcile_interval)
        finally:
            self._finish_leadership(release=True)
            with self._state_lock:
                if self._thread is threading.current_thread():
                    self._thread = None

    def reconcile_once(self) -> None:
        """执行单轮 DB 期望状态与宿主机子进程协调。

        仅在当前实例已持有 leader 锁（且满足环境开关）时生效。
        """
        if self._require_env_flag and not is_host_device_agent_enabled():
            self._terminate_all_runtimes()
            return
        if not self._leader_acquired:
            return

        disabled_plugins = self._load_disabled_plugin_ids()
        desired_rows = list(
            HostManagedProcess.objects.select_related("runtime_package").order_by(
                "plugin_id", "process_name"
            )
        )
        desired_keys: set[tuple[str, str]] = set()
        now_monotonic = self._clock()
        now_wall = time.time()

        with self._state_lock:
            for proc in desired_rows:
                key = (proc.plugin_id, proc.process_name)
                desired_keys.add(key)
                runtime = self._runtimes.get(key)
                if runtime is None:
                    runtime = _SupervisedRuntime(
                        plugin_id=proc.plugin_id,
                        process_name=proc.process_name,
                        stop_timeout_seconds=float(proc.stop_timeout_seconds),
                    )
                    self._runtimes[key] = runtime
                runtime.stop_timeout_seconds = float(proc.stop_timeout_seconds)

                plugin_disabled = proc.plugin_id in disabled_plugins
                should_run = (
                    proc.enabled
                    and not plugin_disabled
                    and proc.desired_state == DesiredProcessState.RUNNING
                )

                self._reap_if_exited(runtime, proc, now_monotonic)

                if not should_run:
                    if runtime.process is not None and runtime.process.poll() is None:
                        self._terminate_runtime(runtime)
                    runtime.observed_generation = int(proc.desired_generation)
                    runtime.observed_state = "stopped"
                    runtime.crash_count = 0
                    runtime.next_restart_at = None
                    runtime.error = "plugin disabled" if plugin_disabled else ""
                    self._publish_runtime_state(runtime, now_wall=now_wall)
                    continue

                # 期望运行中
                if runtime.observed_generation != int(proc.desired_generation):
                    # 显式 start / restart / spec 变更：若旧进程仍在运行，先优雅停机，再重置退避拉起
                    if runtime.process is not None and runtime.process.poll() is None:
                        self._terminate_runtime(runtime)
                    runtime.crash_count = 0
                    runtime.next_restart_at = None
                    runtime.error = ""
                    self._launch_process(runtime, proc, now_wall=now_wall)
                    self._publish_runtime_state(runtime, now_wall=now_wall)
                    continue

                if runtime.process is not None and runtime.process.poll() is None:
                    runtime.observed_state = "running"
                    self._publish_runtime_state(runtime, now_wall=now_wall)
                    continue

                # 已退出且代次未变化：根据重启策略与指数退避决定是否重启
                if runtime.observed_state == "backoff_exhausted":
                    self._publish_runtime_state(runtime, now_wall=now_wall)
                    continue
                if runtime.observed_state == "exited" and not self._should_restart(proc, runtime.last_exit_code):
                    self._publish_runtime_state(runtime, now_wall=now_wall)
                    continue
                if runtime.next_restart_at is not None and now_monotonic < runtime.next_restart_at:
                    runtime.observed_state = "restarting_backoff"
                    self._publish_runtime_state(runtime, now_wall=now_wall)
                    continue
                if runtime.observed_state == "integrity_error":
                    self._publish_runtime_state(runtime, now_wall=now_wall)
                    continue

                self._launch_process(runtime, proc, now_wall=now_wall)
                self._publish_runtime_state(runtime, now_wall=now_wall)

            # 对 DB 已删除的进程进行清理
            removed_keys = [key for key in self._runtimes if key not in desired_keys]
            for key in removed_keys:
                runtime = self._runtimes.pop(key)
                if runtime.process is not None and runtime.process.poll() is None:
                    self._terminate_runtime(runtime)

    @staticmethod
    def _load_disabled_plugin_ids() -> set[str]:
        """读取插件表中处于非 enabled 状态的插件 ID，用于联动止停。"""
        try:
            from src.apps.plugin.models import Plugin

            return {
                str(name)
                for name in Plugin.objects.exclude(status="enabled").values_list("name", flat=True)
            }
        except Exception:
            return set()

    @staticmethod
    def _should_restart(proc: HostManagedProcess, exit_code: int | None) -> bool:
        """按重启策略与退出码判断进程是否应重启。

        Args:
            proc: 受管进程定义。
            exit_code: 子进程退出码，None 表示未知。

        Returns:
            ALWAYS 恒重启；ON_FAILURE 非零退出（含未知）重启；其余不重启。
        """
        if proc.restart_policy == RestartPolicy.ALWAYS:
            return True
        if proc.restart_policy == RestartPolicy.ON_FAILURE:
            return exit_code is None or exit_code != 0
        return False

    def _reap_if_exited(
        self,
        runtime: _SupervisedRuntime,
        proc: HostManagedProcess,
        now_monotonic: float,
    ) -> None:
        """检测并回收已退出的子进程，按需计算指数退避重启窗口。"""
        child = runtime.process
        if child is None:
            return
        returncode = child.poll()
        if returncode is None:
            return

        for pump in runtime.pump_threads:
            pump.join(timeout=0.5)
        runtime.pump_threads.clear()
        self._invalidate_and_release_prebound_endpoint(runtime)
        runtime.process = None
        runtime.pgid = None
        runtime.last_exit_code = int(returncode)

        if proc.desired_state != DesiredProcessState.RUNNING or runtime.observed_generation != int(
            proc.desired_generation
        ):
            runtime.observed_state = "stopped"
            return

        if not self._should_restart(proc, runtime.last_exit_code):
            runtime.observed_state = "exited"
            runtime.next_restart_at = None
            return

        runtime.crash_count += 1
        if runtime.crash_count > int(proc.max_restarts):
            runtime.observed_state = "backoff_exhausted"
            runtime.next_restart_at = None
            runtime.error = (
                f"连续重启次数达到上限 {proc.max_restarts}（最后退出码 {runtime.last_exit_code}）"
            )
            return

        delay = min(
            float(proc.backoff_max_seconds),
            float(proc.backoff_initial_seconds) * (2 ** (runtime.crash_count - 1)),
        )
        runtime.next_restart_at = now_monotonic + delay
        runtime.observed_state = "restarting_backoff"
        runtime.error = f"进程异常退出（code={runtime.last_exit_code}），将在 {delay:.2f}s 后重启"

    def _launch_process(
        self,
        runtime: _SupervisedRuntime,
        proc: HostManagedProcess,
        *,
        now_wall: float,
    ) -> None:
        """执行启动前完整性、环境与降权校验并通过 argv 启动子进程。"""
        try:
            exe_path = verify_executable_integrity(
                proc.runtime_package,
                proc.executable_relpath,
                expected_sha256=proc.executable_sha256,
                runtime_root=self._runtime_root,
            )
            working_dir = resolve_plugin_working_dir(
                proc.plugin_id,
                proc.process_name,
                proc.working_subdir,
                runtime_root=self._runtime_root,
            )
            install_dir = Path(proc.runtime_package.install_dir).resolve()
            env = build_sanitized_environment(
                install_dir=install_dir,
                working_dir=working_dir,
                env=proc.env or {},
                env_whitelist=tuple(proc.env_whitelist or ()),
            )
            drop_privs = resolve_drop_privileges(proc.run_as_user or "")
            stdout_log, stderr_log = process_log_paths(
                proc.plugin_id,
                proc.process_name,
                runtime_root=self._runtime_root,
            )
        except Exception as exc:
            runtime.observed_generation = int(proc.desired_generation)
            runtime.observed_state = "integrity_error"
            runtime.error = f"启动校验失败: {exc}"
            Log.error(f"[host_process] 启动 {proc.plugin_id}/{proc.process_name} 校验失败: {exc}")
            return

        cmd = [str(exe_path), *(str(item) for item in (proc.args or ()))]
        prebound_sock, gw_instance_id, gw_binding_ref, prebound_port = self._prepare_prebound_socket(proc, env)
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
        if prebound_sock is not None:
            popen_kwargs["pass_fds"] = (prebound_sock.fileno(),)
        if drop_privs is not None:
            uid, gid = drop_privs
            popen_kwargs["user"] = uid
            popen_kwargs["group"] = gid

        try:
            child = self._popen_factory(cmd, **popen_kwargs)
        except Exception as exc:
            if prebound_sock is not None:
                try:
                    prebound_sock.close()
                except OSError:
                    pass
            runtime.crash_count += 1
            runtime.observed_generation = int(proc.desired_generation)
            runtime.observed_state = "failed"
            runtime.error = f"进程拉起失败: {exc}"
            Log.error(f"[host_process] 拉起 {proc.plugin_id}/{proc.process_name} 失败: {exc}")
            return

        try:
            pgid = os.getpgid(child.pid)
        except OSError:
            pgid = int(child.pid)

        out_writer = _BoundedLogWriter(stdout_log)
        err_writer = _BoundedLogWriter(stderr_log)
        pumps = [
            threading.Thread(
                target=_pump_stream,
                args=(child.stdout, out_writer),
                name=f"hp-out-{proc.plugin_id}-{proc.process_name}",
                daemon=True,
            ),
            threading.Thread(
                target=_pump_stream,
                args=(child.stderr, err_writer),
                name=f"hp-err-{proc.plugin_id}-{proc.process_name}",
                daemon=True,
            ),
        ]
        for pump in pumps:
            pump.start()

        runtime.process = child
        runtime.pgid = int(pgid)
        runtime.observed_generation = int(proc.desired_generation)
        runtime.observed_state = "running"
        runtime.next_restart_at = None
        runtime.started_at = now_wall
        runtime.error = ""
        runtime.pump_threads = pumps
        runtime.prebound_socket = prebound_sock
        runtime.gateway_instance_id = gw_instance_id
        runtime.gateway_binding_ref = gw_binding_ref
        if prebound_sock is not None and prebound_port > 0:
            self._register_prebound_endpoint(proc, runtime, prebound_port)
        Log.info(
            f"[host_process] 已启动托管子进程 {proc.plugin_id}/{proc.process_name} "
            f"pid={child.pid} pgid={pgid}"
        )

    def _prepare_prebound_socket(
        self,
        proc: HostManagedProcess,
        child_env: dict[str, str],
    ) -> tuple[socket.socket | None, str, str, int]:
        """当托管进程配置了网关预绑定监听参数时，由监管器预绑定本地句柄并注入继承描述符。"""
        raw_proc_env = proc.env if isinstance(proc.env, dict) else {}
        gw_service = str(raw_proc_env.get("TENON_GATEWAY_SERVICE") or "").strip()
        gw_binding = str(raw_proc_env.get("TENON_GATEWAY_BINDING") or "").strip()
        gw_port_name = str(raw_proc_env.get("TENON_GATEWAY_PORT_NAME") or "http").strip()
        if not gw_service or not gw_binding:
            return None, "", "", 0

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(128)
        os.set_inheritable(sock.fileno(), True)
        bound_port = int(sock.getsockname()[1])
        launch_nonce = uuid.uuid4().hex[:12]
        instance_id = f"host-process:{proc.plugin_id}:{proc.process_name}:{proc.desired_generation}:{launch_nonce}"
        binding_ref = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"host-process:{proc.plugin_id}:{proc.process_name}:{gw_port_name}",
            )
        )
        child_env["TENON_PREBOUND_FD"] = str(sock.fileno())
        child_env["TENON_PREBOUND_PORT"] = str(bound_port)
        child_env["TENON_PREBOUND_PORT_NAME"] = gw_port_name
        child_env["TENON_GATEWAY_INSTANCE_ID"] = instance_id
        return sock, instance_id, binding_ref, bound_port

    def _register_prebound_endpoint(
        self,
        proc: HostManagedProcess,
        runtime: _SupervisedRuntime,
        bound_port: int,
    ) -> None:
        """向网关端点服务上报受监管器预绑定句柄保护的托管进程端点。"""
        raw_proc_env = proc.env if isinstance(proc.env, dict) else {}
        gw_service = str(raw_proc_env.get("TENON_GATEWAY_SERVICE") or "").strip()
        gw_binding = str(raw_proc_env.get("TENON_GATEWAY_BINDING") or "").strip()
        gw_resource = str(raw_proc_env.get("TENON_GATEWAY_RESOURCE_ID") or proc.process_name).strip()
        gw_port_name = str(raw_proc_env.get("TENON_GATEWAY_PORT_NAME") or "http").strip()
        if not gw_service or not gw_binding or not runtime.gateway_instance_id:
            return
        try:
            from src.apps.plugin.ports.gateway import EndpointAttestation

            attestation = EndpointAttestation(
                owner_plugin_id=proc.plugin_id,
                service=gw_service,
                resource_id=gw_resource,
                binding=gw_binding,
                transport="direct",
                instance_id=runtime.gateway_instance_id,
                generation=int(runtime.observed_generation),
                binding_ref=runtime.gateway_binding_ref,
                scheme="http",
                target_host="127.0.0.1",
                target_port=int(bound_port),
                port_name=gw_port_name,
            )
            binder = self._endpoint_binder
            if binder is None:
                from src.apps.plugin.core.port_adapters import default_gateway_port_adapter

                binder = default_gateway_port_adapter().bind_endpoint
            binder(attestation)
        except Exception as exc:
            Log.warning(
                f"[host_process] 登记托管子进程网关端点失败 {proc.plugin_id}/{proc.process_name}: {exc}"
            )

    def _invalidate_and_release_prebound_endpoint(self, runtime: _SupervisedRuntime) -> None:
        """按契约顺序：先使网关端点绑定失效并断开活动流，再关闭并释放预绑定监听端口。"""
        instance_id = runtime.gateway_instance_id
        generation = int(runtime.observed_generation)
        sock = runtime.prebound_socket
        runtime.gateway_instance_id = ""
        runtime.gateway_binding_ref = ""
        runtime.prebound_socket = None
        if instance_id:
            try:
                invalidator = self._endpoint_invalidator
                if invalidator is None:
                    from src.apps.plugin.core.port_adapters import default_gateway_port_adapter

                    invalidator = default_gateway_port_adapter().invalidate_endpoint
                invalidator(instance_id, generation)
            except Exception as exc:
                Log.warning(
                    f"[host_process] 撤销托管子进程网关端点失败 {runtime.plugin_id}/{runtime.process_name}: {exc}"
                )
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _terminate_runtime(self, runtime: _SupervisedRuntime) -> None:
        """先撤销网关端点绑定，再优雅终止整个进程组（SIGTERM → 超时 → SIGKILL）并释放端口句柄。"""
        child = runtime.process
        if child is None:
            self._invalidate_and_release_prebound_endpoint(runtime)
            return
        if runtime.gateway_instance_id:
            # 停止顺序：先标记端点不可用并取消活动流，再终止进程与释放监听句柄
            instance_id = runtime.gateway_instance_id
            generation = int(runtime.observed_generation)
            runtime.gateway_instance_id = ""
            try:
                invalidator = self._endpoint_invalidator
                if invalidator is None:
                    from src.apps.plugin.core.port_adapters import default_gateway_port_adapter

                    invalidator = default_gateway_port_adapter().invalidate_endpoint
                invalidator(instance_id, generation)
            except Exception as exc:
                Log.warning(
                    f"[host_process] 停止前撤销托管子进程网关端点失败 {runtime.plugin_id}/{runtime.process_name}: {exc}"
                )
        if child.poll() is None:
            pgid = runtime.pgid
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    child.terminate()
            except (ProcessLookupError, PermissionError):
                try:
                    child.terminate()
                except ProcessLookupError:
                    pass
            try:
                child.wait(timeout=max(0.2, float(runtime.stop_timeout_seconds)))
            except subprocess.TimeoutExpired:
                try:
                    if pgid is not None:
                        os.killpg(pgid, signal.SIGKILL)
                    else:
                        child.kill()
                except (ProcessLookupError, PermissionError):
                    try:
                        child.kill()
                    except ProcessLookupError:
                        pass
                try:
                    child.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass

        for pump in runtime.pump_threads:
            pump.join(timeout=0.5)
        runtime.pump_threads.clear()
        self._invalidate_and_release_prebound_endpoint(runtime)
        runtime.last_exit_code = child.poll()
        runtime.process = None
        runtime.pgid = None
        runtime.observed_state = "stopped"

    def _terminate_all_runtimes(self) -> None:
        """终止全部由本 supervisor 启动的进程组。"""
        with self._state_lock:
            now_wall = time.time()
            for runtime in list(self._runtimes.values()):
                if runtime.process is not None and runtime.process.poll() is None:
                    self._terminate_runtime(runtime)
                    self._publish_runtime_state(runtime, now_wall=now_wall, supervisor_active=False)

    def _publish_runtime_state(
        self,
        runtime: _SupervisedRuntime,
        *,
        now_wall: float,
        supervisor_active: bool = True,
    ) -> None:
        """把运行时观察状态写入 live 状态存储。

        Args:
            runtime: supervisor 持有的运行时状态。
            now_wall: 当前墙钟时间（秒）。
            supervisor_active: supervisor 是否活跃，与 leader 锁状态合并后写入。
        """
        pid = int(runtime.process.pid) if runtime.process is not None and runtime.process.poll() is None else None
        payload = {
            "observed_state": runtime.observed_state,
            "observed_generation": runtime.observed_generation,
            "pid": pid,
            "pgid": runtime.pgid if pid is not None else None,
            "crash_count": runtime.crash_count,
            "last_exit_code": runtime.last_exit_code,
            "next_restart_at": runtime.next_restart_at,
            "started_at": runtime.started_at,
            "updated_at": now_wall,
            "error": runtime.error,
            "supervisor_active": supervisor_active and self._leader_acquired,
        }
        write_live_process_state(runtime.plugin_id, runtime.process_name, payload)


__all__ = ["HostProcessSupervisor"]
