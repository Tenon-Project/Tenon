"""宿主侧托管子进程（host.process.managed）核心单元测试。"""
from __future__ import annotations

import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest
from django.test import override_settings

from src.apps.core.host_process.config import default_host_runtime_root
from src.apps.core.host_process.contracts import (
    RegisterRuntimePackageSpec,
    StartManagedProcessSpec,
)
from src.apps.core.host_process.models import (
    DesiredProcessState,
    HostManagedProcess,
    HostRuntimePackage,
    RestartPolicy,
)
from src.apps.core.host_process.services import (
    HostProcessService,
    host_process_state_cache_key,
    read_live_process_state,
)
from src.apps.core.host_process.supervisor import HostProcessSupervisor


pytestmark = [pytest.mark.unit, pytest.mark.django_db]


class _FakeLeaderLock:
    """可控的分布式 leader 锁替身。"""

    def __init__(self, *, acquire_result: bool = True, refresh_results: list[bool] | None = None):
        """初始化预置的获取/续期结果与调用计数。"""
        self.acquire_result = acquire_result
        self.refresh_results = list(refresh_results or [])
        self.acquire_calls = 0
        self.release_calls = 0
        self.refresh_calls = 0

    def acquire(self) -> bool:
        """返回预置的获取锁结果并记录调用次数。"""
        self.acquire_calls += 1
        return self.acquire_result

    def release(self) -> bool:
        """记录释放调用并恒返回成功。"""
        self.release_calls += 1
        return True

    def refresh(self) -> bool:
        """按预置序列返回续期结果，序列耗尽后恒成功。"""
        self.refresh_calls += 1
        if self.refresh_results:
            return self.refresh_results.pop(0)
        return True


def _build_runtime_archive(
    source_dir: Path,
    *,
    name: str = "sample-runtime",
    version: str = "1.0.0",
    arch: str = "x86_64",
    files: dict[str, bytes] | None = None,
    executables: list[str] | None = None,
) -> tuple[Path, Path, dict[str, object]]:
    """构造合规的运行时 tar.gz 归档与 manifest.json。"""
    source_dir.mkdir(parents=True, exist_ok=True)
    if files is None:
        script = (
            f"#!{sys.executable}\n"
            "import os, signal, sys, time\n"
            "print('started:' + ' '.join(sys.argv[1:]), flush=True)\n"
            "print('env_custom=' + os.environ.get('APP_MODE', ''), flush=True)\n"
            "sys.stderr.write('err_boot\\n')\n"
            "sys.stderr.flush()\n"
            "running = True\n"
            "def _stop(_sig, _frm):\n"
            "    global running\n"
            "    running = False\n"
            "signal.signal(signal.SIGTERM, _stop)\n"
            "while running:\n"
            "    time.sleep(0.05)\n"
        ).encode("utf-8")
        files = {
            "bin/daemon": script,
            "etc/default.conf": b"mode=demo\n",
        }
    if executables is None:
        executables = ["bin/daemon"]

    archive_path = source_dir / f"{name}-{version}-{arch}.tar.gz"
    file_hashes: dict[str, str] = {}
    with tarfile.open(archive_path, mode="w:gz") as tf:
        for relpath, content in files.items():
            file_hashes[relpath] = hashlib.sha256(content).hexdigest()
            info = tarfile.TarInfo(name=relpath)
            info.size = len(content)
            info.mode = 0o755 if relpath in executables else 0o644
            tf.addfile(info, io.BytesIO(content))

    archive_sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    manifest_data: dict[str, object] = {
        "schema_version": 1,
        "name": name,
        "version": version,
        "arch": arch,
        "archive_sha256": archive_sha256,
        "files": file_hashes,
        "executables": executables,
    }
    manifest_path = source_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")
    return archive_path, manifest_path, manifest_data


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
def test_register_runtime_package_extracts_verified_files_and_permissions(tmp_path: Path) -> None:
    """合规运行时包注册后落盘到 host_runtime/<plugin>/<name>/<ver>/<arch>，权限与摘要一致。"""
    plugin_dir = tmp_path / "plugin_src"
    runtime_root = tmp_path / "host_runtime"
    archive_path, manifest_path, manifest_data = _build_runtime_archive(plugin_dir)

    service = HostProcessService(runtime_root=runtime_root)
    snapshot = service.register_runtime_package(
        RegisterRuntimePackageSpec(
            plugin_id="demo-plugin",
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
            expected_archive_sha256=str(manifest_data["archive_sha256"]),
        ),
        allowed_source_roots=(plugin_dir,),
    )

    expected_dir = (runtime_root / "demo-plugin" / "sample-runtime" / "1.0.0" / "x86_64").resolve()
    assert Path(snapshot.install_dir) == expected_dir
    assert snapshot.verified is True
    assert snapshot.file_count == 2
    assert snapshot.executables == ("bin/daemon",)
    assert os.access(expected_dir / "bin" / "daemon", os.X_OK)
    assert not os.access(expected_dir / "etc" / "default.conf", os.X_OK)
    assert HostRuntimePackage.objects.filter(plugin_id="demo-plugin", name="sample-runtime").count() == 1


@pytest.mark.django_db(transaction=True)
@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
def test_start_stop_restart_logs_and_process_group_cleanup(executable_test_root: Path) -> None:
    """API 只记录期望态，supervisor 协调真实子进程启停、重启、进程组回收与有界日志。"""
    tmp_path = executable_test_root
    plugin_dir = tmp_path / "plugin_src"
    runtime_root = tmp_path / "host_runtime"
    archive_path, manifest_path, _ = _build_runtime_archive(plugin_dir)

    service = HostProcessService(runtime_root=runtime_root)
    service.register_runtime_package(
        RegisterRuntimePackageSpec(
            plugin_id="demo-plugin",
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
        ),
        allowed_source_roots=(plugin_dir,),
    )

    # API start 只写 DB，不创建进程
    status = service.start_process(
        StartManagedProcessSpec(
            plugin_id="demo-plugin",
            process_name="worker-a",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/daemon",
            args=("--flag", "alpha"),
            env=(("APP_MODE", "active"),),
            env_whitelist=("APP_MODE",),
        )
    )
    assert status.desired_state == DesiredProcessState.RUNNING
    assert status.pid is None
    assert status.observed_state == "unknown"

    lock = _FakeLeaderLock(acquire_result=True)
    supervisor = HostProcessSupervisor(
        runtime_root=runtime_root,
        leader_lock=lock,  # type: ignore[arg-type]
        require_env_flag=False,
    )
    assert supervisor.start() is True
    try:
        deadline = time.monotonic() + 5.0
        live = None
        while time.monotonic() < deadline:
            live = read_live_process_state("demo-plugin", "worker-a")
            if live and live.get("observed_state") == "running" and live.get("pid"):
                break
            time.sleep(0.05)

        assert live is not None
        assert live["observed_state"] == "running"
        first_pid = int(live["pid"])
        assert first_pid > 0

        # 读取有界日志应能看到 stdout/stderr
        log_deadline = time.monotonic() + 15.0
        logs = None
        while time.monotonic() < log_deadline:
            logs = service.read_process_logs("demo-plugin", "worker-a", stream="all", tail_lines=50)
            if "started:--flag alpha" in logs.stdout and "err_boot" in logs.stderr:
                break
            time.sleep(0.05)
        assert logs is not None
        assert "started:--flag alpha" in logs.stdout
        assert "env_custom=active" in logs.stdout
        assert "err_boot" in logs.stderr

        # restart 应递增 generation 并更换 PID
        restarted = service.restart_process("demo-plugin", "worker-a")
        assert restarted.desired_generation == 2

        restart_deadline = time.monotonic() + 5.0
        while time.monotonic() < restart_deadline:
            live2 = read_live_process_state("demo-plugin", "worker-a")
            if (
                live2
                and live2.get("observed_state") == "running"
                and live2.get("observed_generation") == 2
                and live2.get("pid") != first_pid
            ):
                break
            time.sleep(0.05)
        live2 = read_live_process_state("demo-plugin", "worker-a")
        assert live2 is not None
        assert live2["observed_generation"] == 2
        assert live2["pid"] != first_pid
        second_pid = int(live2["pid"])

        # stop 应终止进程组并切到 stopped
        service.stop_process("demo-plugin", "worker-a")
        stop_deadline = time.monotonic() + 5.0
        while time.monotonic() < stop_deadline:
            live3 = read_live_process_state("demo-plugin", "worker-a")
            if live3 and live3.get("observed_state") == "stopped":
                break
            time.sleep(0.05)
        live3 = read_live_process_state("demo-plugin", "worker-a")
        assert live3 is not None
        assert live3["observed_state"] == "stopped"
        assert live3["pid"] is None
        with pytest.raises(ProcessLookupError):
            os.kill(second_pid, 0)
    finally:
        supervisor.stop()

    assert lock.release_calls == 1


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
def test_supervisor_sigterm_timeout_escalates_to_sigkill_on_process_group(executable_test_root: Path) -> None:
    """忽略 SIGTERM 的子进程及其派生进程组应在超时后被 SIGKILL 强制清理。"""
    tmp_path = executable_test_root
    plugin_dir = tmp_path / "plugin_src"
    runtime_root = tmp_path / "host_runtime"
    stubborn_script = (
        f"#!{sys.executable}\n"
        "import signal, subprocess, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(f'child_pid={child.pid}', flush=True)\n"
        "time.sleep(60)\n"
    ).encode("utf-8")
    archive_path, manifest_path, _ = _build_runtime_archive(
        plugin_dir,
        files={"bin/stubborn": stubborn_script},
        executables=["bin/stubborn"],
    )

    service = HostProcessService(runtime_root=runtime_root)
    service.register_runtime_package(
        RegisterRuntimePackageSpec(
            plugin_id="demo-plugin",
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
        ),
        allowed_source_roots=(plugin_dir,),
    )
    service.start_process(
        StartManagedProcessSpec(
            plugin_id="demo-plugin",
            process_name="stubborn-proc",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/stubborn",
            stop_timeout_seconds=0.3,
        )
    )

    supervisor = HostProcessSupervisor(
        runtime_root=runtime_root,
        leader_lock=_FakeLeaderLock(),  # type: ignore[arg-type]
        require_env_flag=False,
    )
    supervisor._leader_acquired = True
    try:
        supervisor.reconcile_once()
        live = read_live_process_state("demo-plugin", "stubborn-proc")
        assert live is not None and live["pid"] is not None
        pgid = int(live["pgid"])

        # 等子进程把 child_pid 写出来，确认孙进程已进入同一进程组
        child_pid = None
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            logs = service.read_process_logs("demo-plugin", "stubborn-proc")
            if "child_pid=" in logs.stdout:
                child_pid = int(logs.stdout.strip().split("child_pid=", 1)[1].splitlines()[0])
                break
            time.sleep(0.05)
        assert child_pid is not None

        service.stop_process("demo-plugin", "stubborn-proc")
        supervisor.reconcile_once()

        live_after = read_live_process_state("demo-plugin", "stubborn-proc")
        assert live_after is not None
        assert live_after["observed_state"] == "stopped"
        # 整个进程组（含孙进程）都已被回收
        time.sleep(0.1)
        with pytest.raises(ProcessLookupError):
            os.killpg(pgid, 0)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)
    finally:
        supervisor._terminate_all_runtimes()


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
def test_crash_exponential_backoff_and_max_restarts_cap(tmp_path: Path) -> None:
    """崩溃按指数退避重启并受 max_restarts 上限封顶。"""
    plugin_dir = tmp_path / "plugin_src"
    runtime_root = tmp_path / "host_runtime"
    crashing = (
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.exit(2)\n"
    ).encode("utf-8")
    archive_path, manifest_path, _ = _build_runtime_archive(
        plugin_dir,
        files={"bin/crasher": crashing},
        executables=["bin/crasher"],
    )
    service = HostProcessService(runtime_root=runtime_root)
    service.register_runtime_package(
        RegisterRuntimePackageSpec(
            plugin_id="demo-plugin",
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
        ),
        allowed_source_roots=(plugin_dir,),
    )
    service.start_process(
        StartManagedProcessSpec(
            plugin_id="demo-plugin",
            process_name="crasher",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/crasher",
            restart_policy=RestartPolicy.ON_FAILURE,
            max_restarts=2,
            backoff_initial_seconds=2.0,
            backoff_max_seconds=5.0,
        )
    )

    now = [100.0]

    class _FakePopen:
        """假子进程：统计拉起次数并固定以非零退出码立即结束。"""

        spawn_count = 0

        def __init__(self, cmd, **kwargs):
            """记录一次拉起并分配伪 PID。"""
            _FakePopen.spawn_count += 1
            self.pid = 40000 + _FakePopen.spawn_count
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"boom\n")
            self._rc = 2

        def poll(self):
            """返回固定的崩溃退出码。"""
            return self._rc

        def wait(self, timeout=None):
            """返回固定的崩溃退出码。"""
            return self._rc

        def terminate(self):
            """空实现：假进程无需真正终止。"""
            pass

        def kill(self):
            """空实现：假进程无需真正终止。"""
            pass

    supervisor = HostProcessSupervisor(
        runtime_root=runtime_root,
        leader_lock=_FakeLeaderLock(),  # type: ignore[arg-type]
        popen_factory=_FakePopen,
        clock=lambda: now[0],
        require_env_flag=False,
    )
    supervisor._leader_acquired = True

    # 第 1 次拉起（observed_generation 0 -> 1）
    supervisor.reconcile_once()
    assert _FakePopen.spawn_count == 1

    # 进程立即退出：进入第 1 次退避（delay = 2.0s -> 102.0）
    supervisor.reconcile_once()
    s1 = read_live_process_state("demo-plugin", "crasher")
    assert s1 is not None
    assert s1["crash_count"] == 1
    assert s1["observed_state"] == "restarting_backoff"
    assert s1["next_restart_at"] == pytest.approx(102.0)

    # 时间未到，不重启
    now[0] = 101.5
    supervisor.reconcile_once()
    assert _FakePopen.spawn_count == 1

    # 时间到达 102.0：第 2 次拉起
    now[0] = 102.0
    supervisor.reconcile_once()
    assert _FakePopen.spawn_count == 2

    # 第 2 次退出：进入第 2 次退避（delay = 4.0s -> 106.0）
    supervisor.reconcile_once()
    s2 = read_live_process_state("demo-plugin", "crasher")
    assert s2 is not None
    assert s2["crash_count"] == 2
    assert s2["next_restart_at"] == pytest.approx(106.0)

    # 时间到达 106.0：第 3 次拉起
    now[0] = 106.0
    supervisor.reconcile_once()
    assert _FakePopen.spawn_count == 3

    # 第 3 次退出：超过 max_restarts=2 -> 达到上限，不再重启
    supervisor.reconcile_once()
    s3 = read_live_process_state("demo-plugin", "crasher")
    assert s3 is not None
    assert s3["observed_state"] == "backoff_exhausted"
    assert s3["next_restart_at"] is None

    now[0] = 500.0
    supervisor.reconcile_once()
    assert _FakePopen.spawn_count == 3


def test_bounded_log_writer_rotates_and_caps_disk_usage(tmp_path: Path) -> None:
    """有界日志写入器超过单文件上限后轮转，磁盘占用受严格上界约束。"""
    from src.apps.core.host_process.supervisor import _BoundedLogWriter

    log_path = tmp_path / "stdout.log"
    writer = _BoundedLogWriter(log_path, max_bytes=4096)
    for idx in range(200):
        writer.write((f"line-{idx:04d}-" + ("x" * 100) + "\n").encode("utf-8"))

    total_size = log_path.stat().st_size
    backup = log_path.with_name("stdout.log.1")
    if backup.exists():
        total_size += backup.stat().st_size
    assert total_size <= 8192


def test_drop_privileges_when_root_and_unchanged_when_non_root(monkeypatch) -> None:
    """root 进程降权为非 root uid/gid；非 root 进程保持不变且拒绝 root 目标。"""
    from src.apps.core.host_process.services import resolve_drop_privileges

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert resolve_drop_privileges("") is None
    assert resolve_drop_privileges("1000:1000") is None
    with pytest.raises(PermissionError, match="root"):
        resolve_drop_privileges("root")
    with pytest.raises(PermissionError, match="root"):
        resolve_drop_privileges("0")

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert resolve_drop_privileges("65534:65534") == (65534, 65534)
    with pytest.raises(PermissionError, match="root"):
        resolve_drop_privileges("0:65534")


def test_app_config_ready_never_spawns_supervisor(monkeypatch) -> None:
    """AppConfig.ready() 严禁启动任何 supervisor 或创建子进程。"""
    from src.apps.core.host_process.apps import HostProcessAppConfig

    monkeypatch.setenv("TENON_HOST_DEVICE_AGENT", "1")
    called = []
    monkeypatch.setattr(
        HostProcessSupervisor,
        "start",
        lambda self: called.append(True) or True,
    )
    app_config = HostProcessAppConfig("src.apps.core.host_process", __import__("src.apps.core.host_process"))
    app_config.ready()
    assert called == []


def test_default_host_runtime_root_uses_settings_data_dir(settings, tmp_path: Path) -> None:
    """运行时根目录与 settings.DATA_DIR 保持一致。"""
    settings.DATA_DIR = tmp_path
    assert default_host_runtime_root() == (tmp_path / "host_runtime").resolve()


def test_sdk_host_process_facade_and_plugin_lifecycle_cleanup(settings, tmp_path: Path) -> None:
    """验证 ctx.host_process / ctx.call_capability 与插件禁用/卸载清理链路。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    from types import SimpleNamespace

    from src.apps.plugin.base import PluginContext as HostPluginContext
    from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.plugin_sdk import (
        HostManagedProcessStartRequest,
        HostManagedProcessStatusRequest,
        HostRuntimePackageRegisterRequest,
    )
    from src.plugin_sdk.context import PluginContext as SdkPluginContext

    settings.DATA_DIR = tmp_path / "data_root"
    plugin_dir = tmp_path / "plugins" / "sdk-sample-plugin"
    assets_dir = plugin_dir / "assets"
    archive_path, manifest_path, _ = _build_runtime_archive(assets_dir)

    perm_set = frozenset({"host.process.managed"})
    host_ctx = HostPluginContext(
        plugin_id="sdk-sample-plugin",
        event_bus=None,
        registry=None,
        permissions=list(perm_set),
        capability_set=RuntimeCapabilitySet(plugin_id="sdk-sample-plugin", permissions=perm_set),
        sandbox_disabled=False,
        plugin_dir=str(plugin_dir),
    )
    plugin_obj = SimpleNamespace(
        plugin_id="sdk-sample-plugin",
        context=host_ctx,
        plugin_dir=str(plugin_dir),
    )
    gateway = PluginCapabilityGateway(
        plugin_obj,
        {"id": "sdk-sample-plugin", "api_version": 2, "sdk_version": "^3.0"},
    )
    sdk_ctx = SdkPluginContext(plugin_id="sdk-sample-plugin", _gateway=gateway)

    pkg = sdk_ctx.host_process.register_runtime(
        HostRuntimePackageRegisterRequest(
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
        )
    )
    assert pkg["plugin_id"] == "sdk-sample-plugin"
    assert len(sdk_ctx.host_process.list_runtimes()) == 1

    started = sdk_ctx.call_capability(
        "host.process.managed",
        HostManagedProcessStartRequest(
            process_name="driver-main",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/daemon",
        ),
    )
    assert started["desired_state"] == DesiredProcessState.RUNNING

    status = sdk_ctx.call_capability(
        "host.process.managed",
        HostManagedProcessStatusRequest(process_name="driver-main"),
    )
    assert status["process_name"] == "driver-main"
    assert len(sdk_ctx.host_process.list()) == 1

    service = HostProcessService()
    stopped_count = service.stop_all_for_plugin("sdk-sample-plugin")
    assert stopped_count == 1
    assert sdk_ctx.host_process.status("driver-main")["desired_state"] == DesiredProcessState.STOPPED

    sdk_ctx.host_process.remove("driver-main")
    service.purge_plugin_runtime("sdk-sample-plugin")
    assert HostRuntimePackage.objects.filter(plugin_id="sdk-sample-plugin").count() == 0
    assert not (settings.DATA_DIR / "host_runtime" / "sdk-sample-plugin").exists()
    assert sdk_ctx.host_process.list_runtimes() == []


def test_loopback_tcp_exchange_single_block_limits_and_timeout(settings, tmp_path: Path) -> None:
    """loopback_tcp_exchange 支持单行与块状响应，并严格执行超时、行数与单行字节限制。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    import socketserver
    import threading
    from types import SimpleNamespace

    from src.apps.core.host_process.contracts import (
        HostLoopbackTcpExchangeResult,
        HostLoopbackTcpExchangeSpec,
    )
    from src.apps.plugin.base import PluginContext as HostPluginContext
    from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.plugin_sdk import HostLoopbackTcpExchangeRequest
    from src.plugin_sdk.context import PluginContext as SdkPluginContext

    class _Handler(socketserver.StreamRequestHandler):
        """回环 TCP 测试服务端处理器：按行命令返回预设响应。"""

        def handle(self) -> None:
            """循环读取命令并按 PING/LIST/SLOW 等预设分支应答。"""
            try:
                while True:
                    raw = self.rfile.readline()
                    if not raw:
                        break
                    cmd = raw.decode("utf-8").rstrip("\r\n")
                    if cmd == "PING":
                        self.wfile.write(b"PONG\r\n")
                    elif cmd == "LIST ITEMS":
                        self.wfile.write(
                            b"BEGIN LIST ITEMS\n"
                            b"ITEM alpha 1\n"
                            b"ITEM beta 2\n"
                            b"END LIST ITEMS\n"
                        )
                    elif cmd == "SLOW":
                        time.sleep(0.5)
                        self.wfile.write(b"LATE\n")
                    elif cmd == "LONG_LINE":
                        self.wfile.write((b"X" * 300) + b"\n")
                    elif cmd == "MANY_LINES":
                        self.wfile.write(b"BEGIN MANY\n")
                        for idx in range(10):
                            self.wfile.write(f"ROW {idx}\n".encode("utf-8"))
                        self.wfile.write(b"END MANY\n")
                    elif cmd == "BROKEN_BLOCK":
                        self.wfile.write(b"BEGIN BROKEN\nPARTIAL\n")
                        break
                    else:
                        self.wfile.write(b"ERR UNKNOWN\n")
                    self.wfile.flush()
            except OSError:
                pass

    class _TcpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        """允许地址复用与守护线程的 TCP 测试服务器。"""

        allow_reuse_address = True
        daemon_threads = True

    settings.DATA_DIR = tmp_path / "data_root"
    plugin_dir = tmp_path / "plugins" / "loopback-plugin"
    plugin_dir.mkdir(parents=True)
    perm_set = frozenset({"host.process.managed"})
    host_ctx = HostPluginContext(
        plugin_id="loopback-plugin",
        event_bus=None,
        registry=None,
        permissions=list(perm_set),
        capability_set=RuntimeCapabilitySet(plugin_id="loopback-plugin", permissions=perm_set),
        sandbox_disabled=False,
        plugin_dir=str(plugin_dir),
    )
    plugin_obj = SimpleNamespace(
        plugin_id="loopback-plugin",
        context=host_ctx,
        plugin_dir=str(plugin_dir),
    )
    gateway = PluginCapabilityGateway(
        plugin_obj,
        {"id": "loopback-plugin", "api_version": 2, "sdk_version": "^3.0"},
    )
    sdk_ctx = SdkPluginContext(plugin_id="loopback-plugin", _gateway=gateway)

    with _TcpServer(("127.0.0.1", 0), _Handler) as server:
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            service = HostProcessService()
            direct = service.loopback_tcp_exchange(
                HostLoopbackTcpExchangeSpec(
                    plugin_id="loopback-plugin",
                    port=port,
                    commands=("PING", "LIST ITEMS"),
                )
            )
            assert isinstance(direct, HostLoopbackTcpExchangeResult)
            assert direct.responses == (
                ("PONG",),
                ("BEGIN LIST ITEMS", "ITEM alpha 1", "ITEM beta 2", "END LIST ITEMS"),
            )

            req = HostLoopbackTcpExchangeRequest(port=port, commands=("PING", "LIST ITEMS"))
            facade_res = sdk_ctx.host_process.loopback_tcp_exchange(req)
            assert facade_res == {
                "responses": [
                    ["PONG"],
                    ["BEGIN LIST ITEMS", "ITEM alpha 1", "ITEM beta 2", "END LIST ITEMS"],
                ]
            }

            cap_req_res = sdk_ctx.call_capability("host.process.managed", req)
            assert cap_req_res == facade_res

            cap_op_res = sdk_ctx.call_capability(
                "host.process.managed.loopback_tcp_exchange",
                {
                    "port": port,
                    "commands": ["LIST ITEMS"],
                    "block_start_prefix": "BEGIN ",
                    "block_end_prefix": "END ",
                },
            )
            assert cap_op_res == {
                "responses": [
                    ["BEGIN LIST ITEMS", "ITEM alpha 1", "ITEM beta 2", "END LIST ITEMS"]
                ]
            }

            with pytest.raises(TimeoutError):
                sdk_ctx.host_process.loopback_tcp_exchange(
                    HostLoopbackTcpExchangeRequest(
                        port=port,
                        commands=("SLOW",),
                        timeout_seconds=0.15,
                    )
                )

            with pytest.raises(ValueError, match="单行字节数"):
                sdk_ctx.host_process.loopback_tcp_exchange(
                    HostLoopbackTcpExchangeRequest(
                        port=port,
                        commands=("LONG_LINE",),
                        max_line_bytes=128,
                    )
                )

            with pytest.raises(ValueError, match="总行数"):
                sdk_ctx.host_process.loopback_tcp_exchange(
                    HostLoopbackTcpExchangeRequest(
                        port=port,
                        commands=("MANY_LINES",),
                        max_lines=5,
                    )
                )

            with pytest.raises(EOFError):
                sdk_ctx.host_process.loopback_tcp_exchange(
                    HostLoopbackTcpExchangeRequest(
                        port=port,
                        commands=("BROKEN_BLOCK",),
                    )
                )
        finally:
            server.shutdown()


def test_exec_once_lifecycle_truncation_and_timeout_process_group_kill(settings, executable_test_root: Path) -> None:
    """exec_once 支持受控一次性执行、退出码与输出截断，并在超时后强杀整个进程组。"""
    tmp_path = executable_test_root
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    from types import SimpleNamespace

    from src.apps.core.host_process.contracts import (
        HostManagedProcessExecResult,
        HostManagedProcessExecSpec,
    )
    from src.apps.plugin.base import PluginContext as HostPluginContext
    from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.plugin_sdk import HostManagedProcessExecRequest, HostRuntimePackageRegisterRequest
    from src.plugin_sdk.context import PluginContext as SdkPluginContext

    settings.DATA_DIR = tmp_path / "data_root"
    plugin_dir = tmp_path / "plugins" / "exec-plugin"
    assets_dir = plugin_dir / "assets"

    cli_script = (
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "mode = sys.argv[1] if len(sys.argv) > 1 else 'ok'\n"
        "if mode == 'ok':\n"
        "    print('cwd=' + os.getcwd())\n"
        "    print('env=' + os.environ.get('RUN_FLAG', ''))\n"
        "    print('args=' + ','.join(sys.argv[2:]))\n"
        "    sys.stderr.write('warn-msg\\n')\n"
        "    sys.exit(0)\n"
        "elif mode == 'fail':\n"
        "    sys.stderr.write('bad-arg\\n')\n"
        "    sys.exit(7)\n"
        "elif mode == 'flood':\n"
        "    sys.stdout.write('A' * 4096)\n"
        "    sys.stderr.write('B' * 4096)\n"
        "    sys.exit(0)\n"
    ).encode("utf-8")
    hang_script = (
        f"#!{sys.executable}\n"
        "import signal, subprocess, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(f'child_pid={child.pid}', flush=True)\n"
        "time.sleep(60)\n"
    ).encode("utf-8")

    archive_path, manifest_path, _ = _build_runtime_archive(
        assets_dir,
        files={
            "bin/cli": cli_script,
            "bin/hang": hang_script,
        },
        executables=["bin/cli", "bin/hang"],
    )

    perm_set = frozenset({"host.process.managed"})
    host_ctx = HostPluginContext(
        plugin_id="exec-plugin",
        event_bus=None,
        registry=None,
        permissions=list(perm_set),
        capability_set=RuntimeCapabilitySet(plugin_id="exec-plugin", permissions=perm_set),
        sandbox_disabled=False,
        plugin_dir=str(plugin_dir),
    )
    plugin_obj = SimpleNamespace(
        plugin_id="exec-plugin",
        context=host_ctx,
        plugin_dir=str(plugin_dir),
    )
    gateway = PluginCapabilityGateway(
        plugin_obj,
        {"id": "exec-plugin", "api_version": 2, "sdk_version": "^3.0"},
    )
    sdk_ctx = SdkPluginContext(plugin_id="exec-plugin", _gateway=gateway)

    sdk_ctx.host_process.register_runtime(
        HostRuntimePackageRegisterRequest(
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
        )
    )

    service = HostProcessService()
    direct_ok = service.exec_once(
        HostManagedProcessExecSpec(
            plugin_id="exec-plugin",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/cli",
            args=("ok", "p1", "p2"),
            env=(("RUN_FLAG", "yes"),),
            env_whitelist=("RUN_FLAG",),
            working_subdir="work/sub",
        )
    )
    assert isinstance(direct_ok, HostManagedProcessExecResult)
    assert direct_ok.exit_code == 0
    assert direct_ok.timed_out is False
    assert "env=yes" in direct_ok.stdout
    assert "args=p1,p2" in direct_ok.stdout
    assert "work/sub" in direct_ok.stdout
    assert "warn-msg" in direct_ok.stderr

    # 门面、统一 capability 与操作名调用一致
    fail_req = HostManagedProcessExecRequest(
        runtime_name="sample-runtime",
        runtime_version="1.0.0",
        runtime_arch="x86_64",
        executable="bin/cli",
        args=("fail",),
    )
    fail_res = sdk_ctx.host_process.exec_once(fail_req)
    assert fail_res == {
        "exit_code": 7,
        "stdout": "",
        "stderr": "bad-arg\n",
        "timed_out": False,
    }
    assert sdk_ctx.call_capability("host.process.managed", fail_req) == fail_res

    flood_res = sdk_ctx.call_capability(
        "host.process.managed.exec_once",
        {
            "runtime_name": "sample-runtime",
            "runtime_version": "1.0.0",
            "runtime_arch": "x86_64",
            "executable": "bin/cli",
            "args": ["flood"],
            "max_output_bytes": 1024,
        },
    )
    assert flood_res["exit_code"] == 0
    assert flood_res["timed_out"] is False
    assert len(flood_res["stdout"]) == 1024
    assert len(flood_res["stderr"]) == 1024

    # 超时应强杀进程组并回收派生子进程
    timeout_res = sdk_ctx.host_process.exec_once(
        HostManagedProcessExecRequest(
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/hang",
            timeout_seconds=1.5,
        )
    )
    assert timeout_res["timed_out"] is True
    assert timeout_res["exit_code"] != 0
    assert "child_pid=" in timeout_res["stdout"]
    child_pid = int(timeout_res["stdout"].strip().split("child_pid=", 1)[1].splitlines()[0])
    time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_host_wol_send_magic_packet_facade_and_service(settings, tmp_path: Path, monkeypatch) -> None:
    """宿主侧 send_wol 构造 102 字节魔术包，支持可选源 IP 绑定与 SDK 门面/能力调用。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    import socket as _socket
    from src.apps.plugin.core.invocation import PluginInvocationContext
    monkeypatch.setattr("src.apps.plugin.core.invocation.get_current_invocation", lambda: PluginInvocationContext("wol-plugin", "wol-plugin", "plugin.worker", "test"))
    from types import SimpleNamespace

    import src.apps.core.host_process.services as services_mod
    from src.apps.core.host_process.contracts import HostWolSendSpec
    from src.apps.plugin.base import PluginContext as HostPluginContext
    from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.plugin_sdk import HostWolSendRequest
    from src.plugin_sdk.context import PluginContext as SdkPluginContext

    created_sockets: list[object] = []

    class _FakeUdpSocket:
        """假 UDP socket：记录选项、绑定、发送数据与关闭状态。"""

        def __init__(self) -> None:
            """初始化各类调用记录与关闭标志。"""
            self.options: list[tuple[int, int, int]] = []
            self.bound: list[tuple[str, int]] = []
            self.sent: list[tuple[bytes, tuple[str, int]]] = []
            self.closed = False

        def setsockopt(self, level: int, optname: int, value: int) -> None:
            """记录 socket 选项设置。"""
            self.options.append((level, optname, value))

        def bind(self, address: tuple[str, int]) -> None:
            """记录绑定地址。"""
            self.bound.append(address)

        def settimeout(self, timeout):
            """记录超时设置。"""
            self.timeout = timeout

        def sendto(self, data: bytes, address: tuple[str, int]) -> int:
            """记录发送内容并返回字节数。"""
            self.sent.append((data, address))
            return len(data)

        def close(self) -> None:
            """标记为已关闭。"""
            self.closed = True

    def _socket_factory() -> _FakeUdpSocket:
        """创建假 UDP socket 并登记以便测试断言。"""
        sock = _FakeUdpSocket()
        created_sockets.append(sock)
        return sock

    service = HostProcessService(
        runtime_root=tmp_path / "rt",
        wol_socket_factory=_socket_factory,
    )
    direct = service.send_wol(
        HostWolSendSpec(
            plugin_id="wol-plugin",
            mac_address="aa-bb-cc-dd-ee-ff",
            broadcast_address="192.168.50.255",
            port=7,
            interface_ip="192.168.50.10",
        )
    )
    expected_packet = b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16
    assert len(expected_packet) == 102
    assert direct == {
        "ok": True,
        "mac_address": "AA:BB:CC:DD:EE:FF",
        "broadcast_address": "192.168.50.255",
        "port": 7,
        "bytes_sent": 102,
    }
    sock0 = created_sockets[0]
    assert isinstance(sock0, _FakeUdpSocket)
    assert (_socket.SOL_SOCKET, _socket.SO_BROADCAST, 1) in sock0.options
    assert sock0.bound == [("192.168.50.10", 0)]
    assert sock0.sent == [(expected_packet, ("192.168.50.255", 7))]
    assert sock0.closed is True

    # 通过 gateway / ctx.host_process / ctx.call_capability 验证完整链路
    monkeypatch.setattr(services_mod, "_wol_socket_factory", _socket_factory)
    settings.DATA_DIR = tmp_path / "data_root"
    plugin_dir = tmp_path / "plugins" / "wol-plugin"
    plugin_dir.mkdir(parents=True)
    perm_set = frozenset({"host.process.managed"})
    host_ctx = HostPluginContext(
        plugin_id="wol-plugin",
        event_bus=None,
        registry=None,
        permissions=list(perm_set),
        capability_set=RuntimeCapabilitySet(plugin_id="wol-plugin", permissions=perm_set),
        sandbox_disabled=False,
        plugin_dir=str(plugin_dir),
    )
    plugin_obj = SimpleNamespace(
        plugin_id="wol-plugin",
        context=host_ctx,
        plugin_dir=str(plugin_dir),
    )
    gateway = PluginCapabilityGateway(
        plugin_obj,
        {"id": "wol-plugin", "api_version": 2, "sdk_version": "^3.0"},
    )
    sdk_ctx = SdkPluginContext(plugin_id="wol-plugin", _gateway=gateway)

    req = HostWolSendRequest(mac_address="10:20:30:40:50:60")
    res_facade = sdk_ctx.host_process.send_wol(req)
    assert res_facade == {
        "ok": True,
        "mac_address": "10:20:30:40:50:60",
        "broadcast_address": "255.255.255.255",
        "port": 9,
        "bytes_sent": 102,
    }
    assert sdk_ctx.call_capability("host.process.managed", req) == res_facade
    assert sdk_ctx.call_capability(
        "host.process.managed.send_wol",
        {"mac_address": "10-20-30-40-50-60", "port": 7},
    ) == {
        "ok": True,
        "mac_address": "10:20:30:40:50:60",
        "broadcast_address": "255.255.255.255",
        "port": 7,
        "bytes_sent": 102,
    }


def test_host_ipmi_power_unavailable_and_mocked_command(settings, tmp_path: Path, monkeypatch) -> None:
    """ipmi_power 在缺少 pyghmi 时返回结构化不可用结果，可用时执行 status/on。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    import types
    from src.apps.plugin.core.invocation import PluginInvocationContext
    monkeypatch.setattr("src.apps.plugin.core.invocation.get_current_invocation", lambda: PluginInvocationContext("ipmi-plugin", "ipmi-plugin", "plugin.worker", "test"))
    from types import SimpleNamespace

    import src.apps.core.host_process.services as services_mod
    from src.apps.core.host_process.contracts import HostIpmiPowerSpec
    from src.apps.plugin.base import PluginContext as HostPluginContext
    from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.plugin_sdk import HostIpmiPowerRequest
    from src.plugin_sdk.context import PluginContext as SdkPluginContext

    settings.DATA_DIR = tmp_path / "data_root"
    plugin_dir = tmp_path / "plugins" / "ipmi-plugin"
    plugin_dir.mkdir(parents=True)
    perm_set = frozenset({"host.process.managed", "network.access"})
    host_ctx = HostPluginContext(
        plugin_id="ipmi-plugin",
        event_bus=None,
        registry=None,
        permissions=list(perm_set),
        capability_set=RuntimeCapabilitySet(plugin_id="ipmi-plugin", permissions=perm_set),
        sandbox_disabled=False,
        plugin_dir=str(plugin_dir),
    )
    plugin_obj = SimpleNamespace(
        plugin_id="ipmi-plugin",
        context=host_ctx,
        plugin_dir=str(plugin_dir),
    )
    gateway = PluginCapabilityGateway(
        plugin_obj,
        {"id": "ipmi-plugin", "api_version": 2, "sdk_version": "^3.0", "network": {"egress": [{"name": "bmc", "hosts": ["192.168.*", "10.*", "*.internal"], "ports": [623, 1623], "allow_private_network": True}]}},
    )
    sdk_ctx = SdkPluginContext(plugin_id="ipmi-plugin", _gateway=gateway)

    # 1. 未安装 pyghmi 时不崩溃，返回结构化能力不可用结果
    monkeypatch.setitem(sys.modules, "pyghmi", None)
    monkeypatch.setitem(sys.modules, "pyghmi.ipmi", None)
    monkeypatch.setitem(sys.modules, "pyghmi.ipmi.command", None)
    monkeypatch.setattr(services_mod, "_ipmi_command_factory", None)

    with monkeypatch.context() as unavailable_dependency:
        unavailable_dependency.setattr("src.apps.core.host_process.ipmi_runtime.run_ipmi", lambda spec: {"ok": False, "available": False, "error_code": "capability_unavailable", "power_state": "unknown"})
        unavailable = sdk_ctx.host_process.ipmi_power(HostIpmiPowerRequest(bmc_host="192.168.10.20", username="admin", password="ipmi-secret-value", action="status"))
    assert unavailable == {
        "ok": False,
        "available": False,
        "error_code": "capability_unavailable",
        "power_state": "unknown",
        "action": "status",
    }

    # 2. 通过内部可替换工厂模拟 pyghmi Command
    calls: list[tuple[str, dict[str, object]]] = []

    class _FakeIpmiCommand:
        """假 pyghmi Command：记录调用参数并返回预设电源状态。"""

        def __init__(self, *, bmc: str, userid: str, password: str, port: int, keepalive: bool) -> None:
            """记录初始化参数。"""
            calls.append(("init", {
                "bmc": bmc,
                "userid": userid,
                "password": password,
                "port": port,
                "keepalive": keepalive,
            }))

        def get_power(self) -> dict[str, object]:
            """返回预设的关机状态。"""
            calls.append(("get_power", {}))
            return {"powerstate": "off"}

        def set_power(self, state: str, wait: bool = False) -> dict[str, object]:
            """记录电源操作参数并返回开机状态。"""
            calls.append(("set_power", {"state": state, "wait": wait}))
            return {"powerstate": "on"}

    direct_svc = HostProcessService(ipmi_command_factory=_FakeIpmiCommand)
    status_res = direct_svc.ipmi_power(
        HostIpmiPowerSpec(
            plugin_id="ipmi-plugin",
            bmc_host="192.168.10.20",
            username="admin",
            password="ipmi-secret-value",
            action="status",
            port=623,
            timeout_seconds=12.0,
        )
    )
    assert status_res == {
        "ok": True,
        "available": True,
        "action": "status",
        "power_state": "off",
    }
    assert calls[0] == ("init", {
        "bmc": "192.168.10.20",
        "userid": "admin",
        "password": "ipmi-secret-value",
        "port": 623,
        "keepalive": False,
    })
    assert calls[1] == ("get_power", {})

    # 3. 验证懒加载 pyghmi.ipmi.command.Command 与 SDK 门面/能力调用
    fake_command_mod = types.ModuleType("pyghmi.ipmi.command")
    fake_command_mod.Command = _FakeIpmiCommand  # type: ignore[attr-defined]
    fake_ipmi_pkg = types.ModuleType("pyghmi.ipmi")
    fake_ipmi_pkg.command = fake_command_mod  # type: ignore[attr-defined]
    fake_pyghmi_pkg = types.ModuleType("pyghmi")
    fake_pyghmi_pkg.ipmi = fake_ipmi_pkg  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pyghmi", fake_pyghmi_pkg)
    monkeypatch.setitem(sys.modules, "pyghmi.ipmi", fake_ipmi_pkg)
    monkeypatch.setitem(sys.modules, "pyghmi.ipmi.command", fake_command_mod)
    monkeypatch.setattr(services_mod, "_ipmi_command_factory", _FakeIpmiCommand)

    on_req = HostIpmiPowerRequest(
        bmc_host="bmc-node01.internal",
        username="operator",
        password="ipmi-secret-value",
        action="on",
        port=1623,
        timeout_seconds=15.0,
    )
    on_res = sdk_ctx.host_process.ipmi_power(on_req)
    assert on_res == {
        "ok": True,
        "available": True,
        "action": "on",
        "power_state": "on",
    }
    assert calls[-1] == ("set_power", {"state": "on", "wait": False})
    assert sdk_ctx.call_capability("host.process.managed", on_req) == on_res
    assert sdk_ctx.call_capability(
        "host.process.managed.ipmi_power",
        {
            "bmc_host": "10.0.0.12",
            "username": "admin",
            "password": "ipmi-secret-value",
            "action": "status",
        },
    ) == {
        "ok": True,
        "available": True,
        "action": "status",
        "power_state": "off",
    }
