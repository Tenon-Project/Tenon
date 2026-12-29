"""宿主侧托管子进程能力 ``host.process.managed`` 安全边界测试。"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from django.test import override_settings

from src.apps.core.host_process.config import MAX_ARCHIVE_FILES
from src.apps.core.host_process.contracts import (
    RegisterRuntimePackageSpec,
    StartManagedProcessSpec,
)
from src.apps.core.host_process.models import HostManagedProcess, HostRuntimePackage
from src.apps.core.host_process.services import (
    HostProcessService,
    build_sanitized_environment,
    resolve_drop_privileges,
    verify_executable_integrity,
)
from src.apps.core.host_process.supervisor import HostProcessSupervisor
from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.host_process import (
    HostIpmiPowerRequest,
    HostLoopbackTcpExchangeRequest,
    HostManagedProcessExecRequest,
    HostManagedProcessStartRequest,
    HostRuntimePackageRegisterRequest,
    HostWolSendRequest,
)


pytestmark = [pytest.mark.security, pytest.mark.django_db]

def _writable_injection_marker(root: Path, name: str) -> Path:
    """验证注入的 touch 子进程确实能够创建该标记文件。"""
    directory = root / "injection-probe"
    directory.mkdir(mode=0o700)
    credentials = resolve_drop_privileges("")
    kwargs = {}
    if credentials is not None:
        uid, gid = credentials
        os.chown(directory, uid, gid)
        kwargs = {"user": uid, "group": gid}
    marker = directory / name
    subprocess.run(
        [sys.executable, "-c", "from pathlib import Path; import sys; Path(sys.argv[1]).touch()", str(marker)],
        check=True,
        env={},
        **kwargs,
    )
    assert marker.is_file()
    marker.unlink()
    return marker


def _make_gateway(
    *,
    plugin_id: str,
    plugin_dir: Path,
    data_dir: Path,
    permissions: tuple[str, ...] = ("host.process.managed",),
) -> PluginCapabilityGateway:
    """构造绑定指定插件上下文与权限集的能力网关。"""
    from src.apps.plugin.base import PluginContext as HostPluginContext

    plugin_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    perm_set = frozenset(permissions)
    context = HostPluginContext(
        plugin_id=plugin_id,
        event_bus=None,
        registry=None,
        permissions=list(perm_set),
        capability_set=RuntimeCapabilitySet(
            plugin_id=plugin_id,
            permissions=perm_set,
        ),
        sandbox_disabled=False,
        plugin_dir=str(plugin_dir),
    )
    plugin = SimpleNamespace(
        plugin_id=plugin_id,
        context=context,
        plugin_dir=str(plugin_dir),
    )
    return PluginCapabilityGateway(plugin, {"id": plugin_id, "api_version": 2, "sdk_version": "^3.0"})


def _create_valid_bundle(
    target_dir: Path,
    *,
    name: str = "sample-runtime",
    version: str = "1.0.0",
    arch: str = "x86_64",
    files: dict[str, bytes] | None = None,
    executables: list[str] | None = None,
) -> tuple[Path, Path, dict[str, object]]:
    """在目标目录生成合法的运行时包归档与 manifest，返回两个路径与清单。"""
    target_dir.mkdir(parents=True, exist_ok=True)
    if files is None:
        script = f"#!{sys.executable}\nimport sys; print('argv=' + repr(sys.argv[1:]))\n".encode("utf-8")
        files = {
            "bin/runner": script,
            "share/readme.txt": b"not executable",
        }
    if executables is None:
        executables = ["bin/runner"]

    archive_path = target_dir / "bundle.tar.gz"
    hashes: dict[str, str] = {}
    with tarfile.open(archive_path, mode="w:gz") as tf:
        for rel, content in files.items():
            hashes[rel] = hashlib.sha256(content).hexdigest()
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = 0o755 if rel in executables else 0o644
            tf.addfile(info, io.BytesIO(content))

    manifest = {
        "schema_version": 1,
        "name": name,
        "version": version,
        "arch": arch,
        "archive_sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
        "files": hashes,
        "executables": executables,
    }
    manifest_path = target_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return archive_path, manifest_path, manifest


@pytest.mark.parametrize(
    "bad_member",
    [
        "../escape.sh",
        "bin/../../escape.sh",
        "/etc/passwd",
        "bin\\evil.sh",
    ],
)
def test_archive_rejects_path_traversal_and_absolute_paths(tmp_path: Path, bad_member: str) -> None:
    """tar.gz 成员路径穿越、绝对路径或反斜杠必须在解压前拒绝。"""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    archive_path = src_dir / "bad.tar.gz"
    payload = b"evil"
    with tarfile.open(archive_path, mode="w:gz") as tf:
        info = tarfile.TarInfo(name=bad_member)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    manifest = {
        "schema_version": 1,
        "name": "sample-runtime",
        "version": "1.0.0",
        "arch": "x86_64",
        "files": {"bin/ok": hashlib.sha256(payload).hexdigest()},
        "executables": ["bin/ok"],
    }
    manifest_path = src_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    service = HostProcessService(runtime_root=tmp_path / "runtime")
    with pytest.raises(ValueError):
        service.register_runtime_package(
            RegisterRuntimePackageSpec(
                plugin_id="demo-plugin",
                name="sample-runtime",
                version="1.0.0",
                arch="x86_64",
                archive_path=str(archive_path),
                manifest_path=str(manifest_path),
            ),
            allowed_source_roots=(src_dir,),
        )
    assert not (tmp_path / "escape.sh").exists()
    assert HostRuntimePackage.objects.count() == 0


def test_archive_rejects_symlinks_and_hardlinks(tmp_path: Path) -> None:
    """tar.gz 禁止符号链接和硬链接，防止解压后逃逸宿主目录。"""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    for link_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        archive_path = src_dir / f"link-{link_type}.tar.gz"
        with tarfile.open(archive_path, mode="w:gz") as tf:
            info = tarfile.TarInfo(name="bin/link")
            info.type = link_type
            info.linkname = "/etc/passwd"
            tf.addfile(info)
        manifest = {
            "schema_version": 1,
            "name": "sample-runtime",
            "version": "1.0.0",
            "arch": "x86_64",
            "files": {"bin/link": "0" * 64},
            "executables": ["bin/link"],
        }
        manifest_path = src_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

        service = HostProcessService(runtime_root=tmp_path / "runtime")
        with pytest.raises(ValueError, match="链接"):
            service.register_runtime_package(
                RegisterRuntimePackageSpec(
                    plugin_id="demo-plugin",
                    name="sample-runtime",
                    version="1.0.0",
                    arch="x86_64",
                    archive_path=str(archive_path),
                    manifest_path=str(manifest_path),
                ),
                allowed_source_roots=(src_dir,),
            )


def test_archive_rejects_oversized_member_and_bombed_decompression(tmp_path: Path, monkeypatch) -> None:
    """超大归档、单文件越界与超过解压总字节限制必须被拒绝。"""
    import src.apps.core.host_process.archive as archive_mod

    monkeypatch.setattr(archive_mod, "MAX_EXTRACTED_FILE_BYTES", 64)
    monkeypatch.setattr(archive_mod, "MAX_EXTRACTED_TOTAL_BYTES", 100)

    src_dir = tmp_path / "src"
    archive_path, manifest_path, _ = _create_valid_bundle(
        src_dir,
        files={"bin/big": b"A" * 80},
        executables=["bin/big"],
    )
    service = HostProcessService(runtime_root=tmp_path / "runtime")
    with pytest.raises(ValueError, match="上限|越界|大小"):
        service.register_runtime_package(
            RegisterRuntimePackageSpec(
                plugin_id="demo-plugin",
                name="sample-runtime",
                version="1.0.0",
                arch="x86_64",
                archive_path=str(archive_path),
                manifest_path=str(manifest_path),
            ),
            allowed_source_roots=(src_dir,),
        )
    assert MAX_ARCHIVE_FILES > 0


def test_sha256_tampering_rejected_on_register_and_before_exec(tmp_path: Path) -> None:
    """注册期和运行期执行前都校验 sha256，磁盘篡改后 supervisor 拒绝启动。"""
    src_dir = tmp_path / "src"
    runtime_root = tmp_path / "runtime"
    archive_path, manifest_path, manifest = _create_valid_bundle(src_dir)
    service = HostProcessService(runtime_root=runtime_root)

    # 1. 注册期 expected_archive_sha256 篡改
    with pytest.raises(ValueError, match="SHA-256"):
        service.register_runtime_package(
            RegisterRuntimePackageSpec(
                plugin_id="demo-plugin",
                name="sample-runtime",
                version="1.0.0",
                arch="x86_64",
                archive_path=str(archive_path),
                manifest_path=str(manifest_path),
                expected_archive_sha256="f" * 64,
            ),
            allowed_source_roots=(src_dir,),
        )

    # 2. manifest 中文件 sha256 篡改
    bad_manifest = dict(manifest)
    bad_files = dict(manifest["files"])  # type: ignore[arg-type]
    bad_files["bin/runner"] = "a" * 64
    bad_manifest["files"] = bad_files
    with pytest.raises(ValueError, match="SHA-256"):
        service.register_runtime_package(
            RegisterRuntimePackageSpec(
                plugin_id="demo-plugin",
                name="sample-runtime",
                version="1.0.0",
                arch="x86_64",
                archive_path=str(archive_path),
                manifest_data=bad_manifest,
            ),
            allowed_source_roots=(src_dir,),
        )

    # 3. 合法注册后磁盘文件被篡改：supervisor 启动前复核应拒绝执行
    pkg_snapshot = service.register_runtime_package(
        RegisterRuntimePackageSpec(
            plugin_id="demo-plugin",
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_path),
            manifest_path=str(manifest_path),
        ),
        allowed_source_roots=(src_dir,),
    )
    service.start_process(
        StartManagedProcessSpec(
            plugin_id="demo-plugin",
            process_name="proc-tamper",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/runner",
        )
    )
    exe_on_disk = Path(pkg_snapshot.install_dir) / "bin" / "runner"
    exe_on_disk.write_bytes(b"#!/bin/sh\necho pwned\n")

    pkg = HostRuntimePackage.objects.get(id=pkg_snapshot.id)
    with pytest.raises(PermissionError, match="SHA-256"):
        verify_executable_integrity(pkg, "bin/runner", runtime_root=runtime_root)

    with override_settings(
        CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    ):
        supervisor = HostProcessSupervisor(runtime_root=runtime_root, require_env_flag=False)
        supervisor._leader_acquired = True
        supervisor.reconcile_once()
        from src.apps.core.host_process.services import read_live_process_state

        live = read_live_process_state("demo-plugin", "proc-tamper")
        assert live is not None
        assert live["observed_state"] == "integrity_error"
        assert live["pid"] is None


def test_unregistered_binary_and_non_executable_file_rejected(tmp_path: Path) -> None:
    """非注册二进制、未声明在 executables 的文件及路径穿越路径均被拒绝。"""
    src_dir = tmp_path / "src"
    runtime_root = tmp_path / "runtime"
    archive_path, manifest_path, _ = _create_valid_bundle(src_dir)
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
        allowed_source_roots=(src_dir,),
    )

    for bad_exe in ("share/readme.txt", "bin/nonexistent", "../../bin/sh", "/bin/sh"):
        with pytest.raises((PermissionError, ValueError)):
            service.start_process(
                StartManagedProcessSpec(
                    plugin_id="demo-plugin",
                    process_name="bad-exe",
                    runtime_name="sample-runtime",
                    runtime_version="1.0.0",
                    runtime_arch="x86_64",
                    executable=bad_exe,
                )
            )


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
def test_shell_injection_in_argv_never_invokes_shell(executable_test_root: Path) -> None:
    """argv 列表传参强制 shell=False，shell 注入载荷不会触发命令执行。"""
    tmp_path = executable_test_root
    src_dir = tmp_path / "src"
    runtime_root = tmp_path / "runtime"
    marker = _writable_injection_marker(tmp_path, "pwned_marker")
    archive_path, manifest_path, _ = _create_valid_bundle(src_dir)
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
        allowed_source_roots=(src_dir,),
    )

    # 控制字符与非列表参数在契约层即被拒绝
    with pytest.raises(ValueError):
        StartManagedProcessSpec(
            plugin_id="demo-plugin",
            process_name="bad-args",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/runner",
            args=("ok", "bad\nline"),
        )

    injection_args = (
        f"; touch {marker}",
        f"$(touch {marker})",
        f"| touch {marker}",
    )
    service.start_process(
        StartManagedProcessSpec(
            plugin_id="demo-plugin",
            process_name="argv-check",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/runner",
            args=injection_args,
            restart_policy="never",
        )
    )

    supervisor = HostProcessSupervisor(runtime_root=runtime_root, require_env_flag=False)
    supervisor._leader_acquired = True
    supervisor.reconcile_once()
    # 等待短生命周期脚本写完日志并退出
    import time

    deadline = time.monotonic() + 3.0
    stdout_text = ""
    while time.monotonic() < deadline:
        logs = service.read_process_logs("demo-plugin", "argv-check")
        if "argv=" in logs.stdout:
            stdout_text = logs.stdout
            break
        time.sleep(0.05)

    assert not marker.exists()
    assert f"; touch {marker}" in stdout_text
    supervisor._terminate_all_runtimes()


def test_environment_whitelist_and_no_host_secret_leakage(tmp_path: Path, monkeypatch) -> None:
    """宿主敏感环境变量不泄漏给子进程，且白名单与黑名单强制拦截越权键。"""
    monkeypatch.setenv("DJANGO_SECRET_KEY", "super-secret-django-key")
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@db/sm")
    monkeypatch.setenv("SUPER_HOST_TOKEN", "host-token-123")

    install_dir = tmp_path / "runtime"
    install_dir.mkdir()
    work_dir = tmp_path / "work"
    work_dir.mkdir()

    clean_env = build_sanitized_environment(
        install_dir=install_dir,
        working_dir=work_dir,
        env={"APP_PORT": "3493", "TZ": "UTC"},
        env_whitelist=("APP_PORT", "TZ"),
    )
    assert "DJANGO_SECRET_KEY" not in clean_env
    assert "DATABASE_URL" not in clean_env
    assert "SUPER_HOST_TOKEN" not in clean_env
    assert clean_env["HOME"] == str(work_dir)
    assert clean_env["APP_PORT"] == "3493"
    assert clean_env["TZ"] == "UTC"

    # 不在白名单的键拒绝
    with pytest.raises(PermissionError, match="白名单"):
        build_sanitized_environment(
            install_dir=install_dir,
            working_dir=work_dir,
            env={"EXTRA_VAR": "1"},
            env_whitelist=("APP_PORT",),
        )

    # 敏感键与危险加载器键即使列入白名单也拒绝
    for forbidden_key in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "API_TOKEN", "DB_PASSWORD", "PATH"):
        with pytest.raises(PermissionError):
            build_sanitized_environment(
                install_dir=install_dir,
                working_dir=work_dir,
                env={forbidden_key: "bad"},
                env_whitelist=(forbidden_key,),
            )


def test_worker_supervisor_requires_env_flag_and_leader_lock(monkeypatch, tmp_path: Path) -> None:
    """环境开关关闭时不启动，未持有 leader 锁时只允许待命。"""
    from src.apps.workers.management.commands.run_worker import _start_host_process_supervisor

    monkeypatch.delenv("TENON_HOST_DEVICE_AGENT", raising=False)
    assert _start_host_process_supervisor() is None

    monkeypatch.setenv("TENON_HOST_DEVICE_AGENT", "0")
    assert _start_host_process_supervisor() is None

    class _DeniedLock:
        """模拟始终无法获取与续期 leader 锁的锁实现。"""

        def acquire(self) -> bool:
            """获取锁恒失败。"""
            return False

        def release(self) -> bool:
            """释放锁恒成功。"""
            return True

        def refresh(self) -> bool:
            """锁续期恒失败。"""
            return False

    monkeypatch.setenv("TENON_HOST_DEVICE_AGENT", "1")
    supervisor = HostProcessSupervisor(
        runtime_root=tmp_path / "runtime",
        leader_lock=_DeniedLock(),  # type: ignore[arg-type]
    )
    assert supervisor.start() is True
    try:
        assert supervisor.is_leader is False
        supervisor.reconcile_once()
    finally:
        supervisor.stop()

    # 若运行期失去 leader 锁，supervisor 必须在锁续期失败时终止所有子进程
    class _ExpiringLock:
        """模拟可获取但续期失败的 leader 锁。"""

        def acquire(self) -> bool:
            """获取锁成功。"""
            return True

        def release(self) -> bool:
            """释放锁成功。"""
            return True

        def refresh(self) -> bool:
            """锁续期失败，触发失去 leader 的路径。"""
            return False

    terminated: list[bool] = []
    losing_sup = HostProcessSupervisor(
        runtime_root=tmp_path / "runtime",
        leader_lock=_ExpiringLock(),  # type: ignore[arg-type]
        reconcile_interval=0.05,
        lock_refresh_interval=1.0,
    )
    losing_sup._leader_acquired = True
    losing_sup._last_lock_refresh = losing_sup._clock() - 10.0
    def terminate():
        """记录终止回调被触发并停止主循环。"""
        terminated.append(True)
        losing_sup._stop_event.set()
    monkeypatch.setattr(losing_sup, "_terminate_all_runtimes", terminate)
    losing_sup._run_loop()
    assert losing_sup.is_leader is False
    assert terminated


def test_cross_plugin_access_and_permission_enforcement(tmp_path: Path, settings) -> None:
    """无 host.process.managed 权限的插件与跨插件访问他人运行时包/进程均被拒绝。"""
    settings.DATA_DIR = tmp_path / "data"

    plugin_a_dir = tmp_path / "plugins" / "plugin-a"
    plugin_a_data = plugin_a_dir / "data"
    plugin_b_dir = tmp_path / "plugins" / "plugin-b"
    plugin_b_data = plugin_b_dir / "data"

    archive_a, manifest_a, _ = _create_valid_bundle(plugin_a_data / "bundle")
    archive_b, manifest_b, _ = _create_valid_bundle(plugin_b_data / "bundle")

    # 1. 无 host.process.managed 权限的插件被拒绝
    no_perm_gw = _make_gateway(
        plugin_id="plugin-no-perm",
        plugin_dir=plugin_b_dir,
        data_dir=plugin_b_data,
        permissions=("file.read", "runtime.control"),
    )
    for op, payload in (
        ("host.process.managed", {"action": "list"}),
        ("host.process.managed.list", {}),
        ("host.process.managed.list_runtimes", {}),
        (
            "host.process.managed.register_runtime",
            HostRuntimePackageRegisterRequest(
                name="sample-runtime",
                version="1.0.0",
                arch="x86_64",
                archive_path=str(archive_b),
                manifest_path=str(manifest_b),
            ),
        ),
        (
            "host.process.managed.start",
            HostManagedProcessStartRequest(
                process_name="p1",
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
            ),
        ),
        ("host.process.managed.stop", {"process_name": "p1"}),
        ("host.process.managed.restart", {"process_name": "p1"}),
        ("host.process.managed.status", {"process_name": "p1"}),
        ("host.process.managed.logs", {"process_name": "p1"}),
        ("host.process.managed.remove", {"process_name": "p1"}),
    ):
        with pytest.raises(PermissionError, match="host.process.managed"):
            no_perm_gw.call(op, payload)

    # 2. 插件 A 注册运行时包与托管进程
    gw_a = _make_gateway(
        plugin_id="plugin-a",
        plugin_dir=plugin_a_dir,
        data_dir=plugin_a_data,
    )
    gw_a.call(
        "host.process.managed",
        HostRuntimePackageRegisterRequest(
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_a),
            manifest_path=str(manifest_a),
        ),
    )
    gw_a.call(
        "host.process.managed",
        HostManagedProcessStartRequest(
            process_name="a-daemon",
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/runner",
        ),
    )

    # 3. 插件 B 尝试跨插件读取插件 A 的归档文件、使用 A 的运行时包或控制 A 的进程均被拒
    gw_b = _make_gateway(
        plugin_id="plugin-b",
        plugin_dir=plugin_b_dir,
        data_dir=plugin_b_data,
    )
    with pytest.raises(PermissionError, match="范围"):
        gw_b.call(
            "host.process.managed.register_runtime",
            HostRuntimePackageRegisterRequest(
                name="sample-runtime",
                version="1.0.0",
                arch="x86_64",
                archive_path=str(archive_a),
                manifest_path=str(manifest_a),
            ),
        )

    with pytest.raises(PermissionError, match="其他插件"):
        gw_b.call(
            "host.process.managed.start",
            HostManagedProcessStartRequest(
                process_name="steal-a",
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
            ),
        )

    for action in ("stop", "restart", "status", "logs"):
        with pytest.raises(FileNotFoundError):
            gw_b.call(f"host.process.managed.{action}", {"process_name": "a-daemon"})

    assert gw_b.call("host.process.managed.list", {}) == []
    assert HostManagedProcess.objects.filter(plugin_id="plugin-a").count() == 1


def test_plugin_manifest_with_host_process_managed_passes_loader_and_sandbox(tmp_path: Path) -> None:
    """声明 host.process.managed 的插件能通过清单校验与沙箱扫描，且禁止未知字段与直接 subprocess。"""
    import yaml

    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.apps.plugin.permissions import get_manifest_permission_names

    plugin_dir = tmp_path / "sample-host-plugin"
    backend_dir = plugin_dir / "backend"
    backend_dir.mkdir(parents=True)
    manifest = {
        "id": "sample-host-plugin",
        "name": "Sample Host Plugin",
        "version": "1.0.0",
        "api_version": 2,
        "sdk_version": "^3.0",
        "permissions": ["host.process.managed"],
        "permission_requirements": {
            "host.process.managed": {
                "purpose": {"zh-CN": "托管受控设备驱动进程"},
                "effect": {"zh-CN": "在 worker 进程启动受限二进制"},
            }
        },
    }
    (plugin_dir / "plugin.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (backend_dir / "__init__.py").write_text(
        "from src.plugin_sdk import PluginService, HostManagedProcessStartRequest\n"
        "class SamplePlugin(PluginService):\n"
        "    def start_driver(self):\n"
        "        return self.ctx.call_capability('host.process.managed', HostManagedProcessStartRequest(\n"
        "            process_name='worker-1', runtime_name='rt', runtime_version='1.0', runtime_arch='x86_64', executable='bin/run'\n"
        "        ))\n"
        "plugin = SamplePlugin()\n",
        encoding="utf-8",
    )

    loader = PluginLoader()
    loaded_manifest = loader.load_manifest(str(plugin_dir))
    perms = get_manifest_permission_names(loaded_manifest)
    warnings = PluginSandbox().validate_plugin_code(str(plugin_dir), perms)
    assert warnings == []

    # 声明未知字段在网关层必须被拒绝
    gw = _make_gateway(
        plugin_id="sample-host-plugin",
        plugin_dir=plugin_dir,
        data_dir=plugin_dir / "data",
    )
    with pytest.raises(ValueError, match="未知字段"):
        gw.call(
            "host.process.managed.start",
            {
                "process_name": "worker-1",
                "runtime_name": "rt",
                "runtime_version": "1.0",
                "runtime_arch": "x86_64",
                "executable": "bin/run",
                "shell": True,
            },
        )


def test_loopback_tcp_exchange_security_boundaries(tmp_path: Path, settings) -> None:
    """loopback_tcp_exchange 必须强制端口/命令/上限/权限校验，并拒绝任何目标地址字段。"""
    settings.DATA_DIR = tmp_path / "data"
    plugin_dir = tmp_path / "plugins" / "loopback-sec"

    # 1. 无 host.process.managed 权限拒绝
    no_perm_gw = _make_gateway(
        plugin_id="no-perm-loopback",
        plugin_dir=plugin_dir,
        data_dir=plugin_dir / "data",
        permissions=("file.read",),
    )
    for op, payload in (
        (
            "host.process.managed",
            HostLoopbackTcpExchangeRequest(port=3493, commands=("PING",)),
        ),
        (
            "host.process.managed.loopback_tcp_exchange",
            {"port": 3493, "commands": ["PING"]},
        ),
    ):
        with pytest.raises(PermissionError, match="host.process.managed"):
            no_perm_gw.call(op, payload)

    gw = _make_gateway(
        plugin_id="loopback-sec",
        plugin_dir=plugin_dir,
        data_dir=plugin_dir / "data",
    )

    # 2. 禁止传入 host 等未知字段（只允许硬编码 127.0.0.1）
    for bad_payload in (
        {"port": 3493, "commands": ["PING"], "host": "169.254.169.254"},
        {"port": 3493, "commands": ["PING"], "address": "0.0.0.0"},
        {"action": "loopback_tcp_exchange", "port": 3493, "commands": ["PING"], "host": "10.0.0.1"},
    ):
        op = "host.process.managed" if "action" in bad_payload else "host.process.managed.loopback_tcp_exchange"
        with pytest.raises(ValueError, match="未知字段"):
            gw.call(op, bad_payload)

    # 3. 端口范围、命令注入（CRLF/空字节/条数）、超时及行数/字节上限校验
    for bad_port in (0, 80, 443, 1023, 65536, True, "3493"):
        with pytest.raises(ValueError):
            HostLoopbackTcpExchangeRequest(port=bad_port, commands=("PING",))  # type: ignore[arg-type]

    for bad_commands in (
        (),
        ("",),
        ("   ",),
        ("PING\r\nQUIT",),
        ("PING\nQUIT",),
        ("PING\x00",),
        tuple(f"CMD_{i}" for i in range(33)),
    ):
        with pytest.raises(ValueError):
            HostLoopbackTcpExchangeRequest(port=3493, commands=bad_commands)

    for bad_timeout in (0.05, 30.1, True, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            HostLoopbackTcpExchangeRequest(port=3493, commands=("PING",), timeout_seconds=bad_timeout)  # type: ignore[arg-type]

    for bad_lines in (0, -1, 16385, True):
        with pytest.raises(ValueError):
            HostLoopbackTcpExchangeRequest(port=3493, commands=("PING",), max_lines=bad_lines)  # type: ignore[arg-type]

    for bad_line_bytes in (127, 65537, True):
        with pytest.raises(ValueError):
            HostLoopbackTcpExchangeRequest(port=3493, commands=("PING",), max_line_bytes=bad_line_bytes)  # type: ignore[arg-type]


def test_exec_once_security_boundaries(executable_test_root: Path, settings, monkeypatch) -> None:
    """exec_once 必须执行权限、跨插件隔离、SHA-256 复验、env 过滤、目录越界与 shell=False 防护。"""
    tmp_path = executable_test_root
    settings.DATA_DIR = tmp_path / "data"
    monkeypatch.setenv("DJANGO_SECRET_KEY", "host-secret-value")
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@localhost/db")

    plugin_a_dir = tmp_path / "plugins" / "plugin-a"
    plugin_a_data = plugin_a_dir / "data"
    plugin_b_dir = tmp_path / "plugins" / "plugin-b"
    plugin_b_data = plugin_b_dir / "data"

    probe_script = (
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "print('argv=' + repr(sys.argv[1:]))\n"
        "print('has_secret=' + str('DJANGO_SECRET_KEY' in os.environ or 'DATABASE_URL' in os.environ))\n"
        "print('custom=' + os.environ.get('SAFE_OPT', ''))\n"
    ).encode("utf-8")
    archive_a, manifest_a, _ = _create_valid_bundle(
        plugin_a_data / "bundle",
        files={"bin/runner": probe_script, "share/readme.txt": b"data"},
        executables=["bin/runner"],
    )

    # 1. 无权限拒绝
    no_perm_gw = _make_gateway(
        plugin_id="no-perm-exec",
        plugin_dir=plugin_b_dir,
        data_dir=plugin_b_data,
        permissions=("file.read",),
    )
    for op, payload in (
        (
            "host.process.managed",
            HostManagedProcessExecRequest(
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
            ),
        ),
        (
            "host.process.managed.exec_once",
            {
                "runtime_name": "sample-runtime",
                "runtime_version": "1.0.0",
                "runtime_arch": "x86_64",
                "executable": "bin/runner",
            },
        ),
    ):
        with pytest.raises(PermissionError, match="host.process.managed"):
            no_perm_gw.call(op, payload)

    gw_a = _make_gateway(
        plugin_id="plugin-a",
        plugin_dir=plugin_a_dir,
        data_dir=plugin_a_data,
    )
    pkg = gw_a.call(
        "host.process.managed.register_runtime",
        HostRuntimePackageRegisterRequest(
            name="sample-runtime",
            version="1.0.0",
            arch="x86_64",
            archive_path=str(archive_a),
            manifest_path=str(manifest_a),
        ),
    )

    # 2. 拒绝未知字段
    with pytest.raises(ValueError, match="未知字段"):
        gw_a.call(
            "host.process.managed.exec_once",
            {
                "runtime_name": "sample-runtime",
                "runtime_version": "1.0.0",
                "runtime_arch": "x86_64",
                "executable": "bin/runner",
                "shell": True,
            },
        )

    # 3. 跨插件禁止调用他人的运行时包
    gw_b = _make_gateway(
        plugin_id="plugin-b",
        plugin_dir=plugin_b_dir,
        data_dir=plugin_b_data,
    )
    with pytest.raises(PermissionError, match="其他插件"):
        gw_b.call(
            "host.process.managed.exec_once",
            HostManagedProcessExecRequest(
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
            ),
        )

    # 4. 非 executables 声明文件、未注册二进制与路径穿越被拒绝
    for bad_exe in ("share/readme.txt", "bin/missing", "../bin/runner", "/bin/sh"):
        with pytest.raises((PermissionError, ValueError)):
            gw_a.call(
                "host.process.managed.exec_once",
                HostManagedProcessExecRequest(
                    runtime_name="sample-runtime",
                    runtime_version="1.0.0",
                    runtime_arch="x86_64",
                    executable=bad_exe,
                ),
            )

    # 5. working_subdir 路径穿越与符号链接逃逸被拒绝
    for bad_workdir in ("../escape", "/tmp", "work/../../escape"):
        with pytest.raises(ValueError):
            gw_a.call(
                "host.process.managed.exec_once",
                HostManagedProcessExecRequest(
                    runtime_name="sample-runtime",
                    runtime_version="1.0.0",
                    runtime_arch="x86_64",
                    executable="bin/runner",
                    working_subdir=bad_workdir,
                ),
            )

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    plugin_rt_dir = settings.DATA_DIR / "host_runtime" / "plugin-a"
    plugin_rt_dir.mkdir(parents=True, exist_ok=True)
    (plugin_rt_dir / "escape_link").symlink_to(outside_dir)
    with pytest.raises(PermissionError, match="越界"):
        gw_a.call(
            "host.process.managed.exec_once",
            HostManagedProcessExecRequest(
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
                working_subdir="escape_link",
            ),
        )

    # 6. env 白名单过滤与敏感变量拦截
    for bad_key in ("LD_PRELOAD", "PYTHONPATH", "API_TOKEN", "DJANGO_SECRET_KEY"):
        with pytest.raises(PermissionError):
            gw_a.call(
                "host.process.managed.exec_once",
                HostManagedProcessExecRequest(
                    runtime_name="sample-runtime",
                    runtime_version="1.0.0",
                    runtime_arch="x86_64",
                    executable="bin/runner",
                    env=((bad_key, "evil"),),
                    env_whitelist=(bad_key,),
                ),
            )
    with pytest.raises(PermissionError, match="白名单"):
        gw_a.call(
            "host.process.managed.exec_once",
            HostManagedProcessExecRequest(
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
                env=(("UNLISTED", "1"),),
                env_whitelist=("SAFE_OPT",),
            ),
        )

    # 7. shell=False 防注入且不泄漏宿主敏感环境
    marker = _writable_injection_marker(tmp_path, "exec_once_pwned")
    safe_res = gw_a.call(
        "host.process.managed.exec_once",
        HostManagedProcessExecRequest(
            runtime_name="sample-runtime",
            runtime_version="1.0.0",
            runtime_arch="x86_64",
            executable="bin/runner",
            args=(f"; touch {marker}", f"$(touch {marker})"),
            env=(("SAFE_OPT", "v1"),),
            env_whitelist=("SAFE_OPT",),
        ),
    )
    assert not marker.exists()
    assert "has_secret=False" in safe_res["stdout"]
    assert "custom=v1" in safe_res["stdout"]

    # 8. 运行期磁盘二进制篡改后，执行前 SHA-256 复验必须拒绝执行
    (Path(pkg["install_dir"]) / "bin" / "runner").write_bytes(b"#!/bin/sh\necho tampered\n")
    with pytest.raises(PermissionError, match="SHA-256"):
        gw_a.call(
            "host.process.managed.exec_once",
            HostManagedProcessExecRequest(
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
            ),
        )

    # 9. 参数边界校验
    for bad_timeout in (0.05, 30.1, True, float("nan")):
        with pytest.raises(ValueError):
            HostManagedProcessExecRequest(
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
                timeout_seconds=bad_timeout,  # type: ignore[arg-type]
            )
    for bad_output in (1023, 1048577, True):
        with pytest.raises(ValueError):
            HostManagedProcessExecRequest(
                runtime_name="sample-runtime",
                runtime_version="1.0.0",
                runtime_arch="x86_64",
                executable="bin/runner",
                max_output_bytes=bad_output,  # type: ignore[arg-type]
            )


def test_plugin_manifest_with_new_host_process_primitives_passes_sandbox(tmp_path: Path) -> None:
    """插件使用 loopback_tcp_exchange 与 exec_once 门面能够通过清单与沙箱静态审计。"""
    import yaml

    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.apps.plugin.permissions import get_manifest_permission_names

    plugin_dir = tmp_path / "sample-primitives-plugin"
    backend_dir = plugin_dir / "backend"
    backend_dir.mkdir(parents=True)
    manifest = {
        "id": "sample-primitives-plugin",
        "name": "Sample Primitives Plugin",
        "version": "1.0.0",
        "api_version": 2,
        "sdk_version": "^3.0",
        "permissions": ["host.process.managed"],
        "permission_requirements": {
            "host.process.managed": {
                "purpose": {"zh-CN": "调用受控宿主原语"},
                "effect": {"zh-CN": "执行已签名运行时并交互本机回环端口"},
            }
        },
    }
    (plugin_dir / "plugin.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (backend_dir / "__init__.py").write_text(
        "from src.plugin_sdk import (\n"
        "    HostIpmiPowerRequest,\n"
        "    HostLoopbackTcpExchangeRequest,\n"
        "    HostManagedProcessExecRequest,\n"
        "    HostWolSendRequest,\n"
        "    PluginService,\n"
        ")\n"
        "class SamplePrimitivesPlugin(PluginService):\n"
        "    def ping_local(self):\n"
        "        return self.ctx.host_process.loopback_tcp_exchange(\n"
        "            HostLoopbackTcpExchangeRequest(port=3493, commands=('PING',))\n"
        "        )\n"
        "    def run_cli(self):\n"
        "        return self.ctx.host_process.exec_once(\n"
        "            HostManagedProcessExecRequest(\n"
        "                runtime_name='rt', runtime_version='1.0', runtime_arch='x86_64', executable='bin/cli'\n"
        "            )\n"
        "        )\n"
        "    def wake_target(self):\n"
        "        return self.ctx.host_process.send_wol(\n"
        "            HostWolSendRequest(mac_address='AA:BB:CC:DD:EE:FF')\n"
        "        )\n"
        "    def check_bmc(self):\n"
        "        return self.ctx.host_process.ipmi_power(\n"
        "            HostIpmiPowerRequest(bmc_host='192.168.1.50', username='admin', password='pw', action='status')\n"
        "        )\n"
        "plugin = SamplePrimitivesPlugin()\n",
        encoding="utf-8",
    )

    loader = PluginLoader()
    loaded_manifest = loader.load_manifest(str(plugin_dir))
    perms = get_manifest_permission_names(loaded_manifest)
    warnings = PluginSandbox().validate_plugin_code(str(plugin_dir), perms)
    assert warnings == []


def test_host_wol_send_security_boundaries(tmp_path: Path, settings, monkeypatch) -> None:
    """send_wol 必须强制权限校验、未知字段拒绝及 MAC/IPv4/端口边界检查。"""
    settings.DATA_DIR = tmp_path / "data"
    from src.apps.plugin.core.invocation import PluginInvocationContext
    monkeypatch.setattr("src.apps.plugin.core.invocation.get_current_invocation", lambda: PluginInvocationContext("wol-sec", "wol-sec", "plugin.worker", "test"))
    plugin_dir = tmp_path / "plugins" / "wol-sec"

    no_perm_gw = _make_gateway(
        plugin_id="no-perm-wol",
        plugin_dir=plugin_dir,
        data_dir=plugin_dir / "data",
        permissions=("file.read",),
    )
    for op, payload in (
        ("host.process.managed", HostWolSendRequest(mac_address="AA:BB:CC:DD:EE:FF")),
        ("host.process.managed.send_wol", {"mac_address": "AA:BB:CC:DD:EE:FF"}),
    ):
        with pytest.raises(PermissionError, match="host.process.managed"):
            no_perm_gw.call(op, payload)

    gw = _make_gateway(
        plugin_id="wol-sec",
        plugin_dir=plugin_dir,
        data_dir=plugin_dir / "data",
    )
    for bad_payload in (
        {"mac_address": "AA:BB:CC:DD:EE:FF", "extra": 1},
        {"action": "send_wol", "mac_address": "AA:BB:CC:DD:EE:FF", "shell": True},
    ):
        op = "host.process.managed" if "action" in bad_payload else "host.process.managed.send_wol"
        with pytest.raises(ValueError, match="未知字段"):
            gw.call(op, bad_payload)

    for bad_mac in (
        "00:00:00:00:00:00",
        "00-00-00-00-00-00",
        "AA:BB-CC:DD:EE:FF",
        "AABBCCDDEEFF",
        "AA:BB:CC:DD:EE",
        "GG:BB:CC:DD:EE:FF",
        "",
        123,
    ):
        with pytest.raises(ValueError):
            HostWolSendRequest(mac_address=bad_mac)  # type: ignore[arg-type]

    for bad_ip in ("", "2001:db8::1", "not-an-ip", "192.168.1.0/24", 123):
        with pytest.raises(ValueError):
            HostWolSendRequest(mac_address="AA:BB:CC:DD:EE:FF", broadcast_address=bad_ip)  # type: ignore[arg-type]

    for bad_iface in ("2001:db8::1", "eth0", "10.0.0.0/8", 123):
        with pytest.raises(ValueError):
            HostWolSendRequest(mac_address="AA:BB:CC:DD:EE:FF", interface_ip=bad_iface)  # type: ignore[arg-type]

    for bad_port in (0, 1, 8, 22, 80, 623, 65535, True, "9"):
        with pytest.raises(ValueError):
            HostWolSendRequest(mac_address="AA:BB:CC:DD:EE:FF", port=bad_port)  # type: ignore[arg-type]


def test_host_ipmi_power_security_boundaries_and_password_redaction(
    tmp_path: Path,
    settings,
    monkeypatch,
) -> None:
    """ipmi_power 必须拦截 off/reset、SSRF 元数据地址、未知字段，并对 password 彻底脱敏。"""
    import src.apps.core.host_process.services as services_mod
    from src.apps.plugin.core.invocation import PluginInvocationContext
    monkeypatch.setattr("src.apps.plugin.core.invocation.get_current_invocation", lambda: PluginInvocationContext("ipmi-sec", "ipmi-sec", "plugin.worker", "test"))
    from src.apps.core.host_process.contracts import HostIpmiPowerSpec

    settings.DATA_DIR = tmp_path / "data"
    plugin_dir = tmp_path / "plugins" / "ipmi-sec"
    secret_pw = "super-sensitive-bmc-password-98765"

    no_perm_gw = _make_gateway(
        plugin_id="no-perm-ipmi",
        plugin_dir=plugin_dir,
        data_dir=plugin_dir / "data",
        permissions=("file.read",),
    )
    for op, payload in (
        (
            "host.process.managed",
            HostIpmiPowerRequest(
                bmc_host="192.168.10.20",
                username="admin",
                password=secret_pw,
                action="status",
            ),
        ),
        (
            "host.process.managed.ipmi_power",
            {
                "bmc_host": "192.168.10.20",
                "username": "admin",
                "password": secret_pw,
                "action": "status",
            },
        ),
    ):
        with pytest.raises(PermissionError, match="host.process.managed"):
            no_perm_gw.call(op, payload)

    gw = _make_gateway(
        plugin_id="ipmi-sec",
        plugin_dir=plugin_dir,
        data_dir=plugin_dir / "data",
        permissions=("host.process.managed", "network.access"),
    )
    gw._egress["bmc"] = {"name": "bmc", "hosts": ["192.168.*"], "ports": [623], "allow_private_network": True}

    # 1. 拒绝未知字段
    with pytest.raises(ValueError, match="未知字段"):
        gw.call(
            "host.process.managed.ipmi_power",
            {
                "bmc_host": "192.168.10.20",
                "username": "admin",
                "password": secret_pw,
                "action": "status",
                "shell": True,
            },
        )

    # 2. 禁止 off / reset 等破坏性操作
    for bad_action in ("off", "reset", "cycle", "soft", "diag", "", "OFF", 123):
        with pytest.raises(ValueError):
            HostIpmiPowerRequest(
                bmc_host="192.168.10.20",
                username="admin",
                password=secret_pw,
                action=bad_action,  # type: ignore[arg-type]
            )

    # 3. bmc_host 拒绝空白、控制字符、SSRF 元数据地址与非法主机名
    for bad_host in (
        "",
        "   ",
        " 192.168.1.10",
        "192.168.1.10\n",
        "192.168.1.10\x00",
        "bmc host",
        "169.254.169.254",
        "169.254.170.2",
        "::ffff:169.254.169.254",
        "fd00:ec2::254",
        "metadata.google.internal",
        "0.0.0.0",
        "http://192.168.1.10",
        "999.999.999.999",
        "2852039166",
        123,
    ):
        with pytest.raises(ValueError):
            HostIpmiPowerRequest(
                bmc_host=bad_host,  # type: ignore[arg-type]
                username="admin",
                password=secret_pw,
                action="status",
            )

    # 4. 端口与超时范围校验
    for bad_port in (0, -1, 65536, True, "623"):
        with pytest.raises(ValueError):
            HostIpmiPowerRequest(
                bmc_host="192.168.10.20",
                username="admin",
                password=secret_pw,
                action="status",
                port=bad_port,  # type: ignore[arg-type]
            )
    for bad_timeout in (0.5, 30.1, True, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            HostIpmiPowerRequest(
                bmc_host="192.168.10.20",
                username="admin",
                password=secret_pw,
                action="status",
                timeout_seconds=bad_timeout,  # type: ignore[arg-type]
            )

    # 5. password 在 repr / str / 异常 / 日志 / 返回字典中绝不泄漏
    req = HostIpmiPowerRequest(
        bmc_host="192.168.10.20",
        username="admin",
        password=secret_pw,
        action="status",
    )
    spec = HostIpmiPowerSpec(
        plugin_id="ipmi-sec",
        bmc_host="192.168.10.20",
        username="admin",
        password=secret_pw,
        action="status",
    )
    assert secret_pw not in repr(req)
    assert secret_pw not in str(req)
    assert "***" in repr(req)
    assert secret_pw not in repr(spec)
    assert secret_pw not in str(spec)
    assert "***" in repr(spec)

    logged_warnings: list[str] = []
    monkeypatch.setattr("src.apps.core.host_process.services.Log.warning", logged_warnings.append)

    class _ExplodingCommand:
        """模拟 IPMI 命令在认证失败时抛出含明文密码的异常。"""

        def __init__(self, **_kwargs) -> None:
            """吞掉全部构造参数。"""
            pass

        def get_power(self):
            """抛出携带明文密码的认证失败异常。"""
            raise RuntimeError(f"auth failed for password={secret_pw}")

    monkeypatch.setattr(services_mod, "_ipmi_command_factory", _ExplodingCommand)
    err_res = gw.call("host.process.managed.ipmi_power", req)
    assert err_res["ok"] is False
    assert secret_pw not in json.dumps(err_res, ensure_ascii=False)
    assert secret_pw not in str(err_res["error_message"])
    assert logged_warnings and all(secret_pw not in msg for msg in logged_warnings)
