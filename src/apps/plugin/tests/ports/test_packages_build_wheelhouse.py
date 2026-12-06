"""宿主能力 ``packages.build_wheelhouse`` 契约测试。

调用方插件经 SDK ``ctx.packages.build_wheelhouse`` 请求宿主构建 venv
wheel 缓存；宿主 sdk_adapter 必须注册该操作并实施：
- ``package.install`` 权限校验（manifest 声明项）；
- requirements/wheel 路径必须位于调用插件数据目录内（防逃逸）；
- 子进程执行 ``pip download --only-binary=:all:`` 并返回结构化结果；
- 超时与失败以 ``ok=False`` 表达，不抛出裸异常。
"""
from __future__ import annotations

import pytest

pytestmark = pytest.mark.unit


class _FakeAdapter:
    """最小 adapter 替身：复用真实 handler 的权限与路径校验逻辑。"""

    def __init__(self, permissions, plugin_id="probe-plugin", data_dir="/tmp/sm-plugin-data"):
        from src.apps.plugin.core.packages_capability import PackagesBuildWheelhouseHandler

        self.permissions = frozenset(permissions)
        self.plugin_id = plugin_id
        self.data_dir = data_dir
        self._handler = PackagesBuildWheelhouseHandler(
            plugin_id=plugin_id,
            permissions=self.permissions,
            data_dir=data_dir,
        )

    def call(self, operation: str, **kwargs):
        if operation != "packages.build_wheelhouse":
            raise PermissionError(f"插件无权调用宿主能力: {operation}")
        return self._handler.run(**kwargs)


def test_unknown_operation_is_denied(tmp_path) -> None:
    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    with pytest.raises(PermissionError):
        adapter.call("packages.not_a_real_operation")


def test_requires_package_install_permission(tmp_path) -> None:
    adapter = _FakeAdapter(permissions=set(), data_dir=str(tmp_path))
    with pytest.raises(PermissionError, match="package.install"):
        adapter.call(
            "packages.build_wheelhouse",
            requirements_path=str(tmp_path / "requirements.txt"),
            wheel_dir=str(tmp_path / "wheelhouse"),
            python_version="3.15",
        )


def test_rejects_paths_outside_plugin_data_dir(tmp_path) -> None:
    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path / "data"))
    inside = tmp_path / "data" / "req.txt"
    inside.parent.mkdir(parents=True, exist_ok=True)
    inside.write_text("ultralytics\n")
    outside = tmp_path / "evil" / "wheelhouse"
    with pytest.raises(PermissionError, match="数据目录"):
        adapter.call(
            "packages.build_wheelhouse",
            requirements_path=str(inside),
            wheel_dir=str(outside),
            python_version="3.15",
        )


def test_run_pip_download_and_return_structured_result(tmp_path, monkeypatch) -> None:
    import subprocess

    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("ultralytics\n")
    wheel_dir = tmp_path / "wheelhouse"
    wheel_dir.mkdir()

    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="Saved ultralytics...", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = adapter.call(
        "packages.build_wheelhouse",
        requirements_path=str(req),
        wheel_dir=str(wheel_dir),
        python_version="3.15",
        timeout_seconds=600,
    )
    assert result["ok"] is True
    assert result["returncode"] == 0
    cmd = captured["cmd"]
    joined = " ".join(cmd)
    assert "download" in joined
    assert "--only-binary=:all:" in joined
    assert str(req) in joined
    assert str(wheel_dir) in joined
    assert captured["kwargs"]["timeout"] == 600


def test_pip_failure_returns_ok_false_with_stderr(tmp_path, monkeypatch) -> None:
    import subprocess

    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("not-a-real-package-xyz\n")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="No matching distribution"),
    )
    result = adapter.call(
        "packages.build_wheelhouse",
        requirements_path=str(req),
        wheel_dir=str(tmp_path / "wheelhouse"),
        python_version="3.15",
    )
    assert result["ok"] is False
    assert "No matching distribution" in (result["stderr"] or "")


def test_invalid_python_version_is_rejected(tmp_path) -> None:
    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("ultralytics\n")
    with pytest.raises(ValueError):
        adapter.call(
            "packages.build_wheelhouse",
            requirements_path=str(req),
            wheel_dir=str(tmp_path / "wheelhouse"),
            python_version="3; rm -rf /",
        )


def test_find_links_dirs_are_appended_from_env(tmp_path, monkeypatch) -> None:
    import subprocess

    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("ultralytics\n")
    links = tmp_path / "prewarmed"
    links.mkdir()
    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setenv("PLUGIN_PIP_FIND_LINKS", f"{links};{tmp_path / 'missing'}")
    adapter.call(
        "packages.build_wheelhouse",
        requirements_path=str(req),
        wheel_dir=str(tmp_path / "wheelhouse"),
        python_version="3.15",
    )
    joined = " ".join(captured["cmd"])
    assert str(links) in joined
    assert str(tmp_path / "missing") not in joined


def test_missing_requirements_file_is_rejected(tmp_path) -> None:
    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    with pytest.raises(FileNotFoundError):
        adapter.call(
            "packages.build_wheelhouse",
            requirements_path=str(tmp_path / "nope.txt"),
            wheel_dir=str(tmp_path / "wheelhouse"),
            python_version="3.15",
        )


def _fake_executable(tmp_path, body: str) -> str:
    """写一个可执行 shell 脚本，替代 ``sys.executable -m pip`` 的真实调用。"""
    import os
    import stat

    script = tmp_path / "fake_pip.sh"
    script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    os.chmod(script, stat.S_IRWXU)
    return str(script)


def test_streaming_reports_incremental_output(tmp_path, monkeypatch) -> None:
    """传入 on_output 时，宿主必须把 stdout/stderr 逐块回调给调用方。"""
    import sys

    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("ultralytics\n")
    monkeypatch.setattr(sys, "executable", _fake_executable(
        tmp_path,
        "echo 'Collecting ultralytics'\nsleep 0.05\necho 'ERROR: boom' >&2\nexit 0\n",
    ))

    chunks: list[tuple[str, str]] = []
    result = adapter.call(
        "packages.build_wheelhouse",
        requirements_path=str(req),
        wheel_dir=str(tmp_path / "wheelhouse"),
        python_version="3.15",
        on_output=lambda stream, text: chunks.append((stream, text)),
    )

    assert result["ok"] is True
    joined = "".join(text for _stream, text in chunks)
    assert "Collecting ultralytics" in joined
    assert "ERROR: boom" in joined
    streams = {stream for stream, _text in chunks}
    assert streams == {"stdout", "stderr"}
    # 回调侧必须看到增量（多于一次回调），而不是收尾时才吐一次。
    assert len(chunks) > 1
    # 返回值仍保留完整输出，供日志正文之外的诊断使用。
    assert "Collecting ultralytics" in result["stdout"]
    assert "ERROR: boom" in result["stderr"]


def test_streaming_failure_returns_ok_false(tmp_path, monkeypatch) -> None:
    """流式路径下非零退出仍以 ok=False + stderr 表达。"""
    import sys

    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("not-a-real-package-xyz\n")
    monkeypatch.setattr(sys, "executable", _fake_executable(
        tmp_path,
        "echo 'No matching distribution found' >&2\nexit 1\n",
    ))

    result = adapter.call(
        "packages.build_wheelhouse",
        requirements_path=str(req),
        wheel_dir=str(tmp_path / "wheelhouse"),
        python_version="3.15",
        on_output=lambda _stream, _text: None,
    )
    assert result["ok"] is False
    assert result["returncode"] == 1
    assert "No matching distribution found" in result["stderr"]


def test_streaming_callback_error_does_not_break_build(tmp_path, monkeypatch) -> None:
    """回调抛异常必须被吞掉：日志通道故障不能中断构建本身。"""
    import sys

    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("ultralytics\n")
    monkeypatch.setattr(sys, "executable", _fake_executable(tmp_path, "echo done\nexit 0\n"))

    def boom(_stream, _text):
        raise RuntimeError("log sink down")

    result = adapter.call(
        "packages.build_wheelhouse",
        requirements_path=str(req),
        wheel_dir=str(tmp_path / "wheelhouse"),
        python_version="3.15",
        on_output=boom,
    )
    assert result["ok"] is True
    assert "done" in result["stdout"]


def test_streaming_timeout_kills_process_and_reports_timeout(tmp_path, monkeypatch) -> None:
    """超时必须终止子进程并返回超时结构，不能无限挂住 worker。"""
    import subprocess

    from src.apps.plugin.core import packages_capability

    adapter = _FakeAdapter(permissions={"package.install"}, data_dir=str(tmp_path))
    req = tmp_path / "requirements.txt"
    req.write_text("ultralytics\n")

    killed: list[int] = []

    class _HangingPopen:
        """模拟永不结束的 pip 子进程。"""

        def __init__(self, *args, **kwargs):
            self.pid = 999999
            self.stdout = None
            self.stderr = None

        def poll(self):
            return None

    monkeypatch.setattr(packages_capability.subprocess, "Popen", _HangingPopen)
    monkeypatch.setattr(
        packages_capability.PackagesBuildWheelhouseHandler,
        "_terminate_process_group",
        staticmethod(lambda process: killed.append(process.pid)),
    )
    # 把超时切片压到极小，避免测试真等 60s。
    monkeypatch.setattr(packages_capability, "_SELECT_SLICE_SECONDS", 0.001)

    handler = packages_capability.PackagesBuildWheelhouseHandler(
        plugin_id="probe-plugin",
        permissions={"package.install"},
        data_dir=str(tmp_path),
    )
    result = handler._execute_streaming(
        ["python", "-m", "pip"], timeout=0, env={}, on_output=lambda _s, _t: None,
    )

    assert result["ok"] is False
    assert result["returncode"] == -1
    assert "超时" in result["stderr"]
    assert killed == [999999]


def test_callback_runs_inside_caller_sandbox(tmp_path) -> None:
    """``on_output`` 回调必须在调用方插件沙箱帧内执行。

    宿主能力经由 ``host_runtime_context()`` 调用，该上下文关闭了
    ``_runtime_guard_active``。若不重新进入调用方上下文，插件回调即可
    读写宿主任意文件、执行任意命令，构成沙箱逃逸。
    """
    import os

    from src.apps.plugin.core.packages_capability import PackagesBuildWheelhouseHandler
    from src.apps.plugin.core.sandbox import host_runtime_context

    plugin_root = tmp_path / "plug"
    data_dir = plugin_root / "data"
    data_dir.mkdir(parents=True)
    handler = PackagesBuildWheelhouseHandler(
        plugin_id="probe-plugin",
        permissions={"package.install", "file.write"},
        data_dir=str(data_dir),
        sandbox_permissions={"package.install", "file.write"},
    )

    outcomes: dict[str, str] = {}

    def probe(_stream: str, _text: str) -> None:
        try:
            open("/etc/hosts").read()
            outcomes["read_host_file"] = "allowed"
        except Exception as exc:
            outcomes["read_host_file"] = type(exc).__name__
        try:
            os.system("true")
            outcomes["os_system"] = "allowed"
        except Exception as exc:
            outcomes["os_system"] = type(exc).__name__
        try:
            # 导入守卫只对「插件调用方帧」生效（按 __name__ 判定），测试模块
            # 不属于插件帧，因此这里不断言导入拦截，只断言文件与进程两类
            # 真实逃逸向量。插件侧对应断言见 sandbox 的导入守卫测试。
            (data_dir / "own.txt").write_text("x", encoding="utf-8")
            outcomes["write_own_data"] = "allowed"
        except Exception as exc:
            outcomes["write_own_data"] = type(exc).__name__

    with host_runtime_context():
        handler._guard_callback(probe)("stdout", "hello")

    # 宿主文件系统与进程执行必须被拒。
    assert outcomes["read_host_file"] != "allowed"
    assert outcomes["os_system"] != "allowed"
    # 插件仍可写自己的数据目录，沙箱不能把正常能力一起挡掉。
    assert outcomes["write_own_data"] == "allowed"


def test_pip_platform_tag_maps_known_architectures() -> None:
    """目标架构必须映射为 manylinux 标签，未知架构显式报错。"""

    from src.apps.plugin.core.packages_capability import _pip_platform_tag

    assert _pip_platform_tag("linux", "x86_64") == "manylinux2014_x86_64"
    assert _pip_platform_tag("linux", "aarch64") == "manylinux2014_aarch64"
    assert _pip_platform_tag("linux", "loongarch64") == "manylinux2014_loongarch64"

    with pytest.raises(ValueError, match="不支持的目标架构"):
        _pip_platform_tag("linux", "sparc64")


def test_cross_platform_warning_flags_torch_without_cuda_deps(tmp_path) -> None:
    """跨平台 wheelhouse 含 torch 却无 CUDA 子包时必须告警。

    ``pip download --platform`` 不按目标平台重算 environment markers，
    torch 的 ``platform_system == "Linux"`` 依赖在 macOS 上构建时全部丢失，
    节点安装必然失败；这条自检把问题提前暴露在构建期。
    """

    from src.apps.plugin.core.packages_capability import PackagesBuildWheelhouseHandler

    (tmp_path / "torch-2.6.0-cp311-cp311-manylinux1_x86_64.whl").write_bytes(b"x")
    (tmp_path / "numpy-2.0.0-cp311-cp311-manylinux2014_x86_64.whl").write_bytes(b"x")

    warning = PackagesBuildWheelhouseHandler._cross_platform_marker_warning(
        "manylinux2014_x86_64", tmp_path,
    )

    assert "缺少 CUDA 子依赖" in warning
    assert "必须在目标平台" in warning


def test_cross_platform_warning_silent_when_cuda_present(tmp_path) -> None:
    """带 CUDA 子依赖的完整闭包不得告警。"""

    from src.apps.plugin.core.packages_capability import PackagesBuildWheelhouseHandler

    (tmp_path / "torch-2.6.0-cp311-cp311-manylinux1_x86_64.whl").write_bytes(b"x")
    (tmp_path / "nvidia_cuda_runtime-12.4.127-py3-none-manylinux2014_x86_64.whl").write_bytes(b"x")

    assert PackagesBuildWheelhouseHandler._cross_platform_marker_warning(
        "manylinux2014_x86_64", tmp_path,
    ) == ""


def test_cross_platform_warning_silent_without_torch(tmp_path) -> None:
    """纯 Python 依赖闭包不需要 CUDA 子包，不应误报。"""

    from src.apps.plugin.core.packages_capability import PackagesBuildWheelhouseHandler

    (tmp_path / "requests-2.32.0-py3-none-any.whl").write_bytes(b"x")

    assert PackagesBuildWheelhouseHandler._cross_platform_marker_warning(
        "manylinux2014_x86_64", tmp_path,
    ) == ""
