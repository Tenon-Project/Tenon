"""运行时守卫一致性测试 — 验证 strict_sandbox 静态扫描与 sandbox.py 运行时守卫
对同一恶意代码的检测结果一致。

核心不变量：如果 strict_sandbox 对某个模式报 error，runtime_guard 也必须拦截；
反之亦然。此测试消除"单元测试通过但运行时失败"的合规检测盲区。
"""
from __future__ import annotations

import os
import tempfile
import threading

import pytest

from src.apps.plugin.core.sandbox import (
    BLOCKED_ATTRIBUTE_NAMES,
    _plugin_context,
    enter_plugin_context,
    exit_plugin_context,
    plugin_guarded_attribute,
    runtime_guard,
)
from src.apps.plugin.core.strict_sandbox import (
    BLOCKED_OS_RUNTIME_FUNCTIONS,
    DANGEROUS_BUILTIN_CALLS,
    DANGEROUS_IMPORTS,
    StrictSandboxIssue,
    validate_plugin_directory,
)


def _scan_temp_plugin(plugin_id: str, backend_code: str, manifest_extra: str = "") -> list[StrictSandboxIssue]:
    """创建临时插件目录并返回 strict_sandbox 扫描结果。"""
    with tempfile.TemporaryDirectory() as tmpdir:
        plugin_dir = os.path.join(tmpdir, plugin_id)
        backend_dir = os.path.join(plugin_dir, "backend")
        os.makedirs(backend_dir)
        manifest = (
            f"id: {plugin_id}\nname: {plugin_id}\nversion: 1.0.0\n"
            f"permissions:\n  - permission: cache.read\n    purpose: test\n    effect: test\n"
        )
        if manifest_extra:
            manifest += manifest_extra
        with open(os.path.join(plugin_dir, "plugin.yaml"), "w", encoding="utf-8") as fh:
            fh.write(manifest)
        with open(os.path.join(backend_dir, "__init__.py"), "w", encoding="utf-8") as fh:
            fh.write(backend_code)
        report = validate_plugin_directory(plugin_dir)
        return list(report.issues)


def _has_issue(issues: list[StrictSandboxIssue], code: str) -> bool:
    """判断扫描结果中是否含指定问题码。"""
    return any(issue.code == code for issue in issues)


def test_runtime_patches_are_inactive_after_guard_exit(tmp_path):
    """进程级补丁可常驻，但离开 runtime_guard 后不得继续限制宿主调用。"""
    host_dir = tmp_path / "host"
    host_dir.mkdir()
    marker = host_dir / "marker.txt"
    marker.write_text("host-data", encoding="utf-8")

    with runtime_guard():
        pass

    token = enter_plugin_context("inactive", [], str(tmp_path / "plugin"), False)
    try:
        assert [entry.name for entry in os.scandir(host_dir)] == ["marker.txt"]
        with open(marker, encoding="utf-8") as handle:
            assert handle.read() == "host-data"
        assert marker.__class__ is type(marker)
    finally:
        exit_plugin_context(token)


class TestDangerousBuiltinCallConsistency:
    """验证 eval/exec/compile/breakpoint 在 strict_sandbox 和 runtime_guard 中都被拦截。

    注意：eval/breakpoint 由 runtime_guard 的 monkey-patch 拦截；
    exec/compile 由 RestrictedPython 的 safe_globals 从 __builtins__ 中移除拦截，
    不在 runtime_guard 的 monkey-patch 范围内，但 strict_sandbox 仍需静态检测。
    """

    @pytest.mark.parametrize("call", ["eval", "breakpoint"])
    def test_runtime_guard_monkey_patch_intercepts(self, call):
        """eval/breakpoint 在 runtime_guard 下被 monkey-patch 拦截。"""
        token = enter_plugin_context("evil", [], "/tmp/evil", False)
        try:
            with runtime_guard():
                with pytest.raises(PermissionError):
                    if call == "eval":
                        eval("1+1")
                    elif call == "breakpoint":
                        breakpoint()  # noqa: T100
        finally:
            exit_plugin_context(token)

    @pytest.mark.parametrize("call", ["eval", "exec", "compile", "breakpoint"])
    def test_strict_sandbox_detects(self, call):
        """所有危险内置函数调用在 strict_sandbox 静态扫描中都被检测。"""
        issues = _scan_temp_plugin("evil", f"result = {call}('1+1')")
        assert _has_issue(issues, "dangerous_builtin_call"), (
            f"strict_sandbox 未检测到 {call}() 调用"
        )


class TestDangerousOsCallConsistency:
    """验证 os.system/os.popen 等在 strict_sandbox 和 runtime_guard 中都被拦截。"""

    @pytest.mark.parametrize("func", ["system", "popen"])
    def test_os_dangerous_func_blocked_both_layers(self, func):
        """危险 os 函数在静态扫描与运行时守卫两层都被拦截。"""
        issues = _scan_temp_plugin("evil", f"os.{func}('ls')")
        assert _has_issue(issues, "dangerous_os_call"), (
            f"strict_sandbox 未检测到 os.{func}() 调用"
        )

        # runtime_guard 拦截验证
        token = enter_plugin_context("evil", [], "/tmp/evil", False)
        try:
            with runtime_guard():
                with pytest.raises(PermissionError):
                    blocked_calls = {
                        "system": os.system,
                        "popen": os.popen,
                    }
                    blocked_calls[func]("echo test")
        finally:
            exit_plugin_context(token)


class TestDangerousImportConsistency:
    """验证 DANGEROUS_IMPORTS 中的模块在 strict_sandbox 和 runtime_guard 中都被拦截。"""

    @pytest.mark.parametrize("module", ["subprocess", "ctypes", "pickle", "shelve", "multiprocessing", "marshal"])
    def test_dangerous_import_blocked_both_layers(self, module):
        """危险模块在静态扫描与运行时 import guard 两层都被拦截。"""
        issues = _scan_temp_plugin("evil", f"import {module}")
        assert _has_issue(issues, "dangerous_import"), (
            f"strict_sandbox 未检测到 import {module}"
        )

        # runtime_guard 通过 import guard 拦截
        token = enter_plugin_context("evil", [], "/tmp/evil", False)
        try:
            with runtime_guard():
                with pytest.raises(ImportError):
                    __import__(module)
        finally:
            exit_plugin_context(token)


class TestRuntimeAttributeGuard:
    """验证 RestrictedPython 属性 guard 拦截危险属性访问。"""

    @pytest.mark.parametrize("attr", ["__dict__", "__class__", "__globals__", "__subclasses__", "__bases__"])
    def test_restricted_guard_rejects_blocked_attribute(self, attr):
        """受限属性守卫拒绝危险属性名访问。"""
        with pytest.raises(AttributeError):
            plugin_guarded_attribute({}, attr)

    def test_restricted_guard_allows_declared_public_attribute(self):
        """受限属性守卫放行已声明的普通公开属性。"""
        assert plugin_guarded_attribute({"value": "ok"}, "value") == "ok"


class TestFileSystemGuard:
    """验证运行时文件系统守卫拦截越权访问。"""

    def test_temporary_directory_cleanup_inside_plugin_data_dir(self, tmp_path, settings):
        """stdlib 的安全 rmtree 会通过目录 fd 清理插件临时目录。"""
        plugin_dir = tmp_path / "myplug"
        settings.DATA_DIR = tmp_path
        data_dir = tmp_path / "plugin-data" / "myplug"
        data_dir.mkdir(parents=True)

        token = enter_plugin_context(
            "myplug",
            ["file.read", "file.write"],
            str(plugin_dir),
            False,
        )
        try:
            with runtime_guard():
                with tempfile.TemporaryDirectory(dir=data_dir) as temp_dir:
                    marker = os.path.join(temp_dir, "marker.txt")
                    with open(marker, "w", encoding="utf-8") as handle:
                        handle.write("plugin-data")
                assert not os.path.exists(temp_dir)
        finally:
            exit_plugin_context(token)

    def test_scandir_rejects_open_fd_outside_plugin_dir(self, tmp_path):
        """插件不得借已打开的宿主目录 fd 绕过路径授权。"""
        host_dir = tmp_path / "host"
        host_dir.mkdir()
        host_fd = os.open(host_dir, os.O_RDONLY)
        token = enter_plugin_context(
            "myplug",
            ["file.read", "file.write"],
            str(tmp_path / "myplug"),
            False,
        )
        try:
            with runtime_guard():
                with pytest.raises(PermissionError):
                    os.scandir(host_fd)
        finally:
            exit_plugin_context(token)
            os.close(host_fd)

    def test_write_outside_plugin_dir_blocked(self):
        """无写权限时向插件目录外写文件被拦截。"""
        token = enter_plugin_context("myplug", ["cache.read"], "/tmp/myplug_data", False)
        try:
            with runtime_guard():
                with pytest.raises(PermissionError):
                    open("/tmp/outside_plugin_dir_test_write.txt", "w").close()
        finally:
            exit_plugin_context(token)

    def test_read_without_file_read_permission_blocked(self):
        """无 file.read 权限时读取插件目录外文件被拦截。"""
        token = enter_plugin_context("myplug", [], "/tmp/myplug_data", False)
        try:
            with runtime_guard():
                # 读取一个肯定存在于插件目录外的系统文件
                with pytest.raises(PermissionError):
                    open("/etc/hosts", "r").read()
        finally:
            exit_plugin_context(token)

    def test_open_with_unauthorized_dir_fd_blocked(self):
        """os.open 的 dir_fd 解析到授权目录外时仍被拦截。"""
        token = enter_plugin_context("myplug", ["file.read"], "/tmp/myplug_data", False)
        try:
            with runtime_guard():
                with pytest.raises(PermissionError):
                    os.open("test.txt", os.O_RDONLY, dir_fd=0)
        finally:
            exit_plugin_context(token)


class TestOsEnvironGuard:
    """验证 runtime_guard 拦截 os.environ 访问。"""

    def test_os_environ_replaced_with_empty_dict(self):
        """runtime_guard 将 os.environ 替换为空 dict。"""
        token = enter_plugin_context("evil", [], "/tmp/evil", False)
        try:
            with runtime_guard():
                # runtime_guard 将 os.environ 替换为 {}，所以 keys 应为空
                assert os.environ == {}
        finally:
            exit_plugin_context(token)

    def test_os_getenv_blocked(self):
        """os.getenv 在 runtime_guard 下被拦截。"""
        token = enter_plugin_context("evil", [], "/tmp/evil", False)
        try:
            with runtime_guard():
                with pytest.raises(PermissionError):
                    os.getenv("PATH")
        finally:
            exit_plugin_context(token)

    def test_os_environ_copy_is_redacted(self):
        """插件通过标准 copy 接口也不能读取宿主环境。"""
        token = enter_plugin_context("evil", [], "/tmp/evil", False)
        try:
            with runtime_guard():
                assert os.environ.copy() == {}
        finally:
            exit_plugin_context(token)


class TestAsyncioGuard:
    """验证无 runtime.async 权限时 asyncio 被拦截。"""

    def test_create_task_without_permission(self):
        """无 runtime.async 权限时创建任务被拦截。"""
        import asyncio

        token = enter_plugin_context("evil", [], "/tmp/evil", False)
        coroutine = asyncio.sleep(0)
        try:
            with runtime_guard():
                with pytest.raises(PermissionError, match="asyncio"):
                    asyncio.create_task(coroutine)
        finally:
            coroutine.close()
            exit_plugin_context(token)


class TestThreadingGuard:
    """验证 Thread.start 传播 plugin_context。"""

    def test_thread_start_propagates_context(self):
        """新线程应继承 plugin_context。"""
        captured_context = {}

        def worker():
            """在工作线程读取插件上下文并记录插件 id。"""
            ctx = _plugin_context.get()
            captured_context["plugin_id"] = ctx.get("plugin_id") if ctx else None

        token = enter_plugin_context("myplug", ["cache.read"], "/tmp/myplug", False)
        try:
            with runtime_guard():
                t = threading.Thread(target=worker)
                t.start()
                t.join(timeout=5)
        finally:
            exit_plugin_context(token)

        assert captured_context.get("plugin_id") == "myplug"


class TestStrictSandboxImportGuardParity:
    """验证 strict_sandbox 检测的所有危险模块在 import_guard 中也被拦截。"""

    def test_all_dangerous_imports_blocked_by_import_guard(self):
        """DANGEROUS_IMPORTS 中每个模块在 runtime import guard 下都会被 ImportError 拦截。"""
        from src.apps.plugin.permissions import get_blocked_modules_for_permissions

        for module_name in DANGEROUS_IMPORTS:
            blocked = get_blocked_modules_for_permissions([])
            is_blocked = any(
                module_name == blocked_name or module_name.startswith(f"{blocked_name}.")
                for blocked_name in blocked
            )
            assert is_blocked, (
                f"import_guard 未拦截 DANGEROUS_IMPORTS 成员: {module_name} — "
                f"请将其添加到 permissions.py 的 BLOCKED_MODULES_CRITICAL 中"
            )

    def test_strict_sandbox_blocked_os_functions_covered_by_runtime(self):
        """静态扫描与运行时守卫使用同一受限 os 函数集合。"""
        from src.apps.plugin.core.sandbox import BLOCKED_OS_FUNCTIONS

        assert BLOCKED_OS_RUNTIME_FUNCTIONS == frozenset(BLOCKED_OS_FUNCTIONS)
