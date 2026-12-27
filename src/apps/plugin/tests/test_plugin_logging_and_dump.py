"""插件独立日志分离与出错自动 Dump 单元测试、集成测试与安全边界测试。"""
from __future__ import annotations

import json
import os
import stat
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.test import override_settings
from loguru import logger as loguru_logger

from src.apps.plugin.core.crash_dump import (
    PluginDumpContext,
    _default_logs_dir,
    capture_plugin_error_dump,
    get_plugin_dump,
    list_plugin_dumps,
    reset_crash_dump_state,
)
from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
from src.apps.plugin.core.plugin_logging import (
    DEFAULT_LOG_DIRECTORY,
    PluginLogRouter,
    get_plugin_log_dir,
    resolve_active_plugin_id,
    validate_safe_plugin_id,
)
from src.apps.plugin.core.sandbox import PluginExecutionError, PluginSandbox
from src.apps.plugin.models import Plugin
from src.apps.plugin.services.log_service import read_plugin_logs
from src.plugin_sdk.errors import PluginPermissionError, PluginValidationError
from src.tests.base import BaseTestCase
from src.util.logger import _main_file_log_filter


class TestPluginSeparatedLogging:
    """插件独立日志分离：主日志过滤、插件 ID 解析、日志目录归属与路由脱敏轮换。"""

    def test_main_log_filter_separates_non_error_plugin_logs(self):
        """主日志文件过滤器把携带 plugin_id 的非错误级日志排除在主日志文件之外。"""

        class _Level:
            """仅携带等级码的轻量日志记录替身。"""

            def __init__(self, no: int):
                """构造仅携带等级码的轻量日志记录替身。"""
                self.no = no

        assert _main_file_log_filter({"extra": {}, "level": _Level(20)}) is True
        assert _main_file_log_filter({"extra": {"plugin_id": "demo"}, "level": _Level(10)}) is False
        assert _main_file_log_filter({"extra": {"plugin_id": "demo"}, "level": _Level(20)}) is False
        assert _main_file_log_filter({"extra": {"plugin_id": "demo"}, "level": _Level(30)}) is False
        assert _main_file_log_filter({"extra": {"plugin_id": "demo"}, "level": _Level(40)}) is True
        assert _main_file_log_filter({"extra": {"plugin_id": "demo"}, "level": _Level(50)}) is True

    def test_validate_safe_plugin_id_blocks_traversal(self):
        """插件 ID 校验放行合法标识，拒绝路径穿越、斜杠、点号与空值。"""
        assert validate_safe_plugin_id("sample_plugin") == "sample_plugin"
        assert validate_safe_plugin_id("sample-plugin-two") == "sample-plugin-two"
        assert validate_safe_plugin_id("../etc") is None
        assert validate_safe_plugin_id("a/b") is None
        assert validate_safe_plugin_id("..") is None
        assert validate_safe_plugin_id("") is None

    def test_resolve_active_plugin_id_from_module_and_invocation(self):
        """从模块名或调用上下文解析当前活动插件 ID。"""
        assert resolve_active_plugin_id("plugins.sample_plugin.backend.probe") == "sample_plugin"
        assert resolve_active_plugin_id("src.apps.plugin.views") is None

        inv = create_invocation_context(
            caller_plugin_id="system",
            target_plugin_id="target_plugin",
            capability="plugin.route",
            callable_name="list_records",
        )
        with InvocationContextManager(inv):
            assert resolve_active_plugin_id("src.some.helper") == "target_plugin"

    def test_default_log_directory_is_absolute_and_cwd_independent(self):
        """默认日志根目录为绝对路径，不随进程 cwd 落到插件代码目录。"""
        assert DEFAULT_LOG_DIRECTORY.is_absolute()
        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_code_dir = Path(tmpdir) / "plugin-code"
            plugin_code_dir.mkdir()
            previous = os.getcwd()
            os.chdir(plugin_code_dir)
            try:
                plugin_dir = get_plugin_log_dir("alpha-plugin")
            finally:
                os.chdir(previous)
            assert plugin_dir == DEFAULT_LOG_DIRECTORY / "plugins" / "alpha-plugin"
            assert not (plugin_code_dir / "logs").exists()

    def test_dump_default_log_directory_is_absolute_without_settings(self):
        """未配置 Django 设置时，Dump 默认日志目录不得回退为相对路径。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_code_dir = Path(tmpdir) / "plugin-code"
            plugin_code_dir.mkdir()
            previous = os.getcwd()
            os.chdir(plugin_code_dir)
            try:
                with patch("django.conf.settings", SimpleNamespace(configured=False)):
                    base_dir = _default_logs_dir()
            finally:
                os.chdir(previous)
            assert base_dir.is_absolute()
            assert base_dir == DEFAULT_LOG_DIRECTORY
            assert not (plugin_code_dir / "logs").exists()

    def test_log_service_default_root_matches_plugin_log_directory(self, monkeypatch):
        """日志读取服务未显式传 logs_dir 时使用统一绝对日志根目录。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_dir = Path(tmpdir) / "plugins" / "alpha-plugin"
            plugin_dir.mkdir(parents=True)
            (plugin_dir / "2026-06-01.log").write_text(
                "2026-06-01 12:00:00.000 | INFO | plugins.alpha-plugin.backend:handler:1 - ready\n",
                encoding="utf-8",
            )
            monkeypatch.setattr(
                "src.apps.plugin.services.log_service.DEFAULT_LOG_DIRECTORY",
                Path(tmpdir),
            )
            logs = read_plugin_logs("alpha-plugin")

        assert len(logs) == 1
        assert logs[0]["message"] == "ready"

    def test_router_separates_redacts_rotates_and_reads_logs(self):
        """日志路由按插件分目录、脱敏敏感字段、触发单文件轮换并支持分级读取。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            router = PluginLogRouter(
                logs_dir=tmpdir,
                max_file_bytes=220,
                max_total_bytes=10 * 1024,
            )
            sink_id = loguru_logger.add(
                router.write,
                level="DEBUG",
                filter=lambda r: bool(r["extra"].get("plugin_id")),
            )
            try:
                loguru_logger.bind(plugin_id="alpha-plugin").info(
                    "启动成功 token=secret-value-123 Authorization: Bearer abc.def.ghi"
                )
                loguru_logger.bind(plugin_id="alpha-plugin").error(
                    "请求异常 password=my-secret-pass " + ("x" * 180)
                )
                loguru_logger.bind(plugin_id="beta-plugin").info("beta 独立日志")
            finally:
                loguru_logger.remove(sink_id)
                router.close_all()

            alpha_dir = Path(tmpdir) / "plugins" / "alpha-plugin"
            beta_dir = Path(tmpdir) / "plugins" / "beta-plugin"
            assert alpha_dir.is_dir()
            assert beta_dir.is_dir()
            assert len(list(alpha_dir.glob("*.log"))) >= 2  # 触发了单文件轮换

            alpha_logs = read_plugin_logs("alpha-plugin", logs_dir=tmpdir)
            assert len(alpha_logs) == 2
            combined = "\n".join(item["message"] for item in alpha_logs)
            assert "secret-value-123" not in combined
            assert "abc.def.ghi" not in combined
            assert "my-secret-pass" not in combined
            assert "token=***" in combined
            assert "Bearer ***" in combined
            assert "beta 独立日志" not in combined

            error_only = read_plugin_logs("alpha-plugin", level="ERROR", logs_dir=tmpdir)
            assert len(error_only) == 1
            assert error_only[0]["level"] == "ERROR"

            recent = router.get_recent_logs("alpha-plugin", limit=10)
            assert len(recent) == 2
            assert all("secret-value-123" not in line for line in recent)


class TestPluginCrashDumpEngine:
    """插件出错自动 Dump 引擎：落盘路径、敏感局部变量脱敏、去重节流与权限。"""

    def setup_method(self):
        """每个用例前重置 Dump 全局状态。"""
        reset_crash_dump_state()

    def teardown_method(self):
        """每个用例后重置 Dump 全局状态。"""
        reset_crash_dump_state()

    def test_default_dump_path_is_cwd_independent(self):
        """不传 logs_dir 且 cwd 位于插件代码目录时，Dump 仍落在配置的绝对日志根。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            base_dir = Path(tmpdir) / "repo"
            plugin_code_dir = base_dir / "plugins" / "demo-code"
            plugin_code_dir.mkdir(parents=True)
            previous = os.getcwd()
            os.chdir(plugin_code_dir)
            try:
                with override_settings(BASE_DIR=base_dir):
                    try:
                        raise RuntimeError("default path dump")
                    except RuntimeError as exc:
                        dump_id = capture_plugin_error_dump("default-path-plugin", exc)
            finally:
                os.chdir(previous)
            assert dump_id is not None
            dump_file = (
                base_dir / "logs" / "plugins" / "default-path-plugin" / "dumps" / f"{dump_id}.json"
            )
            assert dump_file.is_file()
            assert not (plugin_code_dir / "logs").exists()

    def test_capture_redacts_locals_and_sets_0600_permissions(self):
        """出错 Dump 对敏感局部变量脱敏、写入文件权限为 0600，且不调用危险对象的 __repr__。"""

        class _DangerousObject:
            """危险对象替身：其 __repr__ 故意抛错。"""

            def __repr__(self):
                """故意抛错，验证 Dump 不会触发危险对象的 __repr__。"""
                raise AssertionError("不得调用危险对象的 __repr__")

        with tempfile.TemporaryDirectory() as tmpdir:
            def _boom():
                """构造含 token、JWT、密码等敏感局部变量并抛错的调用栈。"""
                api_token = "super-secret-token-999"
                normal_note = "Authorization: Bearer raw-jwt-token"
                unsafe_obj = _DangerousObject()
                count = 42
                raise RuntimeError(f"boom with password=hunter2 count={count} obj={type(unsafe_obj).__name__} {api_token[:0]}{normal_note[:0]}")

            try:
                _boom()
            except RuntimeError as exc:
                dump_id = capture_plugin_error_dump(
                    "demo_plugin",
                    exc,
                    context=PluginDumpContext(
                        phase="plugin.route",
                        callable_name="_boom",
                        caller_plugin_id="system",
                        route="items/check",
                        method="POST",
                        extra={"client_secret": "raw-secret", "page": 1},
                    ),
                    logs_dir=tmpdir,
                )

            assert dump_id is not None
            dump_file = Path(tmpdir) / "plugins" / "demo_plugin" / "dumps" / f"{dump_id}.json"
            assert dump_file.is_file()
            mode = stat.S_IMODE(os.stat(dump_file).st_mode)
            assert mode == 0o600

            data = get_plugin_dump("demo_plugin", dump_id, logs_dir=tmpdir)
            assert data is not None
            serialized = json.dumps(data, ensure_ascii=False)
            assert "super-secret-token-999" not in serialized
            assert "raw-jwt-token" not in serialized
            assert "hunter2" not in serialized
            assert "raw-secret" not in serialized
            assert data["trigger"]["extra"]["client_secret"] == "***"
            assert data["trigger"]["extra"]["page"] == 1
            assert data["error"]["type"] == "RuntimeError"

            boom_frames = [f for f in data["traceback"]["frames"] if f["function"] == "_boom"]
            assert boom_frames
            locals_map = boom_frames[-1]["locals"]
            assert locals_map["api_token"] == "'***'"
            assert "Bearer ***" in locals_map["normal_note"]
            assert "_DangerousObject" in locals_map["unsafe_obj"]

    def test_deduplicates_bubbling_exception_and_throttles_same_fingerprint(self):
        """对冒泡异常与同指纹重复异常去重，节流窗口内复用同一 dump_id。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                raise ValueError("unexpected failure")
            except ValueError as root_exc:
                id1 = capture_plugin_error_dump("demo_plugin", root_exc, logs_dir=tmpdir)
                wrapped = PluginExecutionError("demo_plugin", "unexpected failure", "ValueError")
                wrapped.__cause__ = root_exc
                id2 = capture_plugin_error_dump("demo_plugin", wrapped, logs_dir=tmpdir)
                assert id1 is not None
                assert id2 == id1

            # 同一位置再次抛出新异常实例：在节流窗口内复用同一 dump_id，不重复写盘
            def _repeat_error():
                """在相同代码位置反复抛出新异常实例，用于验证节流。"""
                raise ValueError("unexpected failure again")

            try:
                _repeat_error()
            except ValueError as e1:
                first_id = capture_plugin_error_dump("demo_plugin", e1, logs_dir=tmpdir)
            try:
                _repeat_error()
            except ValueError as e2:
                second_id = capture_plugin_error_dump("demo_plugin", e2, logs_dir=tmpdir)

            assert first_id is not None
            assert second_id == first_id
            dumps = list_plugin_dumps("demo_plugin", logs_dir=tmpdir)
            assert len(dumps) == 2  # root_exc 1 份 + _repeat_error 1 份

    def test_skips_expected_4xx_plugin_errors(self):
        """可预期的插件校验/权限错误不触发 Dump。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            assert capture_plugin_error_dump("demo_plugin", PluginValidationError("bad input"), logs_dir=tmpdir) is None
            assert capture_plugin_error_dump("demo_plugin", PluginPermissionError("denied"), logs_dir=tmpdir) is None
            assert list_plugin_dumps("demo_plugin", logs_dir=tmpdir) == []

    def test_sandbox_execute_safe_captures_dump_and_attaches_dump_id(self):
        """沙箱 execute_safe 捕获异常后自动 Dump 并把 dump_id 附到错误上。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            def _failing_handler():
                """必然除零失败的处理器，用于触发沙箱异常路径。"""
                raise ZeroDivisionError("division by zero")

            with patch("src.apps.plugin.core.crash_dump._default_logs_dir", return_value=Path(tmpdir)):
                with pytest.raises(PluginExecutionError) as exc_info:
                    PluginSandbox().execute_safe("sandbox_demo", _failing_handler)

            err = exc_info.value
            assert err.dump_id
            assert err.to_dict()["dump_id"] == err.dump_id
            dumps = list_plugin_dumps("sandbox_demo", logs_dir=tmpdir)
            assert len(dumps) == 1
            assert dumps[0]["dump_id"] == err.dump_id
            assert dumps[0]["error_type"] == "ZeroDivisionError"


@pytest.mark.django_db
class TestPluginDumpsAPIAndSecurity(BaseTestCase):
    """插件 Dump 的 API 行为与安全边界：认证、权限、IDOR、路径穿越与删除。"""

    def setUp(self):
        """重置 Dump 状态并创建两个测试插件记录。"""
        super().setUp()
        reset_crash_dump_state()
        self.plugin_a = Plugin.objects.create(
            name="plugin-alpha",
            version="1.0.0",
            directory_name="plugin-alpha",
            manifest={"id": "plugin-alpha", "name": "Alpha", "version": "1.0.0"},
        )
        self.plugin_b = Plugin.objects.create(
            name="plugin-beta",
            version="1.0.0",
            directory_name="plugin-beta",
            manifest={"id": "plugin-beta", "name": "Beta", "version": "1.0.0"},
        )

    def tearDown(self):
        """重置 Dump 状态并执行父类清理。"""
        reset_crash_dump_state()
        super().tearDown()

    def _create_dump(self, tmpdir: str, plugin_id: str) -> str:
        """为指定插件生成一条含敏感值的 Dump 记录并返回其 dump_id。"""
        try:
            raise RuntimeError("api dump test secret=hidden-val")
        except RuntimeError as exc:
            dump_id = capture_plugin_error_dump(
                plugin_id,
                exc,
                context=PluginDumpContext(phase="plugin.route", callable_name="test_fn"),
                logs_dir=tmpdir,
            )
            assert dump_id is not None
            return dump_id

    def test_dumps_crud_download_and_security_boundaries(self):
        """覆盖 Dump 列表/详情/下载/删除全流程及未认证、越权、IDOR、路径穿越边界。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            logs_root = Path(tmpdir) / "logs"
            logs_root.mkdir(parents=True, exist_ok=True)
            dump_id = self._create_dump(str(logs_root), self.plugin_a.name)

            with override_settings(BASE_DIR=Path(tmpdir)):
                # 1. 未认证 -> 401
                resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps")
                self.assertEqual(resp.status_code, 401)

                # 2. 普通用户无 managePlugins 权限 -> 403
                self.auth_client(self.regular_token)
                resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps")
                self.assertEqual(resp.status_code, 403)
                resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps/{dump_id}")
                self.assertEqual(resp.status_code, 403)
                resp = self.client.delete(f"/api/plugins/{self.plugin_a.name}/dumps/{dump_id}")
                self.assertEqual(resp.status_code, 403)
                resp = self.client.delete(f"/api/plugins/{self.plugin_a.name}/dumps")
                self.assertEqual(resp.status_code, 403)

                # 3. 管理员正常列出、查看详情、下载 JSON
                self.auth_client()
                list_resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps?limit=10")
                self.assertEqual(list_resp.status_code, 200)
                items = list_resp.json()["data"]
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0]["dump_id"], dump_id)
                self.assertNotIn("hidden-val", items[0]["error_message"])

                detail_resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps/{dump_id}")
                self.assertEqual(detail_resp.status_code, 200)
                self.assertEqual(detail_resp.json()["data"]["dump_id"], dump_id)
                self.assertNotIn("hidden-val", json.dumps(detail_resp.json()["data"]))

                dl_resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps/{dump_id}?download=1")
                self.assertEqual(dl_resp.status_code, 200)
                self.assertIn("attachment;", dl_resp["Content-Disposition"])
                self.assertEqual(json.loads(dl_resp.content.decode("utf-8"))["dump_id"], dump_id)

                # 4. 跨插件 IDOR 拒绝 -> 404
                idor_resp = self.client.get(f"/api/plugins/{self.plugin_b.name}/dumps/{dump_id}")
                self.assertEqual(idor_resp.status_code, 404)
                idor_del = self.client.delete(f"/api/plugins/{self.plugin_b.name}/dumps/{dump_id}")
                self.assertEqual(idor_del.status_code, 404)

                # 5. 路径穿越 / 非法 dump_id / 未知查询参数 -> 400
                bad_id_resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps/..%2Fsecret")
                self.assertIn(bad_id_resp.status_code, (400, 404))
                invalid_id_resp = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps/not_a_valid_dump_id")
                self.assertEqual(invalid_id_resp.status_code, 400)
                unknown_q = self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps?evil=1")
                self.assertEqual(unknown_q.status_code, 400)

                # 6. 删除单条与清空全部
                del_resp = self.client.delete(f"/api/plugins/{self.plugin_a.name}/dumps/{dump_id}")
                self.assertEqual(del_resp.status_code, 200)
                self.assertTrue(del_resp.json()["data"]["deleted"])
                self.assertEqual(
                    self.client.get(f"/api/plugins/{self.plugin_a.name}/dumps").json()["data"],
                    [],
                )

                reset_crash_dump_state()
                self._create_dump(str(logs_root), self.plugin_a.name)
                clear_resp = self.client.delete(f"/api/plugins/{self.plugin_a.name}/dumps")
                self.assertEqual(clear_resp.status_code, 200)
                self.assertEqual(clear_resp.json()["data"]["deleted_count"], 1)


class TestNonStandardPluginDeveloperCases:
    """专门测试开发者不按标准 SDK 规范编写时的容错、日志归属与自动 Dump 边界。"""

    def setup_method(self):
        """每个用例前重置 Dump 全局状态。"""
        reset_crash_dump_state()

    def teardown_method(self):
        """每个用例后重置 Dump 全局状态。"""
        reset_crash_dump_state()

    def test_broken_exception_str_still_produces_valid_dump(self):
        """异常的 __str__ 抛错时，Dump 仍能产出结构化记录。"""
        class _BrokenStrError(Exception):
            """字符串化故意抛错的异常类型，用于验证 Dump 容错。"""

            def __str__(self):
                """字符串化时抛错，触发 Dump 的不可打印降级分支。"""
                raise RuntimeError("broken __str__ inside exception")

        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                raise _BrokenStrError("never-seen")
            except _BrokenStrError as exc:
                dump_id = capture_plugin_error_dump("weird_plugin", exc, logs_dir=tmpdir)

            assert dump_id is not None
            data = get_plugin_dump("weird_plugin", dump_id, logs_dir=tmpdir)
            assert data is not None
            assert data["error"]["type"] == "_BrokenStrError"
            assert "<unprintable _BrokenStrError>" in data["error"]["message"]
            assert data["traceback"]["formatted"]

    def test_cyclic_locals_and_broken_dict_subclass_do_not_break_dump(self):
        """循环引用局部变量与 items() 抛错的 dict 子类不会让 Dump 崩溃。"""

        class _BrokenDict(dict):
            """故意抛错 items() 的 dict 子类。"""

            def items(self):
                """故意抛错，验证 Dump 读取局部变量时安全降级。"""
                raise RuntimeError("broken dict items()")

        with tempfile.TemporaryDirectory() as tmpdir:
            def _bad_locals_fn():
                """构造含循环引用与损坏 dict 的局部变量栈并抛错。"""
                cyclic_list: list = []
                cyclic_list.append(cyclic_list)
                cyclic_dict: dict = {}
                cyclic_dict["self"] = cyclic_dict
                broken_map = _BrokenDict({"k": "v"})
                healthy_var = "still-captured"
                raise ValueError(f"boom {len(cyclic_list)} {len(cyclic_dict)} {type(broken_map).__name__} {healthy_var}")

            try:
                _bad_locals_fn()
            except ValueError as exc:
                dump_id = capture_plugin_error_dump("weird_plugin", exc, logs_dir=tmpdir)

            assert dump_id is not None
            data = get_plugin_dump("weird_plugin", dump_id, logs_dir=tmpdir)
            assert data is not None
            frames = [f for f in data["traceback"]["frames"] if f["function"] == "_bad_locals_fn"]
            assert frames
            locals_map = frames[-1]["locals"]
            assert "healthy_var" in locals_map
            assert locals_map["healthy_var"] == "'still-captured'"
            assert "<unreadable _BrokenDict>" == locals_map["broken_map"]
            assert "cyclic_list" in locals_map
            assert "cyclic_dict" in locals_map

    def test_deep_recursion_error_is_bounded_in_frames_and_size(self):
        """深递归导致的 RecursionError 在帧数与文件大小上均有上限。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            def _infinite(n=0):
                """无限自我递归，直到触发 RecursionError。"""
                return _infinite(n + 1)

            try:
                _infinite()
            except RecursionError as exc:
                dump_id = capture_plugin_error_dump("recurse_plugin", exc, logs_dir=tmpdir)

            assert dump_id is not None
            dump_file = Path(tmpdir) / "plugins" / "recurse_plugin" / "dumps" / f"{dump_id}.json"
            assert dump_file.stat().st_size <= 256 * 1024
            data = get_plugin_dump("recurse_plugin", dump_id, logs_dir=tmpdir)
            assert data is not None
            assert data["error"]["type"] == "RecursionError"
            assert len(data["traceback"]["frames"]) <= 20

    def test_unwritable_logs_dir_fails_safely_without_raising(self):
        """日志目录不可写时安全返回 None，不向上抛异常。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            # 用普通文件冒充 logs 目录，强制触发 OSError
            blocking_file = Path(tmpdir) / "not_a_dir"
            blocking_file.write_text("x", encoding="utf-8")
            try:
                raise RuntimeError("original error")
            except RuntimeError as exc:
                result = capture_plugin_error_dump("weird_plugin", exc, logs_dir=blocking_file)
            assert result is None

    def test_sdk_adapter_handles_unprintable_log_message_and_fields_and_braces(self):
        """适配器安全处理不可打印日志消息、字段与含花括号文本。"""
        from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

        class _BrokenStr:
            """字符串化故意抛错的替身对象。"""

            def __str__(self):
                """故意抛错，验证日志文本降级为 <unprintable ...>。"""
                raise RuntimeError("cannot stringify")

        assert PluginCapabilityGateway._safe_log_text(_BrokenStr()) == "<unprintable _BrokenStr>"
        suffix = PluginCapabilityGateway._safe_log_fields_suffix({"bad": _BrokenStr(), "braces": "{not_a_fmt_key}"})
        assert "<unprintable _BrokenStr>" in suffix
        assert "{not_a_fmt_key}" in suffix

        # 确认超长日志（>20KB）和含 {} 文本在 PluginLogRouter 中不会报错且会被安全截断
        with tempfile.TemporaryDirectory() as tmpdir:
            router = PluginLogRouter(logs_dir=tmpdir)
            sink_id = loguru_logger.add(
                router.write,
                level="DEBUG",
                filter=lambda r: bool(r["extra"].get("plugin_id")),
            )
            try:
                loguru_logger.bind(plugin_id="weird_plugin").info('{"raw": "{brace}"} ' + ("A" * 30_000))
            finally:
                loguru_logger.remove(sink_id)
                router.close_all()

            logs = read_plugin_logs("weird_plugin", logs_dir=tmpdir)
            assert len(logs) == 1
            assert "...(truncated)" in logs[0]["message"]

    def test_stdlib_logging_inside_invocation_routes_to_plugin_log(self):
        """调用上下文内的标准库 logging 日志被路由到对应插件日志。"""
        import logging

        with tempfile.TemporaryDirectory() as tmpdir:
            router = PluginLogRouter(logs_dir=tmpdir)
            sink_id = loguru_logger.add(
                router.write,
                level="DEBUG",
                filter=lambda r: bool(r["extra"].get("plugin_id")),
            )
            try:
                inv = create_invocation_context(
                    caller_plugin_id="system",
                    target_plugin_id="stdlib_plugin",
                    capability="plugin.route",
                    callable_name="custom_view",
                )
                with InvocationContextManager(inv):
                    logging.getLogger("arbitrary_nonstandard_logger").warning("stdlib warning from plugin")
            finally:
                loguru_logger.remove(sink_id)
                router.close_all()

            logs = read_plugin_logs("stdlib_plugin", logs_dir=tmpdir)
            assert len(logs) == 1
            assert "stdlib warning from plugin" in logs[0]["message"]

    def test_event_bus_and_sandbox_disabled_worker_auto_dump(self):
        """事件总线（EventBus）订阅处理器与禁用沙箱的 Worker 处理器抛错时均自动 Dump。"""
        import asyncio
        from types import SimpleNamespace
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.worker_port import PluginWorkerPortAdapter

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("src.apps.plugin.core.crash_dump._default_logs_dir", return_value=Path(tmpdir)):
                # 1. EventBus 订阅处理器抛出未预期异常
                bus = EventBus()
                def _bad_subscriber(_event):
                    """订阅处理器抛 KeyError，验证事件总线异常自动 Dump。"""
                    raise KeyError("missing_event_field")

                bus.subscribe("custom:weird_evt", "evt_plugin", _bad_subscriber)
                try:
                    asyncio.run(bus.publish("custom:weird_evt", {"x": 1}))
                finally:
                    bus.unsubscribe_all("evt_plugin")

                evt_dumps = list_plugin_dumps("evt_plugin", logs_dir=tmpdir)
                assert len(evt_dumps) == 1
                assert evt_dumps[0]["phase"] == "plugin.event"
                assert evt_dumps[0]["error_type"] == "KeyError"

                # 2. sandbox_disabled=True 的 Worker handler 抛错同样自动 Dump
                fake_plugin = SimpleNamespace(
                    plugin_id="worker_plugin",
                    _bound_sdk_context=lambda: None,
                )
                fake_ctx = SimpleNamespace(
                    plugin_id="worker_plugin",
                    sandbox_disabled=True,
                    permissions=["worker.handler"],
                    plugin_dir=tmpdir,
                )
                adapter = PluginWorkerPortAdapter(fake_plugin, fake_ctx)

                def _bad_worker(payload):
                    """禁用沙箱场景下 Worker 处理器抛错，验证同样自动 Dump。"""
                    raise RuntimeError(f"worker crash: {payload}")

                wrapped = adapter._wrap_handler(_bad_worker)
                with pytest.raises(RuntimeError):
                    wrapped({"job": 1})

                worker_dumps = list_plugin_dumps("worker_plugin", logs_dir=tmpdir)
                assert len(worker_dumps) == 1
                assert worker_dumps[0]["phase"] == "plugin.worker"
                assert worker_dumps[0]["error_type"] == "RuntimeError"
