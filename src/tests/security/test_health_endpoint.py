"""健康检查端点 /healthz 的就绪判定与脱敏测试。"""

import asyncio
import os
import threading
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings


class HealthEndpointTests(SimpleTestCase):
    """健康端点的公开访问、必需/可选依赖语义与超时约束。"""

    @patch("Tenon.health._check_tdengine", return_value=(True, "ok"))
    @patch("Tenon.health._check_cache", return_value=(True, "ok"))
    @patch("Tenon.health._check_database", return_value=(True, "ok"))
    def test_healthz_is_public_and_reports_healthy_dependencies(
        self,
        _database_check,
        _cache_check,
        _tdengine_check,
    ):
        """依赖全部健康时端点公开返回 200。"""
        response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")

    @override_settings(HEALTH_REQUIRED_CHECKS=("database", "cache", "tdengine"))
    @patch("Tenon.health._check_tdengine", return_value=(False, "unreachable"))
    @patch("Tenon.health._check_cache", return_value=(True, "ok"))
    @patch("Tenon.health._check_database", return_value=(True, "ok"))
    def test_healthz_fails_when_tdengine_is_required_and_unavailable(
        self,
        _database_check,
        _cache_check,
        _tdengine_check,
    ):
        """必需依赖不可用时返回 503 降级。"""
        response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 503)
        payload = response.json()
        self.assertEqual(payload["status"], "degraded")
        self.assertTrue(payload["checks"]["tdengine"]["required"])

    @override_settings(HEALTH_REQUIRED_CHECKS=("database", "cache", "tdengine"))
    @patch("Tenon.health._check_tdengine", return_value=(True, "degraded_fallback_active"))
    @patch("Tenon.health._check_cache", return_value=(True, "ok"))
    @patch("Tenon.health._check_database", return_value=(True, "ok"))
    def test_healthz_degraded_tdengine_does_not_block_readiness(
        self,
        _database_check,
        _cache_check,
        _tdengine_check,
    ):
        """TDengine 降级（主库兜底）不视为不健康，即使被声明为 required。"""
        response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["checks"]["tdengine"]["ok"])

    @override_settings(HEALTH_REQUIRED_CHECKS=("database", "cache"))
    @patch("Tenon.health._check_tdengine", return_value=(False, "unreachable"))
    @patch("Tenon.health._check_cache", return_value=(True, "ok"))
    @patch("Tenon.health._check_database", return_value=(True, "ok"))
    def test_healthz_reports_optional_dependency_failure_without_blocking_readiness(
        self,
        _database_check,
        _cache_check,
        _tdengine_check,
    ):
        """可选依赖失败只报告不阻断就绪。"""
        response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["status"], "ok")
        self.assertFalse(payload["checks"]["tdengine"]["ok"])
        self.assertFalse(payload["checks"]["tdengine"]["required"])
        self.assertTrue(payload["checks"]["cache"]["required"])

    @override_settings(HEALTH_REQUIRED_CHECKS=("database", "cache"))
    @patch("Tenon.health._check_tdengine", return_value=(True, "ok"))
    @patch("Tenon.health._check_cache", return_value=(False, "redis down"))
    @patch("Tenon.health._check_database", return_value=(True, "ok"))
    def test_healthz_cache_failure_always_blocks_readiness(
        self,
        _database_check,
        _cache_check,
        _tdengine_check,
    ):
        """缓存失败始终阻断就绪（即使未声明为必需）。"""
        response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["status"], "degraded")

    @override_settings(HEALTH_REQUIRED_CHECKS=("database",))
    @patch("Tenon.health._check_tdengine", return_value=(True, "ok"))
    @patch("Tenon.health._check_cache", return_value=(False, "redis down"))
    @patch("Tenon.health._check_database", return_value=(True, "ok"))
    def test_healthz_database_and_cache_are_never_downgraded_by_configuration(
        self,
        _database_check,
        _cache_check,
        _tdengine_check,
    ):
        """数据库与缓存的必需性不受配置降级影响。"""
        response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 503)
        payload = response.json()
        self.assertTrue(payload["checks"]["cache"]["required"])
        self.assertTrue(payload["checks"]["database"]["required"])

    def test_healthz_does_not_leak_dependency_exception_text(self):
        """公开端点不得回显内网地址、账号名或认证失败原因。

        必须让真实的检查函数抛出含敏感信息的异常，而不是 mock 掉检查结果——
        后者在实现改回 `str(exc)` 时仍然通过。
        """

        leaked = (
            'connection to server at "postgres" (172.18.0.2), port 5432 failed: '
            'FATAL: password authentication failed for user "Tenon"'
        )

        class _FailingCursor:
            """模拟数据库游标在取连接时抛错。"""

            def __enter__(self):
                """进入上下文时抛出含敏感信息的异常。"""
                raise RuntimeError(leaked)

            def __exit__(self, *_exc_info):
                """退出上下文（不吞异常）。"""
                return False

        # 只替换 health 模块看到的连接与缓存入口，不触碰 django.db.connection
        # 本身：SimpleTestCase 会在 teardown 还原连接方法，直接 patch 连接对象
        # 会让框架的还原逻辑拿到被替换后的普通函数并报错。
        with patch("Tenon.health.connection") as fake_connection, patch(
            "Tenon.health.cache"
        ) as fake_cache, patch(
            "Tenon.health._check_tdengine",
            return_value=(False, "tdengine_unavailable"),
        ):
            fake_connection.cursor.side_effect = RuntimeError(leaked)
            fake_cache.set.side_effect = RuntimeError(leaked)
            response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 503)
        body = response.content.decode()
        for forbidden in ("password authentication failed", "172.18.0.2", "Tenon", "Traceback"):
            self.assertNotIn(forbidden, body)
        payload = response.json()
        self.assertEqual(payload["checks"]["database"]["message"], "database_unavailable")
        self.assertEqual(payload["checks"]["cache"]["message"], "cache_unavailable")

    @override_settings(HEALTH_REQUIRED_CHECKS=("database", "cache"))
    @patch("Tenon.health._check_cache", return_value=(True, "ok"))
    @patch("Tenon.health._check_database", return_value=(True, "ok"))
    def test_healthz_optional_check_is_time_bounded(
        self,
        _database_check,
        _cache_check,
    ):
        """可选检查必须有短超时，否则外部实例无响应时会拖垮容器探针。

        直接替换 `_check_tdengine` 为按预算返回的结果，避免真正阻塞；
        断言的是响应仍为 200（可选依赖不影响就绪）且预算值是短超时。
        """

        from Tenon import health

        self.assertLessEqual(health.OPTIONAL_CHECK_TIMEOUT_SECONDS, 2.0)

        with patch("Tenon.health._check_tdengine", return_value=(False, "tdengine_timeout")):
            response = self.client.get("/healthz")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["checks"]["tdengine"]["message"], "tdengine_timeout")

    def test_tdengine_probe_actually_enforces_the_timeout(self) -> None:
        """必须验证 wait_for 真的在跑，而不是只断言常量值。

        用一个永不返回的探测函数驱动真实 `_check_tdengine`，确认它会在预算内
        返回 `tdengine_timeout`。若实现去掉 `asyncio.wait_for`，探测会无限阻塞；
        在后台线程里跑并设置外层等待上限，让这种情况表现为失败而不是挂住 CI。
        """

        import time

        from Tenon import health

        async def never_returns() -> bool:
            """永不返回的探测函数，用于驱动真实超时逻辑。"""
            await asyncio.sleep(3600)
            return True

        outcome: dict[str, object] = {}

        def run_probe() -> None:
            """在后台线程执行探测并记录结果或异常。"""
            try:
                outcome["result"] = health._check_tdengine()
            except BaseException as exc:  # noqa: BLE001 - 线程内需吞掉所有异常
                outcome["error"] = exc

        with override_settings(TDENGINE={"URL": "http://tdengine.example.test:6041", "USER": "root", "PASSWORD": "x", "DATABASE": "sm", "KEEP_DAYS": 180}), \
             patch.object(health, "OPTIONAL_CHECK_TIMEOUT_SECONDS", 0.3), patch(
            "src.apps.tdengine.client.tdengine_client.health_check",
            side_effect=never_returns,
        ):
            started = time.monotonic()
            worker = threading.Thread(target=run_probe, daemon=True)
            worker.start()
            worker.join(timeout=10)
            elapsed = time.monotonic() - started

        self.assertFalse(worker.is_alive(), "探测未在预算内返回，说明超时没有生效")
        self.assertIn("result", outcome, f"探测抛出异常: {outcome.get('error')}")
        ok, message = outcome["result"]
        self.assertFalse(ok)
        self.assertEqual(message, "tdengine_timeout")
        self.assertLess(elapsed, 5.0)

    def test_unknown_health_check_names_are_rejected_at_startup(self) -> None:
        """拼错的依赖名会让必需检查静默变成可选，必须在配置阶段拒绝。"""

        import subprocess
        import sys

        environment = {
            "DJANGO_SETTINGS_MODULE": "Tenon.settings",
            "DEBUG": "True",
            "SKIP_READY_DB_ACCESS": "1",
            # 子进程的 sys.path 不含仓库根，必须显式提供才能导入 Tenon。
            "PYTHONPATH": str(Path(__file__).resolve().parents[3]),
            # 大小写错误是最容易发生的笔误，必须同样被拒绝。
            "TENON_HEALTH_REQUIRED_CHECKS": "database,cache,TDENGINE",
        }
        completed = subprocess.run(
            [sys.executable, "-c", "import django; django.setup()"],
            cwd=str(Path(__file__).resolve().parents[3]),
            env={**os.environ, **environment},
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("未知依赖", completed.stderr + completed.stdout)
