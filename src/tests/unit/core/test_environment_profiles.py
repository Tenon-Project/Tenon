"""环境配置覆盖测试。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import TestCase

import yaml


ROOT = Path(__file__).resolve().parents[4]


class EnvironmentProfileTests(TestCase):
    """部署环境配置与编排文件的契约测试。"""

    def test_entrypoint_only_marks_completed_sync(self):
        """入口脚本只应在同步真正完成时标记 done。"""
        script = (ROOT / "scripts/docker-entrypoint.sh").read_text()
        for status, expected in [(0, "done"), (75, "retry"), (1, "")]:
            result = subprocess.run(
                ["sh", "-c", 'python() { [ "$2" = prepare_panel ] || return 2; return "$STATUS"; }\n' + script,
                 "entrypoint", "sh", "-c",
                 'if [ "$TENON_SYSTEM_SYNC_PID" = "$$" ]; then echo done; else echo retry; fi'],
                env={"STATUS": str(status), "PATH": os.defpath, "TENON_SYSTEM_SYNC_PID": "stale"},
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, int(status == 1))
            self.assertEqual(result.stdout.strip(), expected)

    def _load_compose(self, filename: str) -> dict:
        """读取并解析指定的 Docker Compose 文件。"""
        return yaml.safe_load((ROOT / filename).read_text(encoding="utf-8"))

    def test_asgi_boot_orders_plugins_before_embedded_worker(self) -> None:
        """asgi 模块级引导顺序契约：插件加载必须先于 embedded worker 启动。

        daphne runserver 与生产 daphne 进程都经 asgi 模块引导（这是
        2026-11 runserver 死类删除后 embedded worker 的真实启动路径
        ——原 apps/workers 死类已不存在），顺序一旦重排，worker 会在
        插件运行时未就绪时就尝试挂载。不真正 import asgi（模块级会
        全量初始化），与 entrypoint 契约测试同风格做静态顺序断言。
        """
        asgi_text = (ROOT / "Tenon" / "asgi.py").read_text(encoding="utf-8")
        load_call = asgi_text.find("load_plugins_once()")
        worker_call = asgi_text.find("start_embedded_worker_if_needed()")
        self.assertNotEqual(load_call, -1, "asgi.py 应显式调用 load_plugins_once()")
        self.assertNotEqual(worker_call, -1, "asgi.py 应显式调用 start_embedded_worker_if_needed()")
        self.assertLess(load_call, worker_call)

    def _probe_settings(self, extra_env: dict[str, str]) -> dict:
        """在子进程中加载 settings 并回传关键配置快照。

        Args:
            extra_env: 追加到子进程环境的键值对。

        Returns:
            包含 debug、数据库引擎、缓存位置等字段的字典。
        """
        script = r"""
import json
import os

os.environ["DJANGO_SETTINGS_MODULE"] = "Tenon.settings"
os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")

import django

django.setup()

from django.conf import settings

default_db = settings.DATABASES["default"]
print(json.dumps({
    "debug": settings.DEBUG,
    "engine": default_db["ENGINE"],
    "name": str(default_db.get("NAME")),
    "cache_location": settings.CACHES["default"]["LOCATION"],
    "cache_options": settings.CACHES["default"].get("OPTIONS", {}),
}, ensure_ascii=False))
"""
        env = os.environ.copy()
        env.update(extra_env)
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        return json.loads(result.stdout.strip())

    def test_settings_select_sqlite_profile(self):
        """强制 SQLite 时应选择 SQLite 后端并放宽缓存超时。"""
        payload = self._probe_settings({
            "DEBUG": "True",
            "DATABASE_URL": "",
            "TENON_FORCE_SQLITE": "True",
            "DJANGO_SECRET_KEY": "ci-sqlite-secret-key",
        })

        self.assertTrue(payload["debug"])
        self.assertEqual(payload["engine"], "django.db.backends.sqlite3")
        self.assertGreater(payload["cache_options"]["socket_timeout"], 5)

    def test_settings_select_postgres_profile(self):
        """配置 DATABASE_URL 且非调试模式时应选择 PostgreSQL。"""
        payload = self._probe_settings({
            "DEBUG": "False",
            "DATABASE_URL": "postgres://Tenon:Tenon@localhost:5432/sm_sys_data",
            "DJANGO_SECRET_KEY": "ci-postgres-secret-key",
        })

        self.assertFalse(payload["debug"])
        self.assertEqual(payload["engine"], "django.db.backends.postgresql")

    def test_settings_select_postgres_when_debug_is_true_and_url_is_configured(self):
        """容器显式配置 DATABASE_URL 时不得因 DEBUG 回退到镜像内 SQLite。"""
        payload = self._probe_settings({
            "DEBUG": "True",
            "DATABASE_URL": "postgres://Tenon:Tenon@localhost:5432/sm_sys_data",
            "TENON_FORCE_SQLITE": "False",
            "DJANGO_SECRET_KEY": "ci-debug-postgres-secret-key",
        })

        self.assertTrue(payload["debug"])
        self.assertEqual(payload["engine"], "django.db.backends.postgresql")

    def test_settings_explicit_redis_url_overrides_installed_config(self):
        """容器运行时必须能用 REDIS_URL 覆盖安装时留下的本地地址。"""
        payload = self._probe_settings({
            "DEBUG": "True",
            "REDIS_URL": "redis://redis.example.test:6381/3",
            "DJANGO_SECRET_KEY": "ci-redis-override-secret-key",
        })

        self.assertEqual(payload["cache_location"], "redis://redis.example.test:6381/3")

    def test_default_compose_uses_persisted_postgresql(self):
        """默认 Docker 服务应连接持久库，并运行通用 worker 与 scheduler。"""
        compose = self._load_compose("docker-compose.test.yml")
        services = compose["services"]
        django_app = services["django"]

        self.assertEqual(django_app["image"], "tenon-django:latest")
        self.assertEqual(django_app["environment"]["DEBUG"], "True")
        self.assertEqual(
            django_app["environment"]["DATABASE_URL"],
            "postgres://Tenon:Tenon@postgres:5432/sm_sys_data",
        )
        self.assertNotIn("TENON_FORCE_SQLITE", django_app["environment"])
        self.assertIn(
            "django_app",
            django_app["networks"]["sm_network"]["aliases"],
        )
        self.assertEqual(
            django_app["ports"],
            [
                "${PLUGIN_NODE_TCP_RELAY_PORT_START:-22000}-${PLUGIN_NODE_TCP_RELAY_PORT_END:-22063}:${PLUGIN_NODE_TCP_RELAY_PORT_START:-22000}-${PLUGIN_NODE_TCP_RELAY_PORT_END:-22063}",
                "${SFTPGO_PUBLISH_PORT:-2022}:${SFTPGO_SFTP_PORT:-2022}",
            ],
        )
        self.assertEqual(
            services["test-runner"]["environment"]["TENON_FORCE_SQLITE"],
            "True",
        )
        for service_name, command in {
            "worker": ["python", "manage.py", "run_worker"],
            "scheduler": ["python", "manage.py", "run_scheduler"],
        }.items():
            service = services[service_name]
            self.assertEqual(service["image"], django_app["image"])
            self.assertEqual(service["command"], command)
            self.assertEqual(
                service["environment"]["DATABASE_URL"],
                django_app["environment"]["DATABASE_URL"],
            )
            self.assertEqual(service["environment"]["REDIS_URL"], django_app["environment"]["REDIS_URL"])

    def test_dockerfiles_initialize_database_before_starting_daphne(self):
        """两种镜像均应在 Daphne 前执行预检、迁移和系统状态同步。"""
        entrypoint = (ROOT / "scripts" / "docker-entrypoint.sh").read_text(encoding="utf-8")

        self.assertEqual(entrypoint.count("python manage.py prepare_panel"), 1)
        self.assertNotIn("load_plugins_once()", entrypoint)
        self.assertNotIn("initial_data", entrypoint)
        for filename in ("Dockerfile", "Dockerfile.loongarch"):
            dockerfile = (ROOT / filename).read_text(encoding="utf-8")
            self.assertIn('CMD ["sh", "/app/scripts/docker-entrypoint.sh", "daphne"', dockerfile)
            self.assertIn('"--ping-interval", "20"', dockerfile)
            self.assertIn('"--ping-timeout", "30"', dockerfile)

    def test_dev_compose_profile(self):
        """开发编排应包含完整依赖服务并复用应用镜像与环境。"""
        compose = self._load_compose("docker-compose.dev.yml")
        services = compose["services"]

        self.assertEqual(
            set(services),
            {
                "postgres", "redis", "rustfs", "registry", "tdengine", "guacd",
                "remote_desktop_gateway", "node_gateway", "django_app", "worker", "scheduler",
            },
        )
        self.assertEqual(services["postgres"]["image"], "postgres:13-alpine")
        self.assertEqual(services["redis"]["image"], "redis:latest")
        self.assertEqual(services["remote_desktop_gateway"]["environment"]["DJANGO_VERIFY_URL"], "http://host.docker.internal:8000/api/nodes/remote-desktop/sessions/verify")
        django_app = services["django_app"]
        self.assertEqual(django_app["command"], ["python", "manage.py", "runserver", "0.0.0.0:8000"])
        self.assertIn(".:/app", django_app["volumes"])
        self.assertEqual(django_app["depends_on"]["redis"]["condition"], "service_healthy")
        for service_name, command in {
            "worker": ["python", "manage.py", "run_worker"],
            "scheduler": ["python", "manage.py", "run_scheduler"],
        }.items():
            service = services[service_name]
            self.assertEqual(service["image"], django_app["image"])
            self.assertEqual(service["command"], command)
            self.assertEqual(service["environment"], django_app["environment"])
            self.assertEqual(service["volumes"], django_app["volumes"])
            self.assertEqual(service["depends_on"], {"django_app": {"condition": "service_healthy"}})

    def test_unified_compose_profile(self):
        """统一编排应指向持久化依赖并使用可覆盖的应用镜像。"""
        compose = self._load_compose("docker-compose.yml")
        services = compose["services"]
        django_app = services["django_app"]

        self.assertEqual(django_app["build"]["dockerfile"], "${TENON_APP_DOCKERFILE:-Dockerfile}")
        self.assertEqual(django_app["environment"]["DEBUG"], "False")
        self.assertEqual(django_app["environment"]["DATABASE_URL"], "postgres://Tenon:Tenon@postgres:5432/sm_sys_data")
        self.assertEqual(django_app["environment"]["REDIS_URL"], "redis://redis:6379")
        self.assertEqual(django_app["environment"]["S3_ENDPOINT"], "rustfs:9000")
        self.assertEqual(services["rustfs"]["environment"]["RUSTFS_ADDRESS"], "0.0.0.0:9000")
        self.assertEqual(django_app["environment"]["TDENGINE_URL"], "http://tdengine:6041")
        self.assertEqual(django_app["environment"]["REMOTE_DESKTOP_GATEWAY_VERIFY_SECRET"], "TenonRemoteDesktopGateway")

    def test_loongarch_compose_profile(self):
        """龙芯编排应使用专用 Dockerfile 并指向持久化依赖。"""
        compose = self._load_compose("docker-compose.loongarch.yml")
        services = compose["services"]
        django_app = services["django_app"]

        self.assertEqual(django_app["build"]["dockerfile"], "Dockerfile.loongarch")
        self.assertEqual(django_app["environment"]["DEBUG"], "False")
        self.assertEqual(django_app["environment"]["DATABASE_URL"], "postgres://Tenon:Tenon@postgres:5432/sm_sys_data")
        self.assertEqual(django_app["environment"]["REDIS_URL"], "redis://redis:6379")
        self.assertEqual(django_app["environment"]["S3_ENDPOINT"], "rustfs:9000")
        self.assertEqual(services["rustfs"]["environment"]["RUSTFS_ADDRESS"], "0.0.0.0:9000")
        self.assertEqual(django_app["environment"]["TDENGINE_URL"], "http://tdengine:6041")
        self.assertEqual(django_app["environment"]["REMOTE_DESKTOP_GATEWAY_VERIFY_SECRET"], "TenonRemoteDesktopGateway")
