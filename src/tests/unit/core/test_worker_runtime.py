"""worker 运行时测试：handler 注册归属、队列故障退避与调度器启动顺序。"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import json
import os
import sys
from types import ModuleType
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

import pytest


class WorkerRuntimeTests(TestCase):
    """worker 运行时各组件的边界与故障行为测试。"""

    def test_unregister_handlers_by_owner_only_removes_matching_plugin(self) -> None:
        """按 owner 卸载 handler 只影响该插件自己的注册项。"""
        from src.apps.workers.task_queue import (
            get_handler,
            register_handler,
            unregister_handler,
            unregister_handlers_by_owner,
        )

        owned_task = "sample_plugin.owned"
        other_task = "other_plugin.owned"
        register_handler(owned_task, lambda payload: payload, owner="sample-plugin")
        register_handler(other_task, lambda payload: payload, owner="other-plugin")
        self.addCleanup(lambda: unregister_handler(owned_task))
        self.addCleanup(lambda: unregister_handler(other_task))

        self.assertEqual(
            unregister_handlers_by_owner("sample-plugin"),
            (owned_task,),
        )
        self.assertIsNone(get_handler(owned_task))
        self.assertIsNotNone(get_handler(other_task))

    def test_plugin_worker_port_registers_first_handler_without_dynamic_owner_attribute(self) -> None:
        """插件首次注册 Worker handler 不应读取或写入函数动态所有权属性。"""
        from src.apps.plugin.core.worker_port import PluginWorkerPortAdapter
        from src.apps.workers.task_queue import get_handler, unregister_handler

        task_type = "sample_plugin.first_registration"
        plugin = SimpleNamespace(
            plugin_id="sample-plugin",
            _bound_sdk_context=lambda: object(),
        )
        context = SimpleNamespace(
            plugin_id="sample-plugin",
            permissions=("worker.handler",),
            plugin_dir="",
            sandbox_disabled=True,
            has_permission=lambda permission: permission == "worker.handler",
        )
        adapter = PluginWorkerPortAdapter(plugin, context)
        def handler(payload):
            """测试用的占位 handler，原样回传入参。"""
            return payload

        self.addCleanup(lambda: unregister_handler(task_type))

        self.assertIs(adapter.register_handler(task_type, handler), handler)
        self.assertIsNotNone(get_handler(task_type))
        self.assertEqual(adapter.list_handlers(), [task_type])

    def test_plugin_worker_port_replaces_stale_handler_owned_by_same_plugin(self) -> None:
        """同插件上次加载失败留下 handler 时，热恢复必须可重新登记。"""
        from src.apps.plugin.core.worker_port import PluginWorkerPortAdapter
        from src.apps.workers.task_queue import (
            get_handler,
            get_handler_owner,
            register_handler,
            unregister_handler,
        )

        task_type = "sample_plugin.stale_runtime"
        plugin = SimpleNamespace(
            plugin_id="sample-plugin",
            _bound_sdk_context=lambda: object(),
        )
        context = SimpleNamespace(
            plugin_id="sample-plugin",
            permissions=("worker.handler",),
            plugin_dir="",
            sandbox_disabled=True,
            has_permission=lambda permission: permission == "worker.handler",
        )
        stale_handler = lambda payload: {"stale": payload}
        register_handler(task_type, stale_handler, owner="sample-plugin")
        self.addCleanup(lambda: unregister_handler(task_type))
        adapter = PluginWorkerPortAdapter(plugin, context)

        def recovered_handler(payload):
            """热恢复后重新登记的新 handler，用于验证已替换旧实现。"""
            return {"recovered": payload}

        self.assertIs(adapter.register_handler(task_type, recovered_handler), recovered_handler)
        registered = get_handler(task_type)
        self.assertIsNotNone(registered)
        self.assertEqual(registered({"ok": True}), {"recovered": {"ok": True}})
        self.assertEqual(get_handler_owner(task_type), "sample-plugin")

    def test_task_queue_surfaces_redis_unavailability_to_runner(self) -> None:
        """Redis 连接故障必须交给 Runner 退避，不能伪装成空队列。"""
        from unittest.mock import MagicMock

        from redis.exceptions import ConnectionError as RedisConnectionError

        from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable

        client = MagicMock()
        client.brpop.side_effect = RedisConnectionError("connection refused")
        with patch("src.apps.workers.task_queue._redis", return_value=client):
            with self.assertRaises(WorkerQueueUnavailable):
                TaskQueue.dequeue("default", timeout=5)

    def test_task_queue_enqueue_surfaces_redis_unavailability(self) -> None:
        """入队故障必须显式失败，不能返回未持久化的 task id。"""
        from redis.exceptions import ConnectionError as RedisConnectionError

        from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable

        with patch(
            "src.apps.workers.task_queue._redis",
            side_effect=RedisConnectionError("connection refused"),
        ):
            with self.assertRaises(WorkerQueueUnavailable):
                TaskQueue.enqueue("default", "tests.enqueue", {"value": 1})

    def test_task_result_serializes_datetime_as_json_value(self) -> None:
        """成功任务的 ORM 时间字段不能让结果缓存反向把任务送进 DLQ。"""
        from src.apps.workers.task_queue import TaskQueue

        completed_at = datetime(2026, 7, 14, 9, 3, 46, tzinfo=timezone.utc)
        with patch("src.apps.workers.task_queue.cache") as cache:
            TaskQueue.set_result(
                "task-with-datetime",
                {"status": "ok", "result": {"updated_at": completed_at}},
            )

        encoded = cache.set.call_args.args[1]
        self.assertEqual(
            json.loads(encoded),
            {
                "status": "ok",
                "result": {"updated_at": "2026-07-14T09:03:46Z"},
            },
        )

    def test_resolve_worker_mode_defaults_to_embedded_for_debug_sqlite(self) -> None:
        """DEBUG + SQLite 未显式配置时默认使用 embedded worker。"""
        from src.apps.workers import runtime

        settings = SimpleNamespace(
            DEBUG=True,
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3"}},
        )
        with patch.dict(os.environ, {}, clear=True), patch("src.apps.workers.runtime.settings", new=settings):
            self.assertEqual(runtime.resolve_worker_mode(), "embedded")

    def test_resolve_worker_mode_respects_explicit_standalone(self) -> None:
        """显式 standalone 配置应覆盖本地开发默认值。"""
        from src.apps.workers import runtime

        settings = SimpleNamespace(
            DEBUG=True,
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3"}},
        )
        with patch.dict(os.environ, {"TENON_WORKER_MODE": "standalone"}, clear=True), patch("src.apps.workers.runtime.settings", new=settings):
            self.assertEqual(runtime.resolve_worker_mode(), "standalone")

    def test_only_package_preheat_and_download_have_additional_bounded_lanes(self):
        from src.apps.workers.runtime import worker_queue_lanes

        queues = ("default", "package_proxy", "package_download", "telemetry")
        with patch.dict(os.environ, {}, clear=True):
            lanes = worker_queue_lanes(queues)
            self.assertEqual(lanes, (("default", 1), ("package_proxy", 1), ("package_download", 1),
                                     ("telemetry", 1), ("package_proxy", 2), ("package_download", 2)))
            self.assertEqual(worker_queue_lanes(queues, max_concurrent=4), lanes[:4])
            self.assertEqual(worker_queue_lanes(("default", "default")), (("default", 1), ("default", 2)))
        with patch.dict(os.environ, {"TENON_PACKAGE_PROXY_WORKERS": "1", "TENON_PACKAGE_DOWNLOAD_WORKERS": "100"}, clear=True):
            lanes = worker_queue_lanes(queues)
            self.assertEqual(sum(queue == "package_proxy" for queue, _ in lanes), 1)
            self.assertEqual(sum(queue == "package_download" for queue, _ in lanes), 4)

    def test_resolve_embedded_worker_queues_include_node_install(self):
        """嵌入式 worker 的默认队列应包含 node-install。"""
        from src.apps.workers import runtime

        self.assertIn("node-install", runtime.DEFAULT_EMBEDDED_QUEUES)
        with patch.dict(os.environ, {}, clear=True):
            self.assertIn("node-install", runtime.resolve_embedded_worker_queues())

    def test_embedded_worker_starts_builtin_scheduler(self) -> None:
        """embedded worker 除插件调度器外还必须启动主系统内置调度器。"""
        from src.apps.workers import runtime

        embedded_worker = SimpleNamespace(max_concurrent=1)
        with patch.dict(
            os.environ,
            {
                "TENON_WORKER_MODE": "embedded",
                "TENON_EMBEDDED_WORKER_QUEUES": "default",
            },
            clear=True,
        ), patch("src.apps.workers.embedded.EmbeddedWorker", return_value=embedded_worker), \
                patch.object(embedded_worker, "start", create=True) as start_worker, \
                patch("src.apps.workers.runtime.start_embedded_builtin_scheduler_if_needed", return_value=object()) as start_scheduler:
            result = runtime.start_embedded_worker_if_needed()

        self.assertIs(result, embedded_worker)
        start_worker.assert_called_once_with()
        start_scheduler.assert_called_once_with()

    def test_embedded_worker_starts_limited_queue_threads(self):
        """嵌入式 worker 按去重后的队列启动线程，重复 start 不叠加，stop 回收线程。"""
        from src.apps.workers.embedded import EmbeddedWorker

        started_threads = []
        stopped_runners = []

        class FakeThread:
            """记录线程启动与 join 的桩，不创建真实线程。"""

            def __init__(self, *, target, name, daemon):
                """保存目标函数、线程名与 daemon 标记。"""
                self.target = target
                self.name = name
                self.daemon = daemon
                self.joined = False

            def start(self):
                """记录线程被启动。"""
                started_threads.append(self)

            def join(self, timeout=None):
                """标记线程已被等待结束。"""
                self.joined = True

        class FakeRunner:
            """替代真实 WorkerRunner，只记录队列与停止动作。"""

            def __init__(self, queue, handlers, *, poll_timeout):
                """保存所属队列、handler 集合与轮询超时。"""
                self.queue = queue
                self.handlers = handlers
                self.poll_timeout = poll_timeout

            def run(self):
                """测试中不执行真实阻塞消费循环。"""
                return None

            def stop(self):
                """记录该队列的 runner 被停止。"""
                stopped_runners.append(self.queue)

        with patch("src.apps.workers.embedded.get_all_handlers", return_value={"tests.noop": object()}), \
                patch("src.apps.workers.embedded.WorkerRunner", FakeRunner), \
                patch("src.apps.workers.embedded.start_gateway_stream_consumers", return_value=([], [])) as mock_start_gw, \
                patch("src.apps.workers.embedded.stop_gateway_stream_consumers") as mock_stop_gw, \
                patch("src.apps.workers.embedded.threading.Thread", FakeThread):
            worker = EmbeddedWorker(["default", "telemetry", "default"], max_concurrent=1, poll_timeout=2)
            worker.start()
            worker.start()

            mock_start_gw.assert_called_once()
            self.assertTrue(worker.started)
            self.assertEqual([thread.name for thread in started_threads], ["embedded-worker-default"])
            self.assertEqual(len(worker.threads), 1)

            worker.stop(join=True, timeout=0)

        mock_stop_gw.assert_called_once()
        self.assertFalse(worker.started)
        self.assertEqual(stopped_runners, ["default"])
        self.assertTrue(started_threads[0].joined)

    def test_worker_runner_skips_signal_handlers_outside_main_thread(self):
        """非主线程运行的 runner 不得注册信号处理器。"""
        from src.apps.workers.runner import WorkerRunner

        main_thread = object()
        worker_thread = object()
        runner = WorkerRunner("default", {}, poll_timeout=0)

        def dequeue_once(queue, *, timeout, on_idle=None):
            """首次出队即请求停止，让 run 循环只走一轮。"""
            runner.stop()
            return None

        with patch("src.apps.workers.runner.threading.main_thread", return_value=main_thread), \
                patch("src.apps.workers.runner.threading.current_thread", return_value=worker_thread), \
                patch("src.apps.workers.runner.signal.signal") as signal_handler, \
                patch("src.apps.workers.task_queue.TaskQueue.claim", side_effect=dequeue_once):
            runner.run()

        signal_handler.assert_not_called()

    def test_worker_runner_backs_off_while_queue_is_unavailable(self) -> None:
        """队列故障应指数退避，并在一次成功轮询后重置退避。"""
        from src.apps.workers.runner import WorkerRunner
        from src.apps.workers.task_queue import WorkerQueueUnavailable

        runner = WorkerRunner("default", {}, poll_timeout=0)
        outcomes = [
            WorkerQueueUnavailable("worker queue default unavailable"),
            WorkerQueueUnavailable("worker queue default unavailable"),
            None,
            WorkerQueueUnavailable("worker queue default unavailable"),
            None,
        ]

        def dequeue_until_stopped(queue, *, timeout, on_idle=None):
            """按预置序列依次抛出队列故障或返回空结果，耗尽后停止 runner。"""
            outcome = outcomes.pop(0)
            if not outcomes:
                runner.stop()
            if isinstance(outcome, Exception):
                raise outcome
            if on_idle is not None and outcome is None:
                on_idle()
            return outcome

        with patch(
            "src.apps.workers.task_queue.TaskQueue.claim",
            side_effect=dequeue_until_stopped,
        ), patch(
            "src.apps.performance.db_connections.release_idle_connection"
        ) as release_idle, patch("src.apps.workers.runner.time.sleep") as sleep, patch(
            "src.apps.workers.runner.Log.warning"
        ) as warning_log, patch("src.apps.workers.runner.Log.error") as error_log:
            runner.run()

        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2, 1])
        self.assertEqual(warning_log.call_count, 3)
        error_log.assert_not_called()
        self.assertEqual(release_idle.call_count, 5)

    def test_run_worker_loads_plugins_before_collecting_handlers(self) -> None:
        """run_worker 应先加载已启用插件，再读取 worker handler 注册表。"""
        from src.apps.workers.management.commands.run_worker import Command

        events: list[str] = []

        def fake_load_plugins_once() -> None:
            """记录插件加载发生的顺序。"""
            events.append("load")

        def fake_get_all_handlers() -> dict[str, Callable[[dict], dict]]:
            """断言读取 handler 前插件已经完成加载。"""
            self.assertEqual(events, ["load"])
            events.append("handlers")
            return {"tests.noop": lambda payload: {"payload": payload}}

        class FakeRunner:
            """避免测试启动真实 worker 循环。"""

            def __init__(
                self,
                queue: str,
                handlers: dict[str, Callable[[dict], dict]],
                *,
                poll_timeout: int,
            ) -> None:
                """保存队列、handler 集合与轮询超时，不启动真实循环。"""
                self.queue = queue
                self.handlers = handlers
                self.poll_timeout = poll_timeout

            def run(self) -> None:
                """测试中不执行真实阻塞循环。"""
                return None

            def stop(self) -> None:
                """测试中无需关闭真实资源。"""
                return None

        class FakeThread:
            """避免测试创建真实线程。"""

            def __init__(self, *, target: Callable[[], None], name: str, daemon: bool) -> None:
                """保存目标函数、线程名与 daemon 标记，不创建真实线程。"""
                self.target = target
                self.name = name
                self.daemon = daemon

            def start(self) -> None:
                """记录线程会被启动，但不调用目标函数。"""
                events.append(f"thread:{self.name}")

            def join(self) -> None:
                """测试中不阻塞等待。"""
                return None

        command = Command()
        with patch("src.apps.workers.management.commands.run_worker._load_enabled_plugins", side_effect=fake_load_plugins_once, create=True), \
                patch("src.apps.workers.management.commands.run_worker.get_all_handlers", side_effect=fake_get_all_handlers), \
                patch("src.apps.workers.management.commands.run_worker.WorkerRunner", FakeRunner), \
                patch("src.apps.workers.management.commands.run_worker.threading.Thread", FakeThread), \
                patch("src.apps.workers.management.commands.run_worker.ensure_preflight_passed"), \
                patch("src.apps.workers.management.commands.run_worker.signal.signal"):
            command.handle(queue="default", poll_timeout=1)

        self.assertEqual(events[:2], ["load", "handlers"])

    def test_run_worker_does_not_start_plugin_scheduler_producer(self) -> None:
        """独立 worker 只消费队列，插件调度生产者仅由 run_scheduler 持有。"""
        from src.apps.workers.management.commands.run_worker import Command

        scheduler_starts: list[str] = []

        class FakeSchedulerPortAdapter:
            """插件调度器端口桩，用于探测 start 是否被调用。"""

            @classmethod
            def default(cls) -> "FakeSchedulerPortAdapter":
                """返回一个新建的桩实例。"""
                return cls()

            def start(self) -> bool:
                """记录一次启动调用并返回成功。"""
                scheduler_starts.append("start")
                return True

        fake_port_module = ModuleType("src.apps.plugin.core.port_adapters")
        fake_port_module.SchedulerPortAdapter = FakeSchedulerPortAdapter

        class FakeRunner:
            """替代真实 WorkerRunner，避免启动消费循环。"""

            def __init__(self, queue: str, handlers: dict, *, poll_timeout: int) -> None:
                """只保存队列名，忽略 handler 与轮询超时。"""
                self.queue = queue

            def run(self) -> None:
                """测试中不执行真实阻塞循环。"""
                return None

            def stop(self) -> None:
                """测试中无需关闭真实资源。"""
                return None

        class FakeThread:
            """替代真实线程，避免测试创建操作系统线程。"""

            def __init__(self, *, target: Callable[[], None], name: str, daemon: bool) -> None:
                """只保存线程名。"""
                self.name = name

            def start(self) -> None:
                """测试中不真正启动线程。"""
                return None

            def join(self) -> None:
                """测试中不阻塞等待。"""
                return None

        with patch.dict(sys.modules, {"src.apps.plugin.core.port_adapters": fake_port_module}), \
                patch("src.apps.workers.management.commands.run_worker.initialize_runtime_state_once"), \
                patch("src.apps.workers.management.commands.run_worker._load_enabled_plugins"), \
                patch("src.apps.workers.management.commands.run_worker.get_all_handlers", return_value={"tests.noop": object()}), \
                patch("src.apps.workers.management.commands.run_worker.WorkerRunner", FakeRunner), \
                patch("src.apps.workers.management.commands.run_worker.threading.Thread", FakeThread), \
                patch("src.apps.workers.management.commands.run_worker.ensure_preflight_passed"), \
                patch("src.apps.workers.management.commands.run_worker.signal.signal"):
            Command().handle(queue="plugin-scheduler", poll_timeout=1)

        self.assertEqual(scheduler_starts, [])

    def test_worker_runner_resolves_handler_registered_after_start(self) -> None:
        """WorkerRunner 应能看到启动后由插件注册的新 handler。"""
        from src.apps.workers.runner import WorkerRunner
        from src.apps.workers.task_queue import register_handler, unregister_handler

        task_type = "tests.dynamic_worker_handler"
        calls: list[dict] = []

        def dynamic_handler(payload: dict) -> dict:
            """记录动态 handler 已被调用。"""
            calls.append(payload)
            return {"ok": True}

        runner = WorkerRunner("plugin-scheduler", {}, poll_timeout=0)
        register_handler(task_type, dynamic_handler)
        self.addCleanup(lambda: unregister_handler(task_type))

        with patch.object(WorkerRunner, "_acquire_idempotency_lock", return_value=True), \
                patch.object(WorkerRunner, "_release_idempotency_lock"), \
                patch("src.apps.workers.task_queue.TaskQueue.set_result") as set_result:
            runner._process({
                "task_id": "task-dynamic",
                "queue": "plugin-scheduler",
                "task_type": task_type,
                "payload": {"value": 1},
                "idempotency_key": "idem-dynamic",
                "schema_version": 1,
            })

        self.assertEqual(calls, [{"value": 1}])
        set_result.assert_called_once_with(
            "task-dynamic",
            {"status": "ok", "result": {"ok": True}},
        )

    @pytest.mark.django_db(transaction=True)
    def test_worker_records_terminal_failure_only_after_retry_exhaustion(self) -> None:
        """重试耗尽后才记录终态失败，并把失败详情交给终态回调。"""
        from src.apps.plugin.models import Plugin
        from src.apps.workers.retry import RetryExhausted
        from src.apps.workers.runner import WorkerRunner
        from src.apps.workers.task_queue import (
            register_handler,
            register_terminal_failure_handler,
            unregister_handler,
        )
        from src.plugin_sdk.workers import WorkerTerminalFailure

        task_type = "tests.terminal_failure"
        Plugin.objects.create(name="tests", version="1", directory_name="tests", status="enabled")
        failures = []
        register_handler(task_type, lambda _payload: None, owner="tests")
        register_terminal_failure_handler(
            task_type,
            lambda payload, failure: failures.append((payload, failure)),
            owner="tests",
        )
        self.addCleanup(lambda: unregister_handler(task_type))
        runner = WorkerRunner("default", {}, poll_timeout=0)

        with patch.object(runner, "_acquire_idempotency_lock", return_value=True), patch.object(
            runner,
            "_release_idempotency_lock",
        ), patch(
            "src.apps.workers.retry.with_retry",
            side_effect=RetryExhausted(RuntimeError("sensitive upstream detail"), 3),
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.get_result",
            return_value=None,
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.set_result"
        ) as set_result, patch(
            "src.apps.workers.dead_letter.DeadLetterQueue.push"
        ):
            runner._process({
                "task_id": "terminal-failure-task",
                "queue": "default",
                "task_type": task_type,
                "payload": {"operation_id": "operation-1"},
                "idempotency_key": "terminal-failure-task",
            })

        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0][0], {"operation_id": "operation-1"})
        self.assertEqual(
            failures[0][1],
            WorkerTerminalFailure(
                task_id="terminal-failure-task",
                task_type=task_type,
                attempts=3,
                error_message="sensitive upstream detail",
            ),
        )
        self.assertTrue(set_result.call_args.args[1]["terminal_failure_recorded"])

    @pytest.mark.django_db
    def test_run_scheduler_loads_plugins_before_plugin_scheduler_start(self) -> None:
        """run_scheduler 应先加载插件，再启动插件 SchedulerPortAdapter。"""
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
        import django
        from django.apps import apps as django_apps

        if not django_apps.ready:
            django.setup()

        from src.apps.scheduler.management.commands.run_scheduler import Command

        events: list[str] = []

        def fake_load_enabled_plugins() -> None:
            """记录插件加载顺序。"""
            events.append("load")

        class FakeSchedulerPortAdapter:
            """避免启动真实插件调度器。"""

            instance = None

            @classmethod
            def default(cls) -> "FakeSchedulerPortAdapter":
                """断言插件加载发生在 adapter 启动前。"""
                if cls.instance is None:
                    self.assertEqual(events, ["load"])
                    events.append("adapter")
                    cls.instance = cls()
                else:
                    self.assertEqual(
                        events,
                        ["load", "adapter", "adapter-start", "run"],
                    )
                return cls.instance

            def start(self) -> bool:
                """记录插件调度器会被启动。"""
                events.append("adapter-start")
                return True

            def stop(self) -> None:
                """记录插件调度器被停止。"""
                events.append("adapter-stop")

        fake_port_module = ModuleType("src.apps.plugin.core.port_adapters")
        fake_port_module.SchedulerPortAdapter = FakeSchedulerPortAdapter

        class FakeNodeManagerTasks:
            """提供 run_scheduler 需要注册的节点任务方法。"""

            def handle_alarm_trends(self) -> None:
                """测试中不执行真实节点告警趋势处理。"""
                return None

            def sweep_stale_online_nodes(self) -> int:
                """测试中不执行真实节点在线状态清理。"""
                return 0

            def expire_system_operations(self) -> int:
                """测试中不执行真实系统操作超时收敛。"""
                return 0

            def expire_system_management_operations(self) -> int:
                """测试中不执行真实系统管理操作超时收敛。"""
                return 0

            def expire_system_user_operations(self) -> int:
                """测试中不执行真实用户操作超时收敛。"""
                return 0

            def recover_pending_system_operations(self) -> int:
                """测试中不执行真实待处理系统操作恢复。"""
                return 0

            def retry_system_operation_reservation_releases(self) -> int:
                """测试中不执行真实系统操作预约释放重试。"""
                return 0

            def expire_agent_upgrades(self) -> int:
                """测试中不执行真实 Agent 升级超时收敛。"""
                return 0

            def expire_diagnostic_artifacts(self) -> int:
                """测试中不执行真实诊断产物过期清理。"""
                return 0

            def expire_stalled_network_diagnostics(self) -> int:
                """测试中不执行真实网络诊断停滞收敛。"""
                return 0

            def expire_system_log_exports(self) -> int:
                """测试中不执行真实日志导出过期清理。"""
                return 0

            def expire_system_log_follows(self) -> int:
                """测试中不执行真实日志跟随会话过期清理。"""
                return 0

            def expire_maintenance_windows(self) -> int:
                """测试中不执行真实维护窗口过期收敛。"""
                return 0

            def advance_maintenance_drains(self) -> int:
                """测试中不推进真实维护排空进度。"""
                return 0

            def expire_maintenance_previews(self) -> int:
                """测试中不执行真实维护预览过期清理。"""
                return 0

            def cleanup_stale_import_uploads(self) -> int:
                """测试中不执行真实导入上传残留清理。"""
                return 0

            def expire_storage_operations(self) -> int:
                """测试中不执行真实磁盘管理操作超时收敛。"""
                return 0

            def expire_storage_health_samples(self) -> int:
                """测试中不执行真实磁盘健康采样裁剪。"""
                return 0

            def expire_storage_data_root_changes(self) -> int:
                """测试中不执行真实数据根目录变更收敛。"""
                return 0

        class FakeSchedulerRunner:
            """避免启动真实 scheduler 循环。"""

            def add_interval_job(
                self,
                func: Callable[[], object],
                job_id: str,
                seconds: int,
                *,
                owner: str,
            ) -> None:
                """记录 interval job 注册被跳过真实执行。"""
                return None

            def add_cron_job(
                self,
                func: Callable[[], object],
                job_id: str,
                *,
                hour: int | str,
                minute: int | str,
                owner: str,
            ) -> None:
                """记录 cron job 注册被跳过真实执行。"""
                return None

            def run_forever(self) -> None:
                """记录主调度循环会启动，但不阻塞。"""
                events.append("run")

        with patch.dict(sys.modules, {"src.apps.plugin.core.port_adapters": fake_port_module}), \
                patch("src.apps.scheduler.management.commands.run_scheduler._load_enabled_plugins", side_effect=fake_load_enabled_plugins, create=True), \
                patch("src.apps.scheduler.registration.NodeManagerTasks", FakeNodeManagerTasks), \
                patch("src.apps.scheduler.management.commands.run_scheduler.SchedulerRunner", FakeSchedulerRunner):
            Command().handle(once=False)

        self.assertEqual(events, ["load", "adapter", "adapter-start", "run", "adapter-stop"])

    def test_run_scheduler_reports_plugin_scheduler_lock_contention(self) -> None:
        """插件调度锁被占用时不得误报 SchedulerPortAdapter 已启动。"""
        from src.apps.scheduler.management.commands.run_scheduler import (
            _start_plugin_scheduler_adapter,
        )

        class FakeSchedulerPortAdapter:
            """插件调度器端口桩，start 恒返回 False 模拟锁被占用。"""

            @classmethod
            def default(cls) -> "FakeSchedulerPortAdapter":
                """返回一个新建的桩实例。"""
                return cls()

            def start(self) -> bool:
                """返回启动失败，触发锁竞争告警路径。"""
                return False

        fake_port_module = ModuleType("src.apps.plugin.core.port_adapters")
        fake_port_module.SchedulerPortAdapter = FakeSchedulerPortAdapter
        messages: list[str] = []
        command = SimpleNamespace(
            stdout=SimpleNamespace(write=messages.append),
            style=SimpleNamespace(SUCCESS=lambda value: value, WARNING=lambda value: value),
        )

        with patch.dict(sys.modules, {"src.apps.plugin.core.port_adapters": fake_port_module}):
            started = _start_plugin_scheduler_adapter(command)

        self.assertFalse(started)
        self.assertEqual(messages, ["SchedulerPortAdapter 未启动：另一实例持有单实例锁"])

    @pytest.mark.django_db
    def test_run_scheduler_retries_plugin_scheduler_after_lock_contention(self) -> None:
        """短暂锁竞争结束后，主调度循环必须重新启动插件调度生产器。"""
        from src.apps.scheduler.management.commands.run_scheduler import Command

        starts: list[int] = []
        removed: list[str] = []
        testcase = self

        class FakeSchedulerPortAdapter:
            """插件调度器端口桩，第二次 start 才成功以模拟锁竞争解除。"""

            @classmethod
            def default(cls) -> "FakeSchedulerPortAdapter":
                """返回一个新建的桩实例。"""
                return cls()

            def start(self) -> bool:
                """记录启动尝试；仅第二次返回成功。"""
                starts.append(len(starts) + 1)
                return len(starts) >= 2

            def stop(self) -> None:
                """测试中无需真正停止调度器。"""
                return None

        fake_port_module = ModuleType("src.apps.plugin.core.port_adapters")
        fake_port_module.SchedulerPortAdapter = FakeSchedulerPortAdapter

        class FakeSchedulerRunner:
            """替代真实调度循环，只维护 interval job 表并手动触发重试。"""

            def __init__(self):
                """初始化空的 interval job 映射。"""
                self.interval_jobs: dict[str, Callable[[], object]] = {}

            def add_interval_job(self, func, job_id, seconds, *, owner="scheduler"):
                """断言重试任务的周期与 owner 后登记到 job 表。"""
                testcase.assertEqual(seconds, 5)
                testcase.assertEqual(owner, "plugin-runtime")
                self.interval_jobs[job_id] = func

            def remove_job(self, job_id):
                """移除指定 job 并记录其 ID。"""
                removed.append(job_id)
                self.interval_jobs.pop(job_id, None)
                return True

            def run_forever(self):
                """不进入真实循环，直接执行一次重试任务。"""
                retry = self.interval_jobs["plugin_runtime.scheduler_port_retry"]
                retry()

        with patch.dict(sys.modules, {"src.apps.plugin.core.port_adapters": fake_port_module}), \
                patch("src.apps.scheduler.management.commands.run_scheduler.initialize_runtime_state_once"), \
                patch("src.apps.scheduler.management.commands.run_scheduler._load_enabled_plugins"), \
                patch("src.apps.scheduler.management.commands.run_scheduler.register_builtin_scheduler_jobs"), \
                patch("src.apps.scheduler.management.commands.run_scheduler.SchedulerRunner", FakeSchedulerRunner):
            Command().handle(once=False)

        self.assertEqual(starts, [1, 2])
        self.assertEqual(removed, ["plugin_runtime.scheduler_port_retry"])
