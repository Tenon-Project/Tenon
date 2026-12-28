"""Worker 系统集成测试"""
from django.test import TestCase


class WorkerSystemTest(TestCase):
    """Worker 系统集成测试"""

    def test_task_queue_import(self):
        """TaskQueue 可以导入"""
        from src.apps.workers.task_queue import TaskQueue
        assert hasattr(TaskQueue, 'enqueue')
        assert hasattr(TaskQueue, 'dequeue')

    def test_handler_registry(self):
        """内置 handler 已注册"""
        from src.apps.workers.task_queue import get_all_handlers
        handlers = get_all_handlers()
        assert 'telemetry:ingest_per_process_gpu' in handlers
        assert 'telemetry:latest_cache' in handlers

    def test_worker_runner_import(self):
        """WorkerRunner 可以导入"""
        from src.apps.workers.runner import WorkerRunner
        assert hasattr(WorkerRunner, 'run')

    def test_task_envelope_contract(self):
        """TaskEnvelope 是 frozen dataclass"""
        from src.apps.workers.contracts import TaskEnvelope
        env = TaskEnvelope(
            task_id="test-123",
            queue="telemetry",
            task_type="test",
            payload={"key": "value"},
            idempotency_key="idem-123",
        )
        assert env.task_id == "test-123"
        assert env.queue == "telemetry"

    def test_task_queue_static_methods(self):
        """TaskQueue 静态方法存在"""
        from src.apps.workers.task_queue import TaskQueue
        assert hasattr(TaskQueue, 'set_result')
        assert hasattr(TaskQueue, 'get_result')
        assert hasattr(TaskQueue, 'queue_length')

    def test_successful_replay_acknowledges_source_dlq_record(self) -> None:
        """重放任务成功后必须自动确认原死信记录。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner

        runner = WorkerRunner("plugin-scheduler", {"tests.ok": lambda payload: {"ok": True}}, poll_timeout=0)
        with patch.object(runner, "_acquire_idempotency_lock", return_value=True), patch.object(
            runner,
            "_release_idempotency_lock",
        ) as release_lock, patch("src.apps.workers.dead_letter.DeadLetterQueue.ack") as ack:
            runner._process({
                "task_id": "task-replayed",
                "queue": "plugin-scheduler",
                "task_type": "tests.ok",
                "payload": {},
                "idempotency_key": "dlq-replay:task-original",
                "source_dlq_task_id": "task-original",
            })

        ack.assert_called_once_with("task-original")
        release_lock.assert_not_called()

    def test_duplicate_stable_task_does_not_overwrite_the_original_result(self) -> None:
        """幂等锁被占用的重复稳定任务不得覆盖原结果。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner

        runner = WorkerRunner("default", {"tests.ok": lambda payload: {"ok": True}}, poll_timeout=0)
        original = {"status": "ok", "result": {"ok": True}}
        with patch.object(runner, "_acquire_idempotency_lock", return_value=False), patch(
            "src.apps.workers.task_queue.TaskQueue.get_result",
            return_value=original,
        ), patch("src.apps.workers.task_queue.TaskQueue.set_result") as set_result:
            runner._process({
                "task_id": "stable-task-id",
                "queue": "default",
                "task_type": "tests.ok",
                "payload": {},
                "idempotency_key": "stable-idempotency",
            })

        set_result.assert_not_called()

    def test_worker_preserves_scoped_result_metadata_across_running_and_success(self) -> None:
        """带 scope 的任务在 running 与 success 两阶段都保留作用域元数据与 TTL。"""
        from unittest.mock import call, patch

        from src.apps.workers.runner import WorkerRunner
        from src.util.cache_keys import CACHE_TTL_WORKER_SCOPED_RESULT

        runner = WorkerRunner("command_dispatch", {"tests.ok": lambda payload: {"ok": True}}, poll_timeout=0)
        queued = {
            "status": "queued",
            "scope": {
                "kind": "cluster_federation",
                "federation_uuid": "fed-1",
                "actor_id": 7,
                "result_ttl_seconds": CACHE_TTL_WORKER_SCOPED_RESULT,
            },
        }
        with patch.object(runner, "_acquire_idempotency_lock", return_value=True), patch(
            "src.apps.workers.task_queue.TaskQueue.get_result",
            return_value=queued,
        ), patch("src.apps.workers.task_queue.TaskQueue.set_result") as set_result:
            runner._process({
                "task_id": "scoped-task",
                "queue": "command_dispatch",
                "task_type": "tests.ok",
                "payload": {},
                "idempotency_key": "scoped-task",
            })

        scope = queued["scope"]
        self.assertEqual(set_result.call_args_list, [
            call(
                "scoped-task",
                {"status": "running", "scope": scope},
                ttl=CACHE_TTL_WORKER_SCOPED_RESULT,
            ),
            call(
                "scoped-task",
                {"status": "ok", "result": {"ok": True}, "scope": scope},
                ttl=CACHE_TTL_WORKER_SCOPED_RESULT,
            ),
        ])

    def test_worker_preserves_scoped_result_ttl_on_error(self) -> None:
        """handler 失败写 error 结果时仍保留 scope 与有界 TTL。"""
        from unittest.mock import call, patch

        from src.apps.workers.runner import WorkerRunner
        from src.util.cache_keys import CACHE_TTL_WORKER_SCOPED_RESULT

        runner = WorkerRunner(
            "command_dispatch",
            {"tests.fail": lambda payload: {"unexpected": True}},
            poll_timeout=0,
        )
        scope = {
            "kind": "cluster_federation",
            "federation_uuid": "fed-error",
            "actor_id": 7,
            "result_ttl_seconds": CACHE_TTL_WORKER_SCOPED_RESULT,
        }
        queued = {"status": "queued", "scope": scope}
        with patch.object(runner, "_acquire_idempotency_lock", return_value=True), patch(
            "src.apps.workers.task_queue.TaskQueue.get_result",
            return_value=queued,
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.set_result"
        ) as set_result, patch(
            "src.apps.workers.retry.with_retry",
            side_effect=RuntimeError("handler failed"),
        ), patch(
            "src.apps.workers.dead_letter.DeadLetterQueue.push"
        ):
            runner._process({
                "task_id": "scoped-error-task",
                "queue": "command_dispatch",
                "task_type": "tests.fail",
                "payload": {},
                "idempotency_key": "scoped-error-task",
            })

        self.assertEqual(set_result.call_args_list, [
            call(
                "scoped-error-task",
                {"status": "running", "scope": scope},
                ttl=CACHE_TTL_WORKER_SCOPED_RESULT,
            ),
            call(
                "scoped-error-task",
                {"status": "error", "error": "handler failed", "scope": scope},
                ttl=CACHE_TTL_WORKER_SCOPED_RESULT,
            ),
        ])

    def test_worker_preserves_scoped_result_ttl_when_runtime_is_deferred(self) -> None:
        """运行时延迟（deferred）结果同样携带 scope 与有界 TTL。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner
        from src.util.cache_keys import CACHE_TTL_WORKER_SCOPED_RESULT

        runner = WorkerRunner("command_dispatch", {}, poll_timeout=0)
        scope = {
            "kind": "cluster_federation",
            "federation_uuid": "fed-deferred",
            "actor_id": 7,
            "result_ttl_seconds": CACHE_TTL_WORKER_SCOPED_RESULT,
        }
        with patch.object(
            runner,
            "_plugin_task_unavailable_reason",
            return_value="plugin_runtime_unavailable:example-extension",
        ), patch.object(
            runner,
            "_recover_plugin_runtime",
            return_value=False,
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.get_result",
            return_value={"status": "queued", "scope": scope},
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.enqueue"
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.set_result"
        ) as set_result:
            runner._process({
                "task_id": "scoped-deferred-task",
                "queue": "command_dispatch",
                "task_type": "example_extension.tick",
                "payload": {},
            })

        set_result.assert_called_once_with(
            "scoped-deferred-task",
            {
                "status": "deferred",
                "reason": "plugin_runtime_unavailable:example-extension",
                "task_type": "example_extension.tick",
                "runtime_wait_attempts": 1,
                "retry_in_seconds": 1,
                "scope": scope,
            },
            ttl=CACHE_TTL_WORKER_SCOPED_RESULT,
        )

    def test_worker_preserves_scoped_result_ttl_when_task_is_discarded(self) -> None:
        """任务被丢弃（discarded）时结果仍保留 scope 与有界 TTL。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner
        from src.util.cache_keys import CACHE_TTL_WORKER_SCOPED_RESULT

        runner = WorkerRunner("command_dispatch", {}, poll_timeout=0)
        scope = {
            "kind": "cluster_federation",
            "federation_uuid": "fed-discarded",
            "actor_id": 7,
            "result_ttl_seconds": CACHE_TTL_WORKER_SCOPED_RESULT,
        }
        with patch.object(
            runner,
            "_plugin_task_unavailable_reason",
            return_value="plugin_disabled:example-extension",
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.get_result",
            return_value={"status": "queued", "scope": scope},
        ), patch(
            "src.apps.workers.task_queue.TaskQueue.set_result"
        ) as set_result:
            runner._process({
                "task_id": "scoped-discarded-task",
                "queue": "command_dispatch",
                "task_type": "example_extension.tick",
                "payload": {},
            })

        set_result.assert_called_once_with(
            "scoped-discarded-task",
            {
                "status": "discarded",
                "reason": "plugin_disabled:example-extension",
                "task_type": "example_extension.tick",
                "scope": scope,
            },
            ttl=CACHE_TTL_WORKER_SCOPED_RESULT,
        )

    def test_scoped_result_ttl_is_bounded_and_does_not_change_plain_results(self) -> None:
        """scoped_result_ttl 只接受有界合法值，普通结果不受影响。"""
        from src.apps.workers.task_queue import TaskQueue
        from src.util.cache_keys import CACHE_TTL_WORKER_SCOPED_RESULT

        self.assertIsNone(TaskQueue.scoped_result_ttl({"status": "ok"}))
        self.assertIsNone(TaskQueue.scoped_result_ttl({
            "scope": {"result_ttl_seconds": True},
        }))
        self.assertIsNone(TaskQueue.scoped_result_ttl({
            "scope": {"result_ttl_seconds": CACHE_TTL_WORKER_SCOPED_RESULT + 1},
        }))
        self.assertEqual(
            TaskQueue.scoped_result_ttl({
                "scope": {"result_ttl_seconds": CACHE_TTL_WORKER_SCOPED_RESULT},
            }),
            CACHE_TTL_WORKER_SCOPED_RESULT,
        )

    def test_enabled_plugin_task_recovers_runtime_before_dispatch(self) -> None:
        """启用插件在运行时重载窗口缺少 handler 时必须先自动恢复。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner

        handler = lambda payload: {"value": payload["value"]}
        runner = WorkerRunner("plugin-scheduler", {}, poll_timeout=0)
        with patch.object(
            runner,
            "_resolve_handler",
            side_effect=[None, handler],
        ), patch.object(
            runner,
            "_plugin_task_unavailable_reason",
            return_value="plugin_runtime_unavailable:example-extension",
        ), patch.object(
            runner,
            "_recover_plugin_runtime",
            return_value=True,
        ) as recover, patch.object(
            runner,
            "_acquire_idempotency_lock",
            return_value=True,
        ), patch("src.apps.workers.task_queue.TaskQueue.set_result") as set_result:
            runner._process({
                "task_id": "task-runtime-recovery",
                "queue": "plugin-scheduler",
                "task_type": "example_extension.tick",
                "payload": {"value": 9},
                "idempotency_key": "runtime-recovery",
            })

        recover.assert_called_once_with("example_extension.tick")
        set_result.assert_called_once_with(
            "task-runtime-recovery",
            {"status": "ok", "result": {"value": 9}},
        )

    def test_unavailable_enabled_plugin_task_is_deferred_before_dlq(self) -> None:
        """启动窗口内缺少 handler 时先有界延迟，不能一次失败就进 DLQ。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner

        runner = WorkerRunner("plugin-scheduler", {}, poll_timeout=0)
        with patch.object(
            runner,
            "_plugin_task_unavailable_reason",
            return_value="plugin_runtime_unavailable:example-extension",
        ), patch.object(
            runner,
            "_recover_plugin_runtime",
            return_value=False,
        ), patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue, patch(
            "src.apps.workers.task_queue.TaskQueue.set_result"
        ) as set_result, patch(
            "src.apps.workers.dead_letter.DeadLetterQueue.push"
        ) as push:
            runner._process({
                "task_id": "task-runtime-unavailable",
                "queue": "plugin-scheduler",
                "task_type": "example_extension.tick",
                "payload": {"value": 3},
            })

        enqueue.assert_called_once_with(
            "plugin-scheduler",
            "example_extension.tick",
            {"value": 3},
            task_id="task-runtime-unavailable",
            idempotency_key="task-runtime-unavailable",
            source_dlq_task_id=None,
            delay_seconds=1,
            runtime_wait_attempts=1,
        )
        set_result.assert_called_once_with(
            "task-runtime-unavailable",
            {
                "status": "deferred",
                "reason": "plugin_runtime_unavailable:example-extension",
                "task_type": "example_extension.tick",
                "runtime_wait_attempts": 1,
                "retry_in_seconds": 1,
            },
        )
        push.assert_not_called()

    def test_unavailable_enabled_plugin_task_moves_to_dlq_after_bounded_wait(self) -> None:
        """有界等待耗尽后任务转入死信队列并记录 error 结果。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner
        from src.apps.workers.task_queue import MAX_RUNTIME_WAIT_ATTEMPTS

        runner = WorkerRunner("plugin-scheduler", {}, poll_timeout=0)
        with patch.object(
            runner,
            "_plugin_task_unavailable_reason",
            return_value="plugin_runtime_unavailable:example-extension",
        ), patch.object(
            runner,
            "_recover_plugin_runtime",
            return_value=False,
        ), patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue, patch(
            "src.apps.workers.task_queue.TaskQueue.set_result"
        ) as set_result, patch(
            "src.apps.workers.dead_letter.DeadLetterQueue.push"
        ) as push:
            runner._process({
                "task_id": "task-runtime-exhausted",
                "queue": "plugin-scheduler",
                "task_type": "example_extension.tick",
                "payload": {"value": 3},
                "runtime_wait_attempts": MAX_RUNTIME_WAIT_ATTEMPTS,
            })

        enqueue.assert_not_called()
        set_result.assert_called_once_with(
            "task-runtime-exhausted",
            {
                "status": "error",
                "reason": "plugin_runtime_unavailable:example-extension",
                "task_type": "example_extension.tick",
                "runtime_wait_attempts": MAX_RUNTIME_WAIT_ATTEMPTS,
            },
        )
        self.assertEqual(push.call_args.kwargs["attempts"], MAX_RUNTIME_WAIT_ATTEMPTS)

    def test_task_queue_long_poll_timeout_is_not_logged_as_error(self) -> None:
        """Redis 长轮询超时应按空队列处理，不能污染 worker 错误日志。"""
        from unittest.mock import MagicMock, patch

        from redis.exceptions import TimeoutError as RedisTimeoutError

        from src.apps.workers.task_queue import TaskQueue

        client = MagicMock()
        client.brpop.side_effect = RedisTimeoutError("Timeout reading from socket")
        with patch("src.apps.workers.task_queue._redis", return_value=client), \
                patch("src.util.logger.Log.error") as error_log, \
                patch("src.util.logger.Log.warning") as warning_log:
            result = TaskQueue.dequeue("default", timeout=5)

        self.assertIsNone(result)
        error_log.assert_not_called()
        warning_log.assert_not_called()

    def test_handler_registry_function(self):
        """get_handler 和 task_handler 可用"""
        from src.apps.workers.task_queue import get_handler, task_handler
        assert callable(get_handler)
        assert callable(task_handler)

    def test_get_handler_returns_callable(self):
        """已注册的 handler 是 callable"""
        from src.apps.workers.task_queue import get_handler
        handler = get_handler("telemetry:latest_cache")
        assert handler is not None
        assert callable(handler)

    def test_get_handler_returns_none_for_unknown(self):
        """未注册的 handler 返回 None"""
        from src.apps.workers.task_queue import get_handler
        handler = get_handler("nonexistent:task_type")
        assert handler is None

    def test_worker_runner_has_stop(self):
        """WorkerRunner 有 stop 方法"""
        from src.apps.workers.runner import WorkerRunner
        assert hasattr(WorkerRunner, 'stop')

    def test_worker_runner_discards_disabled_plugin_task_without_warning(self) -> None:
        """已禁用插件遗留任务必须被终结，不能持续输出未知处理器告警。"""
        from unittest.mock import patch

        from src.apps.workers.runner import WorkerRunner

        runner = WorkerRunner("plugin-scheduler", {}, poll_timeout=0)
        with patch.object(
            WorkerRunner,
            "_plugin_task_unavailable_reason",
            return_value="plugin_disabled:example-extension",
        ), patch("src.apps.workers.task_queue.TaskQueue.set_result") as set_result, patch(
            "src.apps.workers.runner.Log.info"
        ) as info_log, patch("src.apps.workers.runner.Log.warning") as warning_log:
            runner._process({
                "task_id": "task-disabled-plugin",
                "task_type": "example_extension.tick",
                "payload": {},
            })

        set_result.assert_called_once_with(
            "task-disabled-plugin",
            {
                "status": "discarded",
                "reason": "plugin_disabled:example-extension",
                "task_type": "example_extension.tick",
            },
        )
        info_log.assert_called_once()
        warning_log.assert_not_called()

    def test_plugin_task_owner_resolves_disabled_plugin_from_database(self) -> None:
        """插件任务前缀必须由已登记插件动态识别，不能硬编码业务插件名。"""
        from src.apps.plugin.models import Plugin
        from src.apps.workers.runner import WorkerRunner

        Plugin.objects.create(
            name="example-extension",
            version="1.0.0",
            directory_name="example-extension",
            status="disabled",
        )

        reason = WorkerRunner._plugin_task_unavailable_reason("example_extension.tick")

        self.assertEqual(reason, "plugin_disabled:example-extension")

    def test_plugin_task_owner_resolves_unloaded_enabled_plugin(self) -> None:
        """依赖未满足而未加载的启用插件任务必须被安全终结。"""
        from src.apps.plugin.models import Plugin
        from src.apps.workers.runner import WorkerRunner

        Plugin.objects.create(
            name="example-unloaded-extension",
            version="1.0.0",
            directory_name="example-unloaded-extension",
            status="enabled",
        )

        reason = WorkerRunner._plugin_task_unavailable_reason(
            "example_unloaded_extension.tick"
        )

        self.assertEqual(reason, "plugin_runtime_unavailable:example-unloaded-extension")

    def test_task_envelope_frozen(self):
        """TaskEnvelope 不可修改"""
        import pytest
        from src.apps.workers.contracts import TaskEnvelope
        env = TaskEnvelope(
            task_id="test-123",
            queue="telemetry",
            task_type="test",
            payload={},
            idempotency_key="idem-123",
        )
        with pytest.raises(AttributeError):
            env.task_id = "changed"
