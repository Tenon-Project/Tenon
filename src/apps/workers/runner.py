"""Worker runner — 消费任务队列并分发到 handler。"""
from __future__ import annotations

import signal
import threading
import time
from typing import Callable

from src.util.logger import Log


class WorkerRunner:
    """单队列 worker 运行器"""

    def __init__(self, queue: str, handler_registry: dict[str, Callable], *, poll_timeout: int = 5):
        self.queue = queue
        self.handlers = handler_registry
        self.poll_timeout = poll_timeout
        self._running = True
        # 每个 handler 类型各有一个断路器，某类依赖不可用时不影响其他任务
        from src.apps.workers.degradation import DegradationManager
        self._degradation = DegradationManager()

    def stop(self) -> None:
        """请求 worker 主循环停止。"""
        self._running = False

    def run(self) -> None:
        """主循环：阻塞等待任务，分发到 handler"""
        from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable

        Log.info(f"Worker started on queue: {self.queue}")
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, lambda *_: self.stop())
            signal.signal(signal.SIGINT, lambda *_: self.stop())

        queue_retry_delay = 1
        while self._running:
            try:
                delivery = TaskQueue.claim(self.queue, timeout=self.poll_timeout)
                queue_retry_delay = 1
                if delivery is None:
                    continue
                self._process_delivery(delivery)
            except WorkerQueueUnavailable as exc:
                Log.warning(
                    f"Worker queue unavailable on {self.queue}; "
                    f"retrying in {queue_retry_delay}s: {exc}"
                )
                time.sleep(queue_retry_delay)
                queue_retry_delay = min(queue_retry_delay * 2, 30)
            except Exception as e:
                Log.error(f"Worker loop error: {e}")
                time.sleep(1)

        Log.info(f"Worker stopped on queue: {self.queue}")

    def _process_delivery(self, delivery) -> None:
        from src.apps.workers.task_queue import CLAIM_LEASE_SECONDS, TaskQueue

        done = threading.Event()

        def renew_claim():
            while not done.wait(CLAIM_LEASE_SECONDS / 3):
                try:
                    if not TaskQueue.renew(delivery):
                        return
                except Exception as exc:
                    Log.warning(f"Worker: cannot renew claim on {delivery.queue}: {type(exc).__name__}")

        heartbeat = threading.Thread(target=renew_claim, name="worker-claim", daemon=True)
        heartbeat.start()
        try:
            self._process(delivery.task)
            TaskQueue.acknowledge(delivery)
        finally:
            done.set()

    def _process(self, task: dict) -> None:
        """处理单个任务并写入执行结果。"""
        from src.apps.workers.task_queue import TaskQueue
        from src.apps.workers.contracts import TaskEnvelope
        from src.apps.workers.retry import with_retry, RetryExhausted
        from src.apps.workers.dead_letter import DeadLetterQueue

        task_type = task.get("task_type", "")
        task_id = task.get("task_id", "unknown")
        payload = task.get("payload", {})
        source_dlq_task_id = str(task.get("source_dlq_task_id") or "").strip()
        handler = self._resolve_handler(task_type)

        def scoped_result(result: dict) -> dict:
            """保留提交端写入的最小资源作用域，不复制原始任务 payload。"""
            existing = TaskQueue.get_result(task_id)
            scope = existing.get("scope") if isinstance(existing, dict) else None
            if not isinstance(scope, dict):
                return result
            return {**result, "scope": dict(scope)}

        def persist_result(result: dict) -> None:
            """写入结果，并仅为声明了有界作用域 TTL 的任务延长保留期。"""
            result_with_scope = scoped_result(result)
            scoped_ttl = TaskQueue.scoped_result_ttl(result_with_scope)
            if scoped_ttl is None:
                TaskQueue.set_result(task_id, result_with_scope)
                return
            TaskQueue.set_result(task_id, result_with_scope, ttl=scoped_ttl)

        if handler is None:
            unavailable_reason = self._plugin_task_unavailable_reason(task_type)
            if (
                unavailable_reason is not None
                and unavailable_reason.startswith("plugin_runtime_unavailable:")
                and self._recover_plugin_runtime(task_type)
            ):
                handler = self._resolve_handler(task_type)
                unavailable_reason = None if handler is not None else unavailable_reason
            if handler is None and unavailable_reason is not None and unavailable_reason.startswith("plugin_runtime_unavailable:"):
                from src.apps.workers.task_queue import MAX_RUNTIME_WAIT_ATTEMPTS

                raw_wait_attempts = task.get("runtime_wait_attempts", 0)
                wait_attempts = (
                    raw_wait_attempts
                    if type(raw_wait_attempts) is int and raw_wait_attempts >= 0
                    else MAX_RUNTIME_WAIT_ATTEMPTS
                )
                if wait_attempts < MAX_RUNTIME_WAIT_ATTEMPTS:
                    next_attempt = wait_attempts + 1
                    retry_delay = min(2 ** wait_attempts, 30)
                    try:
                        TaskQueue.enqueue(
                            str(task.get("queue") or self.queue),
                            task_type,
                            payload if isinstance(payload, dict) else {},
                            task_id=task_id,
                            idempotency_key=str(
                                task.get("idempotency_key") or task_id
                            ),
                            source_dlq_task_id=source_dlq_task_id or None,
                            delay_seconds=retry_delay,
                            runtime_wait_attempts=next_attempt,
                            **self._coalesce_retry_kwargs(task),
                        )
                    except Exception as exc:
                        Log.warning(
                            f"Worker: task {task_id} ({task_type}) runtime defer "
                            f"failed: {type(exc).__name__}"
                        )
                    else:
                        persist_result({
                            "status": "deferred",
                            "reason": unavailable_reason,
                            "task_type": task_type,
                            "runtime_wait_attempts": next_attempt,
                            "retry_in_seconds": retry_delay,
                        })
                        Log.info(
                            f"Worker: task {task_id} ({task_type}) deferred for "
                            f"plugin runtime attempt={next_attempt} delay={retry_delay}s"
                        )
                        return
                persist_result({
                    "status": "error",
                    "reason": unavailable_reason,
                    "task_type": task_type,
                    "runtime_wait_attempts": wait_attempts,
                })
                DeadLetterQueue.push(
                    task_id=task_id,
                    queue=self.queue,
                    task_type=task_type,
                    payload=payload if isinstance(payload, dict) else {},
                    error=unavailable_reason,
                    attempts=max(1, wait_attempts),
                )
                Log.info(
                    f"Worker: task {task_id} ({task_type}) moved to DLQ: {unavailable_reason}"
                )
                return
            if handler is None and unavailable_reason is not None:
                persist_result({
                    "status": "discarded",
                    "reason": unavailable_reason,
                    "task_type": task_type,
                })
                Log.info(
                    f"Worker: task {task_id} ({task_type}) discarded: {unavailable_reason}"
                )
                return
            if handler is None:
                persist_result({
                    "status": "error",
                    "reason": "no_handler",
                    "task_type": task_type,
                })
                Log.warning(f"Worker: no handler for task_type={task_type} (task_id={task_id})")
                return

        # 走到这里的任务都会实际执行（禁用插件/延后/DLQ/无 handler 已提前终结），
        # 在此打接收日志：被提前终结的任务不产生每轮轮询的接收日志噪音。
        Log.info(f"Worker: received task {task_id} ({task_type}) on queue {self.queue}")

        # handler 一律接收 TaskEnvelope，避免各处再从裸 dict 里各自取键
        envelope = TaskEnvelope(
            task_id=task_id,
            queue=task.get("queue", self.queue),
            task_type=task_type,
            payload=payload,
            idempotency_key=task.get("idempotency_key", task_id),
            schema_version=task.get("schema_version", 1),
        )

        # 幂等键已被占用说明同一任务处理过，本轮直接跳过
        idempotency_key = envelope.idempotency_key
        if idempotency_key and not self._acquire_idempotency_lock(idempotency_key, task_id):
            Log.info(f"Worker: task {task_id} ({task_type}) skipped — idempotency key {idempotency_key} already processed")
            # 稳定 task_id 的重复投递不得覆盖首次执行的终态结果。首次仍在
            # 运行且尚无结果时可写入短暂 skipped，原执行完成后会覆盖它。
            if TaskQueue.get_result(task_id) is None:
                TaskQueue.set_result(task_id, {"status": "skipped", "reason": "idempotent_duplicate"})
            self._ack_source_dlq(source_dlq_task_id)
            return

        # 熔断拒绝是对依赖的瞬时保护而非 handler 失败：不进 with_retry 原地重试、
        # 不增加断路器失败计数，按断路器剩余恢复时长直接延后重派。
        from src.apps.workers.degradation import get_circuit_breaker

        breaker = get_circuit_breaker(f"handler:{task_type}")
        if not breaker.is_available():
            from src.apps.workers.errors import RetryableTaskError

            if self._defer_retryable_error(
                task,
                task_id=task_id,
                task_type=task_type,
                payload=payload,
                idempotency_key=idempotency_key,
                source_dlq_task_id=source_dlq_task_id,
                error=RetryableTaskError(
                    f"circuit breaker open for handler:{task_type}",
                    retry_after=breaker.retry_after_seconds(),
                ),
                persist_result=persist_result,
            ):
                return

        def _invoke():
            # 依赖处于熔断状态时直接失败，不再向下打请求；按剩余恢复时长延后重派
            breaker_name = f"handler:{task_type}"
            if not self._degradation.check_dependency(breaker_name):
                from src.apps.workers.errors import RetryableTaskError

                raise RetryableTaskError(
                    f"circuit breaker open for {breaker_name}",
                    retry_after=breaker.retry_after_seconds(),
                )
            result = handler(envelope.payload)
            self._degradation.check_dependency(breaker_name)  # 触发状态检查
            from src.apps.workers.degradation import get_circuit_breaker
            get_circuit_breaker(breaker_name).record_success()
            return result

        def _is_retryable(error: Exception) -> bool:
            from src.plugin_sdk.errors import PluginError
            from src.apps.plugin.core.sandbox import PluginExecutionError
            from src.apps.workers.errors import RetryableTaskError

            if isinstance(error, RetryableTaskError):
                return True
            if isinstance(error, PluginError):
                return error.retryable
            if isinstance(error, PluginExecutionError):
                return error.retryable
            return True

        def _retry_delay_for_error(error: Exception) -> float | None:
            from src.plugin_sdk.errors import PluginError
            from src.apps.plugin.core.sandbox import PluginExecutionError
            from src.apps.workers.errors import RetryableTaskError

            if isinstance(error, RetryableTaskError):
                retry_after = error.retry_after
            elif isinstance(error, PluginError):
                retry_after = error.retry_after
            elif isinstance(error, PluginExecutionError):
                retry_after = error.retry_after
            else:
                return None
            return float(retry_after) if retry_after is not None else None

        def record_terminal_failure(attempts: int, error: Exception) -> bool:
            failure_handler = self._resolve_terminal_failure_handler(task_type)
            if failure_handler is None:
                return False
            from src.plugin_sdk.workers import WorkerTerminalFailure

            error_message = str(error).strip()
            if len(error_message) > 500:
                error_message = error_message[:497] + "..."
            if any(
                ord(character) < 32 or ord(character) == 127
                for character in error_message
            ):
                error_message = "Worker handler failure contained control characters"
            failure = WorkerTerminalFailure(
                task_id=str(task_id),
                task_type=str(task_type),
                attempts=attempts,
                error_message=error_message,
            )
            try:
                failure_handler(envelope.payload, failure)
            except Exception as failure_error:
                Log.error(
                    f"Worker: terminal failure handler for {task_type} failed: "
                    f"{type(failure_error).__name__}"
                )
                return False
            return True

        try:
            existing_result = TaskQueue.get_result(task_id)
            if isinstance(existing_result, dict) and isinstance(existing_result.get("scope"), dict):
                persist_result({"status": "running"})
            result = with_retry(
                _invoke,
                is_retryable=_is_retryable,
                retry_delay_for_error=_retry_delay_for_error,
            )
            if isinstance(result, dict):
                persist_result({"status": "ok", "result": result})
            self._ack_source_dlq(source_dlq_task_id)
            Log.info(f"Worker: task {task_id} ({task_type}) completed")
        except RetryExhausted as exc:
            Log.error(f"Worker: task {task_id} ({task_type}) failed after retries: {exc}")
            if self._defer_retryable_error(
                task,
                task_id=task_id,
                task_type=task_type,
                payload=payload,
                idempotency_key=idempotency_key,
                source_dlq_task_id=source_dlq_task_id,
                error=exc.last_error,
                persist_result=persist_result,
            ):
                return
            terminal_failure_recorded = record_terminal_failure(exc.attempts, exc.last_error)
            error_result = {
                "status": "error",
                "error": str(exc),
            }
            if terminal_failure_recorded:
                error_result["terminal_failure_recorded"] = True
            persist_result(error_result)
            self._release_idempotency_lock(idempotency_key, task_id)
            # 失败记入断路器，连续失败后由断路器拦住后续同类任务
            from src.apps.workers.degradation import get_circuit_breaker
            get_circuit_breaker(f"handler:{task_type}").record_failure()
            DeadLetterQueue.push(
                task_id=task_id,
                queue=self.queue,
                task_type=task_type,
                payload=payload,
                error=str(exc),
                attempts=exc.attempts,
            )
        except Exception as e:
            Log.error(f"Worker: task {task_id} ({task_type}) failed: {e}")
            terminal_failure_recorded = record_terminal_failure(1, e)
            error_result = {
                "status": "error",
                "error": str(e),
            }
            if terminal_failure_recorded:
                error_result["terminal_failure_recorded"] = True
            persist_result(error_result)
            self._release_idempotency_lock(idempotency_key, task_id)
            # 失败记入断路器，连续失败后由断路器拦住后续同类任务
            from src.apps.workers.degradation import get_circuit_breaker
            get_circuit_breaker(f"handler:{task_type}").record_failure()
            DeadLetterQueue.push(
                task_id=task_id,
                queue=self.queue,
                task_type=task_type,
                payload=payload,
                error=str(e),
                attempts=1,
            )

    @staticmethod
    def _coalesce_retry_kwargs(task: dict) -> dict:
        if task.get("coalesce_key") and task.get("coalesce_token"):
            return {"coalesce_key": task["coalesce_key"], "coalesce_from_token": task["coalesce_token"]}
        return {}

    @staticmethod
    def _defer_retryable_error(
        task: dict,
        *,
        task_id: str,
        task_type: str,
        payload: object,
        idempotency_key: str,
        source_dlq_task_id: str,
        error: Exception,
        persist_result: Callable[[dict], None],
    ) -> bool:
        """将可重试的任务错误重新入队。"""
        from src.apps.workers.task_queue import MAX_RETRYABLE_ERROR_ATTEMPTS, TaskQueue
        from src.apps.plugin.core.sandbox import PluginExecutionError
        from src.plugin_sdk.errors import PluginError
        from src.apps.workers.errors import RetryableTaskError

        if isinstance(error, RetryableTaskError):
            retryable = True
            retry_after = error.retry_after
        elif isinstance(error, PluginError):
            retryable = error.retryable
            retry_after = error.retry_after
        elif isinstance(error, PluginExecutionError):
            retryable = error.retryable
            retry_after = error.retry_after
        else:
            return False
        if not retryable:
            return False
        raw_attempts = task.get("retryable_error_attempts", 0)
        attempts = (
            raw_attempts
            if type(raw_attempts) is int and raw_attempts >= 0
            else MAX_RETRYABLE_ERROR_ATTEMPTS
        )
        if attempts >= MAX_RETRYABLE_ERROR_ATTEMPTS:
            return False
        next_attempt = attempts + 1
        delay_seconds = 5 if retry_after is None else max(0, min(int(retry_after), 300))
        try:
            TaskQueue.enqueue(
                str(task.get("queue") or "default"),
                task_type,
                payload if isinstance(payload, dict) else {},
                task_id=task_id,
                idempotency_key=idempotency_key,
                source_dlq_task_id=source_dlq_task_id or None,
                delay_seconds=delay_seconds,
                retryable_error_attempts=next_attempt,
                **WorkerRunner._coalesce_retry_kwargs(task),
            )
        except Exception as enqueue_error:
            Log.warning(
                f"Worker: task {task_id} ({task_type}) retry defer failed: "
                f"{type(enqueue_error).__name__}"
            )
            return False
        persist_result({
            "status": "deferred",
            "reason": str(error),
            "task_type": task_type,
            "retry_in_seconds": delay_seconds,
            "retryable_error_attempts": next_attempt,
        })
        WorkerRunner._release_idempotency_lock(idempotency_key, task_id)
        Log.info(
            f"Worker: task {task_id} ({task_type}) deferred after retryable "
            f"error attempt={next_attempt} delay={delay_seconds}s"
        )
        return True

    @staticmethod
    def _plugin_task_unavailable_reason(task_type: str) -> str | None:
        """识别已禁用或未加载插件的遗留任务，避免其重复制造未知处理器告警。"""
        task_prefix = str(task_type or '').split('.', 1)[0].strip()
        if not task_prefix:
            return None
        try:
            from src.apps.plugin.models import Plugin
            from src.apps.plugin.core.manager import plugin_manager

            plugin_rows = Plugin.objects.only('name', 'status').all()
            for plugin_row in plugin_rows:
                plugin_id = str(plugin_row.name or '').strip()
                if plugin_id.replace('-', '_') != task_prefix:
                    continue
                if plugin_row.status != 'enabled':
                    return f'plugin_disabled:{plugin_id}'
                if plugin_manager.registry.get_plugin(plugin_id) is None:
                    return f'plugin_runtime_unavailable:{plugin_id}'
                return None
        except Exception:
            return None
        return None

    @staticmethod
    def _resolve_terminal_failure_handler(task_type: str) -> Callable | None:
        try:
            from src.apps.workers.task_queue import get_terminal_failure_handler

            return get_terminal_failure_handler(task_type)
        except Exception as exc:
            Log.warning(
                f"Worker: terminal failure registry lookup failed for {task_type}: "
                f"{type(exc).__name__}"
            )
            return None

    @staticmethod
    def _recover_plugin_runtime(task_type: str) -> bool:
        """在启用插件的 handler 暂时缺失时，对账并恢复当前 Worker 进程运行时。"""
        unavailable_reason = WorkerRunner._plugin_task_unavailable_reason(task_type)
        if unavailable_reason is None or not unavailable_reason.startswith("plugin_runtime_unavailable:"):
            return False
        plugin_id = unavailable_reason.split(":", 1)[1]
        try:
            from src.apps.plugin.core.manager import plugin_manager

            plugin_manager.reconcile_runtime_state()
            return plugin_manager.registry.get_plugin(plugin_id) is not None
        except Exception as exc:
            Log.info(f"Worker: plugin runtime recovery deferred for {plugin_id}: {exc}")
            return False

    @staticmethod
    def _acquire_idempotency_lock(idempotency_key: str, task_id: str) -> bool:
        """原子获取幂等锁，返回 True 表示首次处理，False 表示重复。"""
        try:
            from django.core.cache import cache
            from src.apps.workers.keys import worker_idempotency_key

            lock_key = worker_idempotency_key(idempotency_key)
            from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY

            acquired = cache.add(
                lock_key,
                task_id,
                timeout=CACHE_TTL_WORKER_IDEMPOTENCY,
            )
            return bool(acquired)
        except Exception as e:
            Log.warning(f"Worker: idempotency lock acquire failed for {idempotency_key}: {e}")
            return True

    @staticmethod
    def _release_idempotency_lock(idempotency_key: str, task_id: str):
        """任务失败后释放幂等锁，允许重试。成功后保留锁防止重复。"""
        # 仅在失败场景调用 — 成功时锁保留 24h 防止重复
        # 失败时释放锁以允许 DLQ 重试
        try:
            from django.core.cache import cache
            from src.apps.workers.keys import worker_idempotency_key

            lock_key = worker_idempotency_key(idempotency_key)
            current = cache.get(lock_key)
            if current == task_id:
                cache.delete(lock_key)
        except Exception as e:
            Log.warning(f"Worker: idempotency lock release failed for {idempotency_key}: {e}")

    def _resolve_handler(self, task_type: str) -> Callable | None:
        """实时解析任务处理器，支持插件在 worker 启动后注册 handler。"""
        try:
            from src.apps.workers.task_queue import get_handler
            handler = get_handler(task_type)
            if handler is not None:
                return handler
        except Exception as exc:
            Log.warning(f"Worker: handler registry lookup failed for {task_type}: {exc}")
        return self.handlers.get(task_type)

    @staticmethod
    def _ack_source_dlq(source_dlq_task_id: str) -> None:
        """重放任务成功或判定幂等重复后确认原死信。"""
        if not source_dlq_task_id:
            return
        try:
            from src.apps.workers.dead_letter import DeadLetterQueue

            DeadLetterQueue.ack(source_dlq_task_id)
        except Exception as exc:
            Log.warning(f"Worker: failed to ack source DLQ task {source_dlq_task_id}: {exc}")
