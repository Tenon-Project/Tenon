"""Worker 运行器 — 消费任务队列并分发到已注册处理器。"""
from __future__ import annotations

import hashlib
import signal
import uuid
import threading
import time
from contextlib import nullcontext
from typing import Callable

from django.core.cache import caches
from django.core.cache.backends.locmem import LocMemCache

from src.util.logger import Log

_local_lock = threading.RLock()


class _HandlerOutcomeUnconfirmed(Exception):
    """处理器已开始执行，但没有声明业务操作能否安全重试。"""


class _ClaimInProgress(Exception):
    """同键任务仍在执行，保留当前投递等待租约到期。"""


class WorkerRunner:
    """负责认领、执行、重试并确认任务的单队列 Worker 运行器。"""

    def __init__(self, queue: str, handler_registry: dict[str, Callable], *, poll_timeout: int = 5):
        """初始化单队列 Worker 运行器。

        Args:
            queue: 要消费的队列名称。
            handler_registry: 任务类型到处理函数的兜底映射字典。
            poll_timeout: 单次认领调用的最大等待秒数。
        """
        self.queue = queue
        from src.apps.workers.task_queue import get_handler_owner
        self.handlers = {name: handler for name, handler in handler_registry.items() if not get_handler_owner(name)}
        self.poll_timeout = poll_timeout
        self._running = True
        # 每个处理器类型各自维护一个断路器，某类依赖不可用时不影响其他任务。
        from src.apps.workers.degradation import DegradationManager
        self._degradation = DegradationManager()

    def stop(self) -> None:
        """请求 Worker 主循环在当前轮次结束后停止。"""
        self._running = False

    def run(self) -> None:
        """运行主循环，阻塞等待任务并分发到对应处理器。"""
        from src.apps.workers.execution import worker_database_session

        with worker_database_session():
            self._run_loop()

    def _run_loop(self):
        """Worker 主循环：认领任务并分发，队列不可用时按指数退避重试。"""
        from django.db import DEFAULT_DB_ALIAS
        from src.apps.performance.db_connections import release_idle_connection
        from src.apps.workers.execution import receipt_alias
        from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable

        Log.info(f"Worker started on queue: {self.queue}")
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, lambda *_: self.stop())
            signal.signal(signal.SIGINT, lambda *_: self.stop())

        def release_idle_database_sessions():
            release_idle_connection()
            alias = receipt_alias()
            if alias != DEFAULT_DB_ALIAS:
                release_idle_connection(alias)

        queue_retry_delay = 1
        while self._running:
            try:
                delivery = TaskQueue.claim(
                    self.queue, timeout=self.poll_timeout, on_idle=release_idle_database_sessions,
                )
                queue_retry_delay = 1
                if delivery is None:
                    continue
                self._process_delivery(delivery)
            except WorkerQueueUnavailable as exc:
                release_idle_database_sessions()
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
        """处理单条已认领投递，并在心跳线程中持续续期租约。

        Args:
            delivery: 待执行并确认的 ``TaskDelivery`` 实例。
        """
        from src.apps.workers.task_queue import CLAIM_LEASE_SECONDS, TaskQueue

        ready_at = delivery.task.get("ready_at_ms")
        if type(ready_at) is int and ready_at > 0:
            waited = int(time.time() * 1000) - ready_at
            if waited >= 10000:
                Log.warning("Worker 排队 queue={} task_id={} wait_ms={}",
                            self.queue, delivery.task.get("task_id"), waited)
        done = threading.Event()
        from src.apps.workers.execution import ExecutionBusy, ExecutionPending
        active = []
        TaskQueue.check_owner(delivery)

        def renew_claim():
            """在任务处理完成前定期续期投递租约。"""
            while not done.wait(CLAIM_LEASE_SECONDS / 3):
                try:
                    if not TaskQueue.renew(delivery):
                        return
                    if active:
                        self._extend_lock(active[0], completed=False)
                except Exception as exc:
                    Log.warning(f"Worker: cannot renew claim on {delivery.queue}: {type(exc).__name__}")

        heartbeat = threading.Thread(target=renew_claim, name="worker-claim", daemon=True)
        heartbeat.start()
        started = time.monotonic()
        try:
            settled = self._process(delivery.task, delivery=delivery, active=active)
            if settled is not True:
                TaskQueue.acknowledge(delivery)
        except ExecutionPending as pending:
            TaskQueue.park_unconfirmed(delivery, pending.task_id)
        except (_ClaimInProgress, ExecutionBusy):
            return
        finally:
            done.set()
            if active:
                from django.db import close_old_connections
                close_old_connections()
            elapsed = time.monotonic() - started
            if elapsed >= 10:
                Log.warning("Worker 慢任务 queue={} task_id={} elapsed={:.2f}s",
                            self.queue, delivery.task.get("task_id"), elapsed)

    def _process(self, task: dict, *, delivery=None, active=None) -> bool | None:
        """处理单个任务字典并写入执行结果。

        Args:
            task: 从队列取出的已解码任务信封字典。
        """
        from src.apps.workers.task_queue import TaskQueue
        from src.apps.workers.contracts import TaskEnvelope
        from src.apps.workers.retry import with_retry, RetryExhausted
        from src.apps.workers.dead_letter import DeadLetterQueue
        from src.apps.plugin.core.sandbox import PluginExecutionUnconfirmed

        task_type = task.get("task_type", "")
        task_id = task.get("task_id", "unknown")
        payload = task.get("payload", {})
        source_dlq_task_id = str(task.get("source_dlq_task_id") or "").strip()
        existing_result = TaskQueue.get_result(task_id)
        if isinstance(existing_result, dict) and existing_result.get("status") == "ok":
            self._ack_source_dlq(source_dlq_task_id, delivery)
            return
        handler = self._resolve_handler(task_type)
        lock = None

        def require_owner():
            """校验当前仍持有该投递的所有权，防止租约被抢占后继续写结果。"""
            if delivery is not None:
                TaskQueue.check_owner(delivery, lock)

        def scoped_result(result: dict) -> dict:
            """保留提交端写入的最小资源作用域，不复制原始任务载荷。

            Args:
                result: 即将持久化的结果字典。

            Returns:
                存在既有 ``scope`` 时已合并该字段的结果字典。
            """
            existing = TaskQueue.get_result(task_id)
            scope = existing.get("scope") if isinstance(existing, dict) else None
            if not isinstance(scope, dict):
                return result
            return {**result, "scope": dict(scope)}

        def persist_result(result: dict, *, receipt_key: str = "", settle: bool = False) -> bool | None:
            """持久化任务结果，仅对声明了有界作用域 TTL 的任务延长保留期。

            Args:
                result: 待持久化的结果字典。
            """
            result_with_scope = scoped_result(result)
            scoped_ttl = TaskQueue.scoped_result_ttl(result_with_scope)
            if delivery is not None:
                from src.apps.workers.task_queue import DEFAULT_TIMEOUT
                return TaskQueue.set_result(task_id, result_with_scope, ttl=scoped_ttl or DEFAULT_TIMEOUT,
                                            receipt_key=receipt_key, delivery=delivery, lock=lock,
                                            **({"settle": True} if settle else {}))
            if receipt_key:
                from src.apps.workers.task_queue import DEFAULT_TIMEOUT
                TaskQueue.set_result(task_id, result_with_scope, ttl=scoped_ttl or DEFAULT_TIMEOUT, receipt_key=receipt_key)
                return
            if scoped_ttl is None:
                TaskQueue.set_result(task_id, result_with_scope)
                return
            TaskQueue.set_result(task_id, result_with_scope, ttl=scoped_ttl)

        from src.apps.workers.execution import ExecutionPending, execution_state
        from src.apps.workers.task_queue import get_handler_owner, handler_lane

        if delivery and source_dlq_task_id:
            original = execution_state(source_dlq_task_id)
            if original == "unconfirmed":
                raise ExecutionPending(source_dlq_task_id)
            if original == "completed":
                persist_result({"status": "skipped", "reason": "original_task_completed"})
                self._ack_source_dlq(source_dlq_task_id, delivery)
                return
        def honor_original_receipt():
            """若原任务已有终态回执则跳过本次执行并确认源 DLQ 任务。"""
            if not delivery:
                return False
            state = execution_state(task_id)
            if state == "unconfirmed":
                raise ExecutionPending(task_id)
            if state == "completed":
                persist_result({"status": "ok", "result_unavailable": True})
                self._ack_source_dlq(source_dlq_task_id, delivery)
                return True
            return False

        producer = task.get("producer_plugin_id")
        if producer and handler is None and not task_type.startswith((producer + ".", producer.replace("-", "_") + ".")):
            persist_result({"status": "discarded", "reason": "owner_mismatch", "task_type": task_type})
            return
        if handler is None:
            if honor_original_receipt():
                return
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
                    persist_result({
                        "status": "deferred",
                        "reason": unavailable_reason,
                        "task_type": task_type,
                        "runtime_wait_attempts": next_attempt,
                        "retry_in_seconds": retry_delay,
                    })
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
                            **({"delivery": delivery} if delivery else {}),
                            **self._coalesce_retry_kwargs(task),
                        )
                    except Exception as exc:
                        Log.warning(
                            f"Worker: task {task_id} ({task_type}) runtime defer "
                            f"failed: {type(exc).__name__}"
                        )
                    else:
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
                    **({"delivery": delivery} if delivery else {}),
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

        from src.apps.plugin.core.dedicated_queue import SHARED_PLUGIN_LANES

        lane = handler_lane(task_type)
        if producer and (get_handler_owner(task_type) != producer or (lane and lane != self.queue)):
            persist_result({"status": "discarded", "reason": "owner_mismatch", "task_type": task_type})
            return
        if lane and lane != self.queue:
            if honor_original_receipt():
                return
            TaskQueue.enqueue(
                lane, task_type, payload, task_id=task_id,
                idempotency_key=task.get("idempotency_key") or task_id,
                source_dlq_task_id=source_dlq_task_id or None,
                retryable_error_attempts=task.get("retryable_error_attempts", 0),
                runtime_wait_attempts=task.get("runtime_wait_attempts", 0),
                **({"delivery": delivery} if delivery else {}),
            )
            return
        if self.queue in SHARED_PLUGIN_LANES and not lane:
            if honor_original_receipt():
                return
            persist_result({"status": "discarded", "reason": "queue_mismatch", "task_type": task_type})
            return

        owner = get_handler_owner(task_type)
        if owner:
            from django.db import close_old_connections
            from src.apps.plugin.models import Plugin
            from src.apps.workers.task_queue import WorkerQueueUnavailable

            close_old_connections()
            try:
                enabled = Plugin.objects.filter(name=owner, status="enabled").exists()
            except Exception as exc:
                raise WorkerQueueUnavailable("无法确认插件启用状态") from exc
            finally:
                close_old_connections()
            if not enabled:
                if honor_original_receipt():
                    return
                persist_result({"status": "discarded", "reason": f"plugin_disabled:{owner}", "task_type": task_type})
                return
            if self._resolve_handler(task_type) is not handler:
                raise WorkerQueueUnavailable("插件正在切换运行时")

        # 走到这里的任务都会实际执行（禁用插件、延后、死信与无处理器已提前结束），
        # 在此记录接收日志以避免每轮轮询产生噪音。
        Log.debug(f"Worker: received task {task_id} ({task_type}) on queue {self.queue}")

        # 统一封装为 TaskEnvelope，避免下游各自从裸字典取值。
        envelope = TaskEnvelope(
            task_id=task_id,
            queue=task.get("queue", self.queue),
            task_type=task_type,
            payload=payload,
            idempotency_key=task.get("idempotency_key", task_id),
            schema_version=task.get("schema_version", 1),
        )

        idempotency_key = envelope.idempotency_key
        acquired = self._acquire_idempotency_lock(idempotency_key, task_id) if idempotency_key else None
        if delivery is not None and isinstance(acquired, tuple):
            lock = acquired
            active.append(acquired)
            require_owner()
        lock_owner = acquired[1] if isinstance(acquired, tuple) else task_id
        if idempotency_key and not acquired:
            Log.info(f"Worker: task {task_id} ({task_type}) skipped — idempotency key {idempotency_key} already processed")
            from django.core.cache import cache
            from src.apps.workers.keys import worker_idempotency_key, worker_result_key

            current = TaskQueue.get_result(task_id)
            if current is None or (delivery and current.get("status") in ("running", "pending", "deferred")):
                fingerprint = hashlib.sha256(worker_idempotency_key(idempotency_key).encode()).hexdigest()
                completed_by = cache.get(worker_result_key("completed:" + fingerprint))
                if not completed_by and delivery:
                    from src.apps.workers.models import WorkerExecution
                    completed_by = WorkerExecution.objects.filter(
                        pk=fingerprint, completed_at__isnull=False,
                    ).values_list("task_id", flat=True).first()
                if str(completed_by) == task_id:
                    persist_result({"status": "ok", "result_unavailable": True})
                else:
                    persist_result({"status": "skipped", "reason": "idempotent_duplicate"})
            self._ack_source_dlq(source_dlq_task_id, delivery)
            return

        receipt_key = ""
        if isinstance(acquired, tuple):
            from django.core.cache import cache
            from src.apps.workers.keys import worker_result_key

            receipt_key = worker_result_key("completed:" + hashlib.sha256(acquired[0].encode()).hexdigest())
            completed_by = cache.get(receipt_key)
            if completed_by:
                if completed_by == task_id:
                    persist_result({"status": "ok", "result_unavailable": True})
                else:
                    persist_result({"status": "skipped", "reason": "idempotent_duplicate"})
                self._extend_lock(acquired, completed=True)
                self._ack_source_dlq(source_dlq_task_id, delivery)
                return

        # 熔断拒绝是对依赖的瞬时保护而非处理器失败：不进入 with_retry 原地重试、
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
                lock_owner=lock_owner,
                delivery=delivery, lock=lock,
            ):
                return

        def _invoke():
            """在遵守断路器状态的前提下调用任务处理器。

            Returns:
                任务处理器的返回值。

            Raises:
                RetryableTaskError: 依赖断路器处于 OPEN 状态时抛出。
            """
            # 依赖处于熔断状态时直接快速失败，按剩余恢复时长延后重派而不再打请求。
            breaker_name = f"handler:{task_type}"
            if not self._degradation.check_dependency(breaker_name):
                from src.apps.workers.errors import RetryableTaskError

                raise RetryableTaskError(
                    f"circuit breaker open for {breaker_name}",
                    retry_after=breaker.retry_after_seconds(),
                )
            require_owner()
            if owner and self._resolve_handler(task_type) is not handler:
                raise _ClaimInProgress
            try:
                result = handler(envelope.payload)
            except Exception as exc:
                from src.apps.plugin.core.sandbox import PluginExecutionError
                from src.apps.workers.errors import RetryableTaskError
                from src.plugin_sdk.errors import PluginError

                if execution and not isinstance(exc, (PluginError, PluginExecutionError, RetryableTaskError)):
                    raise _HandlerOutcomeUnconfirmed from exc
                raise
            try:
                require_owner()
                self._degradation.check_dependency(breaker_name)
                from src.apps.workers.degradation import get_circuit_breaker
                get_circuit_breaker(breaker_name).record_success()
            except Exception as exc:
                if execution:
                    raise _HandlerOutcomeUnconfirmed from exc
                raise
            return result

        def _is_retryable(error: Exception) -> bool:
            """判断 ``error`` 是否允许重试。

            Args:
                error: 调用任务处理器时抛出的异常。

            Returns:
                可重试时返回 ``True``，否则返回 ``False``。
            """
            from src.plugin_sdk.errors import PluginError
            from src.apps.plugin.core.sandbox import PluginExecutionError
            from src.apps.workers.errors import RetryableTaskError

            if isinstance(error, (_ClaimInProgress, _HandlerOutcomeUnconfirmed)):
                return False
            require_owner()
            if isinstance(error, RetryableTaskError):
                return True
            if isinstance(error, PluginError):
                return error.retryable
            if isinstance(error, PluginExecutionError):
                return error.retryable
            return False

        def _retry_delay_for_error(error: Exception) -> float | None:
            """从 ``error`` 中提取显式指定的重试等待秒数。

            Args:
                error: 调用任务处理器时抛出的异常。

            Returns:
                指定等待秒数；未提供覆盖值时返回 ``None``。
            """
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

        def hold_unconfirmed():
            """执行结果无法确认时保留投递等待核对，不自动重试。"""
            require_owner()
            persist_result({"status": "deferred", "reason": "execution_unconfirmed"})
            Log.error("Worker 执行结果待核对，未自动重试 task_id={}", task_id)
            if execution:
                self._release_idempotency_lock(idempotency_key, lock_owner)
            raise _ClaimInProgress

        def record_terminal_failure(attempts: int, error: Exception) -> bool:
            """若已注册终态失败回调，则调用该回调记录失败。

            Args:
                attempts: 已执行的尝试次数。
                error: 导致终态失败的最终异常。

            Returns:
                回调成功执行且未抛出异常时返回 ``True``，否则返回 ``False``。
            """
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
            except PluginExecutionUnconfirmed:
                hold_unconfirmed()
            except Exception as failure_error:
                from src.apps.plugin.core.sandbox import PluginExecutionError
                from src.plugin_sdk.errors import PluginError
                if execution and not isinstance(failure_error, (PluginError, PluginExecutionError)):
                    hold_unconfirmed()
                Log.error(
                    f"Worker: terminal failure handler for {task_type} failed: "
                    f"{type(failure_error).__name__}"
                )
                return False
            return True

        execution = None
        if lock:
            from src.apps.workers.execution import Execution, ExecutionBusy
            execution = Execution(lock[0], task_id, lock[1][1], owner or "")
            try:
                reserved = execution.reserve()
            except ExecutionBusy:
                self._release_idempotency_lock(idempotency_key, lock_owner)
                raise
            if not reserved:
                if execution.completed_by == execution.task_id:
                    persist_result({"status": "ok", "result_unavailable": True})
                else:
                    persist_result({"status": "skipped", "reason": "idempotent_duplicate"})
                self._extend_lock(acquired, completed=True)
                self._ack_source_dlq(source_dlq_task_id, delivery)
                return
        try:
            if isinstance(existing_result, dict) and isinstance(existing_result.get("scope"), dict):
                persist_result({"status": "running"})
            result = with_retry(
                _invoke,
                is_retryable=_is_retryable,
                retry_delay_for_error=_retry_delay_for_error,
            )
        except (PluginExecutionUnconfirmed, _HandlerOutcomeUnconfirmed):
            hold_unconfirmed()
        except _ClaimInProgress:
            if execution:
                execution.release()
                self._release_idempotency_lock(idempotency_key, lock_owner)
            raise
        except RetryExhausted as exc:
            require_owner()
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
                lock_owner=lock_owner,
                delivery=delivery, lock=lock,
            ):
                if execution:
                    execution.release()
                return
            require_owner()
            terminal_failure_recorded = record_terminal_failure(exc.attempts, exc.last_error)
            error_result = {
                "status": "error",
                "error": str(exc),
            }
            if terminal_failure_recorded:
                error_result["terminal_failure_recorded"] = True
            persist_result(error_result)
            # 失败记入断路器，连续失败后拦截后续同类任务。
            from src.apps.workers.degradation import get_circuit_breaker
            get_circuit_breaker(f"handler:{task_type}").record_failure()
            require_owner()
            DeadLetterQueue.push(
                task_id=task_id,
                queue=self.queue,
                task_type=task_type,
                payload=payload,
                error=str(exc),
                attempts=exc.attempts,
                **({"delivery": delivery, "lock": lock} if delivery else {}),
            )
            if execution:
                execution.release()
            self._release_idempotency_lock(idempotency_key, lock_owner)
        except Exception as e:
            require_owner()
            Log.error(f"Worker: task {task_id} ({task_type}) failed: {e}")
            terminal_failure_recorded = record_terminal_failure(1, e)
            error_result = {
                "status": "error",
                "error": str(e),
            }
            if terminal_failure_recorded:
                error_result["terminal_failure_recorded"] = True
            persist_result(error_result)
            # 失败记入断路器，连续失败后拦截后续同类任务。
            from src.apps.workers.degradation import get_circuit_breaker
            get_circuit_breaker(f"handler:{task_type}").record_failure()
            require_owner()
            DeadLetterQueue.push(
                task_id=task_id,
                queue=self.queue,
                task_type=task_type,
                payload=payload,
                error=str(e),
                attempts=1,
                **({"delivery": delivery, "lock": lock} if delivery else {}),
            )
            if execution:
                execution.release()
            self._release_idempotency_lock(idempotency_key, lock_owner)
        else:
            require_owner()
            if execution:
                execution.finish()
            settled = False
            if isinstance(result, dict) or isinstance(acquired, tuple):
                outcome = {"status": "ok", "result": result} if isinstance(result, dict) else {"status": "ok"}
                settled = persist_result(outcome, receipt_key=receipt_key,
                                         settle=bool(delivery and execution and not source_dlq_task_id)) is True
            if not settled and isinstance(acquired, tuple):
                self._extend_lock(acquired, completed=True)
            self._ack_source_dlq(source_dlq_task_id, delivery)
            Log.debug(f"Worker: task {task_id} ({task_type}) completed")
            return settled

    @staticmethod
    def _coalesce_retry_kwargs(task: dict) -> dict:
        """构造重试时保留合并任务预留令牌的入队关键字参数。

        Args:
            task: 待重新入队的原始任务字典。

        Returns:
            合并相关的关键字参数字典；非合并任务返回空字典。
        """
        kwargs = {}
        if task.get("producer_plugin_id"):
            kwargs["producer_plugin_id"] = task["producer_plugin_id"]
        if task.get("coalesce_key") and task.get("coalesce_token"):
            kwargs.update(coalesce_key=task["coalesce_key"], coalesce_from_token=task["coalesce_token"])
        return kwargs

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
        lock_owner: tuple[str, str] | str | None = None,
        delivery=None,
        lock=None,
    ) -> bool:
        """将可重试的任务失败重新入队延后执行。

        Args:
            task: 原始任务字典。
            task_id: 任务 ID。
            task_type: 任务类型标识。
            payload: 任务载荷对象。
            idempotency_key: 关联的幂等键。
            source_dlq_task_id: 重放任务时的来源死信 ID。
            error: 导致本次尝试失败的异常。
            persist_result: 用于持久化延后状态的回调函数。

        Returns:
            成功延后并重新入队返回 ``True``，否则返回 ``False``。
        """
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
        persist_result({
            "status": "deferred",
            "reason": str(error),
            "task_type": task_type,
            "retry_in_seconds": delay_seconds,
            "retryable_error_attempts": next_attempt,
        })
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
                **({"delivery": delivery, "lock": lock} if delivery else {}),
                **WorkerRunner._coalesce_retry_kwargs(task),
            )
        except Exception as enqueue_error:
            Log.warning(
                f"Worker: task {task_id} ({task_type}) retry defer failed: "
                f"{type(enqueue_error).__name__}"
            )
            return False

        WorkerRunner._release_idempotency_lock(idempotency_key, lock_owner or task_id)
        Log.info(
            f"Worker: task {task_id} ({task_type}) deferred after retryable "
            f"error attempt={next_attempt} delay={delay_seconds}s"
        )
        return True

    @staticmethod
    def _plugin_task_unavailable_reason(task_type: str) -> str | None:
        """识别已禁用或未加载插件的遗留任务，避免重复制造未知处理器告警。

        Args:
            task_type: 前缀对应插件 ID 的任务类型标识。

        Returns:
            原因字符串（``plugin_disabled:<id>`` 或 ``plugin_runtime_unavailable:<id>``）；
            插件已加载或无关联插件时返回 ``None``。
        """
        task_prefix = str(task_type or '').split('.', 1)[0].strip()
        if not task_prefix:
            return None
        try:
            from src.apps.plugin.models import Plugin
            from src.apps.plugin.core.manager import plugin_manager

            plugin_rows = Plugin.objects.only('name', 'status').all()
            for plugin_row in plugin_rows:
                plugin_id = str(plugin_row.name or '').strip()
                if task_prefix not in (plugin_id, plugin_id.replace('-', '_')):
                    continue
                if plugin_row.status != 'enabled':
                    return f'plugin_disabled:{plugin_id}'
                if plugin_manager.runtime_transitioning(plugin_id) or plugin_manager.registry.get_plugin(plugin_id) is None:
                    return f'plugin_runtime_unavailable:{plugin_id}'
                return None
        except Exception:
            return None
        return None

    @staticmethod
    def _resolve_terminal_failure_handler(task_type: str) -> Callable | None:
        """查找 ``task_type`` 的终态失败回调，查询异常时记录告警日志。

        Args:
            task_type: 任务类型标识。

        Returns:
            已注册的终态失败回调函数；缺失或查询失败时返回 ``None``。
        """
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
        """在启用插件的处理器暂时缺失时，对账并恢复当前 Worker 进程插件运行时。

        Args:
            task_type: 需对账所属插件运行时的任务类型标识。

        Returns:
            对账后插件已注册返回 ``True``，否则返回 ``False``。
        """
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
    def _acquire_idempotency_lock(idempotency_key: str, task_id: str) -> tuple[str, tuple[str, str]] | None:
        """原子获取任务幂等锁。

        Args:
            idempotency_key: 保护任务执行的幂等键。
            task_id: 当前任务尝试 ID。

        Returns:
            首次处理返回锁键及持有者，重复投递返回空值。
        """
        try:
            from django.core.cache import cache
            from src.apps.workers.keys import worker_idempotency_key

            lock_key = worker_idempotency_key(idempotency_key)

            owner = (task_id, uuid.uuid4().hex)
            from src.apps.workers.task_queue import CLAIM_LEASE_SECONDS
            started = time.monotonic()
            try:
                with _local_lock if isinstance(caches["default"], LocMemCache) else nullcontext():
                    acquired = cache.add(lock_key, owner, timeout=CLAIM_LEASE_SECONDS * 3 // 4)
            except Exception:
                if cache.get(lock_key) != owner:
                    raise
                acquired = True
            if not acquired:
                current = cache.get(lock_key)
                if current is None or isinstance(current, tuple):
                    raise _ClaimInProgress
                return None
            if time.monotonic() - started >= CLAIM_LEASE_SECONDS // 3:
                raise TimeoutError("任务幂等锁确认超时")
            return lock_key, owner
        except _ClaimInProgress:
            raise
        except Exception as e:
            from src.apps.workers.task_queue import WorkerQueueUnavailable

            raise WorkerQueueUnavailable("无法确认任务幂等锁，保留投递等待重新认领") from e

    @staticmethod
    def _update_owned_lock(key: str, owner: tuple[str, str] | str, ttl: int) -> bool:
        """仅允许当前持有者释放、续期或确认任务。"""
        from django.core.cache import cache
        from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY
        from src.util.redis_client import get_redis_client

        if isinstance(caches["default"], LocMemCache):
            with _local_lock:
                if cache.get(key) != owner:
                    return False
                if not ttl:
                    return cache.delete(key)
                if ttl == CACHE_TTL_WORKER_IDEMPOTENCY:
                    cache.set(key, 1, timeout=ttl)
                    return True
                return cache.touch(key, timeout=ttl)
        client = get_redis_client(key, write=True)
        physical = cache.make_key(key)
        encoded = client.get(physical)
        if encoded is None or cache.get(key) != owner:
            return False
        return bool(client.eval("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            local ttl = tonumber(ARGV[2])
            if ttl == 0 then return redis.call('DEL', KEYS[1]) end
            if ttl == tonumber(ARGV[3]) then
                redis.call('SET', KEYS[1], '1', 'EX', ttl)
                return 1
            end
            if redis.call('TTL', KEYS[1]) >= ttl then return 1 end
            return redis.call('EXPIRE', KEYS[1], ttl)
        """, 1, physical, encoded, ttl, CACHE_TTL_WORKER_IDEMPOTENCY))

    @staticmethod
    def _extend_lock(lock: tuple[str, tuple[str, str]], *, completed: bool) -> None:
        """执行中续短租约，完成后保留幂等标记。"""
        from src.apps.workers.task_queue import CLAIM_LEASE_SECONDS
        from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY

        key, owner = lock
        ttl = CACHE_TTL_WORKER_IDEMPOTENCY if completed else CLAIM_LEASE_SECONDS * 3 // 4
        if WorkerRunner._update_owned_lock(key, owner, ttl):
            return
        from django.core.cache import cache
        from src.apps.workers.task_queue import WorkerQueueUnavailable
        if cache.get(key) != 1:
            raise WorkerQueueUnavailable("无法确认任务幂等锁续期")

    @staticmethod
    def _release_idempotency_lock(idempotency_key: str, owner: tuple[str, str] | str):
        """任务失败后释放幂等锁以允许重试；成功时保留锁以防重复。

        Args:
            idempotency_key: 保护任务执行的幂等键。
            owner: 当前持有该锁的任务标识。
        """
        # 仅在失败场景调用 — 成功时保留锁 24 小时防止重复，
        # 失败时释放锁以允许死信重放或延后重试执行。
        try:
            from src.apps.workers.keys import worker_idempotency_key

            WorkerRunner._update_owned_lock(worker_idempotency_key(idempotency_key), owner, 0)
        except Exception as e:
            Log.warning(f"Worker: idempotency lock release failed for {idempotency_key}: {e}")

    def _resolve_handler(self, task_type: str) -> Callable | None:
        """实时解析任务处理器，使启动后加载的插件处理器可生效。

        Args:
            task_type: 任务类型标识。

        Returns:
            来自实时注册表或兜底字典的处理函数；不存在时返回 ``None``。
        """
        try:
            from src.apps.workers.task_queue import get_handler, get_handler_owner
            handler = get_handler(task_type)
            if handler is not None:
                owner = get_handler_owner(task_type)
                if owner:
                    from src.apps.plugin.core.manager import plugin_manager
                    if plugin_manager.runtime_transitioning(owner):
                        return None
                return handler
        except Exception as exc:
            Log.warning(f"Worker: handler registry lookup failed for {task_type}: {exc}")
        return self.handlers.get(task_type)

    @staticmethod
    def _ack_source_dlq(source_dlq_task_id: str, delivery=None) -> None:
        """重放任务完成或判定幂等重复后确认原死信记录。

        Args:
            source_dlq_task_id: 来源死信记录 ID（如有）。
        """
        if not source_dlq_task_id:
            return
        try:
            from src.apps.workers.dead_letter import DeadLetterQueue

            DeadLetterQueue.ack(source_dlq_task_id, **({"delivery": delivery} if delivery else {}))
        except Exception as exc:
            Log.warning(f"Worker: failed to ack source DLQ task {source_dlq_task_id}: {exc}")
