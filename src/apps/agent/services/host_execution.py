"""宿主操作的身份边界、持久回执与有界命令执行。"""
from __future__ import annotations

import hashlib
import json
import os
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Mapping

from django.db import transaction
from django.utils import timezone

from src.apps.agent.models import AgentHostOperation
from src.apps.agent.security.sanitizer import sanitize_payload
from src.apps.auth.service import is_super_admin_user
from src.apps.user_manager.models import User

MAX_OUTPUT_BYTES = 1024 * 1024
OUTPUT_TAIL_BYTES = 16000

#: 执行期间心跳间隔秒数：让"执行进程已死但终态没写成"的 running 行
#: 能被查询侧及时识别，避免幂等键被永久锁死。
HEARTBEAT_INTERVAL_SECONDS = 30

#: 心跳停滞超过该秒数的 running 行按已死处理（工具最长等待 120s +
#: 余量；执行正常完成会写终态，不会走到这条路径）。
STALE_RUNNING_SECONDS = 300


class _Heartbeat:
    """执行期间的心跳续期；终态写成时立即唤醒退出，不白等一个周期。"""

    def __init__(self, record: AgentHostOperation) -> None:
        """保存回执行并准备停止事件。"""
        self._record = record
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._beat, daemon=True, name=f"host-op-heartbeat-{record.pk}")

    def _beat(self) -> None:
        """按间隔续期；停止事件置位或终态已写时退出。"""
        while not self._stop.wait(HEARTBEAT_INTERVAL_SECONDS):
            if not AgentHostOperation.objects.filter(pk=self._record.pk, status="running").update(heartbeat_at=timezone.now()):
                return

    def start(self) -> None:
        """启动心跳线程。"""
        self._thread.start()

    def stop(self) -> None:
        """唤醒并等待心跳线程退出（终态已写，最多再等一个间隔）。"""
        self._stop.set()
        self._thread.join(timeout=HEARTBEAT_INTERVAL_SECONDS + 5)


def require_host_admin(user: User) -> None:
    """宿主权限不能通过向普通角色转授权限码获得。"""
    if not isinstance(user, User) or not User.objects.filter(pk=user.pk, disable=False).exists() or not is_super_admin_user(user.pk):
        raise PermissionError("此操作仅限超级管理员")


def perform_host_operation(user: User, operation: str, key: str, parameters: Mapping[str, object], execute: Callable[[], dict[str, object]]) -> dict[str, object]:
    """持久认领请求，执行外部副作用后保存回执，不自动重放未知结果。

    心跳停滞超过 `STALE_RUNNING_SECONDS` 的旧 running 行视为执行进程
    已死（终态更新从未发生），同键请求可重新认领，不会把幂等键锁死。
    """
    require_host_admin(user)
    if not key or len(key) > 96:
        raise ValueError("必须提供有效的幂等键")
    if transaction.get_connection().in_atomic_block:
        raise ValueError("宿主操作不能在数据库事务内执行")
    fingerprint = hashlib.sha256(json.dumps(dict(parameters), sort_keys=True, ensure_ascii=False, allow_nan=False).encode()).hexdigest()
    with transaction.atomic():
        User.objects.select_for_update().get(pk=user.pk)
        old = AgentHostOperation.objects.filter(user=user, operation=operation, idempotency_key=key).first()
        if old is not None:
            if old.request_hash != fingerprint:
                raise ValueError("幂等键已用于不同的操作参数")
            if old.status != "running":
                return {**old.result, "deduplicated": True, "operation_id": str(old.pk)}
            heartbeat = old.heartbeat_at or old.created_at
            if timezone.now() - heartbeat < timezone.timedelta(seconds=STALE_RUNNING_SECONDS):
                return {"outcome": "failed", "error": "此操作已提交，结果尚未确认，请先核实实际状态", "operation_id": str(old.pk), "retryable": False, "deduplicated": True}
            # 上次执行中断（终态从未写成）：复用同一行重新认领，避免
            # 撞唯一约束，也让幂等键始终指向同一条可追溯的回执。
            AgentHostOperation.objects.filter(pk=old.pk, status="running").update(
                result={},
                finished_at=None,
                heartbeat_at=timezone.now(),
            )
            record = AgentHostOperation.objects.get(pk=old.pk)
        else:
            record = AgentHostOperation.objects.create(user=user, operation=operation, idempotency_key=key, request_hash=fingerprint, heartbeat_at=timezone.now())
    heartbeat = _Heartbeat(record)
    heartbeat.start()
    try:
        try:
            payload = execute()
        except Exception:
            AgentHostOperation.objects.filter(pk=record.pk).update(status="failed", result={"outcome": "failed", "error": "执行未完成，请核实实际状态", "retryable": False}, finished_at=timezone.now(), heartbeat_at=timezone.now())
            raise
        result = dict(sanitize_payload(payload))
        result.update(operation_id=str(record.pk), deduplicated=False)
        AgentHostOperation.objects.filter(pk=record.pk).update(status="failed" if result.get("outcome") == "failed" else "succeeded", result=result, finished_at=timezone.now(), heartbeat_at=timezone.now())
        return result
    finally:
        # 终态已写后立即唤醒心跳退出：短任务（<30s）不必白等一个间隔。
        heartbeat.stop()


def bounded_host_command(command: str | list[str], timeout: int) -> dict[str, object]:
    """以进程组执行命令，输出超限或超时后终止整组并回收管道。"""
    started = time.monotonic()
    deadline = started + timeout
    output: dict[str, bytes] = {"stdout": b"", "stderr": b""}
    received = 0
    timed_out = False
    output_limited = False
    process = subprocess.Popen(command, shell=isinstance(command, str), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        with selectors.DefaultSelector() as selector:
            for label, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, label)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                for key, _ in selector.select(timeout=min(remaining, 0.1)):
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    received += len(chunk)
                    output[key.data] = (output[key.data] + chunk)[-OUTPUT_TAIL_BYTES:]
                    if received > MAX_OUTPUT_BYTES:
                        output_limited = True
                        break
                if output_limited:
                    break
            if not timed_out and not output_limited:
                try:
                    process.wait(timeout=max(0.001, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    timed_out = True
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=2)
        process.stdout.close()
        process.stderr.close()
    failed = timed_out or output_limited or process.returncode != 0
    return {
        "outcome": "failed" if failed else "success",
        "exit_code": None if timed_out or output_limited else process.returncode,
        "stdout": output["stdout"].decode("utf-8", errors="replace"),
        "stderr": output["stderr"].decode("utf-8", errors="replace"),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "timed_out": timed_out, "output_limited": output_limited, "retryable": False,
        **({"error": "命令执行超时" if timed_out else "命令输出超出限制" if output_limited else "命令执行失败"} if failed else {}),
    }
