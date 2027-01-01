"""Worker 执行收据与幂等控制。"""
from __future__ import annotations

import hashlib
import os
import threading
from contextlib import contextmanager
from datetime import timedelta
from uuid import UUID, uuid4

from django.db import DEFAULT_DB_ALIAS, IntegrityError, close_old_connections, connections, transaction
from django.utils import timezone

from src.apps.workers.models import WorkerExecution
from src.apps.workers.task_queue import WorkerQueueUnavailable
from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY


_receipt_session = threading.local()
_RECEIPT_ALIAS = "_tenon_worker_receipts"


def receipt_alias():
    """返回执行收据连接别名，子进程继承时抛出异常。"""
    alias = getattr(_receipt_session, "alias", DEFAULT_DB_ALIAS)
    if alias != DEFAULT_DB_ALIAS and _receipt_session.pid != os.getpid():
        raise WorkerQueueUnavailable("子进程不能继承父进程正在使用的执行收据事务")
    return alias


def _before_fork():
    """fork 前关闭收据连接（如果当前进程仍持有）。"""
    alias = getattr(_receipt_session, "alias", None)
    if alias and _receipt_session.pid == os.getpid():
        db = connections[alias]
        if db.connection is not None and not db.in_atomic_block and db.autocommit:
            db.close()


def _after_fork_child():
    """fork 后子进程重置收据会话 PID。"""
    alias = getattr(_receipt_session, "alias", None)
    if alias and connections[alias].connection is None:
        _receipt_session.pid = os.getpid()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(before=_before_fork, after_in_child=_after_fork_child)


def maintain_receipt_connection():
    """维护收据连接可用性（关闭过期连接）。"""
    alias = receipt_alias()
    if alias != DEFAULT_DB_ALIAS:
        connections[alias].close_if_unusable_or_obsolete()


@contextmanager
def worker_database_session():
    """仅固定 Worker 消费线程复用执行收据连接；业务处理和 Web 请求仍使用原连接。"""
    default = connections[DEFAULT_DB_ALIAS]
    if default.vendor != "postgresql" or default.in_atomic_block or receipt_alias() != DEFAULT_DB_ALIAS:
        yield
        return
    db = default.copy(alias=_RECEIPT_ALIAS)
    # 独立固定收据线程复用自身连接，不开第二个原生池。
    db.settings_dict["OPTIONS"].pop("pool", None)
    configured = db.settings_dict.get("CONN_MAX_AGE")
    db.settings_dict["CONN_MAX_AGE"] = min(configured, 60) if configured and configured > 0 else 60
    connections[_RECEIPT_ALIAS] = db
    _receipt_session.alias = _RECEIPT_ALIAS
    _receipt_session.pid = os.getpid()
    try:
        yield
    finally:
        try:
            if _receipt_session.pid == os.getpid():
                db.close()
        finally:
            del connections[_RECEIPT_ALIAS]
            del _receipt_session.alias
            del _receipt_session.pid


class ExecutionBusy(Exception):
    """前一次执行尚未确认结束。"""


class ExecutionPending(ExecutionBusy):
    """已有数据库执行记录，需等待核对后再消费。"""

    def __init__(self, task_id):
        """初始化待核对的执行记录任务 ID。"""
        self.task_id = str(task_id)
        super().__init__(self.task_id)


def execution_state(task_id: str) -> str | None:
    """查找原任务的执行记录；早期非 UUID 死信不会有新式数据库记录。"""
    try:
        identifier = UUID(str(task_id))
    except ValueError:
        return None
    states = WorkerExecution.objects.using(receipt_alias()).filter(task_id=identifier).values_list("completed_at", flat=True)
    completed = False
    for timestamp in states:
        if timestamp is None:
            return "unconfirmed"
        completed = True
    return "completed" if completed else None


def _transition_key(plugin_id: str) -> str:
    """计算插件生命周期转换标记的 SHA-256 哈希。"""
    return hashlib.sha256(("lifecycle:" + plugin_id).encode()).hexdigest()


@contextmanager
def pause_plugin_workers(plugin_id: str):
    """暂停插件 Worker 执行，插入转换标记并校验无进行中任务。"""
    from src.apps.plugin.models import Plugin

    with transaction.atomic():
        plugin = Plugin.objects.select_for_update().filter(name=plugin_id).first()
        marker = None
        if plugin:
            if WorkerExecution.objects.filter(plugin_id=plugin_id, completed_at=None).exists():
                raise RuntimeError("插件仍有任务执行中或结果待核对，请稍后重试")
            marker = WorkerExecution.objects.create(
                fingerprint=_transition_key(plugin_id), task_id=uuid4(), owner=uuid4(), plugin_id=plugin_id,
            )
    try:
        yield
    finally:
        if marker:
            WorkerExecution.objects.filter(pk=marker.pk, owner=marker.owner).delete()


class Execution:
    """Worker 执行收据，管理幂等锁的预留、完成与释放。"""

    def __init__(self, key: str, task_id: str, owner: str, plugin_id: str):
        """初始化执行收据字段。"""
        self.fingerprint = hashlib.sha256(key.encode()).hexdigest()
        self.task_id = UUID(task_id)
        self.owner = UUID(owner)
        self.plugin_id = plugin_id
        self.completed_by = None

    def reserve(self) -> bool:
        """预留执行权，返回 True 表示获得执行权，False 表示已完成。"""
        alias = receipt_alias()
        if alias == DEFAULT_DB_ALIAS:
            close_old_connections()
        else:
            maintain_receipt_connection()
        rows = WorkerExecution.objects.using(alias)
        defaults = {"owner": self.owner, "task_id": self.task_id, "plugin_id": self.plugin_id}
        if not self.plugin_id and transaction.get_autocommit(using=alias):
            try:
                rows.create(pk=self.fingerprint, **defaults)
            except IntegrityError:
                if not rows.filter(pk=self.fingerprint).exists():
                    raise
            else:
                return True
        cutoff = timezone.now() - timedelta(seconds=CACHE_TTL_WORKER_IDEMPOTENCY)
        with transaction.atomic(using=alias):
            if self.plugin_id:
                from src.apps.plugin.models import Plugin
                if not Plugin.objects.using(alias).select_for_update().filter(
                    name=self.plugin_id, status="enabled",
                ).first():
                    raise ExecutionBusy
                if rows.filter(pk=_transition_key(self.plugin_id)).exists():
                    raise ExecutionBusy
            row, created = rows.select_for_update().get_or_create(
                pk=self.fingerprint,
                defaults=defaults,
            )
            if created:
                return True
            if row.completed_at is None:
                raise ExecutionPending(row.task_id)
            if row.completed_at > cutoff:
                self.completed_by = row.task_id
                return False
            row.task_id = self.task_id
            row.owner = self.owner
            row.plugin_id = self.plugin_id
            row.started_at = timezone.now()
            row.completed_at = None
            row.save()
            return True

    def owned(self):
        """返回当前持有的执行记录查询集。"""
        return WorkerExecution.objects.using(receipt_alias()).filter(pk=self.fingerprint, owner=self.owner, completed_at=None)

    def finish(self):
        """标记执行完成并清理过期记录。"""
        if self.owned().update(completed_at=timezone.now()) != 1:
            raise WorkerQueueUnavailable("任务执行权已经失效")
        if self.owner.int % 64 == 0:
            cutoff = timezone.now() - timedelta(seconds=CACHE_TTL_WORKER_IDEMPOTENCY)
            expired = WorkerExecution.objects.using(receipt_alias()).filter(completed_at__lte=cutoff)
            ids = list(expired.values_list("pk", flat=True)[:256])
            expired.filter(pk__in=ids).delete()

    def release(self):
        """释放执行权（删除执行记录）。"""
        if self.owned().delete()[0] != 1:
            raise WorkerQueueUnavailable("任务执行权已经失效")
