"""宿主进程 supervisor 的 leader 锁接管、丢失与释放安全测试。"""

import threading
from pathlib import Path

from src.apps.core.host_process.supervisor import HostProcessSupervisor


class ControlledLock:
    """可编程的 leader 锁替身，支持抢占、刷新与属主替换。"""

    def __init__(self):
        """初始化属主、事件与调用记录。"""
        self.owner = "previous-worker"
        self.mutex = threading.Lock()
        self.attempted = threading.Event()
        self.lost = threading.Event()
        self.calls = []
        self.release_calls = 0

    def acquire(self):
        """尝试获取锁；已有属主时返回 False。"""
        with self.mutex:
            self.calls.append(("acquire", threading.get_ident()))
            self.attempted.set()
            if self.owner is not None:
                return False
            self.owner = "current-worker"
            return True

    def refresh(self):
        """刷新锁；属主变化时标记丢失并返回 False。"""
        with self.mutex:
            self.calls.append(("refresh", threading.get_ident()))
            if self.owner != "current-worker":
                self.lost.set()
                return False
            return True

    def release(self):
        """释放锁；仅当前属主可释放。"""
        with self.mutex:
            self.release_calls += 1
            self.calls.append(("release", threading.get_ident()))
            if self.owner != "current-worker":
                return False
            self.owner = None
            return True

    def replace_owner(self, owner):
        """直接替换锁属主，用于模拟属主变更。"""
        with self.mutex:
            self.owner = owner


def test_standby_takes_over_and_reacquires_on_same_thread_after_lock_loss(tmp_path: Path, monkeypatch):
    """备用 worker 接管领导权；锁丢失后同线程重取，停止时正确释放。"""
    lock = ControlledLock()
    clock = {"value": 0}
    reconciled = threading.Event()
    stopped = threading.Event()
    calls = []
    supervisor = HostProcessSupervisor(runtime_root=tmp_path, leader_lock=lock, require_env_flag=False, reconcile_interval=0.1, leader_retry_interval=0.1, lock_refresh_interval=1, clock=lambda: clock["value"])
    monkeypatch.setattr("src.apps.core.host_process.supervisor.close_old_connections", lambda: None)

    def reconcile():
        """替身协调循环：断言处于领导态并记录调用线程。"""
        assert supervisor.is_leader
        assert lock.owner == "current-worker"
        calls.append(("reconcile", threading.get_ident()))
        reconciled.set()

    def terminate():
        """替身终止钩子：记录调用并标记已停止。"""
        calls.append(("terminate", threading.get_ident()))
        stopped.set()

    monkeypatch.setattr(supervisor, "reconcile_once", reconcile)
    monkeypatch.setattr(supervisor, "_terminate_all_runtimes", terminate)
    assert supervisor.start() is True
    first_thread = supervisor._thread
    try:
        assert lock.attempted.wait(2)
        assert not reconciled.is_set()
        assert not supervisor.is_leader
        assert supervisor.start() is True
        assert supervisor._thread is first_thread
        lock.replace_owner(None)
        assert reconciled.wait(2)
        reconciled.clear()
        lock.replace_owner("other-worker")
        clock["value"] = 2
        assert lock.lost.wait(2)
        assert stopped.wait(2)
        assert not supervisor.is_leader
        assert lock.release_calls == 0
        assert not reconciled.is_set()
        lock.replace_owner(None)
        assert reconciled.wait(2)
        assert supervisor._thread is first_thread
        assert supervisor.is_leader
    finally:
        supervisor.stop()
    assert lock.release_calls == 1
    assert lock.owner is None
    assert supervisor._thread is None
    assert len({ident for _name, ident in lock.calls + calls}) == 1


def test_stopping_standby_does_not_release_another_worker_lock(tmp_path: Path, monkeypatch):
    """停止备用 supervisor 不得释放他人持有的锁。"""
    lock = ControlledLock()
    supervisor = HostProcessSupervisor(runtime_root=tmp_path, leader_lock=lock, require_env_flag=False, leader_retry_interval=0.1)
    monkeypatch.setattr(supervisor, "reconcile_once", lambda: (_ for _ in ()).throw(AssertionError("standby reconciled")))
    assert supervisor.start() is True
    assert lock.attempted.wait(2)
    supervisor.stop()
    supervisor.stop()
    assert lock.owner == "previous-worker"
    assert lock.release_calls == 0


def test_worker_keeps_supervisor_when_initial_leader_lock_is_busy(tmp_path: Path, monkeypatch):
    """初始锁被占用时 worker 仍保留 supervisor 线程待接管。"""
    from src.apps.workers.management.commands.run_worker import _start_host_process_supervisor

    lock = ControlledLock()
    supervisor = HostProcessSupervisor(runtime_root=tmp_path, leader_lock=lock, leader_retry_interval=0.1)
    monkeypatch.setenv("TENON_HOST_DEVICE_AGENT", "1")
    monkeypatch.setattr("src.apps.core.host_process.supervisor.HostProcessSupervisor", lambda: supervisor)
    actual = _start_host_process_supervisor()
    try:
        assert actual is supervisor
        assert lock.attempted.wait(2)
        assert not supervisor.is_leader
        assert supervisor._thread.is_alive()
    finally:
        supervisor.stop()


def test_lock_exceptions_leave_supervisor_available_for_later_takeover(tmp_path: Path, monkeypatch):
    """锁获取异常后 supervisor 仍存活，锁空闲时可随后接管。"""
    lock = ControlledLock()
    original_acquire = lock.acquire
    failed = threading.Event()

    def acquire():
        """首次获取抛异常，之后走原实现。"""
        if not failed.is_set():
            failed.set()
            raise ConnectionError("temporary lock failure")
        return original_acquire()

    monkeypatch.setattr(lock, "acquire", acquire)
    reconciled = threading.Event()
    supervisor = HostProcessSupervisor(runtime_root=tmp_path, leader_lock=lock, require_env_flag=False, leader_retry_interval=0.1)
    monkeypatch.setattr("src.apps.core.host_process.supervisor.close_old_connections", lambda: None)
    monkeypatch.setattr(supervisor, "reconcile_once", reconciled.set)
    assert supervisor.start() is True
    try:
        assert failed.wait(2)
        assert not reconciled.is_set()
        lock.replace_owner(None)
        assert reconciled.wait(2)
    finally:
        supervisor.stop()
    assert lock.owner is None


def test_stop_uses_scheduler_owner_check_when_lease_has_changed(tmp_path: Path, monkeypatch):
    """租约属主变化时，停止流程用属主校验脚本避免误删他人锁。"""
    from src.apps.scheduler.locks import SchedulerLock

    class RedisState:
        """内存版 Redis 状态替身，支持 set/eval 语义。"""

        def __init__(self):
            """初始化属主与调用记录。"""
            self.owner = None
            self.calls = []

        def set(self, key, owner, *, nx, ex):
            """NX+EX 语义的键设置。"""
            assert nx and ex > 0
            if self.owner is not None:
                return False
            self.owner = owner
            return True

        def eval(self, script, count, key, owner, *args):
            """执行属主校验脚本：非属主不删除。"""
            self.calls.append((script, owner))
            assert count == 1
            if self.owner != owner:
                return 0
            if '"DEL"' in script:
                self.owner = None
            return 1

    client = RedisState()
    monkeypatch.setattr(SchedulerLock, "_redis_client", staticmethod(lambda: client))
    lock = SchedulerLock("owned-test", ttl=120)
    reconciled = threading.Event()
    supervisor = HostProcessSupervisor(runtime_root=tmp_path, leader_lock=lock, require_env_flag=False)
    monkeypatch.setattr("src.apps.core.host_process.supervisor.close_old_connections", lambda: None)
    monkeypatch.setattr(supervisor, "reconcile_once", reconciled.set)
    assert supervisor.start() is True
    try:
        assert reconciled.wait(2)
        assert client.owner == lock.owner
        client.owner = "replacement-worker"
    finally:
        supervisor.stop()
    assert client.owner == "replacement-worker"
    assert len(client.calls) == 1
    assert client.calls[0][1] == lock.owner
