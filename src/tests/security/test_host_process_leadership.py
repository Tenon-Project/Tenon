import threading
from pathlib import Path

from src.apps.core.host_process.supervisor import HostProcessSupervisor


class ControlledLock:
    def __init__(self):
        self.owner = "previous-worker"
        self.mutex = threading.Lock()
        self.attempted = threading.Event()
        self.lost = threading.Event()
        self.calls = []
        self.release_calls = 0

    def acquire(self):
        with self.mutex:
            self.calls.append(("acquire", threading.get_ident()))
            self.attempted.set()
            if self.owner is not None:
                return False
            self.owner = "current-worker"
            return True

    def refresh(self):
        with self.mutex:
            self.calls.append(("refresh", threading.get_ident()))
            if self.owner != "current-worker":
                self.lost.set()
                return False
            return True

    def release(self):
        with self.mutex:
            self.release_calls += 1
            self.calls.append(("release", threading.get_ident()))
            if self.owner != "current-worker":
                return False
            self.owner = None
            return True

    def replace_owner(self, owner):
        with self.mutex:
            self.owner = owner


def test_standby_takes_over_and_reacquires_on_same_thread_after_lock_loss(tmp_path: Path, monkeypatch):
    lock = ControlledLock()
    clock = {"value": 0}
    reconciled = threading.Event()
    stopped = threading.Event()
    calls = []
    supervisor = HostProcessSupervisor(runtime_root=tmp_path, leader_lock=lock, require_env_flag=False, reconcile_interval=0.1, leader_retry_interval=0.1, lock_refresh_interval=1, clock=lambda: clock["value"])
    monkeypatch.setattr("src.apps.core.host_process.supervisor.close_old_connections", lambda: None)

    def reconcile():
        assert supervisor.is_leader
        assert lock.owner == "current-worker"
        calls.append(("reconcile", threading.get_ident()))
        reconciled.set()

    def terminate():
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
    lock = ControlledLock()
    original_acquire = lock.acquire
    failed = threading.Event()

    def acquire():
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
    from src.apps.scheduler.locks import SchedulerLock

    class RedisState:
        def __init__(self):
            self.owner = None
            self.calls = []

        def set(self, key, owner, *, nx, ex):
            assert nx and ex > 0
            if self.owner is not None:
                return False
            self.owner = owner
            return True

        def eval(self, script, count, key, owner, *args):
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
