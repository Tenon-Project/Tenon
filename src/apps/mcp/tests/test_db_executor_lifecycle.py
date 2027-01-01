"""数据库异步桥的连接所有权、异常与事务边界回归。"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import subprocess
import sys
import threading

import pytest
from asgiref.sync import async_to_sync, sync_to_async
from django.db import connections, transaction

from src.util.async_utils import owned_database_sync_to_async

pytestmark = pytest.mark.django_db(transaction=True)


def _probe(*, query=False, fail=False):
    db = connections["default"]
    if query:
        with db.cursor() as cursor:
            cursor.execute("SELECT 1")
            assert cursor.fetchone() == (1,)
    if fail:
        raise ValueError("probe")
    memory = db.vendor == "sqlite" and db.is_in_memory_db()
    return threading.get_ident(), id(db), db.connection is not None, memory


@pytest.mark.parametrize("thread_sensitive", [False, True])
@pytest.mark.parametrize("max_age", [0, 60])
def test_owned_connection_closed_on_success_and_error(thread_sensitive, max_age, monkeypatch):
    monkeypatch.setitem(connections["default"].settings_dict, "CONN_MAX_AGE", max_age)

    async def run():
        if not thread_sensitive:
            asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=1))
        bridge = owned_database_sync_to_async(_probe, thread_sensitive=thread_sensitive)
        inspect = sync_to_async(_probe, thread_sensitive=thread_sensitive)
        await sync_to_async(connections.close_all, thread_sensitive=thread_sensitive)()
        before = await bridge(query=True)
        after = await inspect()
        assert before[:2] == after[:2]
        assert before[2] is True
        assert after[2] is before[3]

        with pytest.raises(ValueError, match="probe"):
            await bridge(query=True, fail=True)
        after_error = await inspect()
        assert after_error[:2] == before[:2]
        assert after_error[2] is before[3]

    asyncio.run(run())


def test_thread_sensitive_bridge_preserves_caller_transaction():
    main = connections["default"]
    owner = threading.get_ident()

    async def invoke():
        return await owned_database_sync_to_async(_probe, thread_sensitive=True)(query=True)

    with transaction.atomic():
        raw = main.connection
        assert raw is not None and main.in_atomic_block
        result = async_to_sync(invoke)()
        assert result[:2] == (owner, id(main))
        assert main.connection is raw
        assert main.in_atomic_block
        assert not main.get_autocommit()
        transaction.set_rollback(True)
    assert main.connection is raw
    assert not main.in_atomic_block


def test_non_thread_sensitive_bridge_does_not_touch_caller_transaction():
    main = connections["default"]
    owner = threading.get_ident()

    async def invoke():
        return await owned_database_sync_to_async(_probe, thread_sensitive=False)(query=True)

    with transaction.atomic():
        raw = main.connection
        result = async_to_sync(invoke)()
        assert result[0] != owner
        assert main.connection is raw and main.in_atomic_block
        transaction.set_rollback(True)


def test_thread_sensitive_bridge_closes_owned_alias_on_error_but_preserves_caller(tmp_path):
    # Use independent configured aliases rather than bypass Django's test DB allowlist.
    script = """
import sys
from pathlib import Path
from django.conf import settings
aliases = ("default", "secondary", "tertiary")
settings.configure(INSTALLED_APPS=[], DATABASES={
    alias: {"ENGINE": "django.db.backends.sqlite3", "NAME": str(Path(sys.argv[1]) / f"{alias}.sqlite3")}
    for alias in aliases
})
import django
django.setup()
from asgiref.sync import async_to_sync
from django.db import connections, transaction
from src.util.async_utils import owned_database_sync_to_async
main = connections["default"]
def failing():
    for alias in aliases[1:]:
        with connections[alias].cursor() as cursor:
            cursor.execute("SELECT 1")
            assert cursor.fetchone() == (1,)
    raise ValueError("probe")
async def invoke():
    return await owned_database_sync_to_async(failing, thread_sensitive=True)()
with transaction.atomic():
    raw = main.connection
    try:
        async_to_sync(invoke)()
    except ValueError as error:
        assert str(error) == "probe"
    else:
        raise AssertionError("missing callback error")
    assert main.connection is raw and main.in_atomic_block
    assert all(connections[alias].connection is None for alias in aliases[1:])
    transaction.set_rollback(True)
connections.close_all()
"""
    subprocess.run([sys.executable, "-c", script, str(tmp_path)], check=True, timeout=10)


def test_cancelled_async_wait_closes_owned_connection_when_worker_finishes():
    opened = threading.Event()
    release = threading.Event()
    owner = []

    def slow():
        owner.append(_probe(query=True))
        opened.set()
        assert release.wait(3)

    async def run():
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=1))
        task = asyncio.create_task(owned_database_sync_to_async(slow, thread_sensitive=False)())
        try:
            for _ in range(3000):
                if opened.is_set():
                    break
                await asyncio.sleep(0.001)
            assert opened.is_set()
            task.cancel()
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        after = await sync_to_async(_probe, thread_sensitive=False)()
        assert after[:2] == owner[0][:2]
        assert after[2] is owner[0][3]

    asyncio.run(run())
