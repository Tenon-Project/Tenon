"""过期 SSH 清理的宿主真实限流、分页删除和持久续跑回归。"""
from __future__ import annotations

from collections import Counter, deque
import base64
import struct
from threading import RLock
from types import SimpleNamespace
from uuid import uuid4

import pytest

import backend
from backend.services.workspace_ssh_session import WorkspaceSshSessionService, _fingerprint
from src.plugin_sdk.data import PageDTO, RecordDTO, RecordKey
from src.plugin_sdk.errors import PluginRateLimitError


class _CleanupStore:
    """模拟数据仓库的测试替身，提供用户映射查询。"""

    def get_user_mapping(self, user_id):
        """返回用户映射信息。"""
        return {"username": f"sm-u-{user_id}", "state": "active", "gitea_user_id": user_id}


def _public_key(value: int) -> str:
    """构造 Ed25519 公钥字符串（测试用）。"""
    data = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes([value]) * 32
    return "ssh-ed25519 " + base64.b64encode(data).decode("ascii")


@pytest.fixture
def scenario(monkeypatch):
    """构造完整测试场景：时钟、网关、服务、调用记录与行数据。"""
    import django
    django.setup()
    from src.apps.plugin.core import sdk_adapter

    clock = [120.0]
    monkeypatch.setattr(sdk_adapter, 'time', SimpleNamespace(monotonic=lambda: clock[0]))
    # Worker wall clock selects the round-robin directory page; use controlled
    # time without altering global time.monotonic used by pytest/Redis.
    monkeypatch.setattr(backend, 'time', SimpleNamespace(time=lambda: clock[0]), raising=False)
    gateway = object.__new__(sdk_adapter.PluginCapabilityGateway)
    gateway._rate_lock = RLock()
    gateway._rate_windows = {}
    logs = []
    monkeypatch.setattr(backend, 'Log', SimpleNamespace(warning=logs.append))
    calls = []
    rows = {i: [] for i in range(1, 36)}
    queue = deque()

    class Client:
        """经宿主限流检查的伪 Gitea 客户端，模拟密钥查询与删除。"""

        def request(self, method, endpoint, *, params=None):
            """模拟 Gitea API 请求：先做宿主速率检查，再按方法查询或删除密钥。"""
            gateway._check_rate('network.request', max_calls=30, window_seconds=10.0)
            calls.append((method, endpoint, params))
            user_id = int(endpoint.split('/')[3 if method == 'DELETE' else 2].removeprefix('sm-u-'))
            if method == 'GET':
                start = (params['page'] - 1) * params['limit']
                return rows[user_id][start:start + params['limit']]
            assert method == 'DELETE'
            key_id = int(endpoint.rsplit('/', 1)[-1])
            rows[user_id][:] = [key for key in rows[user_id] if key['id'] != key_id]

    service = WorkspaceSshSessionService(client=Client(), store=_CleanupStore(), cleanup_secret='s'*64, now=lambda: 2000)

    def key(user_id, key_id, expiry=None, kind='ws', signer=None):
        """构造伪 SSH 公钥记录；给定过期时间时生成与清理服务匹配的标题。"""
        pub = _public_key(key_id % 256)
        title = 'personal' if expiry is None else service._title(
            signer or user_id, expiry, str(uuid4()), _fingerprint(pub), kind,
        )
        return {'id': key_id, 'title': title, 'key': pub}

    class Repo:
        """模拟分页查询用户目录的伪数据仓库。"""

        def list(self, query):
            """按查询返回分页用户目录；页大小固定为 20。"""
            assert query.page_size == 20
            users = list(rows)[(query.page - 1) * 20:query.page * 20]
            return PageDTO(tuple(RecordDTO(RecordKey(user), {'user_id': user}) for user in users), len(rows), query.page, 20)

    def enqueue(queue_name, task, payload, *, delay_seconds, coalesce_key):
        """模拟延迟任务入队：校验队列名与任务名后追加到本地队列。"""
        assert queue_name == 'default' and task == 'scm_gitea.workspace_ssh_cleanup'
        assert delay_seconds >= 11
        queue.append((payload, delay_seconds, coalesce_key))

    plugin = SimpleNamespace(_workspace_ssh_session_service=lambda **kwargs: service,
        ctx=SimpleNamespace(data=SimpleNamespace(repository=lambda name: Repo())), host_enqueue_task=enqueue)
    monkeypatch.setattr(backend, '_plugin_instance', plugin)
    return SimpleNamespace(clock=clock, gateway=gateway, service=service, calls=calls,
                           rows=rows, queue=queue, key=key, logs=logs, plugin=plugin)


def test_multiphase_cleanup_retries_real_host_rate_limit_and_never_skips_shifted_pages(scenario):
    """多阶段清理重试真实宿主限流，永不跳过移位页面。"""
    s = scenario
    # Personal keys occupy the first 100 entries; later pages contain many
    # expiring keys, which shift on deletion and exceed an entire host window.
    s.rows[1] = [s.key(1, k) for k in range(1, 101)]
    s.rows[1] += [s.key(1, k, 1900, 'editor' if k % 2 else 'ws') for k in range(101, 230)]
    s.rows[1] += [s.key(1, 230, 3000), s.key(1, 231, 1900, signer=2)]
    for i in range(2, 36):
        s.rows[i] = [s.key(i, 1), s.key(i, 2, 1900)]
    # Simulate unrelated host traffic: first GETs + a DELETE fit, then actual
    # SDK limiter raises, forcing delayed persistence of the same user/page.
    for _ in range(27):
        s.gateway._check_rate('network.request', max_calls=30, window_seconds=10.0)
    stats = backend._workspace_ssh_cleanup_worker({'page': 1})
    assert stats['throttled'] and stats['deferred']
    assert s.queue[0][0]['user_id'] == 1 and s.queue[0][0]['key_page'] == 2
    assert len(s.calls) == 3
    assert len(s.rows[1]) == 230  # One successful deletion *before* the rate exception.
    assert s.logs and 'rate limit' in s.logs[0]

    batches = 0
    paths = Counter()
    while s.queue:
        payload, delay, coalesce_key = s.queue.popleft()
        s.clock[0] += delay
        before = len(s.calls)
        stats = backend._workspace_ssh_cleanup_worker(payload)
        assert len(s.calls) - before <= 10
        assert not stats['throttled'] and not stats['failed']
        paths[payload['page']] += 1
        if s.queue:
            assert s.queue[-1][2] != coalesce_key  # Not self-coalesced while ACK pending.
        batches += 1
        assert batches < 100
    assert set(paths) == {1}
    assert [key['id'] for key in s.rows[1]] == [*range(1, 101), 230, 231]
    assert all([key['id'] for key in s.rows[i]] == [1] for i in range(2, 21))
    assert all([key['id'] for key in s.rows[i]] == [1, 2] for i in range(21, 36))
    # Next eligible minute chooses page 2, not another entire directory scan.
    s.clock[0] = (int(s.clock[0]) // 120 + 1) * 120 + 60
    backend._workspace_ssh_cleanup_worker({'page': 1})
    while s.queue:
        payload, delay, _ = s.queue.popleft()
        assert payload['page'] == 2
        s.clock[0] += delay
        backend._workspace_ssh_cleanup_worker(payload)
    assert all([key['id'] for key in s.rows[i]] == [1] for i in range(21, 36))
    # Repeat the scan: no more deletes, including forged/unexpired keys.
    before = sum(call[0] == 'DELETE' for call in s.calls)
    for minute in (0, 1):
        s.clock[0] = (int(s.clock[0]) // 120 + 1) * 120 + minute * 60
        backend._workspace_ssh_cleanup_worker({'page': 1})
        while s.queue:
            payload, delay, _ = s.queue.popleft()
            s.clock[0] += delay
            backend._workspace_ssh_cleanup_worker(payload)
    assert sum(call[0] == 'DELETE' for call in s.calls) == before


def test_retry_enqueue_failure_is_not_acknowledged(scenario):
    """重试入队失败时不确认投递。"""
    s = scenario
    for _ in range(30):
        s.gateway._check_rate('network.request', max_calls=30, window_seconds=10.0)
    def unavailable(*args, **kwargs):
        """模拟队列不可用，始终抛出 RuntimeError。"""
        raise RuntimeError('queue unavailable')
    s.plugin.host_enqueue_task = unavailable
    with pytest.raises(RuntimeError, match='queue unavailable'):
        backend._workspace_ssh_cleanup_worker({'page': 1})


@pytest.mark.parametrize('payload', [
    {'page': True}, {'offset': 20}, {'key_page': 2}, {'user_id': False}, {'lane': 2}, {'unknown': 1},
])
def test_invalid_cursor_is_rejected_before_network(scenario, payload):
    """非法游标在网络请求前被拒绝。"""
    with pytest.raises(ValueError):
        backend._workspace_ssh_cleanup_worker(payload)
    assert not scenario.calls


def test_round_robin_recomputes_total_after_growth_and_old_explicit_page_is_compatible(scenario):
    """轮询在增长后重算总数，旧显式页面保持兼容。"""
    s = scenario
    for i in range(1, 42):
        s.rows[i] = [s.key(i, 1, 1900)]
    # Three directory pages, each gets one scheduled turn; drain each short
    # batch before the following minute, preserving delayed work.
    for minute in (3, 4, 5):
        s.clock[0] = minute * 60.0
        backend._workspace_ssh_cleanup_worker({'page': 1})
        while s.queue:
            payload, delay, _ = s.queue.popleft()
            assert payload['page'] == minute % 3 + 1
            s.clock[0] += delay
            backend._workspace_ssh_cleanup_worker(payload)
    assert not any(s.rows.values())
    # An older queued page >1 payload still addresses that exact page (not the
    # current rotation) and a shrinking catalog no longer causes a phantom tail.
    for i in range(36, 42):
        del s.rows[i]
    s.rows[21] = [s.key(21, 2, 1900)]
    s.clock[0] = 480.0
    backend._workspace_ssh_cleanup_worker({'page': 2})
    while s.queue:
        payload, delay, _ = s.queue.popleft()
        assert payload['page'] == 2
        s.clock[0] += delay
        backend._workspace_ssh_cleanup_worker(payload)
    assert not s.rows[21]
    assert not backend._workspace_ssh_cleanup_worker({'page': 3})['deferred']


def test_shifted_user_cursor_restarts_current_directory_page(scenario):
    """移位的用户游标重启当前目录页面。"""
    s = scenario
    # 2nd page of a user cannot transfer to another user after a mapping
    # insertion/removal shifts offset; the newly visible user must be read at 1.
    s.rows[1] = [s.key(1, 1, 1900)]
    old_cursor = {'page': 1, 'offset': 0, 'key_page': 2, 'user_id': 2, 'lane': 1}
    backend._workspace_ssh_cleanup_worker(old_cursor)
    assert s.calls[0] == ('GET', '/users/sm-u-1/keys', {'page': 1, 'limit': 100})
    assert not s.rows[1]
