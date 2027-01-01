"""真实 Redis 原子 API 调用计数、混合版本兼容和失败恢复。"""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest
import redis
from django.conf import settings
from django.core.cache import cache
from django.test import RequestFactory, override_settings

from src.middleware import APICallCounterMiddleware as mod


@pytest.fixture
def counters():
    """每个用例使用独立键前缀，避免计数/待刷写索引污染其他 Redis 测试。"""
    prefix = f"api-counter-test:{uuid4().hex}"
    config = {**settings.CACHES["default"], "KEY_PREFIX": prefix}
    with override_settings(CACHES={**settings.CACHES, "default": config}):
        client = mod._api_count_redis_client(cache.make_key(mod._API_COUNT_PENDING_INDEX_KEY))
        assert client is not None, "此回归必须使用真实的 Django RedisCache"
        mod.degraded_reset_state()
        try:
            yield client
        finally:
            keys = list(client.scan_iter(match=f"{prefix}:*"))
            if keys:
                client.delete(*keys)
            mod.degraded_reset_state()


def _count(path: str, minute: int) -> int:
    return cache.get(mod._api_count_key(path, minute), 0)


def _members(client):
    raw = client.zrange(cache.make_key(mod._API_COUNT_PENDING_INDEX_KEY), 0, -1)
    return {
        mod._parse_pending_marker(mod._marker_from_physical_key(item.decode()))
        for item in raw
    }


def test_concurrent_requests_preserve_exact_counts_and_old_worker_keys(counters):
    minute = 54321
    paths = ["/api/a", "/api/b"]
    middleware = mod.APICallCounterMiddleware(lambda _: Mock(status_code=200))

    def hit(i):
        request = RequestFactory().get(paths[i % 2])
        if i % 3 == 0:
            # 滚动更新过程中，尚未升级的进程仍用旧缓存接口写相同物理键。
            middleware.count_all_api_call()
            middleware.count_api_path_call(request)
        else:
            middleware(request)

    with patch.object(mod.time, "time", return_value=minute * 60.0):
        with ThreadPoolExecutor(max_workers=12) as pool:
            list(pool.map(hit, range(360)))
    assert _count("all", minute) == 360
    assert [_count(path, minute) for path in paths] == [180, 180]
    assert _members(counters) == {(minute, "all"), *((minute, path) for path in paths)}


def test_ttl_not_extended_on_repeated_request_and_long_marker_is_reversible(counters):
    minute = 100
    path = "/api/" + "长" * 200 + "x"
    mod._count_api_request(path, minute)
    key = cache.make_key(mod._api_count_key(path, minute))
    marker = cache.make_key(mod.api_count_cache_key(mod._pending_marker_key(path, minute)))
    index = cache.make_key(mod._API_COUNT_PENDING_INDEX_KEY)
    # 缩短已有 TTL，再请求不应重置到 2h，也不等待墙钟。
    for item in (key, marker, index):
        assert counters.expire(item, 45)
    assert mod._count_api_request(path, minute) is True
    assert _count(path, minute) == 2
    assert _members(counters) == {(minute, "all"), (minute, path)}
    assert all(0 < counters.ttl(item) <= 45 for item in (key, marker, index))
    assert len(key.encode()) <= 250
    assert len(marker.encode()) <= 250


def test_object_ticket_bucketing_and_plugin_static_exclusion(counters):
    from src.apps.s3_storage.tickets import OBJECT_PROXY_PREFIX

    minute = 321
    middleware = mod.APICallCounterMiddleware(lambda _: Mock(status_code=200))
    with patch.object(mod.time, "time", return_value=minute * 60.0):
        middleware(RequestFactory().get(OBJECT_PROXY_PREFIX + "a" * 120))
        middleware(RequestFactory().get(OBJECT_PROXY_PREFIX + "b" * 120))
        middleware(RequestFactory().get("/api/plugins/example/static/file.js"))
    assert _count("all", minute) == 2
    assert _count(OBJECT_PROXY_PREFIX, minute) == 2
    assert _members(counters) == {(minute, "all"), (minute, OBJECT_PROXY_PREFIX)}


def test_index_failure_preserves_counts_and_recovers_registration(counters):
    path, minute = "/api/recover", 111
    index = cache.make_key(mod._API_COUNT_PENDING_INDEX_KEY)
    counters.set(index, "incorrect-type")
    with patch.object(mod, "degraded_note_failure") as failure:
        assert mod._count_api_request(path, minute) is True
        failure.assert_called_once()
    assert _count("all", minute) == _count(path, minute) == 1
    for bucket in ("all", path):
        marker = mod.api_count_cache_key(mod._pending_marker_key(bucket, minute))
        assert cache.get(marker) is None
    counters.delete(index)
    mod._count_api_request(path, minute)
    assert _count("all", minute) == _count(path, minute) == 2
    assert _members(counters) == {(minute, "all"), (minute, path)}
    # 旧版本索引登记途中失败、遗留已有标记时，也可修复缺失的成员。
    raw_member = cache.make_key(mod._pending_marker_key(path, minute))
    counters.zrem(index, raw_member)
    assert cache.get(mod.api_count_cache_key(mod._pending_marker_key(path, minute))) == 1
    mod._count_api_request(path, minute)
    assert _members(counters) == {(minute, "all"), (minute, path)}
    assert _count("all", minute) == _count(path, minute) == 3


def test_one_corrupt_counter_does_not_lose_other_bucket(counters):
    path, minute = "/api/corrupt", 111
    counters.set(cache.make_key(mod._api_count_key(path, minute)), "not-an-integer")
    with patch.object(mod, "degraded_note_failure") as failure:
        assert mod._count_api_request(path, minute) is True
        failure.assert_called_once()
    assert _count("all", minute) == 1
    assert _members(counters) == {(minute, "all")}


def test_real_evalsha_cold_and_warm_requests(counters):
    script = f"{mod._API_COUNT_SCRIPT}\n-- {uuid4().hex}"
    digest = sha1(script.encode(), usedforsecurity=False).hexdigest()
    commands = []
    original = redis.connection.Connection.send_command

    def capture(connection, *args, **kwargs):
        if args[0] in ("EVALSHA", "EVAL"):
            commands.append(args[0])
        return original(connection, *args, **kwargs)

    with (
        patch.object(mod, "_API_COUNT_SCRIPT", script),
        patch.object(mod, "_API_COUNT_SCRIPT_SHA", digest),
        patch.object(redis.connection.Connection, "send_command", capture),
    ):
        mod._count_api_request("/api/cold", 1)
        mod._count_api_request("/api/cold", 1)
    assert commands == ["EVALSHA", "EVAL", "EVALSHA"]
    assert _count("all", 1) == _count("/api/cold", 1) == 2


def test_lost_ack_never_replays_a_successful_script(counters):
    path, minute = "/api/lost-ack", 321
    mod._count_api_request(path, minute)  # 加载本脚本，随后执行 EVALSHA
    original = redis.Redis.parse_response
    successful_responses = []

    def lose_reply(client, connection, command, **options):
        response = original(client, connection, command, **options)
        if command == "EVALSHA":
            successful_responses.append(response)
            raise redis.TimeoutError("lost response after Redis executed script")
        return response

    with (
        patch.object(redis.Redis, "parse_response", lose_reply),
        patch.object(mod, "degraded_note_failure") as failure,
        patch.object(mod.time, "time", return_value=minute * 60.0),
    ):
        response = Mock(status_code=200)
        middleware = mod.APICallCounterMiddleware(lambda _: response)
        assert middleware(RequestFactory().get(path)) is response
        failure.assert_called_once()
    assert len(successful_responses) == 1
    assert _count(path, minute) == _count("all", minute) == 2


def test_closed_minute_flush_uses_original_markers_and_exact_counts(counters):
    minute, path = 456, "/api/flush"
    mod._count_api_request(path, minute)
    mod._count_api_request(path, minute)
    with patch.object(mod, "_persist_to_tdengine", return_value=True) as persist:
        assert mod.flush_pending_api_call_counts(now=(minute + 1) * 60.0) == 2
        assert set(call.args for call in persist.call_args_list) == {
            ("all", "all", minute), (path, path, minute),
        }
        assert _members(counters) == {(minute, "all"), (minute, path)}
        for call in persist.call_args_list:
            call.kwargs["on_success"]()
            call.kwargs["on_finished"]()
    assert _members(counters) == set()
    assert _count("all", minute) == _count(path, minute) == 2


def test_unsupported_client_and_script_acl_fallback(counters):
    minute, path = 123, "/api/fallback"
    with patch.object(mod, "get_redis_client", return_value=Mock(spec=redis.RedisCluster)):
        assert mod._count_api_request(path, minute) is False
    with (
        patch.object(mod, "_execute_count_script_once", side_effect=redis.exceptions.NoPermissionError("eval denied")),
        patch.object(mod.time, "time", return_value=minute * 60.0),
    ):
        middleware = mod.APICallCounterMiddleware(lambda _: Mock(status_code=200))
        assert middleware(RequestFactory().get(path)).status_code == 200
    assert _count("all", minute) == _count(path, minute) == 1
    assert _members(counters) == {(minute, "all"), (minute, path)}
