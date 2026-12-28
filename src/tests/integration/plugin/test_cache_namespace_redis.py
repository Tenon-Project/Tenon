"""插件缓存命名空间在真实 Redis 上的隔离、脱敏、竞态与恢复集成测试。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured

from src.apps.plugin.core.data_contracts import CacheKeyFieldGrant, CacheNamespaceGrant
from src.apps.plugin.core.plugin_cache import PluginCacheGateway
from src.plugin_sdk.cache_namespace import CacheKey, CacheRead, CacheWrite
from src.util.redis_client import get_redis_client


pytestmark = pytest.mark.integration


def _redis_client():
    """获取可 ping 通的 Redis 客户端；不可用时跳过整个用例。"""
    try:
        client = get_redis_client(write=True)
        client.ping()
    except (ImproperlyConfigured, OSError, ConnectionError) as exc:
        pytest.skip(f"requires reachable Django Redis cache backend: {exc}")
    return client


def _grant(*, sensitive: bool = False) -> CacheNamespaceGrant:
    """构造 state 命名空间授权（含类型化键字段与 TTL/大小上限）。"""
    return CacheNamespaceGrant(
        name="state",
        operations=frozenset({"get", "set", "add", "delete"}),
        key_fields=(CacheKeyFieldGrant(name="record_id", value_type="uuid"),),
        default_ttl_seconds=60,
        max_ttl_seconds=300,
        max_value_bytes=4096,
        loss_tolerance="recoverable",
        recovery="rebuild_from_authoritative_record",
        sensitive=sensitive,
    )


def _key(value: UUID | None = None) -> CacheKey:
    """构造携带 record_id 的逻辑缓存键（缺省生成随机 UUID）。"""
    return CacheKey({"record_id": value or uuid4()})


def _cleanup(gateway: PluginCacheGateway, key: CacheKey) -> None:
    """删除测试写入的缓存键，避免污染共享 Redis。"""
    gateway.call("state", "delete", CacheRead(key=key))


def test_real_redis_isolates_same_logical_key_between_plugins() -> None:
    """真实 Redis 上不同插件的同名逻辑键互不可见（命名空间隔离）。"""
    _redis_client()
    key = _key()
    first = PluginCacheGateway(plugin_id="redis-integration-a", grants=(_grant(),))
    second = PluginCacheGateway(plugin_id="redis-integration-b", grants=(_grant(),))
    try:
        first.call("state", "set", CacheWrite(key=key, value={"owner": "a"}, ttl_seconds=60))
        second.call("state", "set", CacheWrite(key=key, value={"owner": "b"}, ttl_seconds=60))

        assert first.call("state", "get", CacheRead(key=key)) == {"owner": "a"}
        assert second.call("state", "get", CacheRead(key=key)) == {"owner": "b"}
        assert first._canonical_key(_grant(), CacheRead(key=key)) != second._canonical_key(
            _grant(), CacheRead(key=key)
        )
    finally:
        _cleanup(first, key)
        _cleanup(second, key)


def test_real_redis_sensitive_namespace_stores_no_plaintext_or_logical_uuid() -> None:
    """敏感命名空间：Redis 中不得出现明文值与逻辑 UUID，读取仍还原原值。"""
    client = _redis_client()
    grant = _grant(sensitive=True)
    gateway = PluginCacheGateway(plugin_id="redis-sensitive", grants=(grant,))
    logical_uuid = UUID("00000000-0000-0000-0000-000000000123")
    key = _key(logical_uuid)
    physical_key = gateway._canonical_key(grant, CacheRead(key=key))
    try:
        gateway.call(
            "state",
            "set",
            CacheWrite(key=key, value={"token": "redis-secret-plaintext"}, ttl_seconds=60),
        )
        stored = client.get(cache.make_key(physical_key))

        assert stored is not None
        assert b"redis-secret-plaintext" not in stored
        assert str(logical_uuid).encode("ascii") not in stored
        assert str(logical_uuid) not in physical_key
        assert gateway.call("state", "get", CacheRead(key=key)) == {
            "token": "redis-secret-plaintext"
        }
    finally:
        _cleanup(gateway, key)


def test_real_redis_cache_add_race_has_exactly_one_winner() -> None:
    """8 线程并发 add 同一键：恰好一个胜者，其余全部失败。"""
    _redis_client()
    grant = _grant()
    gateway = PluginCacheGateway(plugin_id="redis-add-race", grants=(grant,))
    key = _key()
    barrier = Barrier(8)

    def attempt(value: int) -> bool:
        """对齐起跑后尝试 add 写入，返回是否成功。"""
        barrier.wait(timeout=5)
        return bool(
            gateway.call(
                "state",
                "add",
                CacheWrite(key=key, value={"winner": value}, ttl_seconds=60),
            )
        )

    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(attempt, range(8)))

        assert results.count(True) == 1
        assert results.count(False) == 7
        stored = gateway.call("state", "get", CacheRead(key=key))
        assert stored["winner"] == results.index(True)
    finally:
        _cleanup(gateway, key)


def test_real_redis_loss_is_rebuilt_from_authoritative_record() -> None:
    """缓存丢失后可从权威记录重建（delete 模拟丢失 → 重写恢复）。"""
    client = _redis_client()
    grant = _grant()
    gateway = PluginCacheGateway(plugin_id="redis-recovery", grants=(grant,))
    key = _key()
    authoritative = {"state": "ready", "version": 7}
    physical_key = gateway._canonical_key(grant, CacheRead(key=key))
    try:
        gateway.call("state", "set", CacheWrite(key=key, value=authoritative, ttl_seconds=60))
        assert client.delete(cache.make_key(physical_key)) == 1
        assert gateway.call("state", "get", CacheRead(key=key, default=None)) is None

        rebuilt = dict(authoritative)
        gateway.call("state", "set", CacheWrite(key=key, value=rebuilt, ttl_seconds=60))

        assert gateway.call("state", "get", CacheRead(key=key)) == authoritative
    finally:
        _cleanup(gateway, key)
