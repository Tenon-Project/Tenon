"""真实 PostgreSQL 容量准入并发回归（对象/上游替身，不模拟数据库）。"""
import hashlib
import statistics
import threading
from concurrent.futures import ThreadPoolExecutor
from time import perf_counter
from unittest.mock import Mock, patch

import pytest
from django.db import connection, connections
from src.apps.package_proxy.models import Artifact, CachePolicy, DownloadAttempt, SourceGroup
from src.apps.package_proxy.services import catalog, maintenance, streams

pytestmark = pytest.mark.django_db(transaction=True)


def _fixture(size):
    group = SourceGroup.objects.create(group_id=f'capacity-{size}', name='capacity')
    snapshot = catalog.ensure_snapshot(group, 'capacity')
    Artifact.objects.bulk_create([
        Artifact(group=group, snapshot=snapshot, kind=Artifact.KIND_WHEEL,
                 original_filename=f'ready-{index}.whl', status=Artifact.STATUS_READY,
                 object_key=f'cache/ready-{index}', size_bytes=1024)
        for index in range(size)
    ], batch_size=500)
    return group, snapshot


def _claim(snapshot, filename, data):
    artifact = catalog.ensure_artifact(
        snapshot, kind=Artifact.KIND_WHEEL, original_filename=filename,
        sha256=hashlib.sha256(data).hexdigest(), source_url=f'https://example.org/{filename}',
    )
    claim = catalog.claim_download(artifact, holder=filename)
    assert claim
    return claim


def _measure(claims, data):
    barrier = threading.Barrier(len(claims))

    def chunks(*args, **kwargs):
        yield len(data)
        yield data

    def execute(claim):
        # 不包含首次建立连接时间，锁/聚合仍计入。
        connection.ensure_connection()
        seen = []
        def observed(call, sql, params, many, context):
            started = perf_counter()
            try:
                return call(sql, params, many, context)
            finally:
                seen.append((str(sql), (perf_counter()-started)*1000))

        barrier.wait(timeout=30)
        start = perf_counter()
        try:
            with connection.execute_wrapper(observed):
                streams.download(claim)
            result = 'succeeded'
        except maintenance.CapacityError:
            result = 'capacity'
        finally:
            elapsed = (perf_counter() - start) * 1000
            connections.close_all()
        sums = [(sql, ms) for sql, ms in seen if 'SUM(' in sql.upper()]
        locks = [ms for sql, ms in seen if 'FOR UPDATE' in sql.upper() and 'package_proxy_cachepolicy' in sql.lower()]
        return result, elapsed, len(sums), sum(ms for sql, ms in sums), sum(locks)

    client = Mock()
    client.put_object.return_value.etag = 'etag'
    with patch.object(streams, '_chunks', chunks), patch.object(streams, 'notify'),             patch.object(streams, 'get_s3_client', return_value=client),             patch.object(streams, 'get_s3_bucket', return_value='fixture'):
        with ThreadPoolExecutor(max_workers=len(claims)) as pool:
            return list(pool.map(execute, claims))


@pytest.mark.postgresql
def test_capacity_admission_scale():
    if connection.vendor != 'postgresql':
        pytest.skip("需要真实 PostgreSQL 行锁")
    _, snapshot = _fixture(200)
    policy = CachePolicy.load()
    policy.max_cache_bytes = 10**9
    policy.lru_eviction_enabled = False
    policy.save()
    data = b'x' * 32
    for count in (1, 4, 16):
        claims = [_claim(snapshot, f'new-{count}-{idx}.whl', data) for idx in range(count)]
        result = _measure(claims, data)
        assert {row[0] for row in result} == {'succeeded'}
        assert all(row[2] <= 3 for row in result), result
        print(f'PyPI count={count} p50_ms={statistics.median(row[1] for row in result):.3f} max_ms={max(row[1] for row in result):.3f} SUM_queries={[row[2] for row in result]} SUM_ms={sum(row[3] for row in result):.3f} max_policy_lock_ms={max(row[4] for row in result):.3f}')
        assert not DownloadAttempt.objects.filter(pk__in=[c.attempt.pk for c in claims], result='pending').exists()
    assert maintenance.current_usage_bytes() == 200*1024 + (1+4+16)*32


@pytest.mark.postgresql
def test_capacity_lock_prevents_overcommit_and_recovers():
    if connection.vendor != 'postgresql':
        pytest.skip("需要真实 PostgreSQL 行锁")
    _, snapshot = _fixture(200)
    policy = CachePolicy.load()
    policy.max_cache_bytes = 200*1024 + 32
    policy.lru_eviction_enabled = False
    policy.save()
    data = b'x' * 32
    claims = [_claim(snapshot, f'compete-{idx}.whl', data) for idx in range(16)]
    result = _measure(claims, data)
    assert [row[0] for row in result].count('succeeded') == 1, result
    assert [row[0] for row in result].count('capacity') == 15, result
    assert maintenance.current_usage_bytes() == policy.max_cache_bytes
    assert not DownloadAttempt.objects.filter(result='pending').exists()


@pytest.mark.postgresql
def test_unlimited_policy_skips_capacity_aggregates():
    if connection.vendor != 'postgresql':
        pytest.skip("需要真实 PostgreSQL 行锁")
    _, snapshot = _fixture(200)
    policy = CachePolicy.load()
    policy.max_cache_bytes = 0
    policy.save()
    data = b'x' * 32
    claims = [_claim(snapshot, f'unlimited-{idx}.whl', data) for idx in range(4)]
    result = _measure(claims, data)
    assert {row[0] for row in result} == {'succeeded'}
    assert {row[2] for row in result} == {0}, result
    print(f'PyPI unlimited count=4 SUM_queries={[row[2] for row in result]} max_ms={max(row[1] for row in result):.3f}')
    assert maintenance.current_usage_bytes() == 200*1024 + 4*32
