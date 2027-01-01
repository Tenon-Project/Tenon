"""API 调用计数中间件的降级、TDengine 落盘与待刷写索引测试。"""
from unittest.mock import Mock, patch

import time

from django.core.cache import cache
from django.test import RequestFactory, SimpleTestCase

from src.middleware.APICallCounterMiddleware import APICallCounterMiddleware


class APICallCounterMiddlewareTests(SimpleTestCase):
    """API 调用计数中间件的行为测试。"""

    def setUp(self):
        """清空缓存，保证计数从零开始。"""
        super().setUp()
        cache.clear()

    def tearDown(self):
        """用例结束后再次清空缓存。"""
        cache.clear()
        super().tearDown()

    def test_cache_write_failure_does_not_fail_api_request(self):
        """缓存写入失败不得影响 API 请求正常返回。"""
        request = RequestFactory().get("/api/auth/status")
        response = Mock(status_code=200)
        middleware = APICallCounterMiddleware(lambda req: response)

        with (
            patch("src.middleware.APICallCounterMiddleware._api_count_redis_client", return_value=None),
            patch("src.middleware.APICallCounterMiddleware.cache.add", side_effect=RuntimeError("redis down")),
        ):
            result = middleware(request)

        self.assertIs(result, response)

    def test_cache_key_failure_does_not_fail_api_request(self):
        """缓存键构造失败同样不得影响 API 请求。"""
        request = RequestFactory().get("/api/auth/status")
        response = Mock(status_code=200)
        middleware = APICallCounterMiddleware(lambda req: response)
        with patch("src.middleware.APICallCounterMiddleware.cache.make_key", side_effect=RuntimeError("cache down")):
            self.assertIs(middleware(request), response)

    def test_tdengine_persist_runs_when_circuit_is_closed(self):
        """熔断关闭时应安排一次 TDengine 落盘。"""
        current_minute = 123456
        with (
            patch("src.middleware.APICallCounterMiddleware.cache.get", return_value=3),
            patch("src.middleware.APICallCounterMiddleware.transaction.on_commit", side_effect=lambda callback: callback()),
            patch("src.middleware.APICallCounterMiddleware._schedule_tdengine_api_count_write") as mock_write,
        ):
            from src.middleware import APICallCounterMiddleware as module

            module._TDENGINE_API_COUNT_DISABLED_UNTIL = 0.0
            APICallCounterMiddleware._persist_to_tdengine('all', 'all', current_minute)

        mock_write.assert_called_once_with('all', 3, current_minute)

    def test_tdengine_persist_skips_while_circuit_is_open(self):
        """熔断开启期间应跳过落盘安排。"""
        current_minute = 123456
        with (
            patch("src.middleware.APICallCounterMiddleware.time.monotonic", return_value=100.0),
            patch("src.middleware.APICallCounterMiddleware.cache.get", return_value=3),
            patch("src.middleware.APICallCounterMiddleware.transaction.on_commit") as mock_on_commit,
        ):
            from src.middleware import APICallCounterMiddleware as module

            module._TDENGINE_API_COUNT_DISABLED_UNTIL = 120.0
            APICallCounterMiddleware._persist_to_tdengine('all', 'all', current_minute)
            module._TDENGINE_API_COUNT_DISABLED_UNTIL = 0.0

        mock_on_commit.assert_not_called()

    def test_tdengine_write_failure_opens_circuit(self):
        """写入失败应打开熔断并设置恢复截止时间。"""
        with (
            patch("src.middleware.APICallCounterMiddleware.time.monotonic", return_value=100.0),
            patch("src.apps.tdengine.query.TDengineQuery.write_api_call_count", return_value=False),
        ):
            from src.middleware import APICallCounterMiddleware as module

            module._TDENGINE_API_COUNT_DISABLED_UNTIL = 0.0
            module._async_write_api_count('all', 3, 123456)
            disabled_until = module._TDENGINE_API_COUNT_DISABLED_UNTIL
            module._TDENGINE_API_COUNT_DISABLED_UNTIL = 0.0

        self.assertEqual(disabled_until, 160.0)

    def test_tdengine_schedule_skips_when_pending_queue_is_full(self):
        """待写队列占满时应跳过提交，避免无界堆积。"""
        from src.middleware import APICallCounterMiddleware as module

        acquired = [
            module._TDENGINE_API_COUNT_PENDING_WRITES.acquire(blocking=False)
            for _ in range(module._TDENGINE_API_COUNT_MAX_PENDING_WRITES)
        ]
        self.assertTrue(all(acquired))
        try:
            with patch("src.middleware.APICallCounterMiddleware._TDENGINE_API_COUNT_EXECUTOR.submit") as mock_submit:
                module._schedule_tdengine_api_count_write('all', 3, 123456)
        finally:
            for _ in acquired:
                module._TDENGINE_API_COUNT_PENDING_WRITES.release()

        mock_submit.assert_not_called()

    def test_tdengine_worker_skips_if_circuit_open_before_execution(self):
        """执行前熔断已打开时 worker 应直接跳过写入。"""
        with patch("src.apps.tdengine.query.TDengineQuery.write_api_call_count") as mock_write:
            from src.middleware import APICallCounterMiddleware as module

            module._TDENGINE_API_COUNT_DISABLED_UNTIL = time_value = 120.0
            with patch("src.middleware.APICallCounterMiddleware.time.monotonic", return_value=100.0):
                module._async_write_api_count('all', 3, 123456)
            module._TDENGINE_API_COUNT_DISABLED_UNTIL = 0.0

        self.assertEqual(time_value, 120.0)
        mock_write.assert_not_called()

    def test_api_request_registers_each_closed_minute_bucket_once(self):
        """请求只更新 Redis 聚合和一次待刷写索引，不会直接写 TDengine。"""
        from src.middleware import APICallCounterMiddleware as module

        redis_client = Mock()
        request = RequestFactory().get("/api/dashboard/statistics")
        middleware = APICallCounterMiddleware(lambda req: Mock(status_code=200))

        with (
            patch("src.middleware.APICallCounterMiddleware.time.time", return_value=600.0),
            patch("src.middleware.APICallCounterMiddleware._api_count_redis_client", return_value=None),
            patch("src.middleware.APICallCounterMiddleware._pending_redis_client", return_value=redis_client),
            patch("src.middleware.APICallCounterMiddleware._persist_to_tdengine") as mock_persist,
        ):
            middleware(request)
            middleware(request)

            # LocMemCache 也使用 time.time 计算 TTL；读取应处于同一个逻辑时钟。
            minute = 10
            self.assertEqual(cache.get(module._api_count_key("all", minute)), 2)
            self.assertEqual(cache.get(module._api_count_key(request.path, minute)), 2)
            self.assertEqual(redis_client.zadd.call_count, 2)
            mock_persist.assert_not_called()

    def test_object_tickets_share_an_anonymous_counter_and_index_entry(self):
        """对象票据路径应归并到同一匿名计数与索引条目。"""
        from src.apps.s3_storage.tickets import OBJECT_PROXY_PREFIX
        from src.middleware import APICallCounterMiddleware as module

        client = Mock()
        with patch.object(module, "_pending_redis_client", return_value=client):
            for ticket in ("a" * 220, "b" * 220):
                path = OBJECT_PROXY_PREFIX + ticket
                self.assertEqual(module._api_count_key(path, 10), module._api_count_key(OBJECT_PROXY_PREFIX, 10))
                module._record_pending_api_count(path, 10)
        client.zadd.assert_called_once()
        member = next(iter(client.zadd.call_args.args[1]))
        marker = module._marker_from_physical_key(member)
        self.assertEqual(module._parse_pending_marker(marker), (10, OBJECT_PROXY_PREFIX))

    def test_long_paths_keep_distinct_counts_and_reversible_index_entries(self):
        """超长路径应保持独立计数且索引条目可还原。"""
        from src.apps.dashboard.utils.api_call_count import get_hourly_api_path_call_count
        from src.middleware import APICallCounterMiddleware as module

        paths = ["/api/" + "长" * 200 + suffix for suffix in ("a", "b")]
        client = Mock()
        with patch.object(module, "_pending_redis_client", return_value=client):
            for path in paths:
                key = module._api_count_key(path, 10)
                self.assertLessEqual(len(cache.make_key(key).encode()), 250)
                cache.set(key, 7, timeout=3600)
                module._record_pending_api_count(path, 10)
                module._record_pending_api_count(path, 10)
            self.assertNotEqual(module._api_count_key(paths[0], 10), module._api_count_key(paths[1], 10))
            with patch("src.apps.dashboard.utils.api_call_count.time.time", return_value=600):
                self.assertEqual(get_hourly_api_path_call_count(paths[0])["10"], 7)
            members = [next(iter(call.args[1])) for call in client.zadd.call_args_list]
            self.assertEqual(len(members), 2)
            client.zrangebyscore.return_value = members
            with patch.object(module, "_persist_to_tdengine", return_value=True) as persist:
                self.assertEqual(module.flush_pending_api_call_counts(now=660), 2)
                self.assertEqual([call.args[0] for call in persist.call_args_list], paths)
                for call in persist.call_args_list:
                    call.kwargs["on_success"]()
                    call.kwargs["on_finished"]()
            for path in paths:
                module._record_pending_api_count(path, 10)
            self.assertEqual(client.zadd.call_count, 4)

    def test_flush_closed_bucket_enqueues_snapshot_and_clears_index_only_after_success(self):
        """关闭分钟按路径落盘；成功回调才删除重试标记。"""
        from src.middleware import APICallCounterMiddleware as module

        minute = 10
        path = "/api/dashboard/statistics"
        marker_key = module._pending_marker_key(path, minute)
        physical_marker_key = cache.make_key(marker_key)
        cache.set(module._api_count_key(path, minute), 7, timeout=3600)
        cache.set(marker_key, 1, timeout=3600)
        redis_client = Mock()
        redis_client.zrangebyscore.return_value = [physical_marker_key]

        with (
            patch("src.middleware.APICallCounterMiddleware._pending_redis_client", return_value=redis_client),
            patch("src.middleware.APICallCounterMiddleware._persist_to_tdengine", return_value=True) as mock_persist,
        ):
            self.assertEqual(module.flush_pending_api_call_counts(now=660.0), 1)
            mock_persist.assert_called_once()
            args = mock_persist.call_args.args
            self.assertEqual(args[:3], (path, path, minute))
            mock_persist.call_args.kwargs["on_success"]()
            mock_persist.call_args.kwargs["on_finished"]()

        self.assertIsNone(cache.get(marker_key))
        redis_client.zrem.assert_called_once_with(
            cache.make_key(module._API_COUNT_PENDING_INDEX_KEY),
            physical_marker_key,
        )

    def test_flush_does_not_write_open_minute(self):
        """尚未关闭的分钟桶不应被刷写落盘。"""
        from src.middleware import APICallCounterMiddleware as module

        minute = 11
        path = "/api/dashboard/statistics"
        marker_key = module._pending_marker_key(path, minute)
        redis_client = Mock()
        redis_client.zrangebyscore.return_value = [cache.make_key(marker_key)]

        with (
            patch("src.middleware.APICallCounterMiddleware._pending_redis_client", return_value=redis_client),
            patch("src.middleware.APICallCounterMiddleware._persist_to_tdengine") as mock_persist,
        ):
            self.assertEqual(module.flush_pending_api_call_counts(now=660.0), 0)

        mock_persist.assert_not_called()

    def test_pending_index_failure_removes_marker_so_next_request_can_retry(self):
        """索引写入失败时应移除标记，让后续请求可重试。"""
        from src.middleware import APICallCounterMiddleware as module

        minute = 10
        path = "/api/dashboard/statistics"
        redis_client = Mock()
        redis_client.zadd.side_effect = RuntimeError("redis down")

        with patch("src.middleware.APICallCounterMiddleware._pending_redis_client", return_value=redis_client):
            module._record_pending_api_count(path, minute)

        self.assertIsNone(cache.get(module._pending_marker_key(path, minute)))

    def test_failed_tdengine_write_keeps_pending_marker_for_scheduler_retry(self):
        """失败只释放执行槽，不触发成功清理回调。"""
        from src.middleware import APICallCounterMiddleware as module

        on_success = Mock()
        on_finished = Mock()
        with patch("src.middleware.APICallCounterMiddleware._async_write_api_count", return_value=False):
            module._run_scheduled_api_count_write(
                "/api/dashboard/statistics",
                3,
                10,
                on_success=on_success,
                on_finished=on_finished,
            )

        on_success.assert_not_called()
        on_finished.assert_called_once()


class _FakeZsetClient:
    """内存版 zset 客户端：只实现清扫/刷写用到的最少命令集合。"""

    def __init__(self, members: dict[str, int]):
        """保存成员到分数的初始映射。"""
        self.members: dict[str, int] = dict(members)

    def zremrangebyscore(self, key: str, min_v: str, max_v: str | int) -> int:
        """按分数区间删除成员并返回删除数量。"""
        assert min_v == "-inf"
        text = str(max_v)
        exclusive = text.startswith("(")
        bound = int(text.lstrip("("))
        gone = [
            k for k, score in self.members.items()
            if (score < bound if exclusive else score <= bound)
        ]
        for k in gone:
            del self.members[k]
        return len(gone)

    def zcard(self, key: str) -> int:
        """返回当前成员数量。"""
        return len(self.members)

    def zpopmin(self, key: str, count: int) -> list[tuple[str, int]]:
        """弹出分数最小的若干成员。"""
        picked = sorted(self.members.items(), key=lambda kv: (kv[1], kv[0]))[:count]
        for k, _ in picked:
            del self.members[k]
        return picked

    def zrangebyscore(
        self, key: str, min_v: str, max_v: str | int, start: int = 0, num: int | None = None
    ) -> list[str]:
        """按分数升序返回区间内成员，支持分页参数。"""
        assert min_v == "-inf"
        text = str(max_v)
        exclusive = text.startswith("(")
        bound = int(text.lstrip("("))
        ordered = sorted(
            (k for k, score in self.members.items()
             if (score < bound if exclusive else score <= bound)),
            key=self.members.get,
        )
        return ordered[start:start + num] if num else ordered

    def zrem(self, key: str, member: str) -> int:
        """删除指定成员并返回是否删除成功。"""
        return self.members.pop(member, None) is not None


class PendingIndexSweepTests(SimpleTestCase):
    """P1-6：st_api_call_count 待刷写索引的 72h 清扫与基数上限。"""

    retention = 72 * 24 * 60

    def setUp(self):
        """记录并重置模块级上限与降级状态。"""
        super().setUp()
        from src.middleware import APICallCounterMiddleware as module

        self.module = module
        self._old_max = module._API_COUNT_PENDING_MAX_MEMBERS
        module.degraded_reset_state()
        module._reset_pending_index_cap_state()

    def tearDown(self):
        """恢复上限与降级状态，避免污染其他用例。"""
        from src.middleware import APICallCounterMiddleware as module

        module._API_COUNT_PENDING_MAX_MEMBERS = self._old_max
        module.degraded_reset_state()
        module._reset_pending_index_cap_state()
        super().tearDown()

    def test_sweep_removes_minutes_older_than_retention_window(self):
        """72h 前先关闭的分钟桶（聚合 TTL 已必然过期）从索引整批清除。"""
        module = self.module
        current_minute = 100_000
        cutoff = current_minute - self.retention
        client = _FakeZsetClient({
            "stale::old": cutoff - 1,      # 超窗 1 分钟：必删
            "edge::boundary": cutoff,      # 恰好等于窗口边界：保留（上限含边界）
            "fresh::now": current_minute - 5,
        })

        removed = module._sweep_stale_pending_index(client, current_minute)

        self.assertEqual(removed, 1)
        self.assertEqual(set(client.members), {"edge::boundary", "fresh::now"})

    def test_sweep_caps_members_by_dropping_oldest_first(self):
        """超基数时按最旧分数丢弃，较新的桶保留，并打 api-count-index-cap 告警。

        全部桶都放在 72h 窗口内，确保超限裁剪（而非陈旧清扫）是删除路径。
        """
        module = self.module
        module._API_COUNT_PENDING_MAX_MEMBERS = 4
        current_minute = 100_000
        client = _FakeZsetClient({
            f"m{i:02d}": current_minute - 1_000 - i for i in range(2)
        } | {f"r{i:02d}": current_minute - i for i in range(4)})
        failures: list[tuple[str, object]] = []

        def _note(cap: str, exc: object) -> bool:
            """记录降级告警调用并返回固定结果。"""
            failures.append((cap, exc))
            return True

        with patch.object(module, "degraded_note_failure", side_effect=_note):
            removed = module._sweep_stale_pending_index(client, current_minute)

        self.assertEqual(removed, 2)
        self.assertEqual(set(client.members), {"r00", "r01", "r02", "r03"})
        self.assertTrue(any(c == "api-count-index-cap" for c, _ in failures))

    def test_sweep_within_limit_is_silent(self):
        """基数在上限内：不清不记，也不误报超限告警。"""
        module = self.module
        module._API_COUNT_PENDING_MAX_MEMBERS = 8
        client = _FakeZsetClient({f"m{i}": 600_000 + i for i in range(8)})
        with patch.object(module, "degraded_note_failure") as mock_failure:
            removed = module._sweep_stale_pending_index(client, 600_005)

        self.assertEqual(removed, 0)
        mock_failure.assert_not_called()

    def test_sweep_recovery_note_only_after_prior_cap_breach(self):
        """超限状态恢复后补一条 recovery INFO；从未超限则不打。"""
        module = self.module
        module._API_COUNT_PENDING_MAX_MEMBERS = 8
        module._PENDING_INDEX_CAP_REWARN_AT = time.time() - 1
        client = _FakeZsetClient({f"m{i}": 600_000 + i for i in range(3)})
        with patch.object(module, "degraded_note_recovery") as mock_recovery:
            module._sweep_stale_pending_index(client, 600_005)
        mock_recovery.assert_called_once_with("api-count-index-cap")

        module._reset_pending_index_cap_state()
        client = _FakeZsetClient({f"m{i}": 600_000 + i for i in range(3)})
        with patch.object(module, "degraded_note_recovery") as mock_recovery:
            module._sweep_stale_pending_index(client, 600_005)
        mock_recovery.assert_not_called()

    def test_flush_sweeps_stale_buckets_before_reading_window(self):
        """flush 每轮先清扫陈旧桶再读当前窗口，超窗桶不会被再次排队。"""
        module = self.module
        current_minute = 100_000
        cutoff = current_minute - self.retention
        stale_member = module._pending_marker_key("/api/stale", cutoff - 2)
        client = _FakeZsetClient({stale_member: cutoff - 2})
        with (
            patch.object(module, "_pending_redis_client", return_value=client),
            patch.object(module, "_persist_to_tdengine") as mock_persist,
        ):
            queued = module.flush_pending_api_call_counts(now=current_minute * 60.0)

        self.assertEqual(queued, 0)
        mock_persist.assert_not_called()
        self.assertNotIn(stale_member, client.members)

    def test_sweep_redis_failure_is_swallowed(self):
        """清扫中任一 Redis 命令失败不得让 flush 崩溃（调度轮持续运行）。"""
        module = self.module

        class _BrokenClient:
            """所有命令都抛异常的 Redis 客户端替身。"""

            def zremrangebyscore(self, *args: object, **kwargs: object) -> int:
                """模拟区间删除命令失败。"""
                raise RuntimeError("redis down")

            def zcard(self, *args: object, **kwargs: object) -> int:
                """模拟基数查询命令失败。"""
                raise RuntimeError("redis down")

        with patch.object(module, "degraded_note_failure") as mock_failure:
            removed = module._sweep_stale_pending_index(_BrokenClient(), 100_000)

        self.assertEqual(removed, 0)
        self.assertEqual(mock_failure.call_count, 2)
