"""Historical client admission, cancellation and error classification."""
import asyncio
from unittest.mock import AsyncMock, patch

import aiohttp
from django.test import SimpleTestCase, override_settings

from src.apps.tdengine.client import TDengineClient, TDengineHistoryBusyError, TDengineHistoryTimeoutError
from src.apps.tdengine.exceptions import TDengineConnectionError
from src.apps.tdengine.query import TDengineQuery, _read_with_fallback


@override_settings(TDENGINE={"URL": "http://127.0.0.1:1", "USER": "test"})
class TDengineHistoryClientIsolationTests(SimpleTestCase):
    def test_four_history_requests_admitted_cancelled_slots_release_and_writes_continue(self):
        async def run():
            client = TDengineClient()
            client._initialized = True
            blocked = asyncio.Event()
            active = 0

            async def raw(sql, db=None):
                nonlocal active
                if sql == "SELECT blocked":
                    active += 1
                    await blocked.wait()
                return {"code": 0, "column_meta": [["value", "INT"]], "data": [[1]]}

            with patch.object(client, "_raw_aexecute", side_effect=raw):
                tasks = [asyncio.create_task(client.aquery("SELECT blocked")) for _ in range(4)]
                await asyncio.sleep(0)
                self.assertEqual(active, 4)
                with self.assertRaises(TDengineHistoryBusyError):
                    await client.aquery("SELECT 5")
                self.assertTrue(await client.ainsert("INSERT INTO table VALUES (1)"))
                self.assertTrue(await client.health_check())
                for task in tasks:
                    task.cancel()
                results = await asyncio.gather(*tasks, return_exceptions=True)
                self.assertTrue(all(isinstance(result, asyncio.CancelledError) for result in results))
                self.assertEqual(await client.aquery("SELECT 1"), [{"value": 1}])

        asyncio.run(run())

    def test_slow_sql_does_not_mean_connection_failure(self):
        async def run():
            client = TDengineClient()
            client._initialized = True

            async def raw(sql, db=None):
                if sql == "SELECT SERVER_VERSION()":
                    return {"code": 0, "column_meta": [["version", "VARCHAR"]], "data": [["1"]]}
                raise aiohttp.SocketTimeoutError("slow historical SQL")

            with patch.object(client, "_raw_aexecute", side_effect=raw):
                with self.assertRaises(TDengineHistoryTimeoutError):
                    await client.aquery("SELECT history")
                with self.assertRaises(TDengineHistoryBusyError):
                    await client.aquery("SELECT history")

        asyncio.run(run())

    def test_blackhole_fails_probe_and_still_releases_history_slot(self):
        async def run():
            client = TDengineClient()
            client._initialized = True
            with patch.object(client, "_raw_aexecute", side_effect=aiohttp.SocketTimeoutError("blackhole")) as raw:
                with self.assertRaises(TDengineConnectionError):
                    await client.aquery("SELECT history")
                self.assertEqual(raw.await_count, 2)
                with self.assertRaises(TDengineHistoryBusyError):
                    await client.aquery("SELECT history")
            with patch.object(client, "_history_cooldown_until", 0), patch.object(
                client, "_raw_aexecute", new=AsyncMock(return_value={"code": 0, "data": [[1]], "column_meta": [["x"]]})
            ):
                self.assertEqual(await client.aquery("SELECT 1"), [{"x": 1}])

        asyncio.run(run())

    def test_overload_does_not_query_fallback_or_mark_degraded(self):
        for error in (TDengineHistoryBusyError("busy"), TDengineHistoryTimeoutError("slow")):
            history = AsyncMock(side_effect=error)
            fallback = AsyncMock(side_effect=AssertionError("business database should not be queried"))
            with patch("src.apps.tdengine.query.degradation.mark_degraded") as mark:
                self.assertEqual(asyncio.run(_read_with_fallback(history, fallback, reason="test")), [])
                mark.assert_not_called()
                fallback.assert_not_called()

    def test_network_history_missing_samples_are_not_zero(self):
        from src.apps.tdengine.degradation import TdengineMode

        async def run():
            with patch("src.apps.tdengine.query.degradation.current_mode", return_value=TdengineMode(True, False)), patch.object(
                TDengineQuery, "query_node_usage", new=AsyncMock(return_value=[
                    {"ts": 1700000000000, "timestamp": "first"},
                    {"ts": 1700000001000, "timestamp": "second"},
                ])
            ), patch.object(TDengineQuery, "query_network_usage", new=AsyncMock(return_value=[
                {"ts": 1700000001000, "port_name": "eth0", "bytes_sent": 0, "bytes_recv": 0},
            ])):
                rows = await TDengineQuery.query_performance_record(
                    "aaaabbbb-2222-3333-4444-555555555555",
                    1700000000000, 1700000001000, "network", 1, 1,
                )
                self.assertEqual(rows, [
                    {"timestamp": "second", "network_usage": [{"name": "eth0", "bytes_sent": 0, "bytes_recv": 0}]}
                ])

        asyncio.run(run())
