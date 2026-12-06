import asyncio, pytest
from src.util.sse_stream import _producer_event_iterator

def test_producer_stream_emits_snapshot_then_wakes():
    calls = []
    def producer():
        calls.append(1)
        return [("dashboard:module_data", {"n": len(calls)})]
    async def run():
        it = _producer_event_iterator("t-ch", producer, interval_seconds=0.05, min_interval_seconds=0.0)
        out = [await it.__anext__() for _ in range(3)]
        await it.aclose()
        return out
    out = asyncio.run(run())
    assert out[0].startswith(": stream-open")
    assert "dashboard:module_data" in out[1] and "dashboard:module_data" in out[2]
