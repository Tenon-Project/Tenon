"""SSE 生产者事件流的单元测试。"""

import asyncio, pytest
from src.util.sse_stream import _producer_event_iterator

def test_producer_stream_emits_snapshot_then_wakes():
    """验证事件流先发送 stream-open 注释行，再持续输出生产者事件。"""
    calls = []
    def producer():
        """每次调用记录一次拉取并返回当前模块数据。"""
        calls.append(1)
        return [("dashboard:module_data", {"n": len(calls)})]
    async def run():
        """驱动事件迭代器取三条事件后关闭。"""
        it = _producer_event_iterator("t-ch", producer, interval_seconds=0.05, min_interval_seconds=0.0)
        out = [await it.__anext__() for _ in range(3)]
        await it.aclose()
        return out
    out = asyncio.run(run())
    assert out[0].startswith(": stream-open")
    assert "dashboard:module_data" in out[1] and "dashboard:module_data" in out[2]
