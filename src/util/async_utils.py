"""
异步工具函数 — 在同步上下文中运行异步代码
"""
import asyncio
import concurrent.futures


def run_async(coro):
    """
    在同步函数中运行异步协程。

    使用场景：DRF view（同步）中调用 TDengine 异步客户端。
    注意：优先使用 Django async view + await，此函数仅作为过渡方案。
    """
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            with concurrent.futures.ThreadPoolExecutor() as pool:
                return pool.submit(asyncio.run, coro).result()
        elif loop.is_closed():
            return asyncio.run(coro)
        else:
            return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)
