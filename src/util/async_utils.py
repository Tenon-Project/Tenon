"""
异步工具函数 — 在同步上下文中运行异步代码
"""
import asyncio
import concurrent.futures


def run_async(coro):
    """在同步函数中运行异步协程。

    使用场景：在同步 DRF 视图中调用异步客户端（过渡方案，优先使用异步视图）。

    Args:
        coro: 待执行的异步协程对象。

    Returns:
        协程执行完成后的返回值。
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
