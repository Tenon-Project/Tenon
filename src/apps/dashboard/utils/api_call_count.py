import time

from django.core.cache import cache

from src.util.cache_keys import CACHE_PREFIX_ALARM_TREND, CACHE_PREFIX_API_COUNT, api_count_cache_key


def get_hourly_api_call_count(*, current_minute: int | None = None):
    """获取最近一小时内每分钟的全部 API 调用次数。

    Returns:
        反向分钟索引字符串到整数调用次数的映射字典。
    """
    current_minute = int(time.time() // 60) if current_minute is None else current_minute
    keys = [f"{CACHE_PREFIX_API_COUNT}{current_minute - i}" for i in range(59, -1, -1)]
    values = cache.get_many(keys)
    return {str(index): int(values.get(key, 0)) for index, key in enumerate(keys, 1)}

def get_alarm_trend(*, current_minute: int | None = None):
    """获取最近一小时内每分钟的正在告警节点数量。

    Returns:
        分钟索引字符串到整数告警节点数的映射字典。
    """
    current_minute = int(time.time() // 60) if current_minute is None else current_minute
    keys = [f"{CACHE_PREFIX_ALARM_TREND}{current_minute - i}" for i in range(59, -1, -1)]
    values = cache.get_many(keys)
    return {str(index): int(values.get(key, 0)) for index, key in enumerate(keys, 1)}


def get_hourly_api_path_call_count(api_path):
    """按 API 路径获取最近一小时内每分钟的调用次数。

    Args:
        api_path: 用于构造缓存键的 API 路径字符串。

    Returns:
        分钟桶时间戳字符串到整数调用次数的映射字典。
    """
    current_minute = int(time.time() // 60)
    counts = {}

    for i in range(60):
        key = api_count_cache_key(f"api_count:{api_path}:{current_minute - i}")
        count = cache.get(key, 0)
        counts[f"{current_minute - i}"] = int(count)

    return counts
