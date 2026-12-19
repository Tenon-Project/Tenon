import time

from django.core.cache import cache

from src.util.calculate import reverse_value
from src.util.cache_keys import CACHE_PREFIX_ALARM_TREND, api_count_cache_key


def get_hourly_api_call_count():
    """获取一个小时内每分钟所有API的调用次数"""
    current_minute = int(time.time() // 60)
    counts = {}

    for i in range(60):
        key = f"api_count:{current_minute - i}"
        count = cache.get(key, 0)
        counts[f"{reverse_value(i,0,60)}"] = int(count)

    return counts

def get_alarm_trend():
    current_minute = int(time.time() // 60)
    counts = {}

    for i in range(60):
        key = f"{CACHE_PREFIX_ALARM_TREND}{current_minute - i}"
        count = cache.get(key, 0)
        counts[f"{reverse_value(i,0,60)}"] = int(count)

    return counts


def get_hourly_api_path_call_count(api_path):
    """按API路径获取在一个小时内每分钟调用次数"""
    current_minute = int(time.time() // 60)
    counts = {}

    for i in range(60):
        key = api_count_cache_key(f"api_count:{api_path}:{current_minute - i}")
        count = cache.get(key, 0)
        counts[f"{current_minute - i}"] = int(count)

    return counts
