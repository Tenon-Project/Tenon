from unittest.mock import patch

from django.test import RequestFactory, SimpleTestCase

from src.apps.dashboard.api.dashboard import get_statistics


class PlatformTrendTests(SimpleTestCase):
    """平台趋势分钟桶与时间轴数据契约。"""

    def test_statistics_uses_same_minute_and_reads_all_buckets_in_batches(self):
        """以同一真实分钟对齐两个序列，保留每个峰值并批量读取缓存。"""
        minute = 29_979_660

        def counts(keys):
            return {key: 12 if key == f'api_count:{minute - 2}' else 3
                    for key in keys if key.endswith(str(minute - 2))}

        with patch('src.apps.dashboard.api.dashboard.time.time', return_value=minute * 60), \
                patch('src.apps.dashboard.utils.api_call_count.cache.get_many', side_effect=counts) as read:
            data = get_statistics(RequestFactory().get('/api/dashboard/statistics')).data['data']

        self.assertEqual(data['latest_bucket_start_ms'], minute * 60_000)
        self.assertEqual(len(data['API_Speed']), 60)
        self.assertEqual(len(data['alarm_trend']), 60)
        self.assertEqual(data['API_Speed']['58'], 12)
        self.assertEqual(data['alarm_trend']['58'], 3)
        self.assertEqual(data['API_Speed']['60'], 0)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(read.call_args_list[0].args[0][0], f'api_count:{minute - 59}')
        self.assertEqual(read.call_args_list[1].args[0][-1], f'alarm_trend:{minute}')
