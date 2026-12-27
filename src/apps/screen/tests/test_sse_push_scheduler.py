"""大屏 SSE 发布方契约测试。

共享频道 ``screen`` 只允许承载中性的刷新信号：数据由每条连接自己的生产者按
该连接用户的当前可见范围生成。本文件锁定以下契约：

- 发布内容不含节点、集群、审计等业务数据，且携带刷新标记
- 发布异常被吞掉并返回 0，不影响调度器
- 调度注册（screen.push_data，20s）保持单实例执行
"""
from __future__ import annotations

from unittest.mock import patch

from django.test import SimpleTestCase

from src.apps.screen.sse import (
    SCREEN_STREAM_CHANNEL,
    SCREEN_STREAM_EVENT,
    SCREEN_STREAM_REFRESH_TYPE,
    push_screen_data,
)


class PushScreenDataTests(SimpleTestCase):
    """验证大屏 SSE 推送发布中性刷新信号及调度注册契约。"""

    def test_publishes_neutral_refresh_marker(self):
        """验证推送事件仅包含刷新标记与时间戳而不泄露业务数据。"""
        with patch("src.apps.screen.sse.publish_compatible_sse_event") as mock_publish:
            pushed = push_screen_data()

        self.assertEqual(pushed, 1)
        args = mock_publish.call_args.args
        self.assertEqual(args[0], SCREEN_STREAM_CHANNEL)
        self.assertEqual(args[1], SCREEN_STREAM_EVENT)
        payload = args[2]
        self.assertEqual(payload["type"], SCREEN_STREAM_REFRESH_TYPE)
        self.assertTrue(payload["time"])
        for leaked_key in ("top", "body", "trends", "recent_events", "recent_audit", "cluster_distribution"):
            self.assertNotIn(leaked_key, payload)

    def test_publish_failure_is_swallowed(self):
        """验证发布异常被捕获并返回 0。"""
        with patch(
            "src.apps.screen.sse.publish_compatible_sse_event",
            side_effect=RuntimeError("redis down"),
        ) as mock_publish:
            pushed = push_screen_data()

        self.assertEqual(pushed, 0)
        mock_publish.assert_called_once()

    def test_scheduler_job_is_registered_with_single_instance_owner(self):
        """screen.push_data 必须由内置注册函数登记且归属 screen（单实例执行）。"""
        from src.apps.scheduler.registration import register_builtin_scheduler_jobs

        registered: list[dict[str, object]] = []

        class _FakeRegistrar:
            """捕获内置注册函数调用的最小 duck-type 注册器。"""

            def add_interval_job(self, func: object, job_id: str, seconds: int, *, owner: str = "scheduler") -> None:
                """记录间隔调度任务的注册参数。

                Args:
                    func: 调度回调函数。
                    job_id: 任务唯一标识。
                    seconds: 执行间隔秒数。
                    owner: 任务归属模块名称。
                """
                registered.append({"job_id": job_id, "seconds": seconds, "owner": owner})

            def add_cron_job(
                self,
                func: object,
                job_id: str,
                *,
                hour: int | str,
                minute: int | str,
                owner: str = "scheduler",
            ) -> None:
                """忽略 cron 任务注册（本用例仅校验间隔任务）。

                Args:
                    func: 调度回调函数。
                    job_id: 任务唯一标识。
                    hour: cron 小时表达式。
                    minute: cron 分钟表达式。
                    owner: 任务归属模块名称。
                """
                return None

        register_builtin_scheduler_jobs(_FakeRegistrar())

        job = next(item for item in registered if item["job_id"] == "screen.push_data")
        self.assertEqual(job["owner"], "screen")
        self.assertEqual(job["seconds"], 20)
