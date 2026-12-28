"""验证 APScheduler 执行日志不会以 INFO 级别输出。"""

import logging


def test_apscheduler_execution_logs_are_not_emitted_at_info_level():
    """apscheduler logger 的有效等级不低于 WARNING。"""
    assert logging.getLogger("apscheduler").getEffectiveLevel() == logging.WARNING
