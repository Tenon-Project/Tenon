import logging


def test_apscheduler_execution_logs_are_not_emitted_at_info_level():
    assert logging.getLogger("apscheduler").getEffectiveLevel() == logging.WARNING
