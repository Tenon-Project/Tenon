"""``util.logger._log_file_name`` 纯函数单测。

覆盖 F-P16-3「每个 runserver 进程实例独立日志文件」的路径分派逻辑：
runserver 进程写 ``logs/{日期}.{pid}.log``，非 runserver 进程写共享
``logs/{日期}.log``。
"""
import os
from unittest import mock

from django.test import SimpleTestCase

from src.util import logger as logger_module
from src.util.logger import _log_file_name


class LogFileNameDispatchTests(SimpleTestCase):
    """``_log_file_name`` 按 ``sys.argv`` 是否含 ``runserver`` 分派文件名。"""

    def test_runserver_argv_returns_per_pid_log_file(self):
        """正向：argv 含 ``runserver`` 返回 ``logs/{日期}.{pid}.log``。"""
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'runserver', '0.0.0.0:8000'],
        ):
            file_name = _log_file_name()

        expected = f"logs/{self._today()}.{os.getpid()}.log"
        self.assertEqual(file_name, expected)

    def test_runserver_argv_with_noreload_flag_still_matches(self):
        """边界：``--noreload`` 紧邻 runserver 不误判，仍返回 pid 文件。"""
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'runserver', '0.0.0.0:8777', '--noreload'],
        ):
            file_name = _log_file_name()

        self.assertRegex(file_name, r'^logs/\d{4}-\d{2}-\d{2}\.\d+\.log$')
        self.assertNotEqual(file_name, f"logs/{self._today()}.log")

    def test_makemigrations_argv_returns_shared_log_file(self):
        """反向：makemigrations 子进程 argv 不含 runserver，返回共享文件。"""
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'makemigrations', '--noinput', '--skip-checks'],
        ):
            file_name = _log_file_name()

        self.assertEqual(file_name, f"logs/{self._today()}.log")

    def test_migrate_argv_returns_shared_log_file(self):
        """反向：migrate 子进程 argv 返回共享文件。"""
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'migrate', '--skip-checks'],
        ):
            file_name = _log_file_name()

        self.assertEqual(file_name, f"logs/{self._today()}.log")

    def test_pytest_argv_returns_shared_log_file(self):
        """反向：pytest 入口 argv（无 manage.py runserver）返回共享文件。"""
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['/usr/bin/python3', '-m', 'pytest', 'tests/'],
        ):
            file_name = _log_file_name()

        self.assertEqual(file_name, f"logs/{self._today()}.log")

    def test_port_argument_does_not_match_runserver(self):
        """边界：端口/地址参数不含 runserver 字样，不误判为 runserver。"""
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'runserver', '127.0.0.1:8000'],
        ):
            runserver_name = _log_file_name()
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'shell'],
        ):
            shell_name = _log_file_name()

        self.assertRegex(runserver_name, r'\.\d+\.log$')
        self.assertEqual(shell_name, f"logs/{self._today()}.log")

    def test_runserver_marker_is_whole_argv_element(self):
        """边界：runserver 作为整词 argv 元素匹配；作为其他词的一部分不匹配。"""
        # 整词匹配（正常 runserver 调用）
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'runserver'],
        ):
            per_pid = _log_file_name()
            self.assertRegex(per_pid, r'\.\d+\.log$')

        # runserver 嵌在更长的 argv 元素里（如某自定义命令参数），仍按子串匹配
        # 命中——当前实现是 `in sys.argv`（元素级成员判断），不会子串匹配
        # argv 元素内部，故 'runserverX' 不应命中。
        with mock.patch.object(
            logger_module.sys,
            'argv',
            ['manage.py', 'runserverX'],
        ):
            not_runserver = _log_file_name()
            self.assertEqual(not_runserver, f"logs/{self._today()}.log")

    @staticmethod
    def _today() -> str:
        """计算当天日期字符串（与 ``util.logger`` 相同的格式化口径）。"""
        import time

        return time.strftime('%Y-%m-%d', time.localtime())
