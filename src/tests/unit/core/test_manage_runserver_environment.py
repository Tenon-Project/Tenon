"""manage.py runserver 启动环境测试。"""
from __future__ import annotations

import os
import sys
from unittest import TestCase
from unittest.mock import patch

import manage


class ManageRunserverEnvironmentTests(TestCase):
    """runserver 启动前环境变量准备逻辑测试。"""

    def test_prepare_runserver_environment_defaults_to_debug(self):
        """未显式设置 DEBUG 时应默认开启调试模式。"""
        with patch.dict(os.environ, {}, clear=True):
            manage._prepare_runserver_environment()

            self.assertEqual(os.environ["DEBUG"], "True")

    def test_prepare_runserver_environment_preserves_explicit_debug(self):
        """显式设置的 DEBUG 值不应被覆盖。"""
        with patch.dict(os.environ, {"DEBUG": "False"}, clear=True):
            manage._prepare_runserver_environment()

            self.assertEqual(os.environ["DEBUG"], "False")

    def test_prepare_runserver_environment_does_not_disable_reload(self):
        """启动准备不应注入 --noreload 禁用热重载。"""
        with patch.dict(os.environ, {}, clear=True), patch.object(
            sys,
            "argv",
            ["manage.py", "runserver", "8000"],
        ):
            manage._prepare_runserver_environment()

            self.assertNotIn("--noreload", sys.argv)
