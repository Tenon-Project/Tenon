"""manage.py runserver 启动环境测试。"""
from __future__ import annotations

import os
import sys
from unittest import TestCase
from unittest.mock import patch

import manage


class ManageRunserverEnvironmentTests(TestCase):
    def test_prepare_runserver_environment_defaults_to_debug(self):
        with patch.dict(os.environ, {}, clear=True):
            manage._prepare_runserver_environment()

            self.assertEqual(os.environ["DEBUG"], "True")

    def test_prepare_runserver_environment_preserves_explicit_debug(self):
        with patch.dict(os.environ, {"DEBUG": "False"}, clear=True):
            manage._prepare_runserver_environment()

            self.assertEqual(os.environ["DEBUG"], "False")

    def test_prepare_runserver_environment_does_not_disable_reload(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(
            sys,
            "argv",
            ["manage.py", "runserver", "8000"],
        ):
            manage._prepare_runserver_environment()

            self.assertNotIn("--noreload", sys.argv)
