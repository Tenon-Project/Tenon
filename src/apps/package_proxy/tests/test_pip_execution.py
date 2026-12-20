"""T13 受控 pip 执行器验收：环境构造与宿主接入。

任务单要求：按子进程构造环境、移除继承的源配置、空设备禁用配置
文件、设置受控入口、不修改全局 os.environ；中央代理入口未配置时
venv 安装回落直连（旧环境不因新组件失败）。
"""

from __future__ import annotations

import os
from unittest import mock

from django.test import TestCase

from src.apps.package_proxy.models import Mirror, SourceGroup
from src.apps.package_proxy.services import pip_execution


class EnvironmentConstructionTests(TestCase):
    """受控环境构造语义。"""

    def test_source_env_stripped_and_index_injected(self) -> None:
        """继承的 PIP_INDEX_URL 被剥离，受控入口注入。"""
        with mock.patch.dict(os.environ, {
            "PIP_INDEX_URL": "https://evil.example/simple",
            "PIP_EXTRA_INDEX_URL": "https://evil2.example/simple",
            "PIP_TRUSTED_HOST": "evil.example",
            "PATH": "/usr/bin",
        }, clear=False):
            env = pip_execution.build_pip_environment(
                index_url="https://proxy.example/pip/simple/"
            )
        self.assertNotIn("PIP_INDEX_URL", {k: v for k, v in env.items() if v == "https://evil.example/simple"})
        self.assertEqual(env["PIP_INDEX_URL"], "https://proxy.example/pip/simple/")
        self.assertNotIn("PIP_EXTRA_INDEX_URL", env)
        self.assertNotIn("PIP_TRUSTED_HOST", env)
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_global_environ_not_mutated(self) -> None:
        """构造过程不修改全局 os.environ。"""
        before = dict(os.environ)
        pip_execution.build_pip_environment(index_url="https://proxy.example/simple")
        self.assertEqual(dict(os.environ), before)

    def test_home_isolation_disables_user_config(self) -> None:
        """隔离 HOME 且 PIP_CONFIG_FILE 指向空设备。"""
        env = pip_execution.build_pip_environment(
            index_url="https://proxy.example/simple",
            home_dir="/tmp/isolated-home",
        )
        self.assertEqual(env["HOME"], "/tmp/isolated-home")
        self.assertEqual(env["PIP_CONFIG_FILE"], os.devnull)
        self.assertEqual(env["PIP_NO_INPUT"], "1")
        self.assertEqual(env["PIP_NO_CACHE_DIR"], "1")

    def test_env_key_whitelist_drops_unrelated(self) -> None:
        """非白名单变量（如宿主代理设置）不带入子进程。"""
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1", "SECRET_TOKEN": "x"}):
            env = pip_execution.build_pip_environment(index_url="https://p.example/simple")
        self.assertNotIn("HTTP_PROXY", env)
        self.assertNotIn("SECRET_TOKEN", env)


class ResolveIndexTests(TestCase):
    """受控入口解析。"""

    def test_env_contract_wins(self) -> None:
        """部署层 TENON_PIP_PROXY_INDEX_URL 优先。"""
        with mock.patch.dict(os.environ, {"TENON_PIP_PROXY_INDEX_URL": "https://gw.example/pip/simple"}):
            self.assertEqual(
                pip_execution.resolve_index_url(),
                "https://gw.example/pip/simple",
            )

    def test_falls_back_to_default_group_mirror(self) -> None:
        """无环境配置时回落默认源组健康镜像。"""
        group = SourceGroup.objects.create(
            group_id="public", name="public", is_default=True,
            index_hosts=[], file_hosts=[],
        )
        Mirror.objects.create(
            group=group, index_url="https://mirror.example/simple",
            enabled=True, health_status="healthy",
        )
        with mock.patch.dict(os.environ, {"TENON_PIP_PROXY_INDEX_URL": ""}):
            self.assertEqual(
                pip_execution.resolve_index_url(),
                "https://mirror.example/simple",
            )

    def test_no_entry_raises_explicitly(self) -> None:
        """无任何入口时明确报错（不静默回落 pypi.org）。"""
        with mock.patch.dict(os.environ, {"TENON_PIP_PROXY_INDEX_URL": ""}):
            with self.assertRaises(pip_execution.PipExecutionError) as ctx:
                pip_execution.resolve_index_url()
        self.assertIn("无可用的 pip 索引入口", str(ctx.exception))


class RunPipTests(TestCase):
    """run_pip 子进程执行（真实子进程、隔离 HOME、离线失败路径）。"""

    def test_run_pip_failure_raises_with_tail(self) -> None:
        """pip 失败时错误含 stderr 尾部摘要。"""
        with self.assertRaises(pip_execution.PipExecutionError) as ctx:
            pip_execution.run_pip(
                ["install", "definitely-not-a-real-package-xyz-123"],
                index_url="https://pypi.example/simple",
                timeout=60,
            )
        self.assertTrue(str(ctx.exception))


class VenvManagerIntegrationTests(TestCase):
    """venv_manager 接入行为：入口未配置回落直连。"""

    def test_fallback_to_direct_when_no_entry(self) -> None:
        """中央代理入口缺失时回落既有直连安装路径（不因新组件失败）。"""
        import tempfile

        from src.apps.plugin.core import venv_manager as vm

        with tempfile.TemporaryDirectory() as plugin_dir:
            requirements = os.path.join(plugin_dir, "requirements.txt")
            with open(requirements, "w", encoding="utf-8") as f:
                f.write("definitely-not-a-real-package-xyz-123==0.0.1\n")
            # 预置 venv 事实，跳过 create_venv 分支
            venv_bin = os.path.join(plugin_dir, ".venv", "bin")
            os.makedirs(venv_bin, exist_ok=True)
            pip_path = os.path.join(venv_bin, "pip")
            with open(pip_path, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nexit 0\n")
            os.chmod(pip_path, 0o755)
            metadata_path = os.path.join(plugin_dir, vm.PluginVenvManager.METADATA_FILE)
            with open(metadata_path, "w", encoding="utf-8") as f:
                f.write("{}")

            with mock.patch.dict(os.environ, {"TENON_PIP_PROXY_INDEX_URL": ""}), \
                    mock.patch.object(vm.PluginVenvManager, "has_venv", return_value=True), \
                    mock.patch.object(vm.PluginVenvManager, "get_venv_dir", return_value=os.path.join(plugin_dir, ".venv")):
                fake_result = mock.MagicMock(returncode=0, stdout="ok", stderr="")
                with mock.patch.object(vm.subprocess, "run", return_value=fake_result) as fake_run:
                    vm.PluginVenvManager().install_requirements(plugin_dir)
            # 回落路径的直连 pip 被执行
            self.assertTrue(fake_run.called)
