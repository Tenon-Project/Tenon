"""插件生命周期快照、构建产物与诊断可见性的测试。"""

from __future__ import annotations

import os
import tempfile
from unittest.mock import patch

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django

django.setup()

from src.tests.base import BaseTestCase

from src.apps.plugin.core.manager import plugin_manager
from src.apps.plugin.services import devtools_service


class PluginLifecycleSnapshotTests(BaseTestCase):
    """插件生命周期快照与历史记录的测试集。"""

    def setUp(self):
        """创建一个处于禁用状态、带前端 sourcemap 声明的测试插件。"""
        super().setUp()
        self.plugin = self.create_plugin(
            "lifecycle-snapshot-plugin",
            status="disabled",
            manifest={
                "id": "lifecycle-snapshot-plugin",
                "version": "1.0.0",
                "sdk_version": "^2.0",
                "package_format": 2,
                "frontend": {"root": "frontend", "sourcemap": True},
            },
            directory_name="lifecycle-snapshot-plugin",
        )

    def test_snapshot_artifact_and_lifecycle_are_visible_in_diagnostics(self):
        """验证安装快照、构建产物与生命周期记录都在诊断接口中可见。"""
        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_dir = os.path.join(tmpdir, self.plugin.directory_name)
            frontend_dir = os.path.join(plugin_dir, "frontend")
            os.makedirs(frontend_dir)
            with open(os.path.join(plugin_dir, "plugin.yaml"), "w", encoding="utf-8") as fh:
                fh.write("id: lifecycle-snapshot-plugin\nversion: 1.0.0\n")
            with open(os.path.join(frontend_dir, "App.vue"), "w", encoding="utf-8") as fh:
                fh.write("<template><div>ok</div></template>\n")

            with patch.object(plugin_manager, "get_plugins_dir", return_value=tmpdir):
                snapshot = plugin_manager._create_install_snapshot(
                    self.plugin.name,
                    manifest=self.plugin.manifest,
                    package_hash="sha256-test",
                )
                artifact = plugin_manager._record_build_artifact(
                    self.plugin.name,
                    package_hash="sha256-test",
                    signature_verified=False,
                    sbom={"files": 2},
                    build_metadata={"package_format": 2},
                    source_map_index={"App.vue": {"map": "App.vue.map"}},
                )

        run = plugin_manager._record_lifecycle_run(
            self.plugin.name,
            "pre_upgrade",
            "running",
            metadata={"operation": "test"},
        )
        plugin_manager._finish_lifecycle_run(
            run,
            "rolled_back",
            error_message="load failed",
            rollback_result={"runtime_snapshot_restored": True},
        )

        diagnostics = devtools_service.plugin_diagnostics(self.plugin.name)

        self.assertIsNotNone(snapshot)
        self.assertIn("App.vue", snapshot.frontend_assets)
        self.assertIsNotNone(artifact)
        self.assertEqual(diagnostics["artifacts"]["latest_build"]["package_hash"], "sha256-test")
        self.assertEqual(diagnostics["artifacts"]["latest_snapshot"]["package_hash"], "sha256-test")
        self.assertEqual(diagnostics["artifacts"]["latest_lifecycle"]["status"], "rolled_back")
        self.assertEqual(diagnostics["artifacts"]["latest_lifecycle_history"]["status"], "rolled_back")

    def test_uninstall_lifecycle_history_survives_plugin_delete(self):
        """验证插件删除后其卸载生命周期历史仍保留可查。"""
        from src.apps.plugin.models import Plugin, PluginLifecycleHistory

        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_dir = os.path.join(tmpdir, self.plugin.directory_name)
            os.makedirs(plugin_dir)
            with open(os.path.join(plugin_dir, "plugin.yaml"), "w", encoding="utf-8") as fh:
                fh.write("id: lifecycle-snapshot-plugin\nversion: 1.0.0\n")

            with patch.object(plugin_manager, "get_plugins_dir", return_value=tmpdir):
                plugin_manager._save_uninstall_task(self.plugin.name, [], previous_status="disabled")
                plugin_manager._complete_uninstall(self.plugin.name, success=True)

        self.assertFalse(Plugin.objects.filter(name=self.plugin.name).exists())
        history = PluginLifecycleHistory.objects.filter(
            plugin_name=self.plugin.name,
            lifecycle="post_uninstall",
            status="succeeded",
        ).first()
        self.assertIsNotNone(history)
        self.assertEqual(history.plugin_version, "1.0.0")
