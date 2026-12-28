"""内置插件不可删除守卫的安全边界回归。

随源码交付的内置插件位于 ``src/plugins/``（只读语义）：卸载/删除、上传
安装、Git 安装与升级三条写路径都必须拒绝触碰；禁用操作仍然放行。守卫
本身在 ``tests.py`` 的历史用例从未进入 pytest 回归（pytest 只收集
``test_*.py``），这里以可收集的安全测试固化同一批断言，防止守卫在后续
重构中被无声移除。
"""
from __future__ import annotations

import io
import os
import shutil
import tempfile
import zipfile
from unittest.mock import MagicMock, patch

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django

django.setup()

from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402  需在 django.setup 后导入

from src.tests.base import BaseTestCase  # noqa: E402


def _reset_plugin_singletons() -> None:
    """重建插件框架单例，避免跨用例残留注册表与运行时状态。"""
    from src.apps.plugin.core.dynamic_ws_router import reset_dynamic_ws_router
    from src.apps.plugin.core.event_bus import EventBus
    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.manager import PluginManager
    from src.apps.plugin.core.registry import PluginRegistry
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.apps.plugin.core.venv_manager import PluginVenvManager

    PluginManager.reset()
    PluginLoader.reset()
    PluginRegistry.reset()
    EventBus.reset()
    PluginSandbox.reset()
    PluginVenvManager.reset()
    reset_dynamic_ws_router()


_BUILTIN_FAKE_MANIFEST = (
    'id: 2fa-totp\n'
    'name: Fake TOTP\n'
    'version: 9.9.9\n'
    'api_version: 2\n'
    'sdk_version: ^3.0\n'
    'permissions: []\n'
)


class BuiltinPluginImmutableTests(BaseTestCase):
    """内置插件守卫：删除、上传安装、Git 安装三路拒绝 + 禁用放行。"""

    def setUp(self):
        """重置插件单例并构造被测插件管理器。"""
        super().setUp()
        _reset_plugin_singletons()
        from src.apps.plugin.core.manager import PluginManager
        self.manager = PluginManager()

    def tearDown(self):
        """还原插件单例，避免污染后续用例。"""
        super().tearDown()
        _reset_plugin_singletons()

    def test_delete_plugin_rejects_builtin_flag_row(self):
        """DB 行 is_builtin=True 时禁止卸载（守卫第一条件）。"""
        db_plugin = self.create_plugin(name='2fa-totp', status='enabled')
        db_plugin.is_builtin = True
        db_plugin.save(update_fields=['is_builtin'])

        with self.assertRaises(ValueError) as ctx:
            self.manager.delete_plugin('2fa-totp', cleanup_options={'registered_data': True})

        self.assertIn('内置插件', str(ctx.exception))

    def test_delete_plugin_rejects_builtin_directory_resolution(self):
        """DB 标志缺失时，目录名解析命中内置根同样拒绝（守卫第二条件）。"""
        self.create_plugin(name='site_watch', status='enabled', directory_name='site_watch')

        with self.assertRaises(ValueError) as ctx:
            self.manager.delete_plugin('site_watch', cleanup_options={'registered_data': True})

        self.assertIn('内置插件', str(ctx.exception))

    def test_complete_uninstall_preserves_builtin_directory(self):
        """卸载完成阶段对内置插件只清运行时产物，绝不删除内置源码目录。"""
        db_plugin = self.create_plugin(name='site_watch', status='uninstalling')
        db_plugin.is_builtin = True
        db_plugin.save(update_fields=['is_builtin'])
        self.manager._registry.get_plugin = MagicMock(return_value=None)

        with patch('src.apps.plugin.core.manager.shutil.rmtree') as mock_rmtree:
            self.manager._complete_uninstall('site_watch', True)

        for call in mock_rmtree.call_args_list:
            self.assertNotIn(os.path.join('src', 'plugins'), str(call))

    def test_install_from_upload_rejects_builtin_plugin_id(self):
        """上传安装与内置插件重名时，在写盘与写库之前拒绝。"""
        plugins_dir = tempfile.mkdtemp()
        self.manager.get_plugins_dir = MagicMock(return_value=plugins_dir)
        self.manager._sync_manifest_to_db = MagicMock()
        try:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('2fa-totp/plugin.yaml', _BUILTIN_FAKE_MANIFEST)
            uploaded = SimpleUploadedFile('fake.zip', buf.getvalue(), content_type='application/zip')

            with self.assertRaises(ValueError) as ctx:
                self.manager.install_from_upload(uploaded)

            self.assertIn('内置插件', str(ctx.exception))
            self.manager._sync_manifest_to_db.assert_not_called()
            self.assertFalse(os.path.exists(os.path.join(plugins_dir, '2fa-totp')))
        finally:
            shutil.rmtree(plugins_dir, ignore_errors=True)

    def test_install_from_git_rejects_builtin_plugin_id(self):
        """Git 安装解析出内置插件 id 时，在写盘与写库之前拒绝。"""
        fixture_repo = tempfile.mkdtemp()
        plugins_dir = tempfile.mkdtemp()
        self.manager.get_plugins_dir = MagicMock(return_value=plugins_dir)
        self.manager._sync_manifest_to_db = MagicMock()
        self.manager._get_git_head = MagicMock(return_value='deadbeef')
        os.makedirs(os.path.join(fixture_repo, '2fa-totp'))
        with open(os.path.join(fixture_repo, '2fa-totp', 'plugin.yaml'), 'w', encoding='utf-8') as fp:
            fp.write(_BUILTIN_FAKE_MANIFEST)

        def _fake_clone(cmd, capture_output=True, text=True, timeout=120):
            """伪造 git clone：把夹具仓库复制到目标目录。"""
            shutil.copytree(fixture_repo, cmd[-1])
            return MagicMock(returncode=0, stderr='')

        try:
            # 出站校验依赖 DNS；单测不触网，显式放行解析结果，确保断言落在内置守卫上。
            with patch(
                'src.apps.core.validation.network_rules.resolve_outbound_url',
                side_effect=lambda url, **kwargs: url,
            ):
                with patch('src.apps.plugin.core.manager.subprocess.run', side_effect=_fake_clone):
                    with self.assertRaises(ValueError) as ctx:
                        self.manager.install_from_git('https://git.example.com/fake-builtin.git')

            self.assertIn('内置插件', str(ctx.exception))
            self.manager._sync_manifest_to_db.assert_not_called()
            self.assertFalse(os.path.exists(os.path.join(plugins_dir, '2fa-totp')))
        finally:
            shutil.rmtree(fixture_repo, ignore_errors=True)
            shutil.rmtree(plugins_dir, ignore_errors=True)

    def test_upgrade_from_git_rejects_builtin_plugin_id(self):
        """Git 升级入口（upgrade_from_git）对内置插件同样拒绝。"""
        source = {'url': 'https://git.example.com/fake-builtin.git', 'branch': None}
        self.manager._get_git_source = MagicMock(return_value=source)
        fixture_repo = tempfile.mkdtemp()
        self.manager._get_git_head = MagicMock(return_value='deadbeef')
        os.makedirs(os.path.join(fixture_repo, '2fa-totp'))
        with open(os.path.join(fixture_repo, '2fa-totp', 'plugin.yaml'), 'w', encoding='utf-8') as fp:
            fp.write(_BUILTIN_FAKE_MANIFEST)

        def _fake_clone(cmd, capture_output=True, text=True, timeout=120):
            """伪造 git clone：把夹具仓库复制到目标目录。"""
            shutil.copytree(fixture_repo, cmd[-1])
            return MagicMock(returncode=0, stderr='')

        try:
            with patch(
                'src.apps.core.validation.network_rules.resolve_outbound_url',
                side_effect=lambda url, **kwargs: url,
            ):
                with patch('src.apps.plugin.core.manager.subprocess.run', side_effect=_fake_clone):
                    with self.assertRaises(ValueError) as ctx:
                        self.manager.upgrade_from_git('2fa-totp')

            self.assertIn('内置插件', str(ctx.exception))
        finally:
            shutil.rmtree(fixture_repo, ignore_errors=True)

    def test_disable_plugin_allows_builtin(self):
        """禁用操作对内置插件仍然放行（守卫只封删除，不封停用）。"""
        db_plugin = self.create_plugin(name='2fa-totp', status='enabled')
        db_plugin.is_builtin = True
        db_plugin.save(update_fields=['is_builtin'])
        self.manager.unload_plugin = MagicMock()
        self.manager._notify_nodes_plugin_uninstall = MagicMock()

        # 不抛 ValueError 即通过：禁用路径不得复用删除守卫拒绝内置插件。
        self.manager.disable_plugin('2fa-totp')
        self.manager.unload_plugin.assert_called_once_with('2fa-totp')


class BuiltinPluginDataPurgeTests(BaseTestCase):
    """内置插件数据清理（purge）：保源码、保身份、按开关清数据。"""

    def setUp(self):
        """重置插件单例并构造被测插件管理器。"""
        super().setUp()
        _reset_plugin_singletons()
        from src.apps.plugin.core.manager import PluginManager
        self.manager = PluginManager()

    def tearDown(self):
        """还原插件单例，避免污染后续用例。"""
        super().tearDown()
        _reset_plugin_singletons()

    def _create_builtin_row(self, name='2fa-totp', status='disabled'):
        """创建一条标记为内置的插件数据库行。"""
        db_plugin = self.create_plugin(name=name, status=status)
        db_plugin.is_builtin = True
        db_plugin.save(update_fields=['is_builtin'])
        return db_plugin

    def test_purge_plugin_data_rejects_external_plugin(self):
        """外置插件不允许走数据清理入口，引导使用卸载流程。"""
        self.create_plugin(name='external-tool', status='disabled', directory_name='external-tool')

        with self.assertRaises(ValueError) as ctx:
            self.manager.purge_plugin_data('external-tool', cleanup_options={})

        self.assertIn('外置插件', str(ctx.exception))

    def test_purge_plugin_data_rejects_uninstalling_state(self):
        """卸载进行中的插件拒绝清理，避免与卸载清理互相踩踏。"""
        self._create_builtin_row(name='2fa-totp', status='uninstalling')

        with self.assertRaises(ValueError) as ctx:
            self.manager.purge_plugin_data('2fa-totp', cleanup_options={})

        self.assertIn('正在卸载中', str(ctx.exception))

    def test_purge_plugin_data_auto_disables_enabled_plugin(self):
        """启用状态的内置插件在清理前自动先禁用（消除写入竞态）。"""
        self._create_builtin_row(name='2fa-totp', status='enabled')
        self.manager.disable_plugin = MagicMock()
        with patch('src.apps.plugin.core.manager.threading.Thread') as mock_thread:
            result = self.manager.purge_plugin_data('2fa-totp', cleanup_options={})

        self.assertEqual(result['status'], 'purging')
        self.manager.disable_plugin.assert_called_once_with('2fa-totp')
        mock_thread.return_value.start.assert_called_once()
        task = self.manager.get_purge_progress('2fa-totp')
        self.assertIsNotNone(task)
        self.assertEqual(task['status'], 'running')
        self.assertEqual(task['cleanup_options'], {'local_data': False, 'object_storage': False, 'registered_data': False})

    def test_purge_run_executes_cleanup_steps_and_preserves_source(self):
        """清理线程按开关执行各步骤，源码目录与插件行保持不动。"""
        db_plugin = self._create_builtin_row(name='2fa-totp', status='disabled')
        source_dir, _is_builtin = self.manager.resolve_plugin_dir('2fa-totp')
        self.assertTrue(source_dir, '内置插件目录应可解析')
        self.manager._save_purge_task('2fa-totp', {
            'plugin_id': '2fa-totp',
            'status': 'running',
            'progress': 0,
            'steps_total': 4,
            'steps_done': 0,
            'current_step': '',
            'cleanup_options': {'registered_data': True, 'object_storage': True, 'local_data': True},
            'summary': {},
            'error': '',
        })
        self.manager._delete_plugin_database_tables = MagicMock(return_value={'requested': True, 'deleted_tables': [], 'skipped_tables': []})
        self.manager._delete_plugin_object_storage = MagicMock(return_value={'requested': True, 'deleted_count': 0, 'deleted_keys': [], 'truncated': False})
        self.manager._clear_plugin_data_dir_contents = MagicMock(return_value={'requested': True, 'cleared': False, 'existed': False, 'path': ''})
        self.manager.destroy_venv = MagicMock()

        self.manager._run_purge_plugin_data('2fa-totp')

        task = self.manager.get_purge_progress('2fa-totp')
        self.assertEqual(task['status'], 'succeeded')
        self.assertEqual(task['progress'], 100)
        self.assertTrue(task['summary']['registered_data']['requested'])
        self.assertTrue(task['summary']['object_storage']['requested'])
        self.assertTrue(task['summary']['local_data']['requested'])
        self.assertTrue(task['summary']['venv']['destroyed'])
        self.manager._delete_plugin_database_tables.assert_called_once_with('2fa-totp', db_plugin)
        self.manager.destroy_venv.assert_called_once_with('2fa-totp')
        self.assertTrue(os.path.isdir(source_dir), '清理不得删除内置插件源码目录')
        db_plugin.refresh_from_db()
        self.assertIsNotNone(db_plugin.pk, '清理不得删除插件数据库行')
        from src.apps.plugin.models import PluginLifecycleRun
        self.assertTrue(
            PluginLifecycleRun.objects.filter(plugin=db_plugin, lifecycle='post_purge', status='succeeded').exists(),
            '清理结论必须落生命周期记录',
        )

    def test_purge_run_marks_failure_on_cleanup_error(self):
        """清理步骤抛错时任务标记失败并落失败生命周期记录。"""
        db_plugin = self._create_builtin_row(name='2fa-totp', status='disabled')
        self.manager._save_purge_task('2fa-totp', {
            'plugin_id': '2fa-totp',
            'status': 'running',
            'progress': 0,
            'steps_total': 4,
            'steps_done': 0,
            'current_step': '',
            'cleanup_options': {'registered_data': True, 'object_storage': False, 'local_data': False},
            'summary': {},
            'error': '',
        })
        self.manager._delete_plugin_database_tables = MagicMock(side_effect=RuntimeError('数据库不可用'))

        self.manager._run_purge_plugin_data('2fa-totp')

        task = self.manager.get_purge_progress('2fa-totp')
        self.assertEqual(task['status'], 'failed')
        self.assertIn('数据库不可用', task['error'])
        from src.apps.plugin.models import PluginLifecycleRun
        self.assertTrue(
            PluginLifecycleRun.objects.filter(plugin=db_plugin, lifecycle='post_purge', status='failed').exists(),
        )

    def test_purge_run_venv_destroyed_even_with_all_switches_off(self):
        """三开关全关时 venv 仍被清理（恒清语义），仅无数据类清理摘要。"""
        self._create_builtin_row(name='2fa-totp', status='disabled')
        self.manager._save_purge_task('2fa-totp', {
            'plugin_id': '2fa-totp',
            'status': 'running',
            'progress': 0,
            'steps_total': 4,
            'steps_done': 0,
            'current_step': '',
            'cleanup_options': {'registered_data': False, 'object_storage': False, 'local_data': False},
            'summary': {},
            'error': '',
        })
        self.manager._delete_plugin_database_tables = MagicMock()
        self.manager._delete_plugin_object_storage = MagicMock()
        self.manager._clear_plugin_data_dir_contents = MagicMock()
        self.manager.destroy_venv = MagicMock()

        self.manager._run_purge_plugin_data('2fa-totp')

        task = self.manager.get_purge_progress('2fa-totp')
        self.assertEqual(task['status'], 'succeeded')
        self.manager.destroy_venv.assert_called_once_with('2fa-totp')
        self.manager._delete_plugin_database_tables.assert_not_called()
        self.manager._delete_plugin_object_storage.assert_not_called()
        self.manager._clear_plugin_data_dir_contents.assert_not_called()

    def test_clear_plugin_data_dir_contents_keeps_directory(self):
        """本地数据清理只清空 data 目录内容，目录本身保留。"""
        plugin_root = tempfile.mkdtemp()
        data_dir = os.path.join(plugin_root, 'plugin-data', 'sample')
        os.makedirs(os.path.join(data_dir, 'nested'))
        with open(os.path.join(data_dir, 'nested', 'child.txt'), 'w', encoding='utf-8') as fp:
            fp.write('data')
        with open(os.path.join(data_dir, 'flat.txt'), 'w', encoding='utf-8') as fp:
            fp.write('data')

        with self.settings(DATA_DIR=plugin_root):
            summary = self.manager._clear_plugin_data_dir_contents('sample')

        self.assertTrue(summary['cleared'])
        self.assertEqual(summary['removed_entries'], 2)
        self.assertTrue(os.path.isdir(data_dir), 'data 目录本身必须保留')
        self.assertEqual(os.listdir(data_dir), [])
        shutil.rmtree(plugin_root, ignore_errors=True)

    def test_purge_api_requires_confirm_via_real_endpoint(self):
        """真实 API：清理入口必须带 confirm 确认，缺省返回 409 并要求二次确认。"""
        self._create_builtin_row(name='2fa-totp', status='disabled')
        self.auth_client()

        response = self.client.post('/api/plugins/2fa-totp/data/purge', data={}, format='json')
        self.assertEqual(response.status_code, 409)
        self.assertTrue(response.data['data']['confirm_required'])

        with patch(
            'src.apps.plugin.core.manager.PluginManager.purge_plugin_data',
            return_value={'plugin_id': '2fa-totp', 'status': 'purging', 'cleanup_options': {}},
        ) as mock_purge:
            response = self.client.post(
                '/api/plugins/2fa-totp/data/purge',
                data={'confirm': True, 'plugin_id': '2fa-totp', 'cleanup_options': {}},
                format='json',
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['status'], 1, response.data)
        mock_purge.assert_called_once_with(
            '2fa-totp',
            cleanup_options={'local_data': False, 'object_storage': False, 'registered_data': False},
        )

