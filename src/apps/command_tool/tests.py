import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase
from django.core.management.base import CommandError
from src.apps.user_manager.models import User
from src.apps.setting.models import Settings
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.node_manager.models import Node
from src.apps.node_manager.models import Node_AlarmSetting
from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.command_tool.light_admin_cli import execute_light_admin_command
from src.apps.core.modules.registry import ModuleManifestRegistry
from src.apps.install.tests import InstallConfigFileIsolationMixin
from src.util.passwordUtils import encrypt_password, verify_password


class ManagementCommandTests(InstallConfigFileIsolationMixin, TestCase):
    """安装 CLI 与 resetAdmin 命令测试。

    挂载 InstallConfigFileIsolationMixin：安装 CLI 的 ``is_system_installed``
    门禁会回退读取真实 ``data/config.json``，必须隔离为未安装态。
    """

    def test_install_interactive_validation_rejects_invalid_values(self):
        """验证交互式输入校验会拒绝非法选项、端口和邮箱。"""
        from src.apps.command_tool.management.commands.install import Command as InstallCommand

        command = InstallCommand()

        with patch('builtins.input', return_value='oracle'):
            with self.assertRaises(SystemExit):
                command._prompt_choice('db: ', 'sqlite', {'sqlite', 'mysql', 'postgresql'})

        with patch('builtins.input', return_value='70000'):
            with self.assertRaises(SystemExit):
                command._prompt_port('port: ', 6379)

        with patch('builtins.input', return_value='not-email'):
            with self.assertRaises(SystemExit):
                command._prompt_email('email: ')

    def test_install_execute_seeds_admin_permissions_and_settings(self):
        """CLI 安装与 Web 向导共用 execute_installation 管线，完成全部首装语义。"""
        from src.apps.install.api import initializer as initializer_module

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        config_path = Path(temp_dir.name) / 'install-config.json'
        config_path.write_text(json.dumps({
            'admin': {'password': 'install-password'},
            'basic': {'website_name': 'Install CLI Site'},
        }, ensure_ascii=False), encoding='utf-8')
        temp_config = Path(temp_dir.name) / 'config.json'

        with patch.object(initializer_module, 'CONFIG_FILE', temp_config), \
                patch.object(initializer_module, 'write_config'), \
                patch.object(initializer_module, 'apply_runtime_services'):
            call_command('install', '--config', str(config_path), stdout=io.StringIO())

        self.assertEqual(Settings.objects.get(key='base.website_name').value, 'Install CLI Site')
        self.assertTrue(Settings.objects.filter(key='system.installed').exists())
        self.assertTrue(User.objects.filter(userName='admin').exists())
        self.assertTrue(UserGroupMembership.objects.filter(user__userName='admin', group__key='super_admin').exists())

    def test_install_refuses_when_already_installed_without_force(self):
        """已安装系统上无 --force 时拒绝进入安装，且不改动任何种子数据。"""
        from src.apps.install.api import initializer as initializer_module

        Settings.objects.create(key='system.installed', value='true')
        Settings.objects.create(key='base.website_name', value='Existing Site')
        admin_before = User.objects.filter(userName='admin').count()

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        config_path = Path(temp_dir.name) / 'install-config.json'
        config_path.write_text(json.dumps({
            'admin': {'password': 'install-password'},
            'basic': {'website_name': 'Should Not Apply'},
        }, ensure_ascii=False), encoding='utf-8')

        stdout = io.StringIO()
        with patch.object(initializer_module, 'CONFIG_FILE', Path(temp_dir.name) / 'config.json'), \
                patch.object(initializer_module, 'write_config'), \
                patch.object(initializer_module, 'apply_runtime_services'):
            call_command('install', '--config', str(config_path), stdout=stdout)

        self.assertIn('系统已安装', stdout.getvalue())
        self.assertEqual(Settings.objects.get(key='base.website_name').value, 'Existing Site')
        self.assertEqual(User.objects.filter(userName='admin').count(), admin_before)

    def test_install_force_clears_marker_and_reinstalls(self):
        """--force 清除已安装标记后允许重装，种子按新配置落库。"""
        from src.apps.install.api import initializer as initializer_module

        Settings.objects.create(key='system.installed', value='true')
        Settings.objects.create(key='base.website_name', value='Old Site')

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        config_path = Path(temp_dir.name) / 'install-config.json'
        config_path.write_text(json.dumps({
            'admin': {'username': 'readmin', 'password': 'reinstall-password'},
            'basic': {'website_name': 'Reinstalled Site'},
        }, ensure_ascii=False), encoding='utf-8')

        with patch.object(initializer_module, 'CONFIG_FILE', Path(temp_dir.name) / 'config.json'), \
                patch.object(initializer_module, 'write_config'), \
                patch.object(initializer_module, 'apply_runtime_services'):
            call_command('install', '--config', str(config_path), '--force', stdout=io.StringIO())

        self.assertEqual(Settings.objects.get(key='base.website_name').value, 'Reinstalled Site')
        self.assertTrue(Settings.objects.filter(key='system.installed').exists())
        self.assertTrue(User.objects.filter(userName='readmin').exists())

    def test_install_force_failure_restores_installed_state(self):
        """--force 重装失败必须写回被清除的安装痕迹：系统不得退化为未安装态，
        站点名也不得丢失（匿名用户否则可进入 /install 向导）。"""
        from src.apps.install.api.config_manager import CONFIG_FILE

        Settings.objects.create(key='system.installed', value='true')
        Settings.objects.create(key='base.website_name', value='Old Site')
        # config.json 的 installed 标志由 InstallConfigFileIsolationMixin 的
        # setUp/cleanup 负责备份与恢复，这里只需写入 true 供兜底路径读取。
        CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        payload: dict = {}
        if CONFIG_FILE.exists():
            try:
                payload = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
            except json.JSONDecodeError:
                payload = {}
        payload['installed'] = True
        CONFIG_FILE.write_text(json.dumps(payload, ensure_ascii=False), encoding='utf-8')

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        config_path = Path(temp_dir.name) / 'install-config.json'
        config_path.write_text(json.dumps({
            'admin': {'username': 'readmin', 'password': 'reinstall-password'},
            'basic': {'website_name': 'Reinstalled Site'},
        }, ensure_ascii=False), encoding='utf-8')

        # 直接 patch 命令模块引用的 execute_installation：CLI 从该名字导入，
        # patch initializer 模块属性不影响本调用点。
        with patch('src.apps.command_tool.management.commands.install.execute_installation',
                   return_value=(False, '模拟安装失败')):
            with self.assertRaises(SystemExit):
                call_command('install', '--config', str(config_path), '--force', stdout=io.StringIO())

        self.assertEqual(Settings.objects.get(key='system.installed').value, 'true')
        self.assertEqual(Settings.objects.get(key='base.website_name').value, 'Old Site')
        self.assertTrue(json.loads(CONFIG_FILE.read_text(encoding='utf-8')).get('installed'))

    def test_install_config_file_merges_defaults(self):
        """--config 只覆盖提供的节，未提供的节沿用 DEFAULT_CONFIG 默认值。"""
        from src.apps.command_tool.management.commands.install import Command as InstallCommand

        command = InstallCommand()
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        config_path = Path(temp_dir.name) / 'partial.json'
        config_path.write_text(json.dumps({
            'admin': {'username': 'partial'},
            'basic': {'website_name': 'Partial Site'},
        }, ensure_ascii=False), encoding='utf-8')

        merged = command._load_config_file(str(config_path))

        self.assertEqual(merged['admin']['username'], 'partial')
        # 未在文件中出现的 admin 子键回退到默认值
        self.assertEqual(merged['admin']['password'], '123456')
        self.assertEqual(merged['basic']['website_name'], 'Partial Site')
        # 完全未提供的节整体保留默认值
        self.assertEqual(merged['database'], {'type': 'sqlite'})
        self.assertEqual(merged['security']['login_error_count'], 5)

    def test_install_export_example_masks_password(self):
        """--export-example 导出的示例配置不得包含真实默认密码。"""
        from src.apps.command_tool.management.commands.install import Command as InstallCommand

        command = InstallCommand(stdout=io.StringIO())
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        export_path = Path(temp_dir.name) / 'example.json'

        command._export_example(str(export_path))

        exported = json.loads(export_path.read_text(encoding='utf-8'))
        self.assertEqual(exported['admin']['password'], 'CHANGE_ME')
        self.assertIn('示例配置已导出', command.stdout.getvalue())

    def test_resetAdmin(self):
        """验证 ``resetAdmin`` 确保 admin 用户存在并打印生成的密码。"""
        out = io.StringIO()
        call_command('resetAdmin', stdout=out)
        self.assertTrue(User.objects.filter(userName='admin').exists())
        # 默认密码不打印就无法登录；确认 stdout 里确实给出了密码。
        self.assertIn('Password:', out.getvalue())

    def test_resetAdmin_accepts_explicit_password_without_echoing_it(self):
        """--password 生效且不回显：避免密码进入 CI 日志。"""
        out = io.StringIO()
        call_command('resetAdmin', password='Fixed-Pass-9xQ', stdout=out)
        output = out.getvalue()
        self.assertNotIn('Fixed-Pass-9xQ', output)
        user = User.objects.get(userName='admin')
        self.assertTrue(verify_password(user.password, 'Fixed-Pass-9xQ', user.passwordSalt))

    def test_resetAdmin_default_password_avoids_escape_sensitive_characters(self):
        """默认密码避开反斜杠/引号与易混淆字符，便于人工转述。"""
        from src.util.passwordUtils import generate_transcription_safe_password
        for _ in range(20):
            secret = generate_transcription_safe_password(16)
            self.assertEqual(len(secret), 16)
            for forbidden in ('\\', '"', "'", '`', 'l', 'I', '1', 'O', '0'):
                self.assertNotIn(forbidden, secret)



class MigrationCommandRollbackTests(TestCase):
    """权限与节点组迁移命令的回滚和 dry-run 测试。"""

    _LEGACY_DDL = (
        """
        CREATE TABLE IF NOT EXISTS role (
            id integer NOT NULL PRIMARY KEY AUTOINCREMENT,
            key varchar(64) NOT NULL,
            name varchar(64) NOT NULL,
            name_key varchar(128) NOT NULL DEFAULT '',
            creator_id integer NULL,
            disable bool NOT NULL DEFAULT 0,
            builtin bool NOT NULL DEFAULT 0
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS role_permission_assignment (
            id integer NOT NULL PRIMARY KEY AUTOINCREMENT,
            role_id integer NOT NULL,
            permission_code_id integer NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS user_role_assignment (
            id integer NOT NULL PRIMARY KEY AUTOINCREMENT,
            user_id integer NOT NULL,
            role_id integer NOT NULL
        )
        """,
    )

    def _create_legacy_tables(self) -> None:
        """重建已删除的旧版权限表，并登记测试结束后的清理。"""
        from django.db import connection

        with connection.cursor() as cursor:
            for statement in self._LEGACY_DDL:
                cursor.execute(statement)
        self.addCleanup(self._drop_legacy_tables)

    def _drop_legacy_tables(self) -> None:
        """删除测试期间创建的临时旧版权限表。"""
        from django.db import connection

        with connection.cursor() as cursor:
            for table in ('user_role_assignment', 'role_permission_assignment', 'role'):
                cursor.execute(f'DROP TABLE IF EXISTS {table}')

    def _seed_legacy_role(self, role_key: str, permission_code: str) -> None:
        """写入一条旧版角色及角色授权，供迁移命令读取。

        Args:
            role_key: 待插入的旧版角色 key。
            permission_code: 授予旧版角色的权限编码。
        """
        from django.db import connection

        code, _ = PermissionCode.objects.get_or_create(
            code=permission_code, defaults={'module_id': 'node_manager'},
        )
        with connection.cursor() as cursor:
            cursor.execute(
                'INSERT INTO role (key, name, name_key, disable, builtin) VALUES (%s, %s, %s, 0, 0)',
                [role_key, f'Legacy Role {role_key}', f'role.{role_key}'],
            )
            cursor.execute('SELECT id FROM role WHERE key = %s', [role_key])
            role_id = cursor.fetchone()[0]
            cursor.execute(
                'INSERT INTO role_permission_assignment (role_id, permission_code_id) VALUES (%s, %s)',
                [role_id, code.id],
            )

    def test_migrate_permissions_dry_run_writes_nothing(self):
        """``--dry-run`` 只统计旧数据，不写任何 LP 表。"""
        from src.apps.permission_manager.models import PermissionMigrationState
        from src.apps.permission_manager.services.legacy_migration import MIGRATION_STATE_KEY

        self._create_legacy_tables()
        self._seed_legacy_role('rollback_role', 'viewAllNode')

        stdout = io.StringIO()
        call_command('migrate_permissions_to_lp', '--dry-run', stdout=stdout)

        self.assertIn('groups=1, nodes=4', stdout.getvalue())
        self.assertFalse(PermissionGroup.objects.filter(key='rollback_role').exists())
        self.assertFalse(PermissionMigrationState.objects.filter(key=MIGRATION_STATE_KEY).exists())

    def test_migrate_permissions_rolls_back_when_node_write_errors(self):
        """迁移命令中途失败时整体回滚，不留下半迁移的权限组与迁移状态。"""
        from src.apps.permission_manager.models import PermissionMigrationState
        from src.apps.permission_manager.services.legacy_migration import MIGRATION_STATE_KEY

        self._create_legacy_tables()
        self._seed_legacy_role('rollback_role', 'viewAllNode')

        with patch.object(GroupPermissionNode.objects, 'get_or_create', side_effect=RuntimeError('node write failed')):
            with self.assertRaises(RuntimeError):
                call_command('migrate_permissions_to_lp', stdout=io.StringIO())

        self.assertFalse(PermissionGroup.objects.filter(key='rollback_role').exists())
        self.assertFalse(GroupPermissionNode.objects.filter(group__key='rollback_role').exists())
        self.assertFalse(PermissionMigrationState.objects.filter(key=MIGRATION_STATE_KEY).exists())

    def test_migrate_node_group_to_membership_rolls_back_failed_batch(self):
        """验证批次写入失败时会回滚所有已插入的节点组成员记录。"""
        group = Node_Group.objects.create(name='rollback-group')
        for index in range(3):
            Node.objects.create(
                name=f'rollback-node-{index}',
                token_hash=f'rollback-hash-{index}',
                token_salt=f'rollback-salt-{index}',
                group=group,
            )

        real_bulk_create = NodeGroupMembership.objects.bulk_create
        calls = {'count': 0}

        def failing_bulk_create(objs, *args, **kwargs):
            """透传调用 bulk_create，并在第二批次时抛出异常。

            Args:
                objs: 传递给 ``bulk_create`` 的成员对象列表。
                *args: 透传给 ``bulk_create`` 的位置参数。
                **kwargs: 透传给 ``bulk_create`` 的关键字参数。

            Returns:
                真实 ``bulk_create`` 返回的已创建对象列表。

            Raises:
                RuntimeError: 在第二次调用时抛出以模拟批次失败。
            """
            calls['count'] += 1
            created = real_bulk_create(objs, *args, **kwargs)
            if calls['count'] == 2:
                raise RuntimeError('membership batch failed')
            return created

        with patch.object(NodeGroupMembership.objects, 'bulk_create', side_effect=failing_bulk_create):
            with self.assertRaises(RuntimeError):
                call_command('migrate_node_group_to_membership', batch_size=1)

        self.assertEqual(calls['count'], 2)
        self.assertEqual(NodeGroupMembership.objects.count(), 0)


class AdminCLITests(TestCase):
    """AdminCLI 与 ``admin`` 管理命令的集成与并发测试。"""

    @classmethod
    def setUpTestData(cls):
        """播种权限及 CLI 测试共用的默认 admin 账户。"""
        from src.apps.install.services.seed import seed_admin_user

        # admin_cli 只依赖权限播种 + admin 账户；首装设置写入由安装管线负责。
        seed_admin_user(
            username='admin',
            raw_password='AdminCliSeed123',
            real_name='admin',
            email='admin@localhost.com',
            is_new_user=False,
            sync_permissions=True,
        )

    def test_cli_revoke_rejects_stale_web_permission_draft(self) -> None:
        """CLI 撤权后，Web 编辑器的旧节点草稿必须返回版本冲突。"""
        from rest_framework.test import APIClient
        from django.utils.dateparse import parse_datetime
        from src.apps.command_tool.admin_cli import AdminCLI
        from src.util.jwtUtils import generate_access_token

        role = PermissionGroup.objects.create(key='cli-stale-web', name='CLI Stale Web')
        GroupPermissionNode.objects.create(group=role, node='node.view')
        admin = User.objects.get(userName='admin')
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f'Bearer {generate_access_token(admin.id, admin.userName)}')
        before = client.get(f'/api/permissions/groups/{role.id}')
        self.assertEqual(before.status_code, 200)
        draft = before.json()['data']

        AdminCLI().roles_revoke(role_ref=role.id, permissions=['node.view'])
        role.refresh_from_db()
        self.assertGreater(role.revision, draft['revision'])
        self.assertGreater(role.updated_at, parse_datetime(draft['updatedAt']))
        response = client.put(
            f'/api/permissions/groups/{role.id}/nodes',
            {'replaceAll': True, 'upsert': [{'node': 'node.view', 'value': True}], 'expectedRevision': draft['revision']},
            format='json',
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['code'], 'VERSION_CONFLICT')
        self.assertFalse(GroupPermissionNode.objects.filter(group=role, node='node.view').exists())

    def test_cli_role_mutations_advance_versions_and_preserve_dry_run(self) -> None:
        """组属性及授权修改推进修订，预览不写入修订或权限。"""
        from src.apps.command_tool.admin_cli import AdminCLI

        role = PermissionGroup.objects.create(key='cli-versioned', name='CLI Versioned')
        revision = role.revision
        AdminCLI(dry_run=True).roles_grant(role_ref=role.id, permissions=['node.view'])
        role.refresh_from_db()
        self.assertEqual(role.revision, revision)
        self.assertFalse(role.permission_nodes.exists())

        cli = AdminCLI()
        cli.roles_grant(role_ref=role.id, permissions=['node.view'])
        role.refresh_from_db()
        self.assertGreater(role.revision, revision)
        self.assertTrue(role.permission_nodes.filter(node='node.view', value=True).exists())
        revision = role.revision
        cli.roles_update(role_ref=role.id, payload={'name': 'CLI Renamed'})
        role.refresh_from_db()
        self.assertGreater(role.revision, revision)
        self.assertEqual(role.name, 'CLI Renamed')

    def test_cli_user_group_writes_advance_revision_including_empty_replace(self) -> None:
        """用户组分配、撤销和空集合替换均使旧编辑修订失效。"""
        from src.apps.command_tool.admin_cli import AdminCLI
        from src.apps.permission_manager.services.user_permission_service import get_user_permission_detail

        user = User.objects.create(userName='cli-revision-user', password='x', passwordSalt='cli-revision-salt')
        role = PermissionGroup.objects.create(key='cli-user-group', name='CLI User Group')
        cli = AdminCLI()
        previous = get_user_permission_detail(user.id)['revision']
        cli.users_assign_role(user_ref=user.id, role_ref=role.id)
        assigned = get_user_permission_detail(user.id)['revision']
        self.assertGreater(assigned, previous)
        self.assertTrue(UserGroupMembership.objects.filter(user=user, group=role).exists())
        cli.users_revoke_role(user_ref=user.id, role_ref=role.id)
        revoked = get_user_permission_detail(user.id)['revision']
        self.assertGreater(revoked, assigned)
        self.assertFalse(UserGroupMembership.objects.filter(user=user).exists())
        cli.users_update(user_ref=user.id, payload={'roleKey': ''})
        self.assertGreater(get_user_permission_detail(user.id)['revision'], revoked)
        self.assertFalse(UserGroupMembership.objects.filter(user=user).exists())

    def test_cli_role_write_failure_rolls_back_nodes_and_revision(self) -> None:
        """批量授权中途失败时，节点及组修订必须一同回滚。"""
        from src.apps.command_tool.admin_cli import AdminCLI

        role = PermissionGroup.objects.create(key='cli-rollback', name='CLI Rollback')
        revision = role.revision
        original = GroupPermissionNode.objects.update_or_create
        calls = 0

        def fail_second_node(*args: object, **kwargs: object) -> tuple[GroupPermissionNode, bool]:
            """在第二条节点写入时模拟持久化失败。

            Args:
                *args: 透传给 ``update_or_create`` 的位置参数。
                **kwargs: 透传给 ``update_or_create`` 的关键字参数。

            Returns:
                首次调用时原样返回 ``update_or_create`` 的结果。

            Raises:
                RuntimeError: 在第二次调用时抛出。
            """
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError('node persistence failed')
            return original(*args, **kwargs)

        with patch.object(GroupPermissionNode.objects, 'update_or_create', side_effect=fail_second_node):
            with self.assertRaisesMessage(RuntimeError, 'node persistence failed'):
                AdminCLI().roles_grant(role_ref=role.id, permissions=['node.view', 'node.edit'])
        role.refresh_from_db()
        self.assertEqual(role.revision, revision)
        self.assertFalse(role.permission_nodes.exists())

    def test_cli_immutable_and_referenced_roles_remain_protected(self) -> None:
        """图锁写入仍拒绝修改超管组及未确认的成员级联删除。"""
        from src.apps.command_tool.admin_cli import AdminCLI, AdminCLIError

        cli = AdminCLI(yes=True)
        with self.assertRaises(AdminCLIError):
            cli.roles_revoke(role_ref='super_admin', permissions=['*'])
        role = PermissionGroup.objects.create(key='cli-referenced', name='CLI Referenced')
        user = User.objects.create(userName='cli-ref-user', password='x', passwordSalt='cli-ref-salt')
        UserGroupMembership.objects.create(user=user, group=role)
        with self.assertRaises(AdminCLIError):
            cli.roles_delete(role_ref=role.id)
        self.assertTrue(PermissionGroup.objects.filter(id=role.id).exists())
        self.assertTrue(UserGroupMembership.objects.filter(user=user, group=role).exists())
        role_id = role.id
        result = cli.roles_delete(role_ref=role_id, force=True)
        self.assertEqual(result['data']['roleId'], role_id)
        self.assertFalse(PermissionGroup.objects.filter(id=role_id).exists())

    def _write_json(self, payload: dict) -> str:
        """将载荷写入临时 JSON 文件并注册清理回调。

        Args:
            payload: 待序列化为 JSON 的字典。

        Returns:
            创建的临时文件路径。
        """
        tmp = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8')
        with tmp:
            json.dump(payload, tmp, ensure_ascii=False)
        self.addCleanup(lambda: Path(tmp.name).unlink(missing_ok=True))
        return tmp.name

    def _run_admin(self, *args) -> dict:
        """带 ``--json`` 参数调用 ``admin`` 管理命令并解析标准输出。

        Args:
            *args: 传递给 ``admin`` 命令的 CLI 参数。

        Returns:
            解析后的 JSON 结果字典。
        """
        stdout = io.StringIO()
        call_command('admin', *args, '--json', stdout=stdout)
        return json.loads(stdout.getvalue())

    def _run_admin_text(self, *args) -> str:
        """以文本模式调用 ``admin`` 管理命令并返回标准输出。

        Args:
            *args: 传递给 ``admin`` 命令的 CLI 参数。

        Returns:
            捕获到的文本输出。
        """
        stdout = io.StringIO()
        call_command('admin', *args, stdout=stdout)
        return stdout.getvalue()

    def test_admin_settings_set_dry_run_and_validation(self):
        """验证 ``settings set --dry-run`` 只报告变更而不修改数据库。"""
        Settings.objects.update_or_create(
            key='base.website_name', defaults={'value': 'Before Site'},
        )
        before = Settings.objects.get(key='base.website_name').value
        payload_path = self._write_json({
            'base': {'website_name': 'CLI Test'},
        })
        result = self._run_admin('--dry-run', 'settings', 'set', '--input', payload_path)
        self.assertTrue(result['dryRun'])
        self.assertEqual(result['action'], 'set')
        self.assertTrue(any(item['key'] == 'base.website_name' for item in result['data']['coreChanges']))
        self.assertEqual(Settings.objects.get(key='base.website_name').value, before)

    def test_admin_settings_set_rejects_unknown_field(self):
        """验证 ``settings set`` 对未识别字段抛出 CommandError。"""
        payload_path = self._write_json({
            'base': {'website_name': 'CLI Test', 'unknown': 'x'},
        })
        with self.assertRaises(CommandError):
            self._run_admin('settings', 'set', '--input', payload_path)

    def test_admin_permissions_validate(self):
        """验证 ``permissions validate`` 报告模块清单校验通过。"""
        result = self._run_admin('permissions', 'validate')
        self.assertTrue(result['data']['valid'])
        self.assertEqual(result['resource'], 'permissions')

    def test_admin_defaults_to_text_output(self):
        """验证 ``admin`` 命令默认输出表格文本格式。"""
        output = self._run_admin_text('users', 'list')
        self.assertTrue(output.strip())
        self.assertIn('userName', output)
        self.assertIn('|', output)
        self.assertIn('resource: users', output)
        self.assertIn('action: list', output)

    def test_admin_help_does_not_boot_full_apps(self):
        """验证 ``manage.py admin --help`` 无需启动完整应用即可成功输出。"""
        repo_root = Path(__file__).resolve().parents[3]
        result = subprocess.run(
            [sys.executable, 'manage.py', 'admin', '--help'],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn('usage: manage.py admin', result.stdout)
        self.assertNotIn('Initializing start', combined)

    def test_admin_roles_create_help_shows_parameters(self):
        """验证 ``admin roles create --help`` 展示支持的角色创建参数。"""
        repo_root = Path(__file__).resolve().parents[3]
        result = subprocess.run(
            [sys.executable, 'manage.py', 'admin', 'roles', 'create', '--help'],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn('usage: manage.py admin roles create', result.stdout)
        self.assertIn('name', result.stdout)
        self.assertIn('--name', result.stdout)
        self.assertIn('--key', result.stdout)
        self.assertIn('--permissions', result.stdout)

    def test_admin_role_crud_and_grant_revoke(self):
        """验证通过 JSON 输入完成角色的创建、查询、更新、授权、撤权和删除。"""
        permission = PermissionCode.objects.order_by('code').first()
        self.assertIsNotNone(permission)

        create_path = self._write_json({
            'name': 'CLI Role',
            'permissions': [],
        })
        created = self._run_admin('roles', 'create', '--input', create_path)
        role_id = created['data']['item']['id']

        get_result = self._run_admin('roles', 'get', '--id', str(role_id))
        self.assertEqual(get_result['data']['item']['name'], 'CLI Role')

        update_path = self._write_json({
            'name': 'CLI Role Updated',
            'disable': True,
        })
        updated = self._run_admin('roles', 'update', '--id', str(role_id), '--input', update_path)
        self.assertIn('name', updated['data']['changedFields'])
        self.assertTrue(PermissionGroup.objects.get(id=role_id).disable)

        self._run_admin('roles', 'grant', '--id', str(role_id), '--permissions', permission.code)
        self.assertTrue(GroupPermissionNode.objects.filter(group_id=role_id, node=permission.code).exists())

        self._run_admin('roles', 'revoke', '--id', str(role_id), '--permissions', permission.code)
        self.assertFalse(GroupPermissionNode.objects.filter(group_id=role_id, node=permission.code).exists())

        self._run_admin('roles', 'delete', '--id', str(role_id), '--yes')
        self.assertFalse(PermissionGroup.objects.filter(id=role_id).exists())

    def test_admin_role_crud_with_short_flags(self):
        """验证通过位置参数和标志参数完成角色的创建、更新和删除。"""
        permission = PermissionCode.objects.order_by('code').first()
        self.assertIsNotNone(permission)

        created = self._run_admin(
            'roles',
            'create',
            'CLI Role Args',
            '--key',
            'cli_role_args',
            '--name-key',
            'role.cli_role_args',
            '--disable',
            'false',
            '--permissions',
            permission.code,
        )
        role_id = created['data']['item']['id']
        self.assertTrue(PermissionGroup.objects.filter(id=role_id, key='cli_role_args').exists())
        self.assertTrue(GroupPermissionNode.objects.filter(group_id=role_id, node=permission.code).exists())

        updated = self._run_admin(
            'roles',
            'update',
            '--id',
            str(role_id),
            '--name',
            'CLI Role Args Updated',
            '--name-key',
            'role.cli_role_args_updated',
            '--disable',
            'true',
        )
        self.assertIn('disable', updated['data']['changedFields'])
        role = PermissionGroup.objects.get(id=role_id)
        self.assertEqual(role.name, 'CLI Role Args Updated')
        self.assertEqual(role.name_key, 'role.cli_role_args_updated')
        self.assertTrue(role.disable)

        self._run_admin('roles', 'delete', '--id', str(role_id), '--yes')
        self.assertFalse(PermissionGroup.objects.filter(id=role_id).exists())

    def test_admin_role_create_with_name_flag(self):
        """验证 ``roles create`` 支持以 ``--name`` 替代位置参数。"""
        permission = PermissionCode.objects.order_by('code').first()
        self.assertIsNotNone(permission)

        created = self._run_admin(
            'roles',
            'create',
            '--name',
            'CLI Role Name Flag',
            '--key',
            'cli_role_name_flag',
            '--permissions',
            permission.code,
        )
        role_id = created['data']['item']['id']
        self.assertTrue(PermissionGroup.objects.filter(id=role_id, key='cli_role_name_flag').exists())
        self.assertTrue(GroupPermissionNode.objects.filter(group_id=role_id, node=permission.code).exists())

        self._run_admin('roles', 'delete', '--id', str(role_id), '--yes')
        self.assertFalse(PermissionGroup.objects.filter(id=role_id).exists())

    def test_admin_role_create_rejects_existing_key_without_granting(self):
        """验证 ``roles create`` 拒绝重复 key 且不会修改已有角色的授权。"""
        permission = PermissionCode.objects.order_by('code').first()
        self.assertIsNotNone(permission)

        created = self._run_admin(
            'roles',
            'create',
            '--name',
            'CLI Duplicate Key A',
            '--key',
            'cli_duplicate_key',
        )
        role_id = created['data']['item']['id']

        with self.assertRaises(CommandError):
            self._run_admin(
                'roles',
                'create',
                '--name',
                'CLI Duplicate Key B',
                '--key',
                'cli_duplicate_key',
                '--permissions',
                permission.code,
            )

        self.assertEqual(PermissionGroup.objects.filter(key='cli_duplicate_key').count(), 1)
        self.assertFalse(GroupPermissionNode.objects.filter(group_id=role_id, node=permission.code).exists())

        self._run_admin('roles', 'delete', '--id', str(role_id), '--yes')

    def test_admin_cli_system_log_marks_cli_source(self):
        """验证 ``_write_cli_system_log`` 为审计日志打上 ``admin_cli`` 来源标记。"""
        from src.apps.command_tool import admin_cli

        with patch.object(admin_cli.default_audit_publisher, 'write_system_log') as write:
            admin_cli._write_cli_system_log('用户管理', '管理员CLI测试操作')

        write.assert_called_once()
        kwargs = write.call_args.kwargs
        self.assertEqual(kwargs['content_key'], 'audit.content.adminCliOperation')
        self.assertEqual(kwargs['content_params']['source'], 'admin_cli')

    def test_admin_user_crud(self):
        """验证通过 JSON 输入完成用户的创建、查询、更新、重置密码和删除。"""
        create_path = self._write_json({
            'userName': 'cli_user',
            'realName': 'CLI User',
            'email': 'cli_user@example.com',
            'password': 'Abc12345',
            'disable': False,
            'maxLoginDevices': 2,
            'roleKey': 'admin',
        })
        created = self._run_admin('users', 'create', '--input', create_path)
        user_id = created['data']['item']['id']
        self.assertTrue(User.objects.filter(id=user_id, userName='cli_user').exists())
        self.assertTrue(UserGroupMembership.objects.filter(user_id=user_id, group__key='admin').exists())

        get_result = self._run_admin('users', 'get', '--id', str(user_id))
        self.assertEqual(get_result['data']['item']['userName'], 'cli_user')

        update_path = self._write_json({
            'realName': 'CLI User Updated',
            'email': 'cli_user_2@example.com',
            'disable': True,
            'maxLoginDevices': 4,
        })
        updated = self._run_admin('users', 'update', '--id', str(user_id), '--input', update_path)
        self.assertIn('disable', updated['data']['changedFields'])
        user = User.objects.get(id=user_id)
        self.assertEqual(user.realName, 'CLI User Updated')
        self.assertTrue(user.disable)
        self.assertEqual(user.maxLoginDevices, 4)

        self._run_admin('users', 'set-password', '--id', str(user_id), '--password', 'Abc123456')
        self._run_admin('users', 'delete', '--id', str(user_id), '--yes')
        self.assertFalse(User.objects.filter(id=user_id).exists())

    def test_admin_user_crud_with_short_flags(self):
        """验证通过 CLI 标志参数完成用户的创建、更新和删除。"""
        created = self._run_admin(
            'users',
            'create',
            'cli_short_user',
            '-p',
            'Abc12345',
            '--real-name',
            'CLI Short',
            '--email',
            'cli_short_user@example.com',
            '--disable',
            'false',
            '--max-login-devices',
            '2',
            '--role',
            'admin',
        )
        user_id = created['data']['item']['id']
        self.assertTrue(User.objects.filter(id=user_id, userName='cli_short_user').exists())
        self.assertTrue(UserGroupMembership.objects.filter(user_id=user_id, group__key='admin').exists())

        updated = self._run_admin(
            'users',
            'update',
            '--id',
            str(user_id),
            '--user-name',
            'cli_short_user_2',
            '--real-name',
            'CLI Short Updated',
            '--email',
            'cli_short_user_2@example.com',
            '--disable',
            'true',
            '--max-login-devices',
            '4',
        )
        self.assertIn('disable', updated['data']['changedFields'])
        user = User.objects.get(id=user_id)
        self.assertEqual(user.userName, 'cli_short_user_2')
        self.assertEqual(user.realName, 'CLI Short Updated')
        self.assertEqual(user.email, 'cli_short_user_2@example.com')
        self.assertTrue(user.disable)
        self.assertEqual(user.maxLoginDevices, 4)

        self._run_admin('users', 'delete', '--id', str(user_id), '--yes')
        self.assertFalse(User.objects.filter(id=user_id).exists())

    def test_light_admin_query_commands(self):
        """验证轻量只读 CLI 对用户、角色和权限的查询功能。"""
        password, salt = encrypt_password('Abc12345')
        role = PermissionGroup.objects.create(
            key='light_role',
            name='Light Role',
            creator=User.objects.get(userName='admin'),
            disable=False,
            builtin=False,
        )
        user = User.objects.create(
            userName='light_user',
            realName='Light User',
            email='light_user@example.com',
            password=password,
            passwordSalt=salt,
            disable=False,
            isNewUser=True,
            maxLoginDevices=2,
        )
        UserGroupMembership.objects.create(user=user, group=role)

        users_result = execute_light_admin_command(['users', 'list'])
        self.assertTrue(any(item['userName'] == 'light_user' for item in users_result['data']['items']))

        user_get = execute_light_admin_command(['users', 'get', '--username', 'light_user'])
        self.assertEqual(user_get['data']['item']['roleKey'], 'light_role')

        roles_result = execute_light_admin_command(['roles', 'list'])
        self.assertTrue(any(item['key'] == 'light_role' for item in roles_result['data']['items']))

        role_get = execute_light_admin_command(['roles', 'get', '--key', 'light_role'])
        self.assertEqual(role_get['data']['item']['creator'], 'admin')

        permissions_result = execute_light_admin_command(['permissions', 'list', '--search', 'user'])
        self.assertGreaterEqual(permissions_result['data']['count'], 1)

    def test_light_admin_permissions_list_includes_manifest_permissions(self):
        """验证轻量权限列表包含尚未同步到数据库的 manifest 权限。"""
        PermissionCode.objects.filter(code='node.view_all').delete()

        permissions_result = execute_light_admin_command(['permissions', 'list'])
        items = {item['code']: item for item in permissions_result['data']['items']}

        self.assertIn('node.view_all', items)
        self.assertFalse(items['node.view_all']['synced'])
        self.assertEqual(items['node.view_all']['source'], 'manifest')
        self.assertGreaterEqual(permissions_result['data']['count'], len(ModuleManifestRegistry().permission_codes()))

    def test_admin_node_crud(self):
        """验证通过 JSON 输入完成节点的创建、查询、更新、重置 Token 和删除。"""
        create_path = self._write_json({
            'name': 'cli-node',
            'description': 'node desc',
            'tags': ['alpha', 'beta'],
            'auth_restrictions': {
                'enable': True,
                'method': '限制IP',
                'value': '10.0.0.0/8',
            },
        })
        created = self._run_admin('nodes', 'create', '--input', create_path)
        node_uuid = created['data']['item']['uuid']
        self.assertTrue(Node.objects.filter(uuid=node_uuid, name='cli-node').exists())
        self.assertTrue(Node_AlarmSetting.objects.filter(node__uuid=node_uuid).exists())

        get_result = self._run_admin('nodes', 'get', '--uuid', str(node_uuid))
        self.assertEqual(get_result['data']['item']['name'], 'cli-node')

        update_path = self._write_json({
            'name': 'cli-node-updated',
            'description': 'node updated',
            'tags': ['beta'],
            'auth_restrictions': {
                'enable': False,
            },
        })
        updated = self._run_admin('nodes', 'update', '--uuid', str(node_uuid), '--input', update_path)
        self.assertIn('name', updated['data']['changedFields'])
        node = Node.objects.get(uuid=node_uuid)
        self.assertEqual(node.name, 'cli-node-updated')
        self.assertFalse(node.auth_restrictions_enable)

        reset = self._run_admin('nodes', 'reset-token', '--uuid', str(node_uuid), '--yes')
        self.assertTrue(reset['data']['token'])

        self._run_admin('nodes', 'delete', '--uuid', str(node_uuid), '--yes')
        self.assertFalse(Node.objects.filter(uuid=node_uuid).exists())

    def test_roles_create_dry_run_does_not_rollback_revoked_permissions(self):
        """CLI 预演不得重置内置角色或重新授予已被撤销的授权。

        roles_create / roles_update / roles_grant 都会调用权限同步；若按默认值
        重建默认授权，管理员刚撤销的权限和停用的角色会被静默回滚。
        """
        from src.apps.command_tool.admin_cli import execute_admin_command
        from src.apps.permission_manager.services import PermissionSeedService

        PermissionSeedService().sync_tables(apply_default_groups=True)
        role = PermissionGroup.objects.get(key='admin')
        revoked_node = 'cluster.command.execute'
        GroupPermissionNode.objects.update_or_create(
            group=role,
            node=revoked_node,
            context_hash='global',
            defaults={'value': False, 'contexts': {}},
        )
        role.disable = True
        role.save(update_fields=['disable'])

        payload_path = self._write_json({'name': 'cli-dry-run-role', 'permissions': ['node.view_all']})
        result = execute_admin_command(
            resource='roles',
            action='create',
            options={'dry_run': True, 'input_path': payload_path},
        )
        self.assertTrue(result.get('data', {}).get('dryRun', True))

        role.refresh_from_db()
        self.assertTrue(role.disable, 'dry-run 不应把停用的内置角色改回启用')
        self.assertEqual(
            GroupPermissionNode.objects.get(group=role, node=revoked_node).value,
            False,
            'dry-run 不应把管理员显式撤销的权限节点恢复为授予',
        )
        self.assertFalse(PermissionGroup.objects.filter(name='cli-dry-run-role').exists())


class ResetAdminCommandTests(TestCase):
    """P1-16 resetAdmin 密码重置链路：公共写入助手 + 会话吊销 + 事件广播。"""

    def setUp(self):
        """每个测试执行前清理 Django 缓存。"""
        from django.core.cache import cache

        cache.clear()

    def tearDown(self):
        """每个测试执行后清理 Django 缓存。"""
        from django.core.cache import cache

        cache.clear()

    def test_reset_writes_password_and_publishes_event(self):
        """验证 ``resetAdmin`` 写入密码并记录会话吊销事件。"""
        from src.apps.auth.models import UserLoginDevice, UserSessionRevocationEvent

        out = io.StringIO()
        call_command("resetAdmin", stdout=out)

        admin = User.objects.get(userName="admin")
        self.assertTrue(admin.password)
        self.assertTrue(admin.passwordSalt)
        event = UserSessionRevocationEvent.objects.filter(
            user_id=admin.id,
            reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
        ).first()
        self.assertIsNotNone(event)

    def test_reset_revokes_existing_login_devices(self):
        """验证 ``resetAdmin`` 提交后吊销所有现有登录设备。"""
        from src.apps.auth.models import UserLoginDevice, UserSessionRevocationEvent

        admin = User.objects.create(
            userName="admin",
            password="old",
            passwordSalt="s",
        )
        device = UserLoginDevice.objects.create(
            user=admin,
            device_name="old-laptop",
            access_jti="acc-old",
            refresh_jti="ref-old",
        )

        out = io.StringIO()
        # revoke_all_user_sessions 经 transaction.on_commit 执行，TestCase 事务内
        # 须捕获并执行回调。
        with self.captureOnCommitCallbacks(execute=True):
            call_command("resetAdmin", stdout=out)

        device.refresh_from_db()
        self.assertIsNotNone(device.revoked_at)
        self.assertEqual(
            device.revoked_reason,
            UserLoginDevice.REVOKED_BY_PASSWORD_RESET,
        )
        self.assertTrue(
            UserSessionRevocationEvent.objects.filter(
                user_id=admin.id,
                reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
            ).exists(),
        )

    def test_reset_is_idempotent_across_runs(self):
        """验证重复执行 ``resetAdmin`` 均能成功并分别记录事件。"""
        from src.apps.auth.models import UserSessionRevocationEvent

        call_command("resetAdmin", stdout=io.StringIO())
        call_command("resetAdmin", stdout=io.StringIO())

        admin = User.objects.get(userName="admin")
        events = UserSessionRevocationEvent.objects.filter(
            user_id=admin.id,
            reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
        )
        self.assertEqual(events.count(), 2)


class AcceptanceCommandShimTests(TestCase):
    """``manage.py acceptance`` 薄壳转发测试。

    覆盖 REMAINDER 位置参数转发路径：Django ``run_from_argv``/``call_command``
    把剩余参数作为位置参数传入 ``handle(*argv)``（不在 options 里），
    壳必须原样转发给 ``src.acceptance.cli.main``。
    """

    def test_shim_forwards_argv_verbatim(self):
        """验证剩余 CLI 参数原样转发给 ``acceptance.main``。"""
        with patch(
            'src.apps.command_tool.management.commands.acceptance.main'
        ) as main_stub:
            main_stub.return_value = 0
            call_command('acceptance', 'env', '--param', 'run_name=sm1')
            main_stub.assert_called_once_with(['env', '--param', 'run_name=sm1'])

    def test_shim_missing_subcommand_raises(self):
        """验证未传子命令调用 ``acceptance`` 时抛出 CommandError。"""
        with self.assertRaises(CommandError):
            call_command('acceptance')

    def test_shim_nonzero_exit_raises_command_error(self):
        """验证 ``acceptance.main`` 返回非零退出码时抛出 CommandError。"""
        with patch(
            'src.apps.command_tool.management.commands.acceptance.main'
        ) as main_stub:
            main_stub.return_value = 2
            with self.assertRaises(CommandError) as ctx:
                call_command('acceptance', 'env')
            self.assertIn('2', str(ctx.exception))

